import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * 解析并标准化目标/源主机环境路径变量，方便在测试与异机恢复时统一注入。
 * @param {Partial<{ homeDir: string, localAppData: string, appData: string, nodeExe: string, platform: string, hostName: string, userName: string }>} [overrides]
 */
export function resolveEnv(overrides = {}) {
  const homeDir = path.resolve(overrides.homeDir || os.homedir());
  const localAppData = path.resolve(
    overrides.localAppData || process.env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local')
  );
  const appData = path.resolve(
    overrides.appData || process.env.APPDATA || path.join(homeDir, 'AppData', 'Roaming')
  );
  const nodeExe = overrides.nodeExe !== undefined ? overrides.nodeExe : process.execPath;
  const platform = overrides.platform || process.platform;
  const hostName = overrides.hostName || os.hostname();
  const userName = overrides.userName || os.userInfo().username || 'user';
  return { homeDir, localAppData, appData, nodeExe, platform, hostName, userName };
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function replacePrefixCaseInsensitive(raw, prefix, token) {
  if (!raw || !prefix) return raw;
  const normalizedRaw = raw.replace(/\//g, '\\');
  const normalizedPrefix = prefix.replace(/\//g, '\\').replace(/\\+$/, '');
  const re = new RegExp(`^${escapeRegExp(normalizedPrefix)}(?=\\\\|/|$)`, 'i');
  if (re.test(normalizedRaw)) {
    return normalizedRaw.replace(re, token).replace(/\\/g, '/');
  }
  return raw;
}

/**
 * 将含本机用户路径或 node.exe 路径的字符串模板化为可跨机还原的占位符。
 * @param {string} rawPath
 * @param {ReturnType<typeof resolveEnv>} env
 * @returns {string}
 */
export function templatizePath(rawPath, env) {
  if (typeof rawPath !== 'string' || !rawPath) return rawPath;
  const resolvedEnv = resolveEnv(env);

  if (resolvedEnv.nodeExe) {
    const normRaw = rawPath.replace(/\//g, '\\').toLowerCase();
    const normNode = resolvedEnv.nodeExe.replace(/\//g, '\\').toLowerCase();
    if (normRaw === normNode) {
      return '{{NODE_EXE}}';
    }
  }

  let out = rawPath;
  // 按路径长短优先替换（LOCALAPPDATA / APPDATA 通常位于 USERPROFILE 下方）
  const pairs = [
    [resolvedEnv.localAppData, '{{LOCALAPPDATA}}'],
    [resolvedEnv.appData, '{{APPDATA}}'],
    [resolvedEnv.homeDir, '{{USERPROFILE}}'],
  ].sort((a, b) => (b[0] || '').length - (a[0] || '').length);

  for (const [baseDir, token] of pairs) {
    const replaced = replacePrefixCaseInsensitive(out, baseDir, token);
    if (replaced !== out) {
      out = replaced;
      break;
    }
  }
  return out;
}

/**
 * 将模板化路径还原为当前目标机上的真实绝对路径。
 * @param {string} tplPath
 * @param {ReturnType<typeof resolveEnv>} env
 * @returns {string}
 */
export function resolveTemplatedPath(tplPath, env) {
  if (typeof tplPath !== 'string') return tplPath;
  const resolvedEnv = resolveEnv(env);
  if (tplPath === '{{NODE_EXE}}') {
    return resolvedEnv.nodeExe;
  }

  const map = {
    '{{LOCALAPPDATA}}': resolvedEnv.localAppData,
    '{{APPDATA}}': resolvedEnv.appData,
    '{{USERPROFILE}}': resolvedEnv.homeDir,
    '{{NODE_EXE}}': resolvedEnv.nodeExe,
  };

  for (const [token, baseVal] of Object.entries(map)) {
    if (tplPath === token) {
      return baseVal;
    }
    if (tplPath.startsWith(`${token}/`) || tplPath.startsWith(`${token}\\`)) {
      const rest = tplPath.slice(token.length + 1).split(/[\\/]+/).filter(Boolean);
      return path.join(baseVal, ...rest);
    }
  }
  return tplPath;
}

function isAbsoluteFileCandidate(arg) {
  if (typeof arg !== 'string' || !arg.trim() || arg.startsWith('-')) return false;
  if (/^[A-Za-z]:[\\/]/.test(arg) || arg.startsWith('/')) {
    return true;
  }
  return false;
}

/**
 * 对 mcp_config.json 做路径占位符抽取。
 * @param {any} mcpObj
 * @param {ReturnType<typeof resolveEnv>} env
 */
export function templatizeMcpConfig(mcpObj, env) {
  const servers = mcpObj?.mcpServers && typeof mcpObj.mcpServers === 'object' ? mcpObj.mcpServers : {};
  const nextServers = {};
  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== 'object') continue;
    const nextCfg = { ...cfg };
    if (typeof cfg.command === 'string') {
      nextCfg.command = templatizePath(cfg.command, env);
    }
    if (Array.isArray(cfg.args)) {
      nextCfg.args = cfg.args.map((a) => (typeof a === 'string' ? templatizePath(a, env) : a));
    }
    if (cfg.env && typeof cfg.env === 'object') {
      nextCfg.env = Object.fromEntries(
        Object.entries(cfg.env).map(([k, v]) => [k, typeof v === 'string' ? templatizePath(v, env) : v])
      );
    }
    nextServers[name] = nextCfg;
  }
  return { mcpServers: nextServers };
}

/**
 * 将模板化的 mcp_config 还原为目标机配置，并自动跳过目标机上缺失本地依赖脚本的服务。
 * @param {any} tplMcpObj
 * @param {ReturnType<typeof resolveEnv>} env
 * @param {{ checkExists?: boolean }} [opts]
 */
export function resolveMcpConfig(tplMcpObj, env, opts = {}) {
  const checkExists = opts.checkExists !== false;
  const servers =
    tplMcpObj?.mcpServers && typeof tplMcpObj.mcpServers === 'object' ? tplMcpObj.mcpServers : {};
  const resolvedServers = {};
  const skippedServers = [];

  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== 'object') continue;
    const nextCfg = { ...cfg };
    if (typeof cfg.command === 'string') {
      nextCfg.command = resolveTemplatedPath(cfg.command, env);
    }
    if (Array.isArray(cfg.args)) {
      nextCfg.args = cfg.args.map((a) => (typeof a === 'string' ? resolveTemplatedPath(a, env) : a));
    }
    if (cfg.env && typeof cfg.env === 'object') {
      nextCfg.env = Object.fromEntries(
        Object.entries(cfg.env).map(([k, v]) => [
          k,
          typeof v === 'string' ? resolveTemplatedPath(v, env) : v,
        ])
      );
    }

    if (checkExists) {
      let missingReason = '';
      if (typeof nextCfg.command === 'string' && isAbsoluteFileCandidate(nextCfg.command)) {
        if (!fs.existsSync(nextCfg.command)) {
          missingReason = `可执行文件不存在: ${nextCfg.command}`;
        }
      }
      if (!missingReason && Array.isArray(nextCfg.args)) {
        for (const arg of nextCfg.args) {
          if (isAbsoluteFileCandidate(arg) && !fs.existsSync(arg)) {
            missingReason = `依赖脚本/路径不存在: ${arg}`;
            break;
          }
        }
      }
      if (missingReason) {
        skippedServers.push({ name, reason: missingReason });
        continue;
      }
    }

    resolvedServers[name] = nextCfg;
  }

  return {
    config: { mcpServers: resolvedServers },
    skippedServers,
  };
}

/**
 * 生成 Windows/Unix 兼容的 hook 执行命令（含空格自动加双引号）。
 * @param {string} execPath
 * @param {string} relativeScript
 * @returns {string}
 */
export function formatHookCommand(execPath, relativeScript) {
  const quotedNode = /\s/.test(execPath) ? `"${execPath}"` : execPath;
  return `${quotedNode} ${relativeScript}`;
}

/**
 * 按 Git config 规则提取键值：支持双引号转义、单引号与行尾引号外 #/; 注释剥离。
 * @param {string} rawValue
 * @returns {string}
 */
export function extractGitConfigValue(rawValue) {
  const s = String(rawValue || '').trim();
  if (!s) return '';

  // 兼容首字符为单引号的写法：提取成对单引号内文本并忽略其后注释
  if (s[0] === "'") {
    const closeIdx = s.indexOf("'", 1);
    if (closeIdx !== -1) {
      return s.slice(1, closeIdx).trim();
    }
  }

  let out = '';
  let inDoubleQuotes = false;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (inDoubleQuotes) {
      if (ch === '\\' && i + 1 < s.length) {
        const next = s[++i];
        if (next === 'n') out += '\n';
        else if (next === 't') out += '\t';
        else if (next === 'b') out += '\b';
        else out += next;
      } else if (ch === '"') {
        inDoubleQuotes = false;
      } else {
        out += ch;
      }
      continue;
    }

    if (ch === '"') {
      inDoubleQuotes = true;
      continue;
    }
    if (ch === '#' || ch === ';') {
      break;
    }
    out += ch;
  }
  return out.trim();
}

function stripHttpUrlCredentials(text) {
  if (!/^https?:\/\//i.test(text)) {
    return text;
  }
  // 仅在首个 '/'、'?'、'#' 之前切分 authority？注意密码里可能含 '#' 或 '?'，
  // 若先按首个 '/' 找 authority，注意 authority 内本身不应有未编码 '/'，
  // 若用户在 userinfo@host 之间没有 '/'，lastIndexOf('@') 在 '/' 之前即可剥离含 '#' / '@' 的凭据
  const m = text.match(/^(https?:\/\/)(.*)$/i);
  if (!m) return text;
  const scheme = m[1];
  const rest = m[2];
  const slashIdx = rest.indexOf('/');
  const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
  const pathPart = slashIdx === -1 ? '' : rest.slice(slashIdx);
  const atIdx = authority.lastIndexOf('@');
  const cleaned = atIdx !== -1 ? `${scheme}${authority.slice(atIdx + 1)}${pathPart}` : text;
  try {
    const parsed = new URL(cleaned);
    if (parsed.username || parsed.password) {
      parsed.username = '';
      parsed.password = '';
      return parsed.toString();
    }
    return cleaned;
  } catch {
    return cleaned;
  }
}

/**
 * 剥离 http(s) Git 远端 URL 中的明文用户名/密码凭据，防止通过 MCP/UI/清单外泄。
 * @param {string} rawUrl
 * @param {{ alreadyExtracted?: boolean }} [opts]
 * @returns {string}
 */
export function sanitizeGitRemoteUrl(rawUrl, opts = {}) {
  const raw = String(rawUrl || '').trim();
  if (!raw) return '';
  let text;
  if (opts?.alreadyExtracted) {
    text = raw;
  } else if (raw[0] === '"' || raw[0] === "'") {
    text = extractGitConfigValue(raw);
  } else {
    text = raw.replace(/\s+[#;].*$/, '').trim();
  }
  if (!text) return '';
  return stripHttpUrlCredentials(text);
}

/**
 * 逐级检查目标路径到 stopAtDir（含两者）之间是否存在符号链接/联接点，发现即拒以防越界写删。
 * @param {string} targetPath
 * @param {string} [stopAtDir]
 */
export function assertNoSymlinkInChain(targetPath, stopAtDir) {
  const resolvedTarget = path.resolve(String(targetPath || ''));
  const resolvedStop = stopAtDir ? path.resolve(String(stopAtDir)) : path.parse(resolvedTarget).root;

  let cur = resolvedTarget;
  while (true) {
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) {
        throw new Error(`检测到受管路径存在符号链接/联接点，已中止操作以防越界修改：${cur}`);
      }
    } catch (err) {
      if (err && err.code !== 'ENOENT') {
        throw err;
      }
    }
    if (cur.toLowerCase() === resolvedStop.toLowerCase()) break;
    const parent = path.dirname(cur);
    if (!parent || parent === cur) break;
    cur = parent;
  }
}

/**
 * 严格按路径段边界判断 childPath 是否位于 parentDir 内部（含目录本身）。
 * Windows 下忽略大小写，防止诸如 `I:\AGY-Pocket2` 误命中 `I:\AGY-Pocket`。
 * @param {string} childPath
 * @param {string} parentDir
 * @param {string} [platform]
 * @returns {boolean}
 */
export function isPathInside(childPath, parentDir, platform = process.platform) {
  if (!childPath || !parentDir) return false;
  const resolvedChild = path.resolve(String(childPath));
  const resolvedParent = path.resolve(String(parentDir));
  const caseInsensitive = platform === 'win32';
  const normChild = caseInsensitive ? resolvedChild.toLowerCase() : resolvedChild;
  const normParent = caseInsensitive ? resolvedParent.toLowerCase() : resolvedParent;
  if (normChild === normParent) return true;
  const parentWithSep = normParent.endsWith(path.sep) ? normParent : `${normParent}${path.sep}`;
  return normChild.startsWith(parentWithSep);
}

function isExistingFile(filePath) {
  if (!filePath) return false;
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

/**
 * 探测宿主机可用的 Node.js 可执行文件（用于永久换机解绑 U 盘 Node）。
 *
 * 探测顺序：
 * 1. 若调用方在 env 中显式传入 nodeExe，且该文件存在且不在 pocketDir 内，直接采用（兼容单测注入）；
 * 2. 扫描宿主机 PATH 及 Windows 标准安装位置，过滤 pocketDir 内路径，校验退出码 0 且主版本 >= minMajor（默认 20）。
 *
 * @param {{
 *   pocketDir?: string,
 *   env?: Partial<{ nodeExe: string, platform: string, localAppData: string, pathEnv: string, nodeStandardCandidates: string[], programFiles: string, nvmSymlink: string }>,
 *   pathEnv?: string,
 *   standardCandidates?: string[],
 *   minMajor?: number,
 *   spawnSyncFn?: typeof spawnSync
 * }} [opts]
 * @returns {string}
 */
export function probeHostNodeExe(opts = {}) {
  const pocketDir = opts.pocketDir ? path.resolve(String(opts.pocketDir)) : '';
  const rawEnv = opts.env && typeof opts.env === 'object' ? opts.env : {};
  const platform = rawEnv.platform || process.platform;
  const minMajor = Number.isInteger(opts.minMajor) && opts.minMajor > 0 ? opts.minMajor : 20;
  const runSpawn = typeof opts.spawnSyncFn === 'function' ? opts.spawnSyncFn : spawnSync;

  // 1. 调用方显式指定宿主机 nodeExe（非空、存在且不位于 pocketDir 内）时直接采用
  if (typeof rawEnv.nodeExe === 'string' && rawEnv.nodeExe.trim()) {
    const explicit = path.resolve(rawEnv.nodeExe.trim());
    if ((!pocketDir || !isPathInside(explicit, pocketDir, platform)) && isExistingFile(explicit)) {
      return explicit;
    }
  }

  // 2. 构造宿主机 PATH + 标准安装路径候选列表（支持参数/env 覆盖以实现纯裸机隔离测试）
  const effectivePathEnv =
    opts.pathEnv !== undefined
      ? String(opts.pathEnv)
      : rawEnv.pathEnv !== undefined
        ? String(rawEnv.pathEnv)
        : String(process.env.PATH || process.env.Path || '');

  const pathSep = platform === 'win32' ? ';' : ':';
  const exeName = platform === 'win32' ? 'node.exe' : 'node';
  const candidates = [];

  if (effectivePathEnv) {
    for (const rawDir of effectivePathEnv.split(pathSep)) {
      const cleanDir = rawDir.trim().replace(/^"|"$/g, '');
      if (!cleanDir) continue;
      candidates.push(path.join(cleanDir, exeName));
    }
  }

  let stdCandidates;
  if (Array.isArray(opts.standardCandidates)) {
    stdCandidates = opts.standardCandidates;
  } else if (Array.isArray(rawEnv.nodeStandardCandidates)) {
    stdCandidates = rawEnv.nodeStandardCandidates;
  } else if (platform === 'win32') {
    const programFiles =
      rawEnv.programFiles !== undefined ? rawEnv.programFiles : process.env.ProgramFiles || '';
    const localAppData =
      rawEnv.localAppData !== undefined ? rawEnv.localAppData : process.env.LOCALAPPDATA || '';
    const nvmSymlink =
      rawEnv.nvmSymlink !== undefined ? rawEnv.nvmSymlink : process.env.NVM_SYMLINK || '';
    stdCandidates = [
      programFiles ? path.join(programFiles, 'nodejs', 'node.exe') : '',
      localAppData ? path.join(localAppData, 'Programs', 'nodejs', 'node.exe') : '',
      nvmSymlink ? path.join(nvmSymlink, 'node.exe') : '',
    ].filter(Boolean);
  } else {
    stdCandidates = [];
  }

  candidates.push(...stdCandidates);

  const seen = new Set();
  for (const rawCandidate of candidates) {
    if (typeof rawCandidate !== 'string' || !rawCandidate.trim()) continue;
    const candidate = path.resolve(rawCandidate.trim());
    const key = platform === 'win32' ? candidate.toLowerCase() : candidate;
    if (seen.has(key)) continue;
    seen.add(key);

    if (pocketDir && isPathInside(candidate, pocketDir, platform)) {
      continue;
    }
    if (!isExistingFile(candidate)) {
      continue;
    }

    try {
      const res = runSpawn(candidate, ['-p', 'process.versions.node'], {
        encoding: 'utf8',
        timeout: 3000,
        windowsHide: true,
      });
      if (!res || res.error || res.status !== 0) continue;
      const m = String(res.stdout || '')
        .trim()
        .match(/^v?(\d+)\./);
      const major = m ? Number(m[1]) : 0;
      if (major >= minMajor) {
        return candidate;
      }
    } catch {
      // 忽略无法启动或权限受限的候选可执行文件
    }
  }

  return '';
}
