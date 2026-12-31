import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { normalizeSafeRelPath, unpackBufferToEntries } from './bundle.mjs';
import { resolveSafeL3Root } from './collector.mjs';
import { decryptBuffer, decryptJson } from './crypto-vault.mjs';
import {
  extractUnitBaselinesFromEntries,
  extractUnitBaselinesFromMemoryDir,
} from './delta-merge.mjs';
import {
  getGuestLockPath,
  releaseGuestStaging,
  isOwnedStagingDir,
  withGuestHostOperation,
  markGuestSessionActive,
  recordGuestStagingDir,
  snapshotHostBeforeGuest,
  STAGING_OWNER_FILE,
} from './guest-guard.mjs';
import { redactSensitiveText } from './guest-l3-pull.mjs';
import {
  DEFAULT_EXTRA_DATA_DIRS,
  extractClientPrefsWhitelist,
  resolveStrictHomeSubdir,
  resolveStrictSubdir,
} from './manifest.mjs';
import {
  assertNoSymlinkInChain,
  formatHookCommand,
  probeHostNodeExe,
  resolveEnv,
  resolveMcpConfig,
  sanitizeGitRemoteUrl,
} from './paths.mjs';
import {
  atomicWriteBuffer,
  atomicWriteJson as writeJsonAtomic,
  atomicWriteText as writeTextAtomic,
  parseJsonText as parseJsonSafe,
} from './shared-utils.mjs';

/**
 * 探测 Git 可执行文件：优先使用 U 盘便携运行时（如未来随身萌娘内的 MinGit），缺失时回退系统 git。
 * @param {string} pocketDir
 * @returns {string}
 */
export function resolveGitBinary(pocketDir) {
  if (pocketDir) {
    const candidates = [
      path.join(pocketDir, 'runtime', 'git', 'cmd', 'git.exe'),
      path.join(pocketDir, 'runtime', 'git', 'bin', 'git.exe'),
    ];
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
  }
  return 'git';
}

function createDefaultGitRunner(pocketDir) {
  const gitBin = resolveGitBinary(pocketDir);
  return (args, cwd, extraEnv = {}) => {
    const res = spawnSync(gitBin, args, {
      cwd,
      env: { ...process.env, ...(extraEnv && typeof extraEnv === 'object' ? extraEnv : {}) },
      encoding: 'utf8',
      windowsHide: true,
    });
    return {
      ok: res.status === 0,
      stdout: res.stdout || '',
      stderr: res.stderr || '',
    };
  };
}

function defaultTaskRunner(args) {
  const res = spawnSync('schtasks', args, {
    encoding: 'utf8',
    windowsHide: true,
  });
  return {
    ok: res.status === 0,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

/**
 * 使用 mkdtempSync 原子隔离备份/冲突容器交换目标目录：
 * 绝不预删任何既有 .prev-*，提交失败且目标位被抢占时先移入原子冲突容器再迁回原数据。
 * @param {string} stagingDir
 * @param {string} targetDir
 * @param {{ renameSync?: (src: string, dst: string) => void }} [opts]
 */
export function replaceDirWithBackup(stagingDir, targetDir, opts = {}) {
  const renameSync = opts.renameSync || fs.renameSync;
  const hadOld = fs.existsSync(targetDir);
  let txRoot = '';
  let prevBackupDir = '';
  let movedOld = false;

  if (hadOld) {
    txRoot = fs.mkdtempSync(`${targetDir}.swap-`);
    prevBackupDir = path.join(txRoot, 'prev');
    try {
      renameSync(targetDir, prevBackupDir);
      movedOld = true;
    } catch (moveErr) {
      try { fs.rmSync(txRoot, { recursive: true, force: true }); } catch {}
      throw moveErr;
    }
  }

  try {
    renameSync(stagingDir, targetDir);
  } catch (swapErr) {
    let conflictDir = '';
    let conflictRoot = '';
    if (movedOld && fs.existsSync(prevBackupDir)) {
      try {
        if (fs.existsSync(targetDir)) {
          conflictRoot = fs.mkdtempSync(`${targetDir}.conflict-`);
          conflictDir = path.join(conflictRoot, 'captured');
          renameSync(targetDir, conflictDir);
        }
        renameSync(prevBackupDir, targetDir);
        try { fs.rmSync(txRoot, { recursive: true, force: true }); } catch {}
      } catch (rollbackErr) {
        try { fs.rmSync(stagingDir, { recursive: true, force: true }); } catch {}
        const err = new Error(
          `目录切换与回滚均失败：原数据保留于 ${prevBackupDir}` +
            (conflictDir ? `，冲突目录保留于 ${conflictDir}` : '') +
            `；原因：${rollbackErr?.message || rollbackErr}`
        );
        err.prevBackupDir = prevBackupDir;
        if (conflictDir) err.conflictDir = conflictDir;
        if (conflictRoot) err.conflictRoot = conflictRoot;
        err.cause = swapErr;
        throw err;
      }
    }

    try { fs.rmSync(stagingDir, { recursive: true, force: true }); } catch {}
    if (conflictDir) {
      const err = new Error(
        `新目录提交失败（${swapErr?.message || swapErr}），已将抢占目录移至 ${conflictDir} 并完整恢复原目录`
      );
      err.conflictDir = conflictDir;
      err.conflictRoot = conflictRoot;
      err.cause = swapErr;
      throw err;
    }
    throw swapErr;
  }

  let prevCleanupWarning = '';
  if (txRoot && fs.existsSync(txRoot)) {
    try {
      fs.rmSync(txRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 80 });
    } catch (cleanErr) {
      prevCleanupWarning = `旧目录备份清理未完成（可手动删除 ${txRoot}）：${cleanErr?.message || cleanErr}`;
    }
  }
  return { ok: true, prevCleanupWarning };
}

const HOOK_NODE_CMD_RE =
  /^\s*(?:"[^"]*(?:node(?:\.exe)?|agy-node(?:\.cmd|\.exe)?)"|'[^']*(?:node(?:\.exe)?|agy-node(?:\.cmd|\.exe)?)'|\S*(?:node(?:\.exe)?|agy-node(?:\.cmd|\.exe)?))\s+(scripts\/hook-[A-Za-z0-9._-]+\.mjs)\s*$/i;
const HOOK_ENV_LINE_RE =
  /^(if\s*\(\s*!process\.env\.(AGY_[A-Z0-9_]+)(?:\?\.trim\(\))?\s*\)\s*)?process\.env\.(AGY_[A-Z0-9_]+)\s*=\s*("(?:[^"\\]|\\.)*")\s*;?$/;

function copyBinaryAtomic(srcPath, dstPath) {
  fs.mkdirSync(path.dirname(dstPath), { recursive: true });
  const tmpPath = `${dstPath}.${crypto.randomUUID()}.tmp`;
  try {
    fs.copyFileSync(srcPath, tmpPath);
    fs.renameSync(tmpPath, dstPath);
  } finally {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // 忽略临时文件清理失败
    }
  }
}

function extractMcpEnvMap(mcpConfig) {
  const map = {};
  const servers = mcpConfig?.mcpServers;
  if (!servers || typeof servers !== 'object') return map;
  for (const cfg of Object.values(servers)) {
    if (!cfg?.env || typeof cfg.env !== 'object') continue;
    for (const [k, v] of Object.entries(cfg.env)) {
      if (typeof v === 'string' && v.trim()) {
        map[k] = v;
      }
    }
  }
  return map;
}

function inferHomeDotDir(oldPath, homeDir) {
  const trimmed = String(oldPath || '').replace(/[\\/]+$/, '');
  const baseName = path.win32.basename(trimmed);
  if (/^\.agy-[a-z0-9._-]+$/i.test(baseName)) {
    return path.join(homeDir, baseName);
  }
  return '';
}

function rewireHooksJson(hooksPath, nodeExe) {
  if (!fs.existsSync(hooksPath)) return false;
  let hooks;
  try {
    hooks = parseJsonSafe(fs.readFileSync(hooksPath, 'utf8'));
  } catch {
    return false;
  }
  if (!hooks || typeof hooks !== 'object' || Array.isArray(hooks)) return false;

  let changed = false;
  for (const group of Object.values(hooks)) {
    if (!group || typeof group !== 'object' || Array.isArray(group)) continue;
    for (const entries of Object.values(group)) {
      if (!Array.isArray(entries)) continue;
      for (let i = 0; i < entries.length; i += 1) {
        const entry = entries[i];
        if (!entry || typeof entry !== 'object' || entry.type !== 'command' || typeof entry.command !== 'string') {
          continue;
        }
        const m = entry.command.match(HOOK_NODE_CMD_RE);
        if (!m) continue;
        const nextCmd = formatHookCommand(nodeExe, m[1]);
        if (entry.command !== nextCmd) {
          entries[i] = { ...entry, command: nextCmd };
          changed = true;
        }
      }
    }
  }

  if (changed) {
    writeJsonAtomic(hooksPath, hooks);
  }
  return changed;
}

function rewireHookScripts(pluginDir, { memoryDataDir, homeDir, pluginEnvMap }) {
  const scriptsDir = path.join(pluginDir, 'scripts');
  if (!fs.existsSync(scriptsDir)) return false;

  let changed = false;
  for (const dirent of fs.readdirSync(scriptsDir, { withFileTypes: true })) {
    if (!dirent.isFile() || !/^hook-.*\.mjs$/i.test(dirent.name)) continue;
    const filePath = path.join(scriptsDir, dirent.name);
    const raw = fs.readFileSync(filePath, 'utf8');
    const hasBom = raw.startsWith('\uFEFF');
    const text = hasBom ? raw.slice(1) : raw;
    const nlIdx = text.indexOf('\n');
    const firstLineRaw = nlIdx === -1 ? text : text.slice(0, nlIdx);
    const hasCr = firstLineRaw.endsWith('\r');
    const firstLine = hasCr ? firstLineRaw.slice(0, -1) : firstLineRaw;
    const rest = nlIdx === -1 ? '' : text.slice(nlIdx);

    const m = firstLine.match(HOOK_ENV_LINE_RE);
    if (!m || (m[2] && m[2] !== m[3])) continue;

    const condPrefix = m[1] || '';
    const varName = m[3];
    let oldPath = '';
    try {
      oldPath = JSON.parse(m[4]);
    } catch {
      continue;
    }

    const mappedPath =
      varName === 'AGY_MEMORY_HOME'
        ? memoryDataDir
        : pluginEnvMap?.[varName] || inferHomeDotDir(oldPath, homeDir);
    if (!mappedPath) continue;

    const nextPrefix = condPrefix ? `if (!process.env.${varName}?.trim()) ` : '';
    const nextFirstLine = `${nextPrefix}process.env.${varName} = ${JSON.stringify(mappedPath)};`;
    if (nextFirstLine !== firstLine) {
      writeTextAtomic(filePath, `${hasBom ? '\uFEFF' : ''}${nextFirstLine}${hasCr ? '\r' : ''}${rest}`);
      changed = true;
    }
  }
  return changed;
}

function guestMemoryEnv(memoryDir) {
  return {
    AGY_MEMORY_HOME: memoryDir,
    AGY_MEMORY_L3_DIR: memoryDir,
    AGY_MEMORY_L3_EXTRA_DIRS: path.join(memoryDir, '.guest-l3-cache'),
  };
}

const STANDARD_L3_SHARD_TAIL_RE =
  /(?:^|\/)(journal|works)\/([A-Za-z0-9._-]{1,40})\/(\d{4}-\d{2}-\d{2})\.jsonl$/i;
const RECENT_L3_ENTRY_RE =
  /^recent-l3\/(journal|works)\/([A-Za-z0-9._-]{1,40})\/(\d{4}-\d{2}-\d{2})\.jsonl$/;
const WIN_RESERVED_DEV_RE =
  /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)/i;

function isValidL3DeviceSegment(seg) {
  return (
    typeof seg === 'string' &&
    seg.length >= 1 &&
    seg.length <= 40 &&
    seg !== '.' &&
    seg !== '..' &&
    !/[. ]$/.test(seg) &&
    !WIN_RESERVED_DEV_RE.test(seg)
  );
}

function isStandardL3ShardRelPath(relName) {
  const norm = String(relName || '').replace(/\\/g, '/');
  const m = norm.match(STANDARD_L3_SHARD_TAIL_RE);
  return Boolean(m && isValidL3DeviceSegment(m[2]));
}

function parseRecentL3EntryPath(relPath) {
  const norm = normalizeSafeRelPath(relPath);
  const m = norm.match(RECENT_L3_ENTRY_RE);
  if (!m || !isValidL3DeviceSegment(m[2])) {
    throw new Error(`快照包含非法的 recent-l3 分片路径：${relPath}`);
  }
  return { book: m[1], deviceId: m[2], fileName: `${m[3]}.jsonl` };
}

function canonicalizeJsonValue(val) {
  if (Array.isArray(val)) {
    return val.map(canonicalizeJsonValue);
  }
  if (val && typeof val === 'object') {
    const sorted = {};
    for (const key of Object.keys(val).sort()) {
      sorted[key] = canonicalizeJsonValue(val[key]);
    }
    return sorted;
  }
  return val;
}

function hashL3Row(obj) {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(canonicalizeJsonValue(obj)), 'utf8')
    .digest('hex');
}

/**
 * 统一 L3 JSONL 分片行级无损去重合并：
 * 原样保留目标机已有合法分片的字节前缀（含 CRLF 换行风格），仅追加去重后的新增行；
 * 若基准文件存在任意损坏行，保留原件不静默删除并标记 hasDamagedBase 供调用方告警。
 * @param {string} baseText
 * @param {string} incomingText
 */
export function mergeL3JsonlContent(baseText, incomingText) {
  const rawBase = String(baseText || '');
  const seen = new Set();
  const addedLines = [];
  let baseCount = 0;
  let addedCount = 0;
  let baseMalformed = 0;
  let incomingMalformed = 0;

  for (const line of rawBase.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      baseMalformed += 1;
      continue;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      baseMalformed += 1;
      continue;
    }
    seen.add(hashL3Row(parsed));
    baseCount += 1;
  }

  if (baseMalformed > 0) {
    return {
      content: rawBase,
      baseCount,
      addedCount: 0,
      skippedMalformed: baseMalformed,
      hasDamagedBase: true,
    };
  }

  for (const line of String(incomingText || '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      incomingMalformed += 1;
      continue;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      incomingMalformed += 1;
      continue;
    }
    const key = hashL3Row(parsed);
    if (seen.has(key)) continue;
    seen.add(key);
    addedLines.push(trimmed);
    addedCount += 1;
  }

  let content;
  if (rawBase.length === 0) {
    content = addedLines.length > 0 ? addedLines.join('\n') + '\n' : '';
  } else if (addedLines.length === 0) {
    content = rawBase;
  } else {
    const sep = rawBase.endsWith('\n') ? '' : '\n';
    content = rawBase + sep + addedLines.join('\n') + '\n';
  }

  return {
    content,
    baseCount,
    addedCount,
    skippedMalformed: incomingMalformed,
    hasDamagedBase: false,
  };
}

function collectHostBrainConversationIds(env) {
  const ids = [];
  const brainDir = path.join(env.homeDir, '.gemini', 'antigravity', 'brain');
  const stat = fs.lstatSync(brainDir, { throwIfNoEntry: false });
  if (!stat || stat.isSymbolicLink() || !stat.isDirectory()) return ids;
  try {
    for (const entry of fs.readdirSync(brainDir, { withFileTypes: true })) {
      if (entry.isDirectory() && /^[a-zA-Z0-9._-]{4,80}$/.test(entry.name)) {
        ids.push(entry.name);
      }
    }
  } catch {
    // 忽略只读探测失败
  }
  return ids;
}

function configureGuestMemory(memoryDir, pluginsDir, env) {
  // 无论源账本是否携带 config.json，借机模式都必须落盘禁同步配置并剥离源机绝对归档路径。
  fs.mkdirSync(memoryDir, { recursive: true });
  const cfgPath = path.join(memoryDir, 'config.json');
  const stat = fs.lstatSync(cfgPath, { throwIfNoEntry: false });
  let cfg = {};
  if (stat) {
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('借机账本配置不是普通文件，已停止部署');
    const raw = fs.readFileSync(cfgPath, 'utf8');
    try {
      const parsed = parseJsonSafe(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        cfg = parsed;
      }
    } catch {
      /* 旧账本非 JSON 配置在借机态重建为受控禁同步配置 */
    }
  }
  delete cfg.l3ArchiveDir;
  delete cfg.l3ExtraDirs;
  cfg.l3SyncEnabled = false;
  writeJsonAtomic(cfgPath, cfg);

  // 写入借机边界标记（供 agy-memory 独立备份/云同步/Stop/回填/召回统一拦截宿主机旧会话与防外流）
  const hostConversationIds = env ? collectHostBrainConversationIds(env) : [];
  writeJsonAtomic(path.join(memoryDir, '.guest-mode.json'), {
    guest: true,
    deployedAt: new Date().toISOString(),
    hostConversationIds,
  });

  const scriptsRoot = path.join(pluginsDir, 'agy-memory', 'scripts');
  if (!fs.existsSync(scriptsRoot)) return;
  const assignments = Object.entries(guestMemoryEnv(memoryDir))
    .map(([key, value]) => `process.env.${key} = ${JSON.stringify(value)};\n`).join('');
  for (const file of fs.readdirSync(scriptsRoot, { withFileTypes: true })) {
    if (!file.isFile() || !/^hook-[\w.-]+\.mjs$/i.test(file.name)) continue;
    const filePath = path.join(scriptsRoot, file.name);
    const source = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
    const headerEnd = source.startsWith('#!') ? source.indexOf('\n') + 1 : 0;
    writeTextAtomic(filePath, source.slice(0, headerEnd) + assignments + source.slice(headerEnd));
  }
}

function extractManagedDotDirName(rawVal) {
  const norm = String(rawVal || '').trim().replace(/[\\/]+$/, '');
  if (!norm) return '';
  const tplMatch = norm.match(/^\{\{USERPROFILE\}\}[\\/](\.agy-[a-z0-9._-]+)$/i);
  if (tplMatch) return tplMatch[1];
  if (/^[A-Za-z]:[\\/]/.test(norm) || norm.startsWith('/')) {
    const baseName = path.posix.basename(norm.replace(/\\/g, '/'));
    if (/^\.agy-[a-z0-9._-]+$/i.test(baseName)) return baseName;
  }
  return '';
}

/**
 * 从插件快照的 mcp_config.json 中自动识别指向用户主目录下 `.agy-*` 数据目录的未纳管插件，
 * 用于借机模式兜底防漏清痕。
 * @param {Array<{ relPath: string, data: Buffer }>} entries
 * @param {Array<{ id?: string, dirName?: string }>} [existingExtraDataDirs]
 */
export function discoverPluginExtraDataDirs(entries, existingExtraDataDirs = []) {
  const knownDirs = new Set(['.agy-memory', '.agy-pocket']);
  const usedIds = new Set();
  for (const item of existingExtraDataDirs || []) {
    if (item?.dirName) knownDirs.add(String(item.dirName).trim().toLowerCase());
    if (item?.id) usedIds.add(String(item.id).trim().toLowerCase());
  }

  // 先收齐包内插件，防止先遇到 plugin.json 时错误覆盖显式数据目录。
  const plugins = new Map();
  for (const entry of entries || []) {
    const rel = String(entry?.relPath || '').replace(/\\/g, '/');
    const match = rel.match(/^plugins\/([^/]+)\/(.+)$/i);
    if (!match) continue;
    const [, name, member] = match;
    if (!plugins.has(name)) plugins.set(name, {});
    if (member.toLowerCase() === 'mcp_config.json') {
      try {
        plugins.set(name, extractMcpEnvMap(parseJsonSafe(entry.data.toString('utf8'))));
      } catch { /* 无有效环境声明时使用内置默认目录 */ }
    }
  }
  const defaults = new Map(DEFAULT_EXTRA_DATA_DIRS.map(item => [item.id, item.dirName]));
  const discovered = [];
  for (const [pluginName, envMap] of plugins) {
    const dirs = Object.values(envMap).map(extractManagedDotDirName).filter(Boolean);
    const fallback = defaults.get(pluginName.toLowerCase());
    const prefix = pluginName.toUpperCase().replaceAll('-', '_');
    if (fallback && !envMap[prefix + '_HOME'] && !envMap[prefix + '_DATA_DIR']) dirs.push(fallback);
    for (const dirName of dirs) {
      const dirLower = dirName.toLowerCase();
      if (knownDirs.has(dirLower)) continue;
      knownDirs.add(dirLower);

      let id = pluginName;
      if (usedIds.has(id.toLowerCase())) {
        id = `${pluginName}-${dirName.slice(1)}`;
      }
      usedIds.add(id.toLowerCase());
      discovered.push({
        id,
        dirName,
        exclude: ['.git', '.write-locks', 'secrets.json', 'notify-state.json', 'latest-status.json', 'state.json', '*.tmp'],
        autoDiscovered: true,
      });
    }
  }
  return discovered;
}

/**
 * 重写已安装插件内部的绝对路径（mcp_config.json / hooks.json / hook-*.mjs 首行兼容），使其精确适配当前目标机与 Node 运行时。
 * @param {string} pluginsRoot
 * @param {{ nodeExe: string, memoryDataDir: string, env?: any }} opts
 */
export function rewireInstalledPlugins(pluginsRoot, { nodeExe, memoryDataDir, env, guest = false, installedRoot = pluginsRoot }) {
  const rewiredSet = new Set();
  if (!fs.existsSync(pluginsRoot)) return [];
  const resolvedTargetEnv = resolveEnv({ ...(env || {}), nodeExe });

  for (const dirent of fs.readdirSync(pluginsRoot, { withFileTypes: true })) {
    if (!dirent.isDirectory()) continue;
    const pluginName = dirent.name;
    const pluginDir = path.join(pluginsRoot, pluginName);
    const mcpPath = path.join(pluginDir, 'mcp_config.json');
    let pluginEnvMap = {};

    if (fs.existsSync(mcpPath)) {
      try {
        const rawMcp = parseJsonSafe(fs.readFileSync(mcpPath, 'utf8'));
        const resolved = resolveMcpConfig(rawMcp, resolvedTargetEnv, { checkExists: false });
        const mcpConfig = resolved.config;
        if (pluginName === 'agy-memory' && mcpConfig?.mcpServers?.['agy-memory']) {
          mcpConfig.mcpServers['agy-memory'].command = nodeExe;
          mcpConfig.mcpServers['agy-memory'].args = [path.join(installedRoot, pluginName, 'scripts', 'mcp-server.mjs')];
          mcpConfig.mcpServers['agy-memory'].env = {
            ...(mcpConfig.mcpServers['agy-memory'].env || {}),
            AGY_MEMORY_HOME: memoryDataDir,
            ...(guest ? guestMemoryEnv(memoryDataDir) : {}),
          };
        }
        writeJsonAtomic(mcpPath, mcpConfig);
        pluginEnvMap = extractMcpEnvMap(mcpConfig);
        rewiredSet.add(pluginName);
      } catch (err) {
        if (!(err instanceof SyntaxError)) throw err;
      }
    }

    if (pluginName === 'agy-memory') {
      pluginEnvMap.AGY_MEMORY_HOME = memoryDataDir;
    }

    if (rewireHooksJson(path.join(pluginDir, 'hooks.json'), nodeExe)) {
      rewiredSet.add(pluginName);
    }

    if (
      rewireHookScripts(pluginDir, {
        memoryDataDir,
        homeDir: resolvedTargetEnv.homeDir,
        pluginEnvMap,
      })
    ) {
      rewiredSet.add(pluginName);
    }
  }

  return [...rewiredSet].sort();
}

function isGitHubOriginUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || '').trim());
    if (u.protocol !== 'https:') return '';
    const host = u.hostname.toLowerCase();
    if (host === 'github.com' || host.endsWith('.github.com')) {
      return u.origin;
    }
    return '';
  } catch {
    return '';
  }
}

function tryLiveMemoryPull({ repoUrl, branch, githubToken, targetDir, gitRunner }) {
  if (!repoUrl) return { ok: false, reason: '未配置私有记忆仓 URL' };
  const cleanRepoUrl = sanitizeGitRemoteUrl(repoUrl);
  const ghOrigin = isGitHubOriginUrl(cleanRepoUrl);
  const basicAuth =
    githubToken && ghOrigin
      ? Buffer.from(`x-access-token:${githubToken}`, 'utf8').toString('base64')
      : '';
  const extraEnv = {
    GIT_TERMINAL_PROMPT: '0',
    ...(basicAuth
      ? {
          GIT_CONFIG_COUNT: '1',
          GIT_CONFIG_KEY_0: `http.${ghOrigin}/.extraHeader`,
          GIT_CONFIG_VALUE_0: `Authorization: Basic ${basicAuth}`,
        }
      : {}),
  };

  // 绝不把 token 写入 .git/config 或 CLI 参数，仅针对 GitHub 原点经子进程环境变量定向注入临时认证头
  const res = gitRunner(
    ['clone', '--depth', '1', '--branch', branch || 'main', cleanRepoUrl, targetDir],
    path.dirname(targetDir),
    extraEnv
  );
  if (!res.ok) {
    const rawReason = res.stderr || res.stdout || 'git clone 失败';
    const needles = [githubToken, basicAuth].filter((x) => typeof x === 'string' && x.length >= 4);
    const safeReason = redactSensitiveText(rawReason, needles)
      .replace(/([a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi, '$1[已隐藏]@')
      .replace(/\bBasic\s+[A-Za-z0-9+/=]{8,}/gi, 'Basic [已隐藏]');
    return { ok: false, reason: safeReason };
  }
  return { ok: true };
}

function isMemorySessionPrivacyRel(relPath) {
  const norm = String(relPath || '').replace(/\\/g, '/').toLowerCase();
  const sub = norm.startsWith('memory/') ? norm.slice('memory/'.length) : norm;
  return sub.split('/').includes('session-privacy.json');
}

function purgeSessionPrivacyEntries(rootDir) {
  const rootStat = fs.lstatSync(rootDir, { throwIfNoEntry: false });
  if (!rootStat || rootStat.isSymbolicLink() || !rootStat.isDirectory()) return;
  for (const dirent of fs.readdirSync(rootDir, { withFileTypes: true })) {
    const childPath = path.join(rootDir, dirent.name);
    if (dirent.name.toLowerCase() === 'session-privacy.json') {
      fs.rmSync(childPath, { recursive: true, force: true });
      continue;
    }
    if (dirent.isDirectory() && !dirent.isSymbolicLink()) {
      purgeSessionPrivacyEntries(childPath);
    }
  }
}

function writeEntriesWithPrefix(entries, prefix, destDir, overlay = false, filterFn = null) {
  let count = 0;
  const normalizedPrefix = prefix.endsWith('/') ? prefix : `${prefix}/`;
  const resolvedDest = path.resolve(destDir);
  for (const entry of entries) {
    if (!entry.relPath.startsWith(normalizedPrefix)) continue;
    if (typeof filterFn === 'function' && !filterFn(entry)) continue;
    const subRel = normalizeSafeRelPath(entry.relPath.slice(normalizedPrefix.length));
    const outPath = path.resolve(resolvedDest, ...subRel.split('/'));
    const relBack = path.relative(resolvedDest, outPath);
    if (relBack.startsWith('..') || path.isAbsolute(relBack)) {
      throw new Error(`检测到还原路径越界：${entry.relPath}`);
    }
    if (overlay) {
      assertNoSymlinkInChain(outPath, resolvedDest);
      atomicWriteBuffer(outPath, entry.data);
    } else {
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, entry.data);
    }
    count += 1;
  }
  return count;
}

// 永久换机时，随身快照和 Git 均可能省略原话、事记与游标。
// 先在同卷暂存目录内保全目标机的本地账册，再提交整份记忆。
function preserveLocalLedger(memoryDir, stagingDir, warnings) {
  function readConfig(root) {
    const file = path.join(root, 'config.json');
    const stat = fs.lstatSync(file, { throwIfNoEntry: false });
    if (!stat?.isFile() || stat.size > 65536) return null;
    const raw = fs.readFileSync(file, 'utf8');
    try {
      const cfg = parseJsonSafe(raw);
      return cfg && typeof cfg === 'object' && !Array.isArray(cfg) ? cfg : null;
    } catch { return null; }
  }
  const local = readConfig(memoryDir) || {};
  const names = new Set(['device.json', 'l3-cursors.json', 'journal', 'works']);
  const roots = [
    local.l3ArchiveDir, ...(Array.isArray(local.l3ExtraDirs) ? local.l3ExtraDirs : []),
    process.env.AGY_MEMORY_L3_DIR, ...(process.env.AGY_MEMORY_L3_EXTRA_DIRS || '').split(path.delimiter),
  ];
  for (const root of roots) {
    if (typeof root !== 'string' || !root.trim()) continue;
    const rel = path.relative(memoryDir, path.resolve(root.trim()));
    if (rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) continue;
    // 若账本中的指针指向外部归档，只保留该指针本身。
    let prefix = '';
    let linked = false;
    for (const part of rel.split(path.sep).filter(Boolean)) {
      prefix = path.join(prefix, part);
      if (fs.lstatSync(path.join(memoryDir, prefix), { throwIfNoEntry: false })?.isSymbolicLink()) {
        names.add(prefix);
        linked = true;
        break;
      }
    }
    if (!linked) for (const book of ['journal', 'works']) names.add(path.join(rel, book));
  }
  const copied = [];
  function copyBook(name) {
    const src = path.join(memoryDir, name);
    const dst = path.join(stagingDir, name);
    const incoming = fs.lstatSync(dst, { throwIfNoEntry: false });
    if (!incoming) {
      fs.cpSync(src, dst, {
        recursive: true, dereference: false, verbatimSymlinks: true,
        mode: fs.constants.COPYFILE_FICLONE,
      });
      return;
    }
    const srcStat = fs.lstatSync(src);
    if (incoming.isDirectory() && srcStat.isDirectory()) {
      for (const child of fs.readdirSync(src)) copyBook(path.join(name, child));
      return;
    }
    if (
      !incoming.isSymbolicLink() &&
      incoming.isFile() &&
      !srcStat.isSymbolicLink() &&
      srcStat.isFile() &&
      isStandardL3ShardRelPath(name)
    ) {
      const baseText = fs.readFileSync(src, 'utf8');
      const incomingText = fs.readFileSync(dst, 'utf8');
      const merged = mergeL3JsonlContent(baseText, incomingText);
      if (merged.hasDamagedBase || (baseText.trim() && merged.baseCount === 0)) {
        throw new Error(`永久换机发现非标准或损坏的本地 L3 分片 ${name}，已保留目标机原数据`);
      }
      writeTextAtomic(dst, merged.content);
      return;
    }
    if (name === 'device.json' && !srcStat.isSymbolicLink() && srcStat.isFile()) {
      fs.cpSync(src, dst, { dereference: false, force: true });
      return;
    }
    throw new Error(`永久换机发现两份 ${name}，请先分别备份或合并两端账册；已保留目标机原数据`);
  }
  for (const name of [...names].sort((a, b) => a.length - b.length)) {
    if (copied.some(parent => name.startsWith(parent + path.sep))) continue;
    const src = path.join(memoryDir, name);
    if (!fs.lstatSync(src, { throwIfNoEntry: false })) continue;
    const dst = path.join(stagingDir, name);
    assertNoSymlinkInChain(path.dirname(dst), stagingDir);
    copyBook(name);
    copied.push(name);
  }
  // 旧总账与分片按整行合并，保留同 ID 的不同记录和遗忘事件。专题冲突用随身稿，目标稿留在旁边。
  for (const [folder, pattern] of [
    ['', /^memories\.jsonl$/i], ['memories', /\.jsonl$/i], ['topics', /\.md$/i],
  ]) {
    const srcDir = path.join(memoryDir, folder);
    if (!fs.lstatSync(srcDir, { throwIfNoEntry: false })?.isDirectory()) continue;
    const dstDir = path.join(stagingDir, folder);
    assertNoSymlinkInChain(dstDir, stagingDir);
    const files = fs.readdirSync(srcDir, { withFileTypes: true }).filter(e => e.isFile());
    // 重复恢复时保留之前的冲突稿，绝不覆盖已占用的 .prev。
    function keepPrevious(name, bytes, preferred = name + '.prev') {
      for (let n = 0; ; n++) {
        const prev = n === 0 ? preferred : name + '.' + n + '.prev';
        const file = path.join(dstDir, prev);
        const existing = fs.lstatSync(file, { throwIfNoEntry: false });
        if (!existing) atomicWriteBuffer(file, bytes);
        else if (!existing.isFile() || !fs.readFileSync(file).equals(bytes)) continue;
        return path.join(folder, prev);
      }
    }
    for (const { name } of files) {
      const stem = name.replace(/(?:\.\d+)?\.prev$/i, '');
      if (stem !== name && pattern.test(stem)) keepPrevious(stem, fs.readFileSync(path.join(srcDir, name)), name);
    }
    for (const { name } of files) {
      if (!pattern.test(name)) continue;
      const dst = path.join(dstDir, name);
      const localBytes = fs.readFileSync(path.join(srcDir, name));
      const incoming = fs.lstatSync(dst, { throwIfNoEntry: false });
      if (!incoming) {
        atomicWriteBuffer(dst, localBytes);
        continue;
      }
      if (!incoming.isFile()) throw new Error(`永久换机时 ${name} 不是普通文件，已保留目标机原数据`);
      const incomingBytes = fs.readFileSync(dst);
      if (incomingBytes.equals(localBytes)) continue;
      if (folder !== 'topics') {
        const lines = bytes => new TextDecoder('utf-8', { fatal: true }).decode(bytes)
          .split(/\r?\n/).filter(line => line.trim());
        const union = new Set([...lines(incomingBytes), ...lines(localBytes)]);
        if (union.size) {
          const merged = Buffer.from([...union].join('\n') + '\n');
          atomicWriteBuffer(dst, merged);
          if (merged.equals(localBytes)) continue;
        }
      }
      if (localBytes.length > 0) {
        const prev = keepPrevious(name, localBytes);
        warnings.push(`永久换机发现同名${folder === 'topics' ? '专题，已采用随身稿' : '账本，已按行去重合并'}，目标机原稿保留在 ${prev}`);
      }
    }
  }
  // 保留目标机本机单会话无痕控制表（仅普通文件，绝不跟随软链，防止永久换机丢失本机隐私设置）
  const localPrivacyPath = path.join(memoryDir, 'session-privacy.json');
  const localPrivacyStat = fs.lstatSync(localPrivacyPath, { throwIfNoEntry: false });
  if (localPrivacyStat && !localPrivacyStat.isSymbolicLink() && localPrivacyStat.isFile()) {
    const stagingPrivacyPath = path.join(stagingDir, 'session-privacy.json');
    if (!fs.lstatSync(stagingPrivacyPath, { throwIfNoEntry: false })) {
      fs.cpSync(localPrivacyPath, stagingPrivacyPath, { dereference: false });
    }
  }
  // 归档路径与本机同步偏好属于目标设备：永远剥离源机绝对路径，保留目标机既有本机设置。
  const configPath = path.join(stagingDir, 'config.json');
  const restored = readConfig(stagingDir);
  if (!restored && fs.lstatSync(configPath, { throwIfNoEntry: false })) {
    if (local.l3ArchiveDir || (Array.isArray(local.l3ExtraDirs) && local.l3ExtraDirs.length)) {
      throw new Error('新账本配置无法合并本机归档路径，请先检查 config.json；已保留目标机原数据');
    }
  } else if (restored || Object.keys(local).length > 0) {
    const nextCfg = { ...(restored || {}) };
    delete nextCfg.l3ArchiveDir;
    delete nextCfg.l3ExtraDirs;
    if (typeof local.l3ArchiveDir === 'string' && local.l3ArchiveDir.trim()) {
      nextCfg.l3ArchiveDir = local.l3ArchiveDir;
    }
    if (Array.isArray(local.l3ExtraDirs) && local.l3ExtraDirs.length) {
      nextCfg.l3ExtraDirs = local.l3ExtraDirs;
    }
    if (typeof local.l3SyncEnabled === 'boolean') nextCfg.l3SyncEnabled = local.l3SyncEnabled;
    if (typeof local.l3PullEnabled === 'boolean') nextCfg.l3PullEnabled = local.l3PullEnabled;
    if (Array.isArray(local.l3PullBooks)) nextCfg.l3PullBooks = local.l3PullBooks;
    if (Object.keys(nextCfg).length > 0 || fs.lstatSync(configPath, { throwIfNoEntry: false })) {
      writeJsonAtomic(configPath, nextCfg);
    }
  }
}

/**
 * 异机降临/转生主流程：支持「永久换机」与「临时借机」双档智能边界。
 * @param {{
 *   pocketDir: string,
 *   passphrase: string,
 *   mode?: 'guest' | 'permanent',
 *   source?: 'auto' | 'online' | 'offline',
 *   includeLocalization?: boolean,
 *   skipScheduledTask?: boolean,
 *   env?: any,
 *   gitRunner?: (args: string[], cwd: string) => { ok: boolean, stdout?: string, stderr?: string },
 *   taskRunner?: (args: string[]) => { ok: boolean, stdout?: string, stderr?: string }
 * }} opts
 */
export function descendPocket(opts) {
  return withGuestHostOperation(opts.env, () => {
    if (opts.mode === 'permanent' && fs.existsSync(getGuestLockPath(opts.env))) {
      throw new Error('当前宿主仍有借机会话，请先清痕还原，再执行永久换机');
    }
    return deployPocket(opts);
  });
}

function deployPocket(opts) {
  const pocketDir = path.resolve(opts.pocketDir || '');
  const mode = opts.mode === 'permanent' ? 'permanent' : 'guest';
  const source = opts.source || 'auto';
  const passphrase = String(opts.passphrase || '');
  if (!passphrase) {
    throw new Error('降临失败：必须提供主口令');
  }

  const env = resolveEnv(opts.env);
  if (mode === 'guest' && opts.includeLocalization === true) {
    throw new Error('借机模式不支持写入或覆盖宿主汉化套件目录（当前暂不支持回滚），请取消该选项后重试');
  }

  const gitRunner = opts.gitRunner || createDefaultGitRunner(pocketDir);
  const taskRunner = opts.taskRunner || defaultTaskRunner;

  const vaultPath = path.join(pocketDir, 'vault', 'vault.enc.json');
  const snapshotEncPath = path.join(pocketDir, 'vault', 'snapshot.agyp.enc');
  if (!fs.existsSync(vaultPath) || !fs.existsSync(snapshotEncPath)) {
    throw new Error(`U 盘保险箱文件不完整：请检查 ${path.join(pocketDir, 'vault')}`);
  }

  // 1. 在内存中解密保险箱（借机模式下严禁把 secrets 落盘）
  const vaultEnvelope = parseJsonSafe(fs.readFileSync(vaultPath, 'utf8'));
  const vaultData = decryptJson(vaultEnvelope, passphrase);
  const manifest = vaultData.manifest || {};
  const secrets = vaultData.secrets || {};

  // 2. 在内存中解密离线快照并核对与 vault.enc.json 属于同一打包代次
  const snapshotEncBuf = fs.readFileSync(snapshotEncPath);
  const snapshotSha256 = crypto.createHash('sha256').update(snapshotEncBuf).digest('hex');
  if (vaultData.snapshotSha256 && vaultData.snapshotSha256 !== snapshotSha256) {
    throw new Error('保险箱与快照代次不一致（snapshotSha256 不匹配），可能刷新曾中断，请先在主力机重新完整同步 U 盘');
  }
  const snapshotGz = decryptBuffer(snapshotEncBuf, passphrase);
  const { meta: snapshotMeta, entries } = unpackBufferToEntries(snapshotGz);
  if (
    !vaultData.snapshotSha256 &&
    vaultData.packedAt &&
    snapshotMeta?.packedAt &&
    (vaultData.packedAt !== snapshotMeta.packedAt ||
      (vaultData.sourceHost || '') !== (snapshotMeta.sourceHost || ''))
  ) {
    throw new Error('保险箱与快照代次不一致（packedAt/sourceHost 不匹配），请先在主力机重新同步 U 盘');
  }

  // 3. 提前校验所有受管路径与 extraDataDirs（拒绝 "." 逃逸与符号链接）
  const extraDataDirs = Array.isArray(manifest.capture?.extraDataDirs)
    ? manifest.capture.extraDataDirs
    : [];
  const resolvedExtraTargets = [];
  for (const item of extraDataDirs) {
    if (!item?.id || !item?.dirName) continue;
    const dstExtraDir = resolveStrictHomeSubdir(env.homeDir, item.dirName);
    assertNoSymlinkInChain(dstExtraDir, env.homeDir);
    resolvedExtraTargets.push({ ...item, dstExtraDir });
  }

  const autoGuestExtraDirs =
    mode === 'guest' ? discoverPluginExtraDataDirs(entries, extraDataDirs) : [];
  for (const item of autoGuestExtraDirs) {
    const dstExtraDir = resolveStrictHomeSubdir(env.homeDir, item.dirName);
    assertNoSymlinkInChain(dstExtraDir, env.homeDir);
  }
  const guestManagedExtraDirs = [...extraDataDirs, ...autoGuestExtraDirs];

  const memoryDir = path.join(env.homeDir, '.agy-memory');
  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
  const pluginsDir = path.join(geminiConfigDir, 'plugins');
  assertNoSymlinkInChain(path.join(geminiConfigDir, 'config.json'), env.homeDir);
  assertNoSymlinkInChain(path.join(geminiConfigDir, 'mcp_config.json'), env.homeDir);
  assertNoSymlinkInChain(pluginsDir, env.homeDir);
  assertNoSymlinkInChain(memoryDir, env.homeDir);

  // 3.2 提前预检所有 recent-l3/ 条目路径，确保非法分片在修改任何目标目录或偏好前即被拦截
  const recentL3Entries = entries.filter((e) => e.relPath.startsWith('recent-l3/'));
  const parsedRecentL3Entries = recentL3Entries.map((entry) => ({
    entry,
    ...parseRecentL3EntryPath(entry.relPath),
  }));

  // 3.5 若为临时借机模式，强制先给宿主拍原子加密快照（带防重复覆盖独占双锁）
  let hostSnapshot = null;
  if (mode === 'guest') {
    hostSnapshot = snapshotHostBeforeGuest({
      pocketDir,
      env,
      passphrase,
      extraDataDirs: guestManagedExtraDirs,
    });
  }

  // 4. 按模式决定目标机 Node 运行时
  const warnings = [];
  const portableNode = path.join(pocketDir, 'runtime', 'node.exe');
  const portableRclone = path.join(pocketDir, 'runtime', 'rclone.exe');
  let targetNodeExe = '';
  let localRcloneExe = '';
  let localRuntimeProvisioned = false;

  if (mode === 'guest') {
    // 借机模式：优先使用 U 盘便携 runtime/node.exe（保兼容），缺失时回退 env.nodeExe / process.execPath
    targetNodeExe = fs.existsSync(portableNode)
      ? portableNode
      : env.nodeExe && fs.existsSync(env.nodeExe)
        ? env.nodeExe
        : process.execPath;
  } else {
    // 永久换机模式：优先探测宿主机已装 Node.js (>= 20，严格排除 pocketDir 内路径)
    const hostNode = probeHostNodeExe({
      pocketDir,
      env: opts.env,
      pathEnv: opts.pathEnv,
      standardCandidates: opts.nodeStandardCandidates,
      spawnSyncFn: opts.nodeProbeSpawnSync,
    });
    if (hostNode) {
      targetNodeExe = hostNode;
    } else if (fs.existsSync(portableNode) && fs.statSync(portableNode).isFile()) {
      // 断网纯裸机离线兜底：将 U 盘便携运行时原子落盘至宿主机 <homeDir>/.agy-pocket/runtime/，拔盘后仍可独立运行
      const localRuntimeDir = path.join(env.homeDir, '.agy-pocket', 'runtime');
      assertNoSymlinkInChain(localRuntimeDir, env.homeDir);
      const localNodeDst = path.join(localRuntimeDir, 'node.exe');
      assertNoSymlinkInChain(localNodeDst, env.homeDir);
      copyBinaryAtomic(portableNode, localNodeDst);
      const copiedItems = ['node.exe'];
      if (fs.existsSync(portableRclone) && fs.statSync(portableRclone).isFile()) {
        const localRcloneDst = path.join(localRuntimeDir, 'rclone.exe');
        assertNoSymlinkInChain(localRcloneDst, env.homeDir);
        copyBinaryAtomic(portableRclone, localRcloneDst);
        localRcloneExe = localRcloneDst;
        copiedItems.push('rclone.exe');
      }
      targetNodeExe = localNodeDst;
      localRuntimeProvisioned = true;
      warnings.push(
        `宿主机未检测到 Node.js (>= 20)，已将 U 盘便携运行时（${copiedItems.join('、')}）原子落盘至 ${localRuntimeDir} 并绑定该本地路径，拔出 U 盘后仍可独立运行`
      );
    } else {
      targetNodeExe = env.nodeExe && fs.existsSync(env.nodeExe) ? env.nodeExe : process.execPath;
      warnings.push(
        `宿主机未检测到 Node.js (>= 20) 且 U 盘未携带 runtime/node.exe，已临时回退至当前运行时：${targetNodeExe}`
      );
    }
  }
  const resolvedTargetEnv = { ...env, nodeExe: targetNodeExe };

  // 5. 恢复记忆账本（按清单管理；先在暂存目录拉取成功再替换目标，避免先删后败）
  let memorySource = 'skipped';
  let guestUnitBaselines = null;
  const hasOfflineMemory = entries.some((e) => e.relPath.startsWith('memory/'));
  const manageMemory = manifest.capture?.memoryData !== false;

  if (manageMemory) {
    let pulledOnline = false;
    if (source !== 'offline' && manifest.repos?.memoryData?.repo) {
      fs.mkdirSync(path.dirname(memoryDir), { recursive: true });
      const stagingRootDir =
        mode === 'guest' && hostSnapshot?.sessionId
          ? fs.mkdtempSync(`${memoryDir}.staging-${hostSnapshot.sessionId}-`)
          : fs.mkdtempSync(`${memoryDir}.staging-`);
      const stagingDirName = path.basename(stagingRootDir);
      const cloneTargetDir = path.join(stagingRootDir, 'repo');

      const guestStage = mode === 'guest' && hostSnapshot?.sessionId;
      const marker = path.join(stagingRootDir, STAGING_OWNER_FILE);
      let markerPublished = false;
      let primaryErr = null;
      try {
        if (guestStage) {
          writeJsonAtomic(marker, {
            sessionId: hostSnapshot.sessionId,
            createdAt: new Date().toISOString(),
          });
          markerPublished = true;
          recordGuestStagingDir(pocketDir, hostSnapshot.sessionId, stagingDirName);
        }
        const pullRes = tryLiveMemoryPull({
          repoUrl: manifest.repos.memoryData.repo,
          branch: manifest.repos.memoryData.branch,
          githubToken: secrets.githubToken,
          targetDir: cloneTargetDir,
          gitRunner,
        });
        if (pullRes.ok) {
          if (mode === 'guest') {
            if (!isOwnedStagingDir(stagingRootDir, hostSnapshot.sessionId)) {
              throw new Error('借机暂存目录归属已变，已停止部署');
            }
            assertNoSymlinkInChain(cloneTargetDir, stagingRootDir);
            fs.rmSync(path.join(cloneTargetDir, '.git'), { recursive: true, force: true });
            purgeSessionPrivacyEntries(cloneTargetDir);
          } else {
            purgeSessionPrivacyEntries(cloneTargetDir);
            preserveLocalLedger(memoryDir, cloneTargetDir, warnings);
          }
          const swapRes = replaceDirWithBackup(cloneTargetDir, memoryDir, {
            renameSync: opts._renameSync,
          });
          if (swapRes.prevCleanupWarning) {
            warnings.push(swapRes.prevCleanupWarning);
          }
          memorySource = 'git-live';
          pulledOnline = true;
        } else {
          if (source === 'online') {
            throw new Error(`强制在线拉取记忆失败：${pullRes.reason}`);
          }
          warnings.push(`实时拉取记忆未成功（${pullRes.reason}），已自动切换为加密离线快照恢复`);
        }
      } catch (err) {
        primaryErr = err;
        throw err;
      } finally {
        try {
          if (guestStage && !markerPublished) {
            // 克隆尚未开始，只清理写标记使用的临时文件和空容器。
            assertNoSymlinkInChain(stagingRootDir, env.homeDir);
            fs.rmdirSync(stagingRootDir);
          } else if (guestStage) {
            releaseGuestStaging(pocketDir, env, hostSnapshot, stagingDirName);
          } else {
            fs.rmSync(stagingRootDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 80 });
          }
        } catch (cleanErr) {
          if (!primaryErr) {
            warnings.push(`在线拉取暂存目录清理未完成（可手动删除 ${stagingRootDir}）：${cleanErr?.message || cleanErr}`);
          }
        }
      }
    }

    if (!pulledOnline) {
      if (hasOfflineMemory) {
        const allowMemoryEntry = (e) => !isMemorySessionPrivacyRel(e.relPath);
        if (mode === 'permanent') {
          fs.mkdirSync(env.homeDir, { recursive: true });
          const staging = fs.mkdtempSync(`${memoryDir}.staging-`);
          try {
            writeEntriesWithPrefix(entries, 'memory', staging, false, allowMemoryEntry);
            preserveLocalLedger(memoryDir, staging, warnings);
            const swap = replaceDirWithBackup(staging, memoryDir, { renameSync: opts._renameSync });
            if (swap.prevCleanupWarning) warnings.push(swap.prevCleanupWarning);
          } finally {
            try { fs.rmSync(staging, { recursive: true, force: true }); } catch {}
          }
        } else {
          fs.rmSync(memoryDir, { recursive: true, force: true });
          writeEntriesWithPrefix(entries, 'memory', memoryDir, false, allowMemoryEntry);
        }
        memorySource = 'offline-snapshot';
      } else if (mode === 'guest') {
        fs.rmSync(memoryDir, { recursive: true, force: true });
        memorySource = 'offline-snapshot';
      } else {
        warnings.push('离线快照未包含记忆目录，已保留目标机原有记忆目录');
      }
    }

    if (mode === 'guest') {
      guestUnitBaselines = pulledOnline
        ? extractUnitBaselinesFromMemoryDir(memoryDir)
        : extractUnitBaselinesFromEntries(entries);
    }
  } else {
    if (mode === 'guest') {
      fs.rmSync(memoryDir, { recursive: true, force: true });
      guestUnitBaselines = extractUnitBaselinesFromEntries([]);
    }
    warnings.push('清单未启用记忆采集，已跳过记忆目录覆盖');
  }

  // 5.5 释放随行近期 L3 分片（借机入 .guest-l3-cache 零回流隔离；永久换机按行级无损去重合并入目标 L3 根目录）
  let recentL3RestoredCount = 0;
  let recentL3MergedCount = 0;
  if (manageMemory && parsedRecentL3Entries.length > 0) {
    if (mode === 'guest') {
      const guestCacheDir = path.join(memoryDir, '.guest-l3-cache');
      assertNoSymlinkInChain(guestCacheDir, env.homeDir);
      for (const { entry, book, deviceId, fileName } of parsedRecentL3Entries) {
        const outPath = path.join(guestCacheDir, book, deviceId, fileName);
        assertNoSymlinkInChain(outPath, guestCacheDir);
        atomicWriteBuffer(outPath, entry.data);
        recentL3RestoredCount += 1;
      }
    } else {
      const l3Target = resolveSafeL3Root(env);
      if (l3Target.warnings.length > 0) {
        warnings.push(...l3Target.warnings);
      }
      if (l3Target.rootDir && !l3Target.symlinkBlocked) {
        const l3Root = l3Target.rootDir;
        for (const { entry, book, deviceId, fileName } of parsedRecentL3Entries) {
          const outPath = path.join(l3Root, book, deviceId, fileName);
          assertNoSymlinkInChain(outPath, l3Root);
          const existingStat = fs.lstatSync(outPath, { throwIfNoEntry: false });
          const incomingText = entry.data.toString('utf8');
          if (existingStat) {
            if (existingStat.isSymbolicLink() || !existingStat.isFile()) {
              warnings.push(`跳过非常规目标 L3 文件：${book}/${deviceId}/${fileName}`);
              continue;
            }
            const baseText = fs.readFileSync(outPath, 'utf8');
            const merged = mergeL3JsonlContent(baseText, incomingText);
            if (merged.hasDamagedBase || (baseText.trim() && merged.baseCount === 0)) {
              warnings.push(`目标机已有含损坏行的 L3 分片 ${book}/${deviceId}/${fileName}，已跳过合并以保护原文件`);
              continue;
            }
            if (merged.skippedMalformed > 0) {
              warnings.push(`快照分片 ${book}/${deviceId}/${fileName} 含 ${merged.skippedMalformed} 条格式异常行，已跳过异常行`);
            }
            writeTextAtomic(outPath, merged.content);
            recentL3RestoredCount += 1;
            recentL3MergedCount += 1;
          } else {
            const merged = mergeL3JsonlContent('', incomingText);
            if (merged.skippedMalformed > 0) {
              warnings.push(`快照分片 ${book}/${deviceId}/${fileName} 含 ${merged.skippedMalformed} 条格式异常行，已跳过异常行`);
            }
            if (merged.content) {
              writeTextAtomic(outPath, merged.content);
              recentL3RestoredCount += 1;
            }
          }
        }
      }
    }
  }

  // 6. 恢复插件与重写本机绝对路径（未采集插件且非借机时不删目标原有插件）
  const hasOfflinePlugins = entries.some((e) => e.relPath.startsWith('plugins/'));
  const managePlugins = manifest.capture?.plugins !== false;
  let restoredPlugins = [];
  let rewiredPlugins = [];

  if (managePlugins && (hasOfflinePlugins || mode === 'guest')) {
    fs.mkdirSync(geminiConfigDir, { recursive: true });
    const permanent = mode === 'permanent';
    const buildDir = permanent ? fs.mkdtempSync(`${pluginsDir}.staging-`) : pluginsDir;
    try {
      if (!permanent) {
        fs.rmSync(buildDir, { recursive: true, force: true });
        fs.mkdirSync(buildDir, { recursive: true });
      }
      if (hasOfflinePlugins) writeEntriesWithPrefix(entries, 'plugins', buildDir);
      restoredPlugins = fs.readdirSync(buildDir, { withFileTypes: true })
        .filter(d => d.isDirectory()).map(d => d.name).sort();
      rewiredPlugins = rewireInstalledPlugins(buildDir, {
        nodeExe: targetNodeExe, memoryDataDir: memoryDir, env: resolvedTargetEnv,
        guest: !permanent, installedRoot: pluginsDir,
      });
      if (permanent) {
        const swap = replaceDirWithBackup(buildDir, pluginsDir, { renameSync: opts._renameSync });
        if (swap.prevCleanupWarning) warnings.push(swap.prevCleanupWarning);
      }
    } finally {
      if (permanent) {
        try { fs.rmSync(buildDir, { recursive: true, force: true }); } catch {}
      }
    }
  } else {
    if (mode === 'guest') {
      fs.rmSync(pluginsDir, { recursive: true, force: true });
      fs.mkdirSync(pluginsDir, { recursive: true });
    }
    warnings.push(
      managePlugins ? '离线快照未包含任何插件，已保留目标机原有插件目录' : '清单未启用插件采集，已跳过插件目录覆盖'
    );
  }

  if (mode === 'guest') configureGuestMemory(memoryDir, pluginsDir, env);

  // 6.5 恢复声明式 extraDataDirs（如灵感随笔 .agy-scratchpad、上下文哨兵配置 .agy-ctx-guard）
  // 自动发现只补宿主的隔离和还原范围，不扩大用户清单的出发采集或展开范围。
  for (const item of autoGuestExtraDirs) {
    fs.rmSync(resolveStrictHomeSubdir(env.homeDir, item.dirName), { recursive: true, force: true });
  }
  const restoredExtraDataDirs = [];
  let pulseRestored = restoredPlugins.some(name => name.toLowerCase() === 'agy-pulse');
  let pulseKeyIncluded = false;
  for (const item of resolvedExtraTargets) {
    const hasExtraEntries = entries.some((e) => e.relPath.startsWith(`extra-data/${item.id}/`));
    if (hasExtraEntries || mode === 'guest') {
      if (mode === 'guest') fs.rmSync(item.dstExtraDir, { recursive: true, force: true });
      const written = writeEntriesWithPrefix(entries, `extra-data/${item.id}`, item.dstExtraDir, mode === 'permanent');
      if (written > 0) {
        restoredExtraDataDirs.push(item.dirName);
        if (item.id.toLowerCase() === 'agy-pulse' || item.dirName.toLowerCase() === '.agy-pulse') {
          pulseRestored = true;
          const keyPath = `extra-data/${item.id}/secrets.json`.toLowerCase();
          pulseKeyIncluded ||= entries.some(entry => entry.relPath.toLowerCase() === keyPath);
        }
      }
    }
  }

  if (mode === 'permanent' && pulseRestored && !pulseKeyIncluded) {
    warnings.push('已恢复哈基信使，随身包未携带直聊密钥。使用直聊前请在信使中核对服务并重新配置密钥。');
  }

  // 7. 恢复 config.json 与模板化解析后的 mcp_config.json
  const cfgEntry = entries.find((e) => e.relPath === 'config/config.json');
  if (cfgEntry) {
    fs.mkdirSync(geminiConfigDir, { recursive: true });
    atomicWriteBuffer(path.join(geminiConfigDir, 'config.json'), cfgEntry.data);
  } else if (mode === 'guest') {
    fs.rmSync(path.join(geminiConfigDir, 'config.json'), { force: true });
  }

  let skippedMcpServers = [];
  const mcpEntry = entries.find((e) => e.relPath === 'config/mcp_config.tpl.json');
  if (mcpEntry) {
    const tplMcp = parseJsonSafe(mcpEntry.data.toString('utf8'));
    const resolved = resolveMcpConfig(tplMcp, resolvedTargetEnv, { checkExists: true });
    const memoryServer = resolved.config.mcpServers['agy-memory'];
    if (mode === 'guest' && memoryServer) {
      memoryServer.env = { ...memoryServer.env, ...guestMemoryEnv(memoryDir) };
    }
    skippedMcpServers = resolved.skippedServers;
    writeJsonAtomic(path.join(geminiConfigDir, 'mcp_config.json'), resolved.config);
  } else if (mode === 'guest') {
    fs.rmSync(path.join(geminiConfigDir, 'mcp_config.json'), { force: true });
  }

  // 8. 双档智能边界：rclone / 计划任务 / 汉化套件 / 客户端习惯偏好白名单（借机模式绝对零触碰）
  let rcloneRestored = false;
  let scheduledTaskRegistered = false;
  let localizationRestored = false;
  let clientPrefsRestored = false;

  if (mode === 'permanent') {
    if (secrets.rcloneConf && manifest.capture?.rclone?.enabled) {
      const rcloneDest = path.join(env.appData, 'rclone', 'rclone.conf');
      assertNoSymlinkInChain(rcloneDest, env.appData);
      writeTextAtomic(rcloneDest, secrets.rcloneConf);
      rcloneRestored = true;
    }

    if (manifest.capture?.scheduledTask?.enabled && !opts.skipScheduledTask) {
      const taskCfg = manifest.capture.scheduledTask;
      const autoBackupScript = path.join(pluginsDir, 'agy-memory', 'scripts', 'auto-backup.mjs');
      if (fs.existsSync(autoBackupScript)) {
        const remoteArg = manifest.capture?.rclone?.remote || 'gdrive:AGY-Memory-Backups';
        const rcloneBinArg = localRcloneExe ? ` --rclone-bin "${localRcloneExe}"` : '';
        const tr = `"${targetNodeExe}" "${autoBackupScript}" --dest "${taskCfg.backupDest}" --keep 14 --rclone-remote "${remoteArg}"${rcloneBinArg} --cloud-keep-full 30 --cloud-keep-slim 7`;
        const res = taskRunner([
          '/Create',
          '/TN',
          taskCfg.taskName || 'AGY-Memory-AutoBackup',
          '/TR',
          tr,
          '/SC',
          'DAILY',
          '/ST',
          taskCfg.time || '22:00',
          '/F',
        ]);
        if (res.ok) {
          scheduledTaskRegistered = true;
        } else {
          warnings.push(`计划任务注册未成功（可稍后手工执行）：${res.stderr || res.stdout || ''}`.trim());
        }
      }
    }

    if (manifest.capture?.localization?.enabled && opts.includeLocalization !== false) {
      const locDir = resolveStrictSubdir(
        env.localAppData,
        manifest.capture.localization.dirName || 'AntigravityChineseLocalization',
        'localization'
      );
      assertNoSymlinkInChain(locDir, env.localAppData);
      const count = writeEntriesWithPrefix(entries, 'localization', locDir, true);
      if (count > 0) localizationRestored = true;
    }

    const clientPrefsEntry = entries.find((e) => e.relPath === 'config/client_prefs.json');
    if (manifest.capture?.clientPrefs?.enabled !== false && clientPrefsEntry) {
      let incomingRaw = null;
      try {
        incomingRaw = parseJsonSafe(clientPrefsEntry.data.toString('utf8'));
      } catch {
        warnings.push('快照内 config/client_prefs.json 解析失败，已跳过客户端习惯偏好合并');
      }
      const incomingPrefs = extractClientPrefsWhitelist(incomingRaw);
      if (Object.keys(incomingPrefs).length > 0) {
        const targetAppStorage = path.join(env.appData, 'Antigravity', 'app_storage.json');
        assertNoSymlinkInChain(targetAppStorage, env.appData);
        let baseObj = {};
        let canWrite = true;
        if (fs.existsSync(targetAppStorage)) {
          try {
            const existingRaw = parseJsonSafe(fs.readFileSync(targetAppStorage, 'utf8'));
            if (!existingRaw || typeof existingRaw !== 'object' || Array.isArray(existingRaw)) {
              warnings.push(
                `目标机 ${targetAppStorage} 内容不是有效的 JSON 对象，已跳过客户端习惯偏好合并以保护原文件`
              );
              canWrite = false;
            } else {
              baseObj = existingRaw;
            }
          } catch {
            warnings.push(
              `目标机 ${targetAppStorage} 读取或 JSON 解析失败（JSON 格式无效），已跳过客户端习惯偏好合并以避免空覆写`
            );
            canWrite = false;
          }
        }
        if (canWrite) {
          const merged = { ...baseObj, ...incomingPrefs };
          writeJsonAtomic(targetAppStorage, merged);
          clientPrefsRestored = true;
        }
      }
    }
  } else {
    // 借机模式：跳过 rclone、计划任务、客户端习惯偏好 app_storage.json 与改写客户端汉化（已在入口拦截 includeLocalization）
  }

  if (mode === 'guest' && hostSnapshot?.sessionId) {
    markGuestSessionActive(pocketDir, hostSnapshot.sessionId, {
      unitBaselines: guestUnitBaselines,
      passphrase,
    });
  }

  return {
    ok: true,
    mode,
    memorySource,
    targetNodeExe,
    localRuntimeProvisioned,
    restoredPlugins,
    rewiredPlugins,
    restoredExtraDataDirs,
    skippedMcpServers,
    rcloneRestored,
    scheduledTaskRegistered,
    localizationRestored,
    clientPrefsRestored,
    recentL3RestoredCount,
    recentL3MergedCount,
    hostLocked: Boolean(hostSnapshot),
    warnings,
  };
}
