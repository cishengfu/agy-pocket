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
