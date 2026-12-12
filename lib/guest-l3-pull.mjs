import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { decryptJson } from './crypto-vault.mjs';
import {
  getActiveSessionPath,
  getGuestLockPath,
  withGuestHostOperation,
} from './guest-guard.mjs';
import { assertNoSymlinkInChain, isPathInside, resolveEnv } from './paths.mjs';

export const GUEST_L3_PULL_MAX_TOTAL_BYTES = 256 * 1024 * 1024; // 256 MiB
export const GUEST_L3_PULL_TIMEOUT_MS = 180000; // 180s
export const GUEST_L3_PULL_MAX_BUFFER = 16 * 1024 * 1024; // 16 MiB

const REMOTE_NAME_RE = /^[A-Za-z0-9_-]{1,40}$/;
const INI_KEY_RE = /^[A-Za-z0-9_-]{1,80}$/;
const REMOTE_SHARD_RE = /^([A-Za-z0-9._-]{1,40})\/(\d{4}-\d{2}-\d{2})\.jsonl$/;
const SAFE_DEVICE_ID_RE = /^[A-Za-z0-9._-]{1,40}$/;
const RESERVED_WIN_NAME_RE =
  /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)/i;
const ALLOWED_BOOKS = new Set(['journal', 'works']);

const waitBuf = new Int32Array(new SharedArrayBuffer(4));
const TRANSIENT_FS_ERRORS = new Set(['EBUSY', 'EPERM', 'EACCES']);
let tmpFileSeq = 0;

function makeCodedError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function samePath(a, b, platform = process.platform) {
  const ra = path.resolve(String(a || ''));
  const rb = path.resolve(String(b || ''));
  return platform === 'win32' ? ra.toLowerCase() === rb.toLowerCase() : ra === rb;
}

function isSameDeviceId(a, b, platform = process.platform) {
  if (!a || !b) return false;
  return platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function isSafeDeviceSegment(dev) {
  if (typeof dev !== 'string' || !SAFE_DEVICE_ID_RE.test(dev)) return false;
  if (dev === '.' || dev === '..') return false;
  if (/[<>:"|?*\x00-\x1f\\/]|[. ]$/.test(dev)) return false;
  if (RESERVED_WIN_NAME_RE.test(dev)) return false;
  return true;
}

function isValidCalendarDate(dateStr) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateStr || ''));
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const d = new Date(year, month - 1, day);
  return d.getFullYear() === year && d.getMonth() === month - 1 && d.getDate() === day;
}

function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n < 0) return '0 B';
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function atomicRenameSync(srcPath, dstPath) {
  for (let attempt = 0; ; attempt++) {
    try {
      fs.renameSync(srcPath, dstPath);
      return;
    } catch (err) {
      if (!TRANSIENT_FS_ERRORS.has(err?.code) || attempt >= 5) {
        throw err;
      }
      Atomics.wait(waitBuf, 0, 0, 40 * (attempt + 1));
    }
  }
}

function readOrdinaryJson(filePath, maxBytes = 2 * 1024 * 1024) {
  const st = fs.lstatSync(filePath, { throwIfNoEntry: false });
  if (!st || st.isSymbolicLink() || !st.isFile() || st.size > maxBytes) {
    return null;
  }
  const raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
  return JSON.parse(raw);
}

/**
 * 解析 Windows 注册表 Internet Settings 查询输出，动态提取系统代理（仅 ProxyEnable=0x1 时返回）。
 * @param {string} regOutput
 * @returns {{ HTTP_PROXY?: string, HTTPS_PROXY?: string, NO_PROXY?: string }}
 */
export function parseWindowsSystemProxy(regOutput) {
  const text = String(regOutput || '');
  const enableMatch = text.match(/ProxyEnable\s+REG_DWORD\s+(0x[0-9a-fA-F]+|\d+)/i);
  if (!enableMatch) return {};
  const enabledVal = Number(enableMatch[1]);
  if (!Number.isFinite(enabledVal) || enabledVal !== 1) return {};

  const serverMatch = text.match(/ProxyServer\s+REG_SZ\s+([^\r\n]+)/i);
  const rawServer = serverMatch ? serverMatch[1].trim() : '';
  if (!rawServer) return {};

  const normalizeUrl = (val) => {
    const trimmed = String(val || '').trim();
    if (!trimmed || /[\s\\]/.test(trimmed)) return '';
    const address = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
    try {
      const url = new URL(address);
      return ['http:', 'https:'].includes(url.protocol) &&
        url.hostname &&
        url.pathname === '/' &&
        !url.search &&
        !url.hash
        ? address
        : '';
    } catch {
      return '';
    }
  };

  let httpProxy = '';
  let httpsProxy = '';
  if (/(?:^|;)\s*(?:http|https|ftp|socks)\s*=/i.test(rawServer)) {
    for (const part of rawServer.split(';')) {
      const idx = part.indexOf('=');
      if (idx <= 0) continue;
      const proto = part.slice(0, idx).trim().toLowerCase();
      const target = normalizeUrl(part.slice(idx + 1));
      if (!target) continue;
      if (proto === 'http') httpProxy = target;
      else if (proto === 'https') httpsProxy = target;
    }
    if (!httpsProxy && httpProxy) httpsProxy = httpProxy;
    if (!httpProxy && httpsProxy) httpProxy = httpsProxy;
  } else {
    const single = normalizeUrl(rawServer);
    httpProxy = single;
    httpsProxy = single;
  }

  if (!httpProxy && !httpsProxy) return {};
  return {
    ...(httpProxy ? { HTTP_PROXY: httpProxy } : {}),
    ...(httpsProxy ? { HTTPS_PROXY: httpsProxy } : {}),
    NO_PROXY: '127.0.0.1,localhost',
  };
}

function detectSystemProxyEnv(baseEnv, platform = process.platform) {
  const hasExplicit = Boolean(
    baseEnv.HTTPS_PROXY || baseEnv.HTTP_PROXY || baseEnv.https_proxy || baseEnv.http_proxy
  );
  if (hasExplicit || platform !== 'win32') return {};
  try {
    const res = spawnSync(
      'reg',
      ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'],
      { encoding: 'utf8', timeout: 3000, windowsHide: true }
    );
    if (res.status !== 0) return {};
    return parseWindowsSystemProxy(res.stdout || '');
  } catch {
    return {};
  }
}

/**
 * 纯内存解析 rclone.conf 指定远端段落为 RCLONE_CONFIG_<REMOTE>_<KEY> 环境变量映射，绝不写任何临时文件。
 * @param {string} confText
 * @param {string} remoteName
 * @returns {Record<string, string>}
 */
export function parseRcloneConfToEnv(confText, remoteName) {
  const cleanRemote = String(remoteName || '').trim();
  if (!REMOTE_NAME_RE.test(cleanRemote)) {
    throw makeCodedError('INVALID_REMOTE', `非法的 rclone 远端名称：${remoteName}`);
  }
  const text = String(confText || '').replace(/^\uFEFF/, '');
  if (!text.trim()) {
    throw makeCodedError('NO_RCLONE_CONF', '保险箱内的 rclone.conf 内容为空');
  }

  const upperRemote = cleanRemote.toUpperCase();
  const envMap = {};
  let inTargetSection = false;
  let foundSection = false;

  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;
    const secMatch = trimmed.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      inTargetSection = secMatch[1].trim() === cleanRemote;
      if (inTargetSection) foundSection = true;
      continue;
    }
    if (!inTargetSection) continue;

    const eqIdx = rawLine.indexOf('=');
    if (eqIdx <= 0) continue;
    const rawKey = rawLine.slice(0, eqIdx).trim();
    const rawVal = rawLine.slice(eqIdx + 1).trim();
    if (!INI_KEY_RE.test(rawKey)) continue;

    // rclone 环境变量对 remote 名保留字面大写（兼容含连字符），option 名转大写并将连字符转为下划线
    const envKey = `RCLONE_CONFIG_${upperRemote}_${rawKey.toUpperCase().replace(/-/g, '_')}`;
    envMap[envKey] = rawVal;
  }

  const typeKey = `RCLONE_CONFIG_${upperRemote}_TYPE`;
  if (!foundSection || Object.keys(envMap).length === 0 || !envMap[typeKey]) {
    throw makeCodedError(
      'RCLONE_REMOTE_NOT_FOUND',
      `未在保险箱 rclone.conf 中找到远端 [${cleanRemote}] 的有效配置`
    );
  }
  return envMap;
}

/**
 * 构建用于借机 rclone 子进程的净化环境变量：彻底清空宿主机全部 RCLONE_* 变量，仅注入本次内存解析的远端凭据与系统代理。
 * @param {Record<string, string | undefined>} baseEnv
 * @param {Record<string, string>} rcloneConfigEnv
 * @param {Record<string, string>} [proxyEnv]
 * @returns {Record<string, string>}
 */
export function buildSanitizedRcloneEnv(baseEnv, rcloneConfigEnv, proxyEnv = {}) {
  const clean = {};
  for (const [key, val] of Object.entries(baseEnv || {})) {
    if (val === undefined) continue;
    if (/^rclone_/i.test(key)) continue;
    clean[key] = String(val);
  }
  for (const [key, val] of Object.entries(proxyEnv || {})) {
    if (typeof val === 'string' && val) {
      clean[key] = val;
    }
  }
  for (const [key, val] of Object.entries(rcloneConfigEnv || {})) {
    if (typeof val === 'string') {
      clean[key] = val;
    }
  }
  return clean;
}

function parseL3RemoteSpec(remoteSpec) {
  const raw = String(remoteSpec || '').trim() || 'gdrive:AGY-Memory-Backups';
  const colonIdx = raw.indexOf(':');
  if (colonIdx <= 0) {
    throw makeCodedError('INVALID_REMOTE', `无效的 rclone 远端地址：${raw}`);
  }
  const remoteName = raw.slice(0, colonIdx).trim();
  if (!REMOTE_NAME_RE.test(remoteName)) {
    throw makeCodedError('INVALID_REMOTE', `非法的 rclone 远端名称：${remoteName}`);
  }
  return {
    remoteName,
    l3Remote: `${remoteName}:AGY-Memory-L3`,
  };
}

function extractSensitiveNeedles(confText, passphrase = '') {
  const needles = [];
  if (typeof passphrase === 'string' && passphrase.length >= 4) {
    needles.push(passphrase);
  }
  if (typeof confText === 'string' && confText) {
    for (const line of confText.split(/\r?\n/)) {
      const eqIdx = line.indexOf('=');
      if (eqIdx <= 0) continue;
      const key = line.slice(0, eqIdx).trim().toLowerCase();
      const val = line.slice(eqIdx + 1).trim();
      if (!val) continue;
      if (
        /(?:token|secret|pass|password|key|auth|credential)/i.test(key) &&
        val.length >= 6
      ) {
        needles.push(val);
      }
      if (val.startsWith('{')) {
        try {
          const parsed = JSON.parse(val);
          if (parsed && typeof parsed === 'object') {
            for (const subKey of ['access_token', 'refresh_token', 'token', 'id_token', 'client_secret']) {
              if (typeof parsed[subKey] === 'string' && parsed[subKey].trim().length >= 6) {
                needles.push(parsed[subKey].trim());
              }
            }
          }
        } catch {
          // 忽略非 JSON 值
        }
      }
    }
  }
  return [...new Set(needles)].sort((a, b) => b.length - a.length);
}

/**
 * 遮蔽错误与日志中的明文口令、rclone 令牌与常见凭据模式。
 * @param {string} rawText
 * @param {string[]} [needles]
 * @returns {string}
 */
export function redactSensitiveText(rawText, needles = []) {
  let out = String(rawText || '');
  for (const needle of needles) {
    if (!needle) continue;
    if (out.includes(needle)) {
      out = out.split(needle).join('[已隐藏]');
    }
  }
  out = out
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer [已隐藏]')
    .replace(/\b(?:ya29\.[0-9A-Za-z_-]{16,}|1\/\/[0-9A-Za-z_-]{16,})\b/g, '[已隐藏]')
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g, '[已隐藏]')
    .replace(
      /(\b(?:access_?token|refresh_?token|client_?secret|token|password|passwd|secret)\s*[:=]\s*)(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s`'"),;}\]]+)/gi,
      '$1[已隐藏]'
    );
  return out;
}

function extractMd5Hash(hashes) {
  if (!hashes || typeof hashes !== 'object') return '';
  for (const [k, v] of Object.entries(hashes)) {
    if (k.toLowerCase() === 'md5' && typeof v === 'string') {
      const hex = v.trim().toLowerCase();
      if (/^[a-f0-9]{32}$/.test(hex)) return hex;
    }
  }
  return '';
}

function prefixMd5(filePath, byteLen) {
  const hash = crypto.createHash('md5');
  const buf = Buffer.allocUnsafe(64 * 1024);
  const fd = fs.openSync(filePath, 'r');
  let remaining = byteLen;
  try {
    while (remaining > 0) {
      const n = fs.readSync(fd, buf, 0, Math.min(remaining, buf.length), null);
      if (n <= 0) {
        throw new Error('校验期间文件长度变化');
      }
      hash.update(buf.subarray(0, n));
      remaining -= n;
    }
    return hash.digest('hex');
  } finally {
    fs.closeSync(fd);
  }
}

function validateJsonlFile(filePath) {
  const st = fs.lstatSync(filePath, { throwIfNoEntry: false });
  if (!st || st.isSymbolicLink() || !st.isFile() || st.size === 0) return false;
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
  } catch {
    return false;
  }
  const buf = Buffer.allocUnsafe(64 * 1024);
  const decoder = new StringDecoder('utf8');
  let leftover = '';
  let rowCount = 0;
  let valid = true;

  const checkLine = (line) => {
    const trimmed = line.trim();
    if (!trimmed) return true;
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return false;
      }
      rowCount += 1;
      return true;
    } catch {
      return false;
    }
  };

  try {
    while (valid) {
      const bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
      if (bytesRead <= 0) break;
      const chunk = leftover + decoder.write(buf.subarray(0, bytesRead));
      const lines = chunk.split(/\r?\n/);
      leftover = lines.pop() ?? '';
      for (const line of lines) {
        if (!checkLine(line)) {
          valid = false;
          break;
        }
      }
    }
    if (valid) {
      const tail = leftover + decoder.end();
      if (!checkLine(tail)) {
        valid = false;
      }
    }
  } finally {
    fs.closeSync(fd);
  }
  return valid && rowCount > 0;
}

/**
 * 仅信任 U 盘内 `<pocketDir>/runtime/rclone(.exe)`，绝不回退宿主机 PATH 上的不可信 rclone。
 * @param {string} pocketDir
 * @param {{ platform: string }} env
 * @returns {string}
 */
export function resolveTrustedPocketRclone(pocketDir, env) {
  const exeName = env.platform === 'win32' ? 'rclone.exe' : 'rclone';
  const rclonePath = path.join(path.resolve(pocketDir), 'runtime', exeName);
  assertNoSymlinkInChain(rclonePath, path.resolve(pocketDir));
  const st = fs.lstatSync(rclonePath, { throwIfNoEntry: false });
  if (!st || st.isSymbolicLink() || !st.isFile()) {
    throw makeCodedError(
      'RCLONE_RUNTIME_MISSING',
      `U 盘缺少便携运行时 ${path.join('runtime', exeName)}，借机安全策略禁止调用宿主机 rclone。请回主力机勾选含便携运行时刷新 U 盘后再使用。`
    );
  }
  return rclonePath;
}

/**
 * 核对当前宿主是否处于合法且已就绪的活跃借机会话，并与当前 U 盘 active-session.json 双锁一致。
 * @param {string} pocketDirInput
 * @param {ReturnType<typeof resolveEnv>} env
 * @returns {{ pocketDir: string, sessionId: string, hostLock: any, session: any }}
 */
export function verifyActiveGuestSession(pocketDirInput, env) {
  const lockPath = getGuestLockPath(env);
  assertNoSymlinkInChain(lockPath, env.homeDir);

  let hostLock;
  try {
    hostLock = readOrdinaryJson(lockPath);
  } catch {
    throw makeCodedError('GUEST_SESSION_INVALID', '宿主机借机锁文件损坏，拒绝执行借机云端拉取');
  }
  if (!hostLock || typeof hostLock !== 'object' || Array.isArray(hostLock)) {
    throw makeCodedError(
      'GUEST_MODE_REQUIRED',
      '当前电脑未处于临时借机锁定态，仅借机模式允许使用 .guest-l3-cache 临时云端拉取。'
    );
  }
  if (hostLock.status !== 'active') {
    throw makeCodedError(
      'GUEST_SESSION_INVALID',
      `当前借机会话状态为「${hostLock.status || 'unknown'}」（非活跃借机态），已拒绝云端拉取。`
    );
  }
  if (hostLock.hostName && hostLock.hostName !== env.hostName) {
    throw makeCodedError('GUEST_SESSION_MISMATCH', '宿主机借机锁主机名与当前主机不匹配，已中止拉取');
  }
  if (hostLock.userName && hostLock.userName !== env.userName) {
    throw makeCodedError('GUEST_SESSION_MISMATCH', '宿主机借机锁账户与当前账户不匹配，已中止拉取');
  }
  if (hostLock.homeDir && !samePath(hostLock.homeDir, env.homeDir, env.platform)) {
    throw makeCodedError('GUEST_SESSION_MISMATCH', '宿主机借机锁主目录与当前环境不匹配，已中止拉取');
  }

  const rawPocketDir = String(pocketDirInput || '').trim() || String(hostLock.pocketDir || '').trim();
  if (!rawPocketDir) {
    throw makeCodedError('DEST_REQUIRED', '未找到本次借机会话对应的 U 盘随身包目录');
  }
  const pocketDir = path.resolve(rawPocketDir);
  if (hostLock.pocketDir && !samePath(hostLock.pocketDir, pocketDir, env.platform)) {
    throw makeCodedError(
      'GUEST_POCKET_MISMATCH',
      '当前选中的 U 盘目录与本次活跃借机会话绑定的随身包不一致，请切换回原借机 U 盘。'
    );
  }

  const activeSessionPath = getActiveSessionPath(pocketDir);
  assertNoSymlinkInChain(activeSessionPath, pocketDir);
  let session;
  try {
    session = readOrdinaryJson(activeSessionPath);
  } catch {
    throw makeCodedError('GUEST_SESSION_INVALID', 'U 盘 active-session.json 文件损坏，拒绝执行借机拉取');
  }
  if (!session || typeof session !== 'object' || Array.isArray(session)) {
    throw makeCodedError(
      'GUEST_SESSION_INVALID',
      '未在 U 盘检测到匹配的活跃借机会话记录（active-session.json），请确认已插入本次借机 U 盘。'
    );
  }
  if (session.status !== 'active' || session.stage === 'deploying') {
    throw makeCodedError(
      'GUEST_SESSION_INVALID',
      '当前借机会话尚未部署完成或已非活跃状态，已拒绝云端拉取。'
    );
  }
  if (!hostLock.sessionId || !session.sessionId || session.sessionId !== hostLock.sessionId) {
    throw makeCodedError(
      'GUEST_SESSION_MISMATCH',
      '宿主机借机锁与 U 盘会话 ID 不一致，拒绝执行借机云端拉取。'
    );
  }
  if (session.hostName && session.hostName !== env.hostName) {
    throw makeCodedError('GUEST_SESSION_MISMATCH', 'U 盘借机会话主机名与当前主机不匹配，已中止拉取');
  }
  if (session.userName && session.userName !== env.userName) {
    throw makeCodedError('GUEST_SESSION_MISMATCH', 'U 盘借机会话账户与当前账户不匹配，已中止拉取');
  }
  if (session.homeDir && !samePath(session.homeDir, env.homeDir, env.platform)) {
    throw makeCodedError('GUEST_SESSION_MISMATCH', 'U 盘借机会话主目录与当前环境不匹配，已中止拉取');
  }

  return { pocketDir, sessionId: String(session.sessionId), hostLock, session };
}

function checkGuestExtraDirConfigured(env, cacheRoot) {
  try {
    const mcpPath = path.join(env.homeDir, '.gemini', 'config', 'plugins', 'agy-memory', 'mcp_config.json');
    const parsed = readOrdinaryJson(mcpPath, 512 * 1024);
    const extraRaw = parsed?.mcpServers?.['agy-memory']?.env?.AGY_MEMORY_L3_EXTRA_DIRS;
    if (typeof extraRaw !== 'string' || !extraRaw.trim()) return false;
    return extraRaw
      .split(path.delimiter)
      .map((s) => s.trim())
      .filter(Boolean)
      .some((dir) => samePath(dir, cacheRoot, env.platform));
  } catch {
    return false;
  }
}

function defaultExecRclone(rcloneBin, args, childEnv, timeoutMs = GUEST_L3_PULL_TIMEOUT_MS) {
  return spawnSync(rcloneBin, args, {
    encoding: 'utf8',
    env: childEnv,
    windowsHide: true,
    timeout: timeoutMs,
    maxBuffer: GUEST_L3_PULL_MAX_BUFFER,
  });
}

function normalizeBooks(rawBooks) {
  const arr = rawBooks === undefined ? ['journal'] : Array.isArray(rawBooks) ? rawBooks : [rawBooks];
  const seen = new Set();
  const out = [];
  for (const item of arr) {
    if (typeof item !== 'string') {
      throw makeCodedError('INVALID_BOOKS', `无效的账册名称：${String(item)}`);
    }
    const clean = item.trim();
    if (!ALLOWED_BOOKS.has(clean)) {
      throw makeCodedError('INVALID_BOOKS', `仅允许拉取 journal 或 works，收到：${clean || '(空)'}`);
    }
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  if (out.length === 0) {
    throw makeCodedError('INVALID_BOOKS', '请至少选择一个要拉取的 L3 账册（journal 或 works）');
  }
  return out;
}

/**
 * 借机零落盘按日期从云端拉取 L3 原话分片至 ~/.agy-memory/.guest-l3-cache/：
 * - 核对活跃借机会话并与清痕还原共享 withGuestHostOperation 互斥锁；
 * - 仅接受显式主口令，绝不走 DPAPI 或 sessionPassphrase；
 * - 仅信 pocketDir/runtime/rclone.exe 并清空子进程宿主 RCLONE_*，全程 --config NUL 内存注入；
 * - 校验 256 MB 总量上限、内容摘要/前缀一致性与合法 JSONL 后原子落盘。
 *
 * @param {{
 *   pocketDir?: string,
 *   passphrase: string,
 *   books?: string[],
 *   dateFrom: string,
 *   dateTo: string,
 *   deviceId?: string,
 *   env?: any,
 *   baseEnv?: Record<string, string | undefined>,
 *   execRclone?: (bin: string, args: string[], env: Record<string, string>) => { status: number | null, stdout?: string, stderr?: string, error?: Error },
 *   maxTotalBytes?: number,
 *   timeoutMs?: number,
 *   allowNonGuest?: boolean
 * }} opts
 */
export function pullCloudL3ForGuest(opts = {}) {
  const env = resolveEnv(opts.env);

  // 1. 仅接受显式传入主口令，绝不读取 DPAPI 或 sessionPassphrase
  const passphrase = typeof opts.passphrase === 'string' ? opts.passphrase : '';
  if (!passphrase) {
    throw makeCodedError('PASSPHRASE_REQUIRED', '请输入本次拉取所需的 U 盘主口令（借机态不记忆口令）');
  }

  // 2. 严格参数校验：books / dateFrom / dateTo / deviceId
  const books = normalizeBooks(opts.books);
  const dateFrom = typeof opts.dateFrom === 'string' ? opts.dateFrom.trim() : '';
  const dateTo = typeof opts.dateTo === 'string' ? opts.dateTo.trim() : '';
  if (!isValidCalendarDate(dateFrom) || !isValidCalendarDate(dateTo)) {
    throw makeCodedError('INVALID_DATE_RANGE', '起止日期必须为合法的 YYYY-MM-DD 日历日期');
  }
  if (dateFrom > dateTo) {
    throw makeCodedError('INVALID_DATE_RANGE', `开始日期（${dateFrom}）不能晚于结束日期（${dateTo}）`);
  }

  const deviceIdFilter = typeof opts.deviceId === 'string' ? opts.deviceId.trim() : '';
  if (deviceIdFilter && !isSafeDeviceSegment(deviceIdFilter)) {
    throw makeCodedError('INVALID_DEVICE_ID', `非法的设备标识过滤条件：${deviceIdFilter}`);
  }

  const maxTotalBytes =
    Number.isSafeInteger(opts.maxTotalBytes) && opts.maxTotalBytes > 0
      ? opts.maxTotalBytes
      : GUEST_L3_PULL_MAX_TOTAL_BYTES;
  const timeoutMs =
    Number.isSafeInteger(opts.timeoutMs) && opts.timeoutMs > 0
      ? opts.timeoutMs
      : GUEST_L3_PULL_TIMEOUT_MS;

  // 3. 与借机降临/清痕还原共享宿主级互斥通道，杜绝下载期间被清痕并发抹除或清痕后残留写回
  let runInsideLock;
  try {
    runInsideLock = withGuestHostOperation(env, () => {
      let pocketDir;
      let sessionId = '';
      if (opts.allowNonGuest === true) {
        const rawDir = String(opts.pocketDir || '').trim();
        if (!rawDir) {
          throw makeCodedError('DEST_REQUIRED', '请指定 U 盘随身包目录');
        }
        pocketDir = path.resolve(rawDir);
      } else {
        const verified = verifyActiveGuestSession(opts.pocketDir, env);
        pocketDir = verified.pocketDir;
        sessionId = verified.sessionId;
      }

      // 4. 仅信任 U 盘内 runtime/rclone(.exe)，绝不回退宿主机 rclone
      const rcloneBin = resolveTrustedPocketRclone(pocketDir, env);

      // 5. 内存中解密 vault.enc.json 提取 rclone.conf 与远端名
      const vaultPath = path.join(pocketDir, 'vault', 'vault.enc.json');
      assertNoSymlinkInChain(vaultPath, pocketDir);
      let envelope;
      try {
        envelope = readOrdinaryJson(vaultPath);
      } catch {
        throw makeCodedError('VAULT_CORRUPTED', 'U 盘 vault.enc.json 损坏或无法解析');
      }
      if (!envelope) {
        throw makeCodedError('VAULT_NOT_FOUND', `未在 ${pocketDir} 找到加密保险箱 vault.enc.json`);
      }

      let vaultData;
      try {
        vaultData = decryptJson(envelope, passphrase);
      } catch {
        throw makeCodedError('PASSPHRASE_INVALID', '主口令错误或保险箱校验失败，请检查后重试');
      }

      const rcloneConfText =
        typeof vaultData?.secrets?.rcloneConf === 'string' ? vaultData.secrets.rcloneConf : '';
      const sensitiveNeedles = extractSensitiveNeedles(rcloneConfText, passphrase);

      if (!rcloneConfText.trim()) {
        throw makeCodedError(
          'NO_RCLONE_CONF',
          'U 盘加密保险箱中未包含 rclone.conf，请先在主力机开启云备配置并更新 U 盘。'
        );
      }

      const { remoteName, l3Remote } = parseL3RemoteSpec(vaultData?.manifest?.capture?.rclone?.remote);
      const rcloneConfigEnv = parseRcloneConfToEnv(rcloneConfText, remoteName);

      // 清空宿主机全部 RCLONE_* 后合并代理与本次内存凭据
      const rawBaseEnv = opts.baseEnv || process.env;
      const proxyEnv = opts.execRclone ? {} : detectSystemProxyEnv(rawBaseEnv, env.platform);
      const childEnv = buildSanitizedRcloneEnv(rawBaseEnv, rcloneConfigEnv, proxyEnv);
      const nullConfig = env.platform === 'win32' ? 'NUL' : '/dev/null';
      const execFn = typeof opts.execRclone === 'function' ? opts.execRclone : defaultExecRclone;

      const runRclone = (subArgs) => {
        const fullArgs = ['--config', nullConfig, ...subArgs];
        try {
          return execFn(rcloneBin, fullArgs, childEnv, timeoutMs);
        } catch (err) {
          return { status: null, error: err, stdout: '', stderr: String(err?.message || err) };
        }
      };

      // 6. 校验本地 .guest-l3-cache 路径链无符号链接
      const memoryDir = path.join(env.homeDir, '.agy-memory');
      const cacheRoot = path.join(memoryDir, '.guest-l3-cache');
      assertNoSymlinkInChain(memoryDir, env.homeDir);
      assertNoSymlinkInChain(cacheRoot, memoryDir);

      const warnings = [];
      const conflicts = [];
      const failedShards = [];
      const pulledShards = [];
      let cachedCount = 0;
      let keptNewerLocalCount = 0;
      let matchedCount = 0;
      let plannedDownloadBytes = 0;
      const downloadQueue = [];
      const normKey = (s) => (env.platform === 'win32' ? s.toLowerCase() : s);

      // 7. 逐 book 列举并筛选分片，按内容摘要预判缓存命中并汇总待下载总字节数
      for (const book of books) {
        const remoteBookRoot = `${l3Remote}/${book}`;
        const listRes = runRclone([
          'lsjson',
          remoteBookRoot,
          '--recursive',
          '--files-only',
          '--hash',
          '--hash-type',
          'MD5',
        ]);

        let objects = [];
        if (listRes && !listRes.error && listRes.status === 0) {
          try {
            objects = JSON.parse(listRes.stdout || '[]');
          } catch {
            throw makeCodedError('RCLONE_LIST_INVALID', `无法解析云端 L3 ${book} 分片清单`);
          }
          if (!Array.isArray(objects)) {
            throw makeCodedError('RCLONE_LIST_INVALID', `云端 L3 ${book} 分片清单格式无效`);
          }
        } else if (listRes?.status === 3 && !listRes.error) {
          objects = [];
        } else {
          const detail = redactSensitiveText(
            listRes?.stderr || listRes?.error?.message || `exit ${listRes?.status ?? 'null'}`,
            sensitiveNeedles
          ).trim();
          throw makeCodedError(
            'RCLONE_LIST_FAILED',
            `读取云端 L3 ${book} 清单失败${detail ? `：${detail}` : ''}`
          );
        }

        const byNormKey = new Map();
        for (const item of objects) {
          if (!item || typeof item.Path !== 'string') continue;
          const m = REMOTE_SHARD_RE.exec(item.Path);
          if (!m) continue;
          const [, dev, date] = m;
          if (!isSafeDeviceSegment(dev) || !isValidCalendarDate(date)) continue;
          if (date < dateFrom || date > dateTo) continue;
          if (deviceIdFilter && !isSameDeviceId(dev, deviceIdFilter, env.platform)) continue;
          const k = normKey(item.Path);
          byNormKey.set(k, byNormKey.has(k) ? null : { item, dev, date, remoteRel: item.Path });
        }

        const sortedEntries = [...byNormKey.entries()].sort((a, b) => a[0].localeCompare(b[0]));
        for (const [k, rec] of sortedEntries) {
          if (rec === null) {
            conflicts.push(`${book}/${k}`);
            warnings.push(`[${book}] 云端存在大小写别名冲突分片（${k}），已跳过拉取`);
            continue;
          }
          const { item, dev, date, remoteRel } = rec;
          if (!Number.isSafeInteger(item.Size) || item.Size < 0) {
            warnings.push(`[${book}] 云端分片 ${remoteRel} 尺寸元数据异常，已跳过`);
            continue;
          }
          if (item.Size === 0) continue;

          matchedCount += 1;
          const targetPath = path.join(cacheRoot, book, dev, `${date}.jsonl`);
          if (!isPathInside(targetPath, cacheRoot, env.platform)) {
            warnings.push(`[${book}] 目标缓存路径越界，已拒绝：${remoteRel}`);
            continue;
          }
          try {
            assertNoSymlinkInChain(targetPath, memoryDir);
          } catch {
            conflicts.push(`${book}/${remoteRel}`);
            warnings.push(`[${book}] 本地缓存路径包含符号链接，已拒绝写入：${remoteRel}`);
            continue;
          }

          const localStat = fs.lstatSync(targetPath, { throwIfNoEntry: false });
          if (localStat && (!localStat.isFile() || localStat.isSymbolicLink())) {
            conflicts.push(`${book}/${remoteRel}`);
            warnings.push(`[${book}] 本地缓存目标不是普通文件，已拒绝覆盖：${remoteRel}`);
            continue;
          }

          const remoteMd5 = extractMd5Hash(item.Hashes);
          const localExists = Boolean(localStat);
          const localSize = localExists ? localStat.size : 0;

          if (localExists && item.Size < localSize) {
            keptNewerLocalCount += 1;
            continue;
          }

          let localMd5 = '';
          if (localExists && localSize > 0) {
            try {
              localMd5 = prefixMd5(targetPath, localSize);
            } catch {
              conflicts.push(`${book}/${remoteRel}`);
              warnings.push(`[${book}] 读取本地缓存分片失败，已跳过：${remoteRel}`);
              continue;
            }
          }

          if (localExists && item.Size === localSize) {
            if (remoteMd5) {
              if (localMd5 === remoteMd5 && validateJsonlFile(targetPath)) {
                cachedCount += 1;
                continue;
              }
              conflicts.push(`${book}/${remoteRel}`);
              warnings.push(
                `[${book}] 本地缓存分片 ${remoteRel} 与云端同尺寸但内容摘要不一致，已保留本地文件`
              );
              continue;
            }
            // 云端未提供 MD5 时绝不盲信尺寸相等，需下载到临时文件做内容摘要核验
          }

          plannedDownloadBytes += item.Size;
          downloadQueue.push({
            book,
            dev,
            date,
            remoteRel,
            remoteBookRoot,
            remoteSize: item.Size,
            remoteMd5,
            targetPath,
            localExists,
            localSize,
            localMd5,
          });
        }
      }

      // 8. 下载前全局核验 256 MB 总量上限
      if (plannedDownloadBytes > maxTotalBytes) {
        const err = makeCodedError(
          'SIZE_LIMIT_EXCEEDED',
          `待拉取分片总计 ${formatBytes(plannedDownloadBytes)}，超过单次安全上限 ${formatBytes(maxTotalBytes)}，请缩小日期范围或取消勾选 works 后重试。`
        );
        err.plannedDownloadBytes = plannedDownloadBytes;
        err.maxTotalBytes = maxTotalBytes;
        err.matchedCount = matchedCount;
        throw err;
      }

      // 9. 逐片下载、校验（字节数 / MD5 / 合法 JSONL / 前缀一致性）并原子落盘
      let pulledBytes = 0;
      for (const task of downloadQueue) {
        const {
          book,
          remoteRel,
          remoteBookRoot,
          remoteSize,
          remoteMd5,
          targetPath,
          localExists,
          localSize,
          localMd5,
        } = task;
        const shardLabel = `${book}/${remoteRel}`;
        const targetDir = path.dirname(targetPath);
        const dirExisted = Boolean(fs.lstatSync(targetDir, { throwIfNoEntry: false }));
        let tmpFile = '';
        let committed = false;

        try {
          fs.mkdirSync(targetDir, { recursive: true });
          assertNoSymlinkInChain(targetPath, memoryDir);
          tmpFile = `${targetPath}.${process.pid}.${Date.now()}.${++tmpFileSeq}.${crypto
            .randomBytes(3)
            .toString('hex')}.tmp`;

          const dlRes = runRclone(['copyto', `${remoteBookRoot}/${remoteRel}`, tmpFile]);
          if (!dlRes || dlRes.error || dlRes.status !== 0) {
            const detail = redactSensitiveText(
              dlRes?.stderr || dlRes?.error?.message || `exit ${dlRes?.status ?? 'null'}`,
              sensitiveNeedles
            ).trim();
            failedShards.push(shardLabel);
            warnings.push(`[${book}] 下载分片 ${remoteRel} 失败${detail ? `：${detail}` : ''}`);
            continue;
          }

          const tmpStat = fs.lstatSync(tmpFile, { throwIfNoEntry: false });
          const sizeOk = Boolean(
            tmpStat && tmpStat.isFile() && !tmpStat.isSymbolicLink() && tmpStat.size === remoteSize
          );
          const md5Ok =
            sizeOk &&
            (!remoteMd5 || prefixMd5(tmpFile, tmpStat.size) === remoteMd5);
          const jsonlOk = md5Ok && validateJsonlFile(tmpFile);

          if (!sizeOk || !md5Ok || !jsonlOk) {
            conflicts.push(shardLabel);
            warnings.push(
              `[${book}] 分片 ${remoteRel} 完整性核验未通过（字节/摘要/JSONL 异常），已丢弃临时文件`
            );
            continue;
          }

          // 本地已有同分片时，严格核验内容前缀一致（无 MD5 同尺寸场景下相等即计为缓存命中）
          if (localExists && localSize > 0) {
            const dlPrefixMd5 = prefixMd5(tmpFile, localSize);
            if (dlPrefixMd5 !== localMd5) {
              conflicts.push(shardLabel);
              warnings.push(
                `[${book}] 分片 ${remoteRel} 与本地缓存前缀分叉，已保留本地缓存原件`
              );
              continue;
            }
            if (localSize === tmpStat.size) {
              cachedCount += 1;
              continue;
            }
          }

          atomicRenameSync(tmpFile, targetPath);
          committed = true;
          pulledBytes += tmpStat.size;
          pulledShards.push({
            book,
            deviceId: task.dev,
            date: task.date,
            relative: remoteRel,
            bytes: tmpStat.size,
          });
        } catch (err) {
          failedShards.push(shardLabel);
          const detail = redactSensitiveText(err?.message || String(err), sensitiveNeedles);
          warnings.push(`[${book}] 拉取分片 ${remoteRel} 异常：${detail}`);
        } finally {
          if (!committed && tmpFile) {
            try {
              fs.rmSync(tmpFile, { force: true });
            } catch {
              // 忽略临时文件清理失败
            }
          }
          if (!committed && !dirExisted) {
            try {
              fs.rmdirSync(targetDir);
            } catch {
              // 目录非空或无权删除时忽略
            }
          }
        }
      }

      const cacheConfigured = checkGuestExtraDirConfigured(env, cacheRoot);
      if (pulledShards.length > 0 && !cacheConfigured) {
        warnings.push(
          '当前借机环境尚未在 agy-memory 配置 AGY_MEMORY_L3_EXTRA_DIRS（可能由旧版降临），若无法检索缓存请用新版随身哈基米重新降临。'
        );
      }

      return {
        ok: failedShards.length === 0 && conflicts.length === 0,
        partial: pulledShards.length > 0 && (failedShards.length > 0 || conflicts.length > 0),
        sessionId,
        pocketDir,
        remote: l3Remote,
        books,
        dateFrom,
        dateTo,
        deviceId: deviceIdFilter || '',
        cacheRoot,
        cacheConfigured,
        matchedCount,
        pulledCount: pulledShards.length,
        cachedCount,
        keptNewerLocalCount,
        pulledBytes,
        plannedDownloadBytes,
        pulledShards,
        conflicts,
        failedShards,
        warnings,
      };
    });
  } catch (err) {
    if (err?.code) throw err;
    if (/宿主正在降临或清痕/.test(String(err?.message || ''))) {
      throw makeCodedError('GUEST_OPERATION_BUSY', err.message);
    }
    throw err;
  }

  return runInsideLock;
}
