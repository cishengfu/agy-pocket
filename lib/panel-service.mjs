import crypto from 'node:crypto';
import { execFile, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { unpackBufferToEntries } from './bundle.mjs';
import { discoverLocalProfile, getPackBlocker, packPocket, scanRecentL3Shards } from './collector.mjs';
import { decryptBuffer, decryptJson } from './crypto-vault.mjs';
import {
  DEFAULT_KEEP_MERGED,
  applyDeltaMerge,
  parseNonNegativeIntStrict,
  planDeltaMerge,
  pruneMergedDeltas,
} from './delta-merge.mjs';
import { inspectDriveForPath, inspectPocketDir, listCandidateDrives, listCandidateDrivesAsync } from './drives.mjs';
import { getGuestLockPath } from './guest-guard.mjs';
import { pullCloudL3ForGuest } from './guest-l3-pull.mjs';
import {
  clearSavedPassphrase,
  hasSavedPassphrase,
  isDpapiSupported,
  loadPassphraseDpapi,
  savePassphraseDpapi,
} from './keychain.mjs';
import {
  FORCED_LOCALIZATION_EXCLUDES,
  FORCED_MEMORY_EXCLUDES,
  FORCED_PLUGIN_EXCLUDES,
  computeClientPrefsSha256,
  createDefaultManifest,
  extractClientPrefsWhitelist,
  getPocketConfigDir,
  normalizeManifest,
  normalizeRecentL3Days,
  readManifest,
  writeManifest,
} from './manifest.mjs';
import { resolveEnv, sanitizeGitRemoteUrl } from './paths.mjs';
import {
  atomicWriteJson as writeJsonAtomic,
  parseJsonText as parseJsonSafe,
  readJsonSafe,
} from './shared-utils.mjs';

const CHANGE_TOLERANCE_MS = 5000;
const STALE_DAYS_THRESHOLD = 7;
const DRIVE_CACHE_TTL_MS = 5000;
const GH_CACHE_TTL_MS = 60000;
const MAX_CHANGED_FILES_PER_CATEGORY = 8;
const NOISE_PLUGIN_CHANGE_FILES = ['hud_prefs.json'];
const NOISE_MEMORY_CHANGE_FILES = ['maintenance.log', 'dream-snapshots'];
const RECENT_24H_WINDOW_MS = 24 * 60 * 60 * 1000;
const RECENT_24H_FUTURE_SKEW_MS = 5 * 60 * 1000;
const RECENT_24H_MAX_SESSIONS = 6;
const RECENT_24H_MAX_PREVIEW_CHARS = 60;
const RECENT_24H_MAX_READ_BYTES = 16 * 1024 * 1024;

let cachedDriveProbe = null; // { at: number, value: any }
let pendingDrivePromise = null;
let cachedGhReady = null; // { at: number, value: boolean }
let pendingGhPromise = null;

export function invalidatePanelCache(opts = {}) {
  cachedDriveProbe = null;
  if (opts.includeGh) {
    cachedGhReady = null;
  }
}

export function buildNtfsFixCommand(destDir) {
  const resolved = path.resolve(String(destDir || ''));
  const psEscaped = resolved.replace(/'/g, "''");
  return `& icacls.exe '${psEscaped}' /grant '*S-1-1-0:(OI)(CI)F' /T`;
}

export function getUiStatePath(env) {
  return path.join(getPocketConfigDir(env), 'ui-state.json');
}

export function readUiState(env) {
  const raw = readJsonSafe(getUiStatePath(env));
  const src = raw && typeof raw === 'object' ? raw : {};
  return {
    lastDestDir: typeof src.lastDestDir === 'string' ? src.lastDestDir : '',
    withRuntime: src.withRuntime !== false,
    useGhToken: src.useGhToken !== false,
    customDirHistory: Array.isArray(src.customDirHistory)
      ? src.customDirHistory.filter((x) => typeof x === 'string' && x.trim()).slice(0, 5)
      : [],
  };
}

export function writeUiState(patch, env) {
  const current = readUiState(env);
  const next = {
    lastDestDir: typeof patch.lastDestDir === 'string' ? patch.lastDestDir : current.lastDestDir,
    withRuntime: patch.withRuntime !== undefined ? Boolean(patch.withRuntime) : current.withRuntime,
    useGhToken: patch.useGhToken !== undefined ? Boolean(patch.useGhToken) : current.useGhToken,
    customDirHistory: Array.isArray(patch.customDirHistory)
      ? patch.customDirHistory.filter((x) => typeof x === 'string' && x.trim()).slice(0, 5)
      : current.customDirHistory,
  };
  writeJsonAtomic(getUiStatePath(env), next);
  return next;
}

function buildExcludeMatcher(excludeNames = []) {
  const exact = new Set();
  const suffixes = [];
  for (const pat of excludeNames) {
    const s = String(pat || '').trim();
    if (!s) continue;
    if (s.startsWith('*.') && s.length > 2) {
      suffixes.push(s.slice(1).toLowerCase());
    } else {
      exact.add(s);
    }
  }
  return (name) => {
    if (exact.has(name)) return true;
    const lower = name.toLowerCase();
    return suffixes.some((ext) => lower.endsWith(ext));
  };
}

function statLatestInDir(rootDir, excludeNames = [], sinceMs = 0) {
  if (!rootDir || !fs.existsSync(rootDir)) {
    return { latestMtime: 0, count: 0, changedCount: 0, changedFiles: [] };
  }
  const isExcluded = buildExcludeMatcher(excludeNames);
  const threshold = sinceMs > 0 ? sinceMs + CHANGE_TOLERANCE_MS : 0;
  let latestMtime = 0;
  let count = 0;
  const changed = [];

  function walk(dir, relPrefix = '') {
    let dirents;
    try {
      dirents = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const dirent of dirents) {
      if (isExcluded(dirent.name)) continue;
      const abs = path.join(dir, dirent.name);
      const rel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      if (dirent.isDirectory()) {
        walk(abs, rel);
      } else if (dirent.isFile()) {
        try {
          const st = fs.statSync(abs);
          count += 1;
          if (st.mtimeMs > latestMtime) {
            latestMtime = st.mtimeMs;
          }
          if (threshold > 0 && st.mtimeMs > threshold) {
            changed.push({ path: rel, mtimeMs: st.mtimeMs });
          }
        } catch {
          // 忽略瞬时无法访问的文件
        }
      }
    }
  }

  walk(rootDir);
  changed.sort((a, b) => b.mtimeMs - a.mtimeMs || a.path.localeCompare(b.path));
  const changedFiles = changed.slice(0, MAX_CHANGED_FILES_PER_CATEGORY).map((item) => ({
    path: item.path,
    mtime: new Date(item.mtimeMs).toISOString(),
  }));
  return { latestMtime, count, changedCount: changed.length, changedFiles };
}

function statSingleFile(filePath, sinceMs = 0, displayName = '') {
  if (!filePath || !fs.existsSync(filePath)) {
    return { latestMtime: 0, count: 0, changedCount: 0, changedFiles: [] };
  }
  try {
    const st = fs.statSync(filePath);
    const isChanged = sinceMs > 0 && st.mtimeMs > sinceMs + CHANGE_TOLERANCE_MS;
    return {
      latestMtime: st.mtimeMs,
      count: 1,
      changedCount: isChanged ? 1 : 0,
      changedFiles: isChanged
        ? [{ path: displayName || path.basename(filePath), mtime: new Date(st.mtimeMs).toISOString() }]
        : [],
    };
  } catch {
    return { latestMtime: 0, count: 0, changedCount: 0, changedFiles: [] };
  }
}

/**
 * 统计本机开启的资产最新修改时间，并与 U 盘上次打包时间对比。
 * 注：clientPrefs 严禁使用 app_storage.json 的文件 mtime 判变更或污染 latestLocalMtime，
 * 仅在已有旧包（pocket-meta.json 存在）且白名单 7 键确定性 SHA-256 不一致时计为变更。
 * @param {any} manifest
 * @param {number} sinceMs
 * @param {any} [envOverrides]
 * @param {{ pocketDir?: string, pocketMeta?: any }} [opts]
 */
export function detectLocalChanges(manifest, sinceMs = 0, envOverrides, opts = {}) {
  const env = resolveEnv(envOverrides);
  const m = normalizeManifest(manifest);
  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
  const pocketMeta =
    opts?.pocketMeta && typeof opts.pocketMeta === 'object'
      ? opts.pocketMeta
      : opts?.pocketDir
        ? readJsonSafe(path.join(path.resolve(String(opts.pocketDir)), 'vault', 'pocket-meta.json'))
        : null;
  const categories = [];

  if (m.capture.configJson) {
    const st = statSingleFile(path.join(geminiConfigDir, 'config.json'), sinceMs, 'config.json');
    categories.push({ id: 'configJson', label: '客户端设置 (config.json)', ...st });
  }
  if (m.capture.mcpConfig) {
    const st = statSingleFile(path.join(geminiConfigDir, 'mcp_config.json'), sinceMs, 'mcp_config.json');
    categories.push({ id: 'mcpConfig', label: '全局 MCP 配置', ...st });
  }
  if (m.capture.plugins) {
    const pluginCheckExcludes = [
      ...new Set([
        ...(m.excludes.pluginFiles || []),
        ...FORCED_PLUGIN_EXCLUDES,
        ...NOISE_PLUGIN_CHANGE_FILES,
      ]),
    ];
    const st = statLatestInDir(path.join(geminiConfigDir, 'plugins'), pluginCheckExcludes, sinceMs);
    categories.push({ id: 'plugins', label: '插件目录', ...st });
  }
  if (m.capture.memoryData) {
    const memoryExcludes = [
      ...new Set([
        ...(m.excludes.memoryFiles || []),
        ...FORCED_MEMORY_EXCLUDES,
        ...NOISE_MEMORY_CHANGE_FILES,
      ]),
    ];
    const st = statLatestInDir(path.join(env.homeDir, '.agy-memory'), memoryExcludes, sinceMs);
    categories.push({ id: 'memoryData', label: '哈基秘书记忆', ...st });
  }
  for (const item of m.capture.extraDataDirs || []) {
    const st = statLatestInDir(
      path.join(env.homeDir, item.dirName),
      item.exclude || ['.git', '*.tmp'],
      sinceMs
    );
    categories.push({ id: `extra:${item.id}`, label: `插件数据 (${item.dirName})`, ...st });
  }
  if (m.capture.rclone?.enabled) {
    const st = statSingleFile(path.join(env.appData, 'rclone', 'rclone.conf'), sinceMs, 'rclone.conf');
    categories.push({ id: 'rclone', label: 'rclone 云备配置', ...st });
  }
  if (m.capture.localization?.enabled) {
    const locExcludes = [
      ...new Set([
        ...(m.excludes.localizationDirs || []),
        ...FORCED_LOCALIZATION_EXCLUDES,
      ]),
    ];
    const st = statLatestInDir(
      path.join(env.localAppData, m.capture.localization.dirName),
      locExcludes,
      sinceMs
    );
    categories.push({ id: 'localization', label: '客户端补丁套件', ...st });
  }

  let latestLocalMtime = 0;
  const changedCategories = [];
  for (const cat of categories) {
    if (cat.latestMtime > latestLocalMtime) {
      latestLocalMtime = cat.latestMtime;
    }
    if (sinceMs > 0 && cat.latestMtime > sinceMs + CHANGE_TOLERANCE_MS) {
      changedCategories.push({
        id: cat.id,
        label: cat.label,
        latestMtime: new Date(cat.latestMtime).toISOString(),
        count: cat.count,
        changedCount: cat.changedCount || 0,
        changedFiles: cat.changedFiles || [],
      });
    }
  }

  // 近期原话日记 (L3)：同时检测开启时的分片/档位/集合摘要变更，以及关闭后旧包仍残留随行分片的情况
  const curRecentL3Days = normalizeRecentL3Days(m.capture.recentL3?.journalDays);
  const curRecentL3Works = m.capture.recentL3?.includeWorks === true;
  const savedDays = pocketMeta
    ? normalizeRecentL3Days(pocketMeta.capture?.recentL3JournalDays)
    : curRecentL3Days;
  const savedWorks = pocketMeta ? pocketMeta.capture?.recentL3IncludeWorks === true : curRecentL3Works;
  const savedRecentCount = pocketMeta ? Number(pocketMeta.recentL3Count || 0) : 0;
  const savedRecentDigest =
    pocketMeta && typeof pocketMeta.recentL3Digest === 'string' ? pocketMeta.recentL3Digest : '';

  if (m.capture.memoryData && curRecentL3Days > 0) {
    const scanRes = scanRecentL3Shards(env, m.capture.recentL3, { nowMs: opts.nowMs });
    const threshold = sinceMs > 0 ? sinceMs + CHANGE_TOLERANCE_MS : 0;
    let recentLatestMtime = 0;
    const recentChanged = [];
    for (const shard of scanRes.shards) {
      if (shard.mtimeMs > recentLatestMtime) {
        recentLatestMtime = shard.mtimeMs;
      }
      if (threshold > 0 && shard.mtimeMs > threshold) {
        recentChanged.push({ path: shard.displayRel, mtimeMs: shard.mtimeMs });
      }
    }
    if (recentLatestMtime > latestLocalMtime) {
      latestLocalMtime = recentLatestMtime;
    }
    const tierChanged =
      Boolean(pocketMeta) &&
      (savedDays !== curRecentL3Days || savedWorks !== curRecentL3Works);
    const digestChanged =
      Boolean(pocketMeta) &&
      Boolean(savedRecentDigest || scanRes.digest) &&
      savedRecentDigest !== (scanRes.digest || '') &&
      (Boolean(savedRecentDigest) || scanRes.shards.length !== savedRecentCount);

    if (sinceMs > 0 && (recentChanged.length > 0 || tierChanged || digestChanged)) {
      recentChanged.sort((a, b) => b.mtimeMs - a.mtimeMs || a.path.localeCompare(b.path));
      const changedFiles = recentChanged.slice(0, MAX_CHANGED_FILES_PER_CATEGORY).map((item) => ({
        path: item.path,
        mtime: new Date(item.mtimeMs).toISOString(),
      }));
      if (changedFiles.length === 0 && tierChanged) {
        changedFiles.push({
          path: `recent-l3 (${savedDays}天 → ${curRecentL3Days}天)`,
          mtime: '',
        });
      } else if (changedFiles.length === 0 && digestChanged) {
        changedFiles.push({
          path: `recent-l3 分片集合变化（当前 ${scanRes.shards.length} 片）`,
          mtime: '',
        });
      }
      changedCategories.push({
        id: 'recentL3',
        label: '近期原话日记 (L3)',
        latestMtime: recentLatestMtime > 0 ? new Date(recentLatestMtime).toISOString() : '',
        count: scanRes.shards.length,
        changedCount: Math.max(recentChanged.length, tierChanged || digestChanged ? Math.max(scanRes.shards.length, 1) : 0),
        changedFiles,
      });
    }
  } else if (sinceMs > 0 && pocketMeta && (savedDays > 0 || savedRecentCount > 0)) {
    changedCategories.push({
      id: 'recentL3',
      label: '近期原话日记 (L3)',
      latestMtime: '',
      count: 0,
      changedCount: Math.max(savedRecentCount, 1),
      changedFiles: [{ path: `recent-l3 (${savedDays}天 → 关闭，需重打包移除旧随行分片)`, mtime: '' }],
    });
  }

  // 客户端习惯偏好（app_storage.json 7 项白名单）：严格按内容哈希比对，关闭后若旧包仍含配置也提醒重打包
  if (sinceMs > 0 && pocketMeta && typeof pocketMeta === 'object') {
    const savedClientEnabled = pocketMeta.capture?.clientPrefs === true;
    const savedHash =
      typeof pocketMeta.clientPrefsSha256 === 'string' ? pocketMeta.clientPrefsSha256 : '';
    if (m.capture.clientPrefs?.enabled) {
      const appStoragePath = path.join(env.appData, 'Antigravity', 'app_storage.json');
      let rawAppStorage = null;
      let appStorageReadable = true;
      if (fs.existsSync(appStoragePath)) {
        try {
          const parsed = parseJsonSafe(fs.readFileSync(appStoragePath, 'utf8'));
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            rawAppStorage = parsed;
          } else {
            appStorageReadable = false;
          }
        } catch {
          appStorageReadable = false;
        }
      }
      if (appStorageReadable) {
        const currentPrefs = extractClientPrefsWhitelist(rawAppStorage);
        const currentHash = computeClientPrefsSha256(currentPrefs);
        const clientPrefsChanged = savedHash
          ? savedHash !== currentHash
          : Object.keys(currentPrefs).length > 0;
        if (clientPrefsChanged) {
          changedCategories.push({
            id: 'clientPrefs',
            label: '客户端习惯偏好 (app_storage 白名单)',
            latestMtime: '',
            count: Object.keys(currentPrefs).length,
            changedCount: 1,
            changedFiles: [{ path: 'Antigravity/app_storage.json', mtime: '' }],
          });
        }
      }
    } else if (savedClientEnabled || savedHash) {
      changedCategories.push({
        id: 'clientPrefs',
        label: '客户端习惯偏好 (app_storage 白名单)',
        latestMtime: '',
        count: 0,
        changedCount: 1,
        changedFiles: [{ path: 'Antigravity/app_storage.json (已关闭，需重打包移除)', mtime: '' }],
      });
    }
  }

  return {
    hasChanges: sinceMs > 0 && changedCategories.length > 0,
    latestLocalMtime: latestLocalMtime > 0 ? new Date(latestLocalMtime).toISOString() : '',
    changedCategories,
  };
}

function defaultExeProbe(exeName) {
  const pathEnv = process.env.PATH || process.env.Path || '';
  const sep = process.platform === 'win32' ? ';' : ':';
  const dirs = pathEnv.split(sep).map((s) => s.trim().replace(/^"|"$/g, '')).filter(Boolean);
  const exts =
    process.platform === 'win32'
      ? path.extname(exeName)
        ? ['']
        : ['.exe', '.cmd', '.bat', '']
      : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, `${exeName}${ext}`);
      try {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return candidate;
        }
      } catch {
        // 忽略无权访问的路径
      }
    }
  }

  if (process.platform === 'win32' && exeName.toLowerCase() === 'rclone') {
    const localApp = process.env.LOCALAPPDATA || '';
    const extraCandidates = [
      localApp ? path.join(localApp, 'Programs', 'rclone', 'rclone.exe') : '',
      localApp ? path.join(localApp, 'Microsoft', 'WinGet', 'Links', 'rclone.exe') : '',
      'C:\\ProgramData\\chocolatey\\bin\\rclone.exe',
      'C:\\Program Files\\rclone\\rclone.exe',
    ].filter(Boolean);
    for (const c of extraCandidates) {
      try {
        if (fs.existsSync(c) && fs.statSync(c).isFile()) return c;
      } catch {
        // 忽略
      }
    }
  }

  return '';
}

function defaultGhTokenReader() {
  const res = spawnSync('gh', ['auth', 'token'], { encoding: 'utf8', windowsHide: true, timeout: 4000 });
  const token = String(res.stdout || '').trim();
  return res.status === 0 && token ? token : '';
}

function defaultGhTokenReaderAsync() {
  return new Promise((resolve) => {
    execFile(
      'gh',
      ['auth', 'token'],
      { encoding: 'utf8', windowsHide: true, timeout: 4000 },
      (err, stdout) => {
        const token = String(stdout || '').trim();
        resolve(!err && token ? token : '');
      }
    );
  });
}

async function resolveDrivesWithCache(opts, env) {
  const canUseCache = opts.useCache === true || (!opts.env && !opts.psRunner);
  const now = Date.now();
  if (canUseCache && !opts.forceRefresh && cachedDriveProbe && now - cachedDriveProbe.at < DRIVE_CACHE_TTL_MS) {
    return cachedDriveProbe.value;
  }
  if (canUseCache && pendingDrivePromise) {
    return pendingDrivePromise;
  }

  const run = async () => {
    const probe = await listCandidateDrivesAsync({ env, psRunner: opts.psRunner });
    const drives = (probe.drives || []).map((d) => ({
      ...d,
      inspection: inspectPocketDir(d.pocketDir),
    }));
    const value = {
      supported: probe.supported,
      error: probe.error || '',
      drives,
    };
    if (canUseCache) {
      cachedDriveProbe = { at: Date.now(), value };
    }
    return value;
  };

  if (!canUseCache) {
    return run();
  }
  pendingDrivePromise = run().finally(() => {
    pendingDrivePromise = null;
  });
  return pendingDrivePromise;
}

async function resolveGhReadyWithCache(opts) {
  if (typeof opts.ghTokenReader === 'function') {
    try {
      return Boolean(await opts.ghTokenReader());
    } catch {
      return false;
    }
  }
  const canUseCache = opts.useCache === true || !opts.env;
  const now = Date.now();
  if (canUseCache && !opts.forceRefresh && cachedGhReady && now - cachedGhReady.at < GH_CACHE_TTL_MS) {
    return cachedGhReady.value;
  }
  if (canUseCache && pendingGhPromise) {
    return pendingGhPromise;
  }

  const run = async () => {
    let ok = false;
    try {
      ok = Boolean(await defaultGhTokenReaderAsync());
    } catch {
      ok = false;
    }
    if (canUseCache) {
      cachedGhReady = { at: Date.now(), value: ok };
    }
    return ok;
  };

  if (!canUseCache) {
    return run();
  }
  pendingGhPromise = run().finally(() => {
    pendingGhPromise = null;
  });
  return pendingGhPromise;
}

function sanitizeSessionPreview(rawText, maxChars = RECENT_24H_MAX_PREVIEW_CHARS) {
  let text = String(rawText || '');
  text = text
    .replace(/<ADDITIONAL_METADATA>[\s\S]*?<\/ADDITIONAL_METADATA>/gi, ' ')
    .replace(/<SYSTEM_MESSAGE>[\s\S]*?<\/SYSTEM_MESSAGE>/gi, ' ')
    .replace(/<\/?USER_REQUEST>/gi, ' ');

  // 遮蔽常见 API Key / Token / 密码凭据模式，避免在侧边栏回显敏感信息
  text = text
    .replace(/\bsk-(?:proj-|ant-[A-Za-z0-9_-]*-)?[A-Za-z0-9_-]{12,}\b/g, '[已隐藏]')
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g, '[已隐藏]')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[已隐藏]')
    .replace(/\b(?:ya29\.[0-9A-Za-z_-]{16,}|1\/\/[0-9A-Za-z_-]{16,})\b/g, '[已隐藏]')
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi, '$1[已隐藏]@')
    .replace(/\bAuthorization\s*:\s*(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Authorization: [已隐藏]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer [已隐藏]')
    .replace(
      /(--(?:api[-_]?key|token|password|passwd|secret)\s*(?:=|\s)\s*)(?:\[已隐藏\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|"(?:\\.|[^"\\\r\n])*$|'(?:\\.|[^'\\\r\n])*$|(?:[^\s`'"),;}\]]+|,[^\s`'"),;}\]]+)+)/gi,
      '$1[已隐藏]'
    )
    .replace(
      /(\b(?:access_?token|refresh_?token|api_?key|token|password|passwd|secret)\s*[:=]\s*)(?:\[已隐藏\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|"(?:\\.|[^"\\\r\n])*$|'(?:\\.|[^'\\\r\n])*$|(?:[^\s`'"),;}\]]+|,[^\s`'"),;}\]]+)+)/gi,
      '$1[已隐藏]'
    );

  text = text.replace(/\s+/g, ' ').trim();
  const chars = Array.from(text);
  if (chars.length <= maxChars) return text;
  return `${chars.slice(0, maxChars).join('')}…`;
}

function readOrdinaryTextFileBounded(filePath, maxBytes = RECENT_24H_MAX_READ_BYTES) {
  try {
    const st = fs.lstatSync(filePath, { throwIfNoEntry: false });
    if (!st || st.isSymbolicLink() || !st.isFile() || st.size === 0 || st.size > maxBytes) {
      return '';
    }
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return '';
  }
}

/**
 * 纯只读收集本机近 24h 活跃会话摘要（供同步页临出门一眼提醒，不触碰任何写入操作）。
 * 文件不存在或含损坏 JSONL 行时静默容错。
 * @param {any} [envOverrides]
 * @param {number} [nowMs]
 */
export function collectRecent24hSessions(envOverrides, nowMs = Date.now()) {
  const env = resolveEnv(envOverrides);
  const memoryDir = path.join(env.homeDir, '.agy-memory');
  const memDirStat = fs.lstatSync(memoryDir, { throwIfNoEntry: false });
  if (!memDirStat || memDirStat.isSymbolicLink() || !memDirStat.isDirectory()) {
    return [];
  }

  const minMs = nowMs - RECENT_24H_WINDOW_MS;
  const maxMs = nowMs + RECENT_24H_FUTURE_SKEW_MS;

  // 1. 收集近 24h 内仍有有效（未被 forget 撤销）长期记忆的 workspace 集合
  const recentWorkspaces = new Set();
  const memoriesDir = path.join(memoryDir, 'memories');
  const memoriesStat = fs.lstatSync(memoriesDir, { throwIfNoEntry: false });
  if (memoriesStat && !memoriesStat.isSymbolicLink() && memoriesStat.isDirectory()) {
    let entries = [];
    try {
      entries = fs.readdirSync(memoriesDir, { withFileTypes: true });
    } catch {
      entries = [];
    }
    const itemsById = new Map();
    const forgottenIds = new Set();
    for (const entry of entries) {
      if (!entry.name.toLowerCase().endsWith('.jsonl')) continue;
      const raw = readOrdinaryTextFileBounded(path.join(memoriesDir, entry.name));
      if (!raw) continue;
      for (const line of raw.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        let row;
        try {
          row = JSON.parse(trimmed);
        } catch {
          continue;
        }
        if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
        const rowType = String(row.type || '').toLowerCase();
        if (rowType === 'forget' || row.op === 'forget') {
          const targetId = String(row.targetId || row.memoryId || row.id || '').trim();
          if (targetId) forgottenIds.add(targetId);
          continue;
        }
        if (rowType === 'unforget' || rowType === 'undo' || row.op === 'unforget') {
          const targetId = String(row.targetId || row.memoryId || row.id || '').trim();
          if (targetId) forgottenIds.delete(targetId);
          continue;
        }
        if (row.forgotten === true) {
          if (row.id) forgottenIds.add(String(row.id));
          continue;
        }
        const id = String(row.id || '').trim();
        const tsMs = Date.parse(String(row.ts || ''));
        if (!Number.isFinite(tsMs)) continue;
        const ws = String(row.workspace || 'global').trim();
        if (id) {
          itemsById.set(id, { tsMs, ws });
        } else if (tsMs >= minMs && tsMs <= maxMs && ws) {
          recentWorkspaces.add(ws.toLowerCase());
        }
      }
    }
    for (const [id, item] of itemsById.entries()) {
      if (forgottenIds.has(id)) continue;
      if (item.tsMs >= minMs && item.tsMs <= maxMs && item.ws) {
        recentWorkspaces.add(item.ws.toLowerCase());
      }
    }
  }

  // 2. 读取 sessions.jsonl，筛选近 24h 活跃会话并按 updatedAt 倒序取最多 6 条
  const sessionsRaw = readOrdinaryTextFileBounded(path.join(memoryDir, 'sessions.jsonl'));
  if (!sessionsRaw) return [];

  const matched = [];
  for (const line of sessionsRaw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let row;
    try {
      row = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (!row || typeof row !== 'object') continue;
    const updatedAt = String(row.updatedAt || '');
    const updatedMs = Date.parse(updatedAt);
    if (!Number.isFinite(updatedMs) || updatedMs < minMs || updatedMs > maxMs) continue;
    const workspace = String(row.workspace || 'global').trim() || 'global';
    const rawPreview =
      (typeof row.lastUserInput === 'string' && row.lastUserInput.trim()) ||
      (typeof row.firstPrompt === 'string' && row.firstPrompt.trim()) ||
      (typeof row.summary === 'string' && row.summary.trim()) ||
      '';
    const turnsRaw = Number(row.turns);
    const turns = Number.isFinite(turnsRaw) && turnsRaw > 0 ? Math.floor(turnsRaw) : 1;
    matched.push({
      conversationId: String(row.conversationId || ''),
      workspace,
      updatedAt,
      updatedMs,
      turns,
      preview: sanitizeSessionPreview(rawPreview, RECENT_24H_MAX_PREVIEW_CHARS),
      hasRecentWorkspaceMemory: recentWorkspaces.has(workspace.toLowerCase()),
    });
  }

  matched.sort((a, b) => b.updatedMs - a.updatedMs || a.conversationId.localeCompare(b.conversationId));
  return matched.slice(0, RECENT_24H_MAX_SESSIONS).map(({ updatedMs: _ignored, ...item }) => item);
}

export function readGuestLockInfo(envOverrides) {
  const env = resolveEnv(envOverrides);
  const lockPath = getGuestLockPath(env);
  if (!fs.existsSync(lockPath)) return { locked: false };
  const raw = readJsonSafe(lockPath) || {};
  return {
    locked: true,
    lockPath,
    hostName: String(raw.hostName || ''),
    createdAt: String(raw.createdAt || ''),
    pocketDir: String(raw.pocketDir || ''),
  };
}

function assemblePanelStatus({ opts, env, driveResult, ghReady }) {
  const guestLock = readGuestLockInfo(env);
  const dpapiSupported = guestLock.locked ? false : isDpapiSupported(env);
  const savedPassphrase = guestLock.locked ? false : dpapiSupported && hasSavedPassphrase(env);
  const hasSessionPassphrase = guestLock.locked ? false : Boolean(opts.sessionPassphrase);

  const savedManifest = guestLock.locked ? null : readManifest(env);
  const discovered = guestLock.locked
    ? { manifest: createDefaultManifest(), assets: { memoryRepo: '' } }
    : discoverLocalProfile(env);
  const manifest = savedManifest || discovered.manifest;
  const uiState = readUiState(env);
  const drives = driveResult.drives || [];

  const requestedDir = typeof opts.destDir === 'string' ? opts.destDir.trim() : '';
  let selectedDestDir = '';
  if (requestedDir) {
    selectedDestDir = path.resolve(requestedDir);
  } else {
    const driveWithPocket = drives.find((d) => d.hasPocket);
    if (driveWithPocket) {
      selectedDestDir = driveWithPocket.pocketDir;
    } else if (drives.length > 0) {
      selectedDestDir = drives[0].pocketDir;
    } else if (uiState.lastDestDir && fs.existsSync(path.join(uiState.lastDestDir, 'vault', 'vault.enc.json'))) {
      selectedDestDir = uiState.lastDestDir;
    }
  }

  const matchedDrive = drives.find(
    (d) => path.resolve(d.pocketDir).toLowerCase() === path.resolve(selectedDestDir || '_').toLowerCase()
  );

  let selectedPocket = null;
  let statusLevel = 'no_usb';
  let statusMessage = '尚未检测到插入的 U 盘，请插入 U 盘后点击「重新扫描」，或手动指定目录。';

  if (selectedDestDir) {
    const inspection =
      matchedDrive && matchedDrive.inspection
        ? matchedDrive.inspection
        : inspectPocketDir(selectedDestDir);
    const sinceMs = inspection.lastPackedAt ? Date.parse(inspection.lastPackedAt) || 0 : 0;
    const changes = guestLock.locked
      ? { hasChanges: false, latestLocalMtime: '', changedCategories: [] }
      : detectLocalChanges(manifest, sinceMs, env, {
          pocketDir: selectedDestDir,
          nowMs: opts.nowMs,
        });
    const daysSinceLastPack =
      sinceMs > 0 ? Math.max(0, Math.floor((Date.now() - sinceMs) / (24 * 60 * 60 * 1000))) : null;

    if (guestLock.locked) {
      statusLevel = 'guest_locked';
      statusMessage = '当前电脑处于「临时借机锁定态」，已禁止把借机环境覆盖回 U 盘。';
    } else if (!inspection.hasVault || !inspection.hasSnapshot) {
      statusLevel = 'not_initialized';
      statusMessage = '已选中目标目录，尚未初始化 U 盘加密保险箱，点击下方即可首次打包。';
    } else if (changes.hasChanges) {
      statusLevel = 'changes_pending';
      statusMessage = `检测到本机有 ${changes.changedCategories.length} 项新改动，建议立即刷新 U 盘。`;
    } else if (daysSinceLastPack !== null && daysSinceLastPack >= STALE_DAYS_THRESHOLD) {
      statusLevel = 'stale';
      statusMessage = `距离上次更新 U 盘已过去 ${daysSinceLastPack} 天，建议刷新备份。`;
    } else {
      statusLevel = 'fresh';
      statusMessage = 'U 盘随身包状态健康，与本机最新资产基本同步。';
    }

    selectedPocket = {
      ...inspection,
      drive: matchedDrive || null,
      isCustomPath: !matchedDrive,
      daysSinceLastPack,
      localChanges: changes,
      ...(inspection.writable === false
        ? { permissionFixCommand: buildNtfsFixCommand(selectedDestDir) }
        : {}),
    };
    if (inspection.writable === false && !guestLock.locked) {
      statusMessage =
        '目标 U 盘目录当前权限不足（普通权限只读），请按下方提示执行一次管理员授权命令后再同步。';
    }
  } else if (guestLock.locked) {
    statusLevel = 'guest_locked';
    statusMessage = '当前电脑处于「临时借机锁定态」，请注意先清痕还原。';
  }

  const exeProbe = opts.exeProbe || defaultExeProbe;
  const rcloneExeFound = Boolean(exeProbe('rclone'));
  const recentActiveSessions = guestLock.locked ? [] : collectRecent24hSessions(env, opts.nowMs);

  return {
    platform: env.platform,
    dpapiSupported,
    hasSavedPassphrase: savedPassphrase,
    hasSessionPassphrase,
    guestLock,
    manifestExists: Boolean(savedManifest),
    manifest,
    localAssets: {
      ...discovered.assets,
      memoryRepo: sanitizeGitRemoteUrl(discovered.assets?.memoryRepo || ''),
    },
    drivesSupported: driveResult.supported,
    drivesError: driveResult.error || '',
    drives,
    selectedDestDir,
    selectedPocket,
    recentActiveSessions,
    statusLevel,
    statusMessage,
    uiState,
    ghReady,
    rcloneExeFound,
  };
}

/**
 * 汇总随身哈基米侧边栏的完整无敏感状态快照（同步兼容入口）。
 */
export function buildPanelStatus(opts = {}) {
  const env = resolveEnv(opts.env);
  const guestLocked = readGuestLockInfo(env).locked;
  const driveProbe = listCandidateDrives({ env, psRunner: opts.psRunner });
  const drives = (driveProbe.drives || []).map((d) => ({
    ...d,
    inspection: inspectPocketDir(d.pocketDir),
  }));
  let ghReady = false;
  if (!guestLocked) {
    const ghReader = opts.ghTokenReader || defaultGhTokenReader;
    try {
      ghReady = Boolean(ghReader());
    } catch {
      ghReady = false;
    }
  }
  return assemblePanelStatus({
    opts,
    env,
    driveResult: {
      supported: driveProbe.supported,
      error: driveProbe.error || '',
      drives,
    },
    ghReady,
  });
}

/**
 * 异步非阻塞汇总侧边栏完整状态快照（带 5s 磁盘探测短缓存、60s gh 缓存与并发去重）。
 */
export async function buildPanelStatusAsync(opts = {}) {
  const env = resolveEnv(opts.env);
  const guestLocked = readGuestLockInfo(env).locked;
  const [driveResult, ghReady] = await Promise.all([
    resolveDrivesWithCache(opts, env),
    guestLocked ? Promise.resolve(false) : resolveGhReadyWithCache(opts),
  ]);
  return assemblePanelStatus({ opts, env, driveResult, ghReady });
}

/**
 * 解析当前可用的有效主口令（绝不向外部泄露明文）。
 */
export function resolveEffectivePassphrase(opts = {}, env) {
  const input = typeof opts.passphrase === 'string' ? opts.passphrase : '';
  if (input) {
    return { passphrase: input, source: 'input' };
  }
  // 借机锁定态下绝不读取宿主机 DPAPI，也不沿用会话缓存口令
  if (readGuestLockInfo(env).locked) {
    return { passphrase: '', source: 'none' };
  }
  if (typeof opts.sessionPassphrase === 'string' && opts.sessionPassphrase) {
    return { passphrase: opts.sessionPassphrase, source: 'session' };
  }
  if (isDpapiSupported(env) && hasSavedPassphrase(env)) {
    const loaded = loadPassphraseDpapi(env, opts.dpapiRunner);
    if (loaded) {
      return { passphrase: loaded, source: 'dpapi' };
    }
  }
  return { passphrase: '', source: 'none' };
}

/**
 * 出门前只读验包：校验主口令、全部条目的 SHA-256 与借机增量包预览（绝不返回明文密钥）。
 */
export function verifyPocketVault(opts = {}) {
  const env = resolveEnv(opts.env);
  const pocketDir = path.resolve(String(opts.pocketDir || ''));
  if (!opts.pocketDir) {
    throw new Error('请先选择要校验的 U 盘随身包目录');
  }

  const vaultPath = path.join(pocketDir, 'vault', 'vault.enc.json');
  const snapshotPath = path.join(pocketDir, 'vault', 'snapshot.agyp.enc');
  if (!fs.existsSync(vaultPath) || !fs.existsSync(snapshotPath)) {
    throw new Error(`未在 ${pocketDir} 找到完整的加密保险箱文件（vault.enc.json / snapshot.agyp.enc）`);
  }

  const { passphrase } = resolveEffectivePassphrase(opts, env);
  if (!passphrase) {
    const err = new Error('请输入主口令以解密校验 U 盘保险箱');
    err.code = 'PASSPHRASE_REQUIRED';
    throw err;
  }

  const envelope = readJsonSafe(vaultPath);
  if (!envelope) {
    throw new Error('vault.enc.json 文件读取或 JSON 解析失败');
  }
  const vaultData = decryptJson(envelope, passphrase);
  const snapshotRawBuf = fs.readFileSync(snapshotPath);
  const snapshotSha256 = crypto.createHash('sha256').update(snapshotRawBuf).digest('hex');
  if (vaultData.snapshotSha256 && vaultData.snapshotSha256 !== snapshotSha256) {
    throw new Error('验包失败：vault.enc.json 与 snapshot.agyp.enc 不属于同一打包代次（疑似同步曾中断）');
  }
  const plainSnap = decryptBuffer(snapshotRawBuf, passphrase);
  const unpacked = unpackBufferToEntries(plainSnap);
  if (
    !vaultData.snapshotSha256 &&
    vaultData.packedAt &&
    unpacked.meta?.packedAt &&
    (vaultData.packedAt !== unpacked.meta.packedAt ||
      (vaultData.sourceHost || '') !== (unpacked.meta.sourceHost || ''))
  ) {
    throw new Error('验包失败：vault.enc.json 与 snapshot.agyp.enc 打包时间或来源主机不一致');
  }

  const pluginSet = new Set();
  let memoryFileCount = 0;
  const extraDataCounts = {};
  let hasConfigJson = false;
  let hasMcpConfig = false;
  let hasClientPrefs = false;
  let localizationFileCount = 0;
  let recentL3FileCount = 0;

  for (const entry of unpacked.entries) {
    const rel = entry.relPath;
    if (rel === 'config/config.json') hasConfigJson = true;
    else if (rel === 'config/mcp_config.tpl.json') hasMcpConfig = true;
    else if (rel === 'config/client_prefs.json') hasClientPrefs = true;
    else if (rel.startsWith('plugins/')) {
      const seg = rel.split('/')[1];
      if (seg) pluginSet.add(seg);
    } else if (rel.startsWith('memory/')) {
      memoryFileCount += 1;
    } else if (rel.startsWith('recent-l3/')) {
      recentL3FileCount += 1;
    } else if (rel.startsWith('extra-data/')) {
      const id = rel.split('/')[1] || 'unknown';
      extraDataCounts[id] = (extraDataCounts[id] || 0) + 1;
    } else if (rel.startsWith('localization/')) {
      localizationFileCount += 1;
    }
  }

  const inspection = inspectPocketDir(pocketDir);
  const deltaReports = [];
  for (const delta of inspection.guestDeltas) {
    try {
      const dec = decryptBuffer(fs.readFileSync(delta.fullPath), passphrase);
      const res = unpackBufferToEntries(dec);
      deltaReports.push({
        fileName: delta.fileName,
        bytes: delta.bytes,
        mtime: delta.mtime,
        ok: true,
        capturedAt: String(res.meta?.capturedAt || ''),
        fromGuestHost: String(res.meta?.fromGuestHost || ''),
        entryCount: res.entries.length,
        previewPaths: res.entries.slice(0, 50).map((e) => e.relPath),
      });
    } catch (err) {
      deltaReports.push({
        fileName: delta.fileName,
        bytes: delta.bytes,
        mtime: delta.mtime,
        ok: false,
        error: err?.message || '解密失败',
      });
    }
  }

  const failedDeltaCount = deltaReports.filter((r) => !r.ok).length;

  return {
    ok: failedDeltaCount === 0,
    vaultOk: true,
    failedDeltaCount,
    pocketDir,
    packedAt: String(vaultData.packedAt || unpacked.meta?.packedAt || ''),
    sourceHost: String(vaultData.sourceHost || unpacked.meta?.sourceHost || ''),
    entryCount: unpacked.entries.length,
    snapshotBytes: snapshotRawBuf.length,
    plugins: [...pluginSet].sort(),
    memoryFileCount,
    extraDataCounts,
    hasConfigJson,
    hasMcpConfig,
    hasClientPrefs,
    localizationFileCount,
    recentL3FileCount,
    hasGithubToken: Boolean(vaultData.secrets?.githubToken),
    hasRcloneConf: Boolean(vaultData.secrets?.rcloneConf),
    deltaReports,
  };
}

/**
 * 面板一键同步/更新 U 盘主流程：含借机态拦截、口令防呆试解、损坏保险箱防覆写、DPAPI 记住口令与清单自动初始化。
 */
export function syncPocketFromPanel(opts = {}) {
  const env = resolveEnv(opts.env);
  const destDirRaw = String(opts.destDir || '').trim();
  if (!destDirRaw) {
    return {
      ok: false,
      code: 'DEST_REQUIRED',
      message: '请先选择或插入目标 U 盘目录',
    };
  }
  const destDir = path.resolve(destDirRaw);

  const guestLock = readGuestLockInfo(env);
  if (guestLock.locked) {
    return {
      ok: false,
      code: 'GUEST_LOCKED',
      message: '当前电脑处于临时借机锁定态，已拦截写入以防将借机环境覆盖回 U 盘。请先完成清痕还原。',
    };
  }

  // 固定盘防跑偏保护：系统盘硬拒；非系统固定盘默认要求二次确认（兼容移动固态盘）
  const driveCheck =
    typeof opts.driveInspector === 'function'
      ? opts.driveInspector(destDir, env)
      : inspectDriveForPath(destDir, { env, psRunner: opts.psRunner });
  if (driveCheck?.supported) {
    if (driveCheck.isSystemDrive) {
      return {
        ok: false,
        code: 'SYSTEM_DRIVE_BLOCKED',
        destDir,
        drive: driveCheck,
        message: `安全拦截：禁止将随身 U 盘加密包写入系统盘（${driveCheck.deviceId}），请插入可移动 U 盘或选择非系统盘的移动固态盘。`,
      };
    }
    if (driveCheck.isFixedDrive && !opts.allowFixedDrive) {
      const volText = driveCheck.volumeName ? ` ${driveCheck.volumeName}` : '';
      return {
        ok: false,
        code: 'FIXED_DRIVE_CONFIRM_REQUIRED',
        destDir,
        drive: driveCheck,
        message: `安全拦截：目标目录位于本地固定磁盘（${driveCheck.deviceId}${volText}，非可移动 U 盘）。为防盘符变更导致写错盘，已暂停同步；如确认目标为移动固态盘，请点击二次确认后再写入。`,
      };
    }
  }

  const blocker = getPackBlocker(destDir, env);
  if (blocker) return { ok: false, ...blocker };
  const { passphrase } = resolveEffectivePassphrase(opts, env);
  if (!passphrase) {
    return {
      ok: false,
      code: 'PASSPHRASE_REQUIRED',
      message: '请输入用于加密 U 盘保险箱的主口令',
    };
  }

  // 口令防呆校验：区分「不存在」与「存在但损坏/截断」，先试解旧 vault.enc.json 防误覆盖
  let preservedOldToken = '';
  const existingVaultPath = path.join(destDir, 'vault', 'vault.enc.json');
  const existingSnapshotPath = path.join(destDir, 'vault', 'snapshot.agyp.enc');
  const hasExistingVault = fs.existsSync(existingVaultPath);
  const hasExistingSnapshot = fs.existsSync(existingSnapshotPath);

  if (hasExistingVault) {
    let existingEnvelope;
    try {
      existingEnvelope = parseJsonSafe(fs.readFileSync(existingVaultPath, 'utf8'));
    } catch {
      existingEnvelope = null;
    }

    if (!existingEnvelope) {
      if (!opts.allowPassphraseChange) {
        return {
          ok: false,
          code: 'VAULT_CORRUPTED',
          message:
            '检测到 U 盘现有 vault.enc.json 已损坏或无法解析，无法校验旧口令！已暂停覆盖以保护可能仍完好的旧快照；如确认要用当前口令全新覆盖，请点击「确认使用新口令覆盖」。',
        };
      }
    } else if (!opts.allowPassphraseChange) {
      try {
        const oldVault = decryptJson(existingEnvelope, passphrase);
        preservedOldToken = String(oldVault?.secrets?.githubToken || '');
      } catch {
        return {
          ok: false,
          code: 'PASSPHRASE_MISMATCH',
          message:
            '主口令与 U 盘现有保险箱不一致！请检查是否输错；如确认要改用新口令重新加密覆盖，请点击「确认使用新口令覆盖」。',
        };
      }
    }
  } else if (hasExistingSnapshot && !opts.allowPassphraseChange) {
    try {
      decryptBuffer(fs.readFileSync(existingSnapshotPath), passphrase);
    } catch {
      return {
        ok: false,
        code: 'VAULT_CORRUPTED',
        message:
          '检测到 U 盘存在旧快照 snapshot.agyp.enc 但缺少 vault.enc.json，且当前口令无法解开该快照！已暂停覆盖以防丢失旧快照。',
      };
    }
  }

  // 若本机尚未生成 ~/.agy-pocket/manifest.json，先自动落盘盘点结果
  let manifest = readManifest(env);
  let manifestAutoCreated = false;
  if (!manifest) {
    const discovered = discoverLocalProfile(env);
    manifest = writeManifest(discovered.manifest, env).manifest;
    manifestAutoCreated = true;
  }

  const warnings = [];
  const useGhToken = opts.useGhToken !== false;
  let githubToken = '';
  if (useGhToken) {
    const ghReader = opts.ghTokenReader || defaultGhTokenReader;
    try {
      githubToken = String(ghReader() || '').trim();
    } catch {
      githubToken = '';
    }
    if (!githubToken) {
      if (preservedOldToken) {
        githubToken = preservedOldToken;
        warnings.push('本机 gh CLI 未返回令牌，已沿用 U 盘原有加密保险箱内的 GitHub 令牌。');
      } else {
        warnings.push('本机 gh CLI 未登录或未读取到 GitHub 令牌，本次仅打包离线快照（不影响本地还原）。');
      }
    }
  } else if (preservedOldToken) {
    githubToken = preservedOldToken;
  }

  const includeRuntime = opts.withRuntime !== false;
  const exeProbe = opts.exeProbe || defaultExeProbe;
  const rcloneExe = includeRuntime ? opts.rcloneExe || exeProbe('rclone') : '';
  const nodeExe = opts.nodeExe || env.nodeExe;

  let packRes;
  try {
    packRes = packPocket({
      manifest,
      secrets: { githubToken },
      passphrase,
      destDir,
      includeRuntime,
      runtimeSources: { nodeExe, rcloneExe, ...(opts.gitDir ? { gitDir: opts.gitDir } : {}) },
      sourceRoot: opts.sourceRoot,
      env,
    });
  } catch (err) {
    const code = err?.code || '';
    if (code === 'EPERM' || code === 'EACCES' || code === 'EROFS') {
      return {
        ok: false,
        code: 'PERMISSION_DENIED',
        message:
          '目标 U 盘目录当前权限不足（常见于 NTFS 格式 U 盘由管理员创建后普通权限无法覆盖写入）。请以管理员身份运行下方命令一次放开读写权限后重试。',
        fixCommand: buildNtfsFixCommand(destDir),
        detail: err?.message || String(err),
      };
    }
    throw err;
  }

  if (opts.rememberPassphrase === true && !guestLock.locked && isDpapiSupported(env)) {
    try {
      savePassphraseDpapi(passphrase, env, opts.dpapiRunner);
    } catch (err) {
      warnings.push(`U 盘已更新成功，但保存本机 DPAPI 口令失败（不影响本次备份）：${err?.message || err}`);
    }
  }

  try {
    const currentUi = readUiState(env);
    const nextHistory = [
      destDir,
      ...currentUi.customDirHistory.filter((x) => path.resolve(x).toLowerCase() !== destDir.toLowerCase()),
    ].slice(0, 5);
    writeUiState(
      {
        lastDestDir: destDir,
        withRuntime: includeRuntime,
        useGhToken,
        customDirHistory: nextHistory,
      },
      env
    );
  } catch (err) {
    warnings.push(`U 盘已更新成功，但记录本地界面偏好失败（不影响本次备份）：${err?.message || err}`);
  }

  if (Array.isArray(packRes.warnings) && packRes.warnings.length > 0) {
    warnings.push(...packRes.warnings);
  }

  return {
    ok: true,
    destDir: packRes.destDir,
    entryCount: packRes.entryCount,
    snapshotBytes: packRes.snapshotBytes,
    runtimeCopied: packRes.runtimeCopied,
    manifestAutoCreated,
    warnings,
    effectivePassphrase: passphrase,
  };
}

/**
 * 接收前端可视化开关修改并安全合并落盘到 ~/.agy-pocket/manifest.json。
 */
export function saveManifestFromPanel(patch = {}, envOverrides) {
  const env = resolveEnv(envOverrides);
  if (readGuestLockInfo(env).locked) {
    return {
      ok: false,
      code: 'GUEST_LOCKED',
      message: '当前电脑处于临时借机锁定态，已禁止修改宿主机资产清单。请先完成清痕还原或回主力机修改。',
    };
  }
  const base = readManifest(env) || discoverLocalProfile(env).manifest;
  const next = normalizeManifest(base);

  if (patch.configJson !== undefined) next.capture.configJson = Boolean(patch.configJson);
  if (patch.mcpConfig !== undefined) next.capture.mcpConfig = Boolean(patch.mcpConfig);
  if (patch.plugins !== undefined) next.capture.plugins = Boolean(patch.plugins);
  if (patch.memoryData !== undefined) next.capture.memoryData = Boolean(patch.memoryData);
  if (patch.recentL3JournalDays !== undefined) {
    next.capture.recentL3.journalDays = normalizeRecentL3Days(patch.recentL3JournalDays);
  }
  if (patch.recentL3IncludeWorks !== undefined) {
    next.capture.recentL3.includeWorks = patch.recentL3IncludeWorks === true;
  }
  if (patch.clientPrefsEnabled !== undefined) {
    next.capture.clientPrefs.enabled = Boolean(patch.clientPrefsEnabled);
  }
  if (patch.rcloneEnabled !== undefined) next.capture.rclone.enabled = Boolean(patch.rcloneEnabled);
  if (patch.localizationEnabled !== undefined) {
    next.capture.localization.enabled = Boolean(patch.localizationEnabled);
  }
  if (patch.scheduledTaskEnabled !== undefined) {
    next.capture.scheduledTask.enabled = Boolean(patch.scheduledTaskEnabled);
  }
  if (Array.isArray(patch.extraDataDirs)) {
    next.capture.extraDataDirs = patch.extraDataDirs;
  }

  const saved = writeManifest(next, env);
  return {
    ok: true,
    filePath: saved.filePath,
    manifest: saved.manifest,
  };
}

/**
 * 只读预览借机带回增量包（guest-delta）与本机主力记忆/随笔的差异计划（绝不外泄口令与内部计划）。
 */
export function previewGuestDeltasFromPanel(opts = {}) {
  const env = resolveEnv(opts.env);
  const pocketDirRaw = String(opts.destDir || opts.pocketDir || '').trim();
  if (!pocketDirRaw) {
    throw new Error('请先选择要预览的 U 盘随身包目录');
  }
  const pocketDir = path.resolve(pocketDirRaw);

  const { passphrase } = resolveEffectivePassphrase(opts, env);
  if (!passphrase) {
    const err = new Error('请输入主口令以解密预览借机增量包');
    err.code = 'PASSPHRASE_REQUIRED';
    throw err;
  }

  const plan = planDeltaMerge({
    pocketDir,
    fileNames: opts.fileNames,
    passphrase,
    env,
    manifest: readManifest(env),
  });
  const { _internalPlan: _ignored, ...safePlan } = plan;
  return {
    ...safePlan,
    effectivePassphrase: passphrase,
  };
}

/**
 * 面板一键合并借机带回增量包回主力机：含借机态拦截、去重合并、.pre-merge.bak 保护、归档轮转与可选 Git 推送。
 */
export function mergeGuestDeltasFromPanel(opts = {}) {
  const env = resolveEnv(opts.env);
  const pocketDirRaw = String(opts.destDir || opts.pocketDir || '').trim();
  if (!pocketDirRaw) {
    return {
      ok: false,
      code: 'DEST_REQUIRED',
      message: '请先选择或插入目标 U 盘目录',
    };
  }
  const pocketDir = path.resolve(pocketDirRaw);

  const guestLock = readGuestLockInfo(env);
  if (guestLock.locked && !opts.forceInGuestMode) {
    return {
      ok: false,
      code: 'GUEST_LOCKED',
      message: '当前电脑处于临时借机锁定态，已禁止将增量包合并到借机环境。请先执行清痕还原再回主力机合并。',
    };
  }

  const { passphrase } = resolveEffectivePassphrase(opts, env);
  if (!passphrase) {
    return {
      ok: false,
      code: 'PASSPHRASE_REQUIRED',
      message: '请输入主口令以解密并合并借机增量包',
    };
  }

  const keepMerged =
    opts.keepMerged === undefined
      ? DEFAULT_KEEP_MERGED
      : parseNonNegativeIntStrict(opts.keepMerged, 'keepMerged');

  const res = applyDeltaMerge({
    pocketDir,
    fileNames: opts.fileNames,
    passphrase,
    env,
    manifest: readManifest(env),
    keepMerged,
    gitPush: opts.gitPush === true,
    gitRunner: opts.gitRunner,
    forceInGuestMode: opts.forceInGuestMode,
  });

  return {
    ...res,
    effectivePassphrase: passphrase,
  };
}

/**
 * 清除本机 DPAPI 保存的口令（借机锁定态下禁止改动宿主凭据存储）。
 */
export function forgetPassphraseFromPanel(opts = {}) {
  const env = resolveEnv(opts.env);
  if (readGuestLockInfo(env).locked) {
    return {
      ok: false,
      code: 'GUEST_LOCKED',
      removed: false,
      message: '当前电脑处于临时借机锁定态，已清空内存口令并禁止改动宿主凭据存储。',
    };
  }
  const cleared = clearSavedPassphrase(env);
  return {
    ...cleared,
    message: '已清除本机记住的主口令',
  };
}

/**
 * 清理 U 盘 vault/merged/ 中的历史已合并增量归档，防止长期堆积（借机锁定态拦截）。
 */
export function cleanMergedDeltasFromPanel(opts = {}) {
  const env = resolveEnv(opts.env);
  if (readGuestLockInfo(env).locked) {
    return {
      ok: false,
      code: 'GUEST_LOCKED',
      removedFiles: [],
      message: '当前电脑处于临时借机锁定态，已禁止清理 U 盘历史归档增量。请回主力机操作。',
    };
  }
  const pocketDirRaw = String(opts.destDir || opts.pocketDir || '').trim();
  if (!pocketDirRaw) {
    throw new Error('请先选择或插入目标 U 盘目录');
  }
  const pocketDir = path.resolve(pocketDirRaw);
  return { ok: true, ...pruneMergedDeltas(pocketDir, { keep: opts.keep }) };
}

/**
 * 面板借机按日期零落盘拉取云端 L3 原话至 ~/.agy-memory/.guest-l3-cache/：
 * 严格锁死仅限活跃借机会话、仅接受当次显式主口令（绝不读取或保存 DPAPI/sessionPassphrase）。
 */
export function pullCloudL3ForGuestFromPanel(opts = {}) {
  try {
    return pullCloudL3ForGuest({
      pocketDir: opts.destDir || opts.pocketDir,
      passphrase: opts.passphrase,
      books: opts.books,
      dateFrom: opts.dateFrom,
      dateTo: opts.dateTo,
      deviceId: opts.deviceId,
      env: opts.env,
      baseEnv: opts.baseEnv,
      execRclone: opts.execRclone,
      maxTotalBytes: opts.maxTotalBytes,
      timeoutMs: opts.timeoutMs,
      allowNonGuest: false,
    });
  } catch (err) {
    if (err?.code) {
      return {
        ok: false,
        code: err.code,
        message: err.message || '借机云端拉取失败',
        ...(err.plannedDownloadBytes !== undefined
          ? {
              plannedDownloadBytes: err.plannedDownloadBytes,
              maxTotalBytes: err.maxTotalBytes,
              matchedCount: err.matchedCount,
            }
          : {}),
      };
    }
    throw err;
  }
}
