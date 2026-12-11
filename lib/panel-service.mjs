import crypto from 'node:crypto';
import { execFile, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { unpackBufferToEntries } from './bundle.mjs';
import { discoverLocalProfile, packPocket } from './collector.mjs';
import { decryptBuffer, decryptJson } from './crypto-vault.mjs';
import {
  DEFAULT_KEEP_MERGED,
  applyDeltaMerge,
  parseNonNegativeIntStrict,
  planDeltaMerge,
  pruneMergedDeltas,
} from './delta-merge.mjs';
import { inspectPocketDir, listCandidateDrives, listCandidateDrivesAsync } from './drives.mjs';
import { getGuestLockPath } from './guest-guard.mjs';
import { hasSavedPassphrase, isDpapiSupported, loadPassphraseDpapi, savePassphraseDpapi } from './keychain.mjs';
import {
  FORCED_PLUGIN_EXCLUDES,
  getPocketConfigDir,
  normalizeManifest,
  readManifest,
  writeManifest,
} from './manifest.mjs';
import { resolveEnv, sanitizeGitRemoteUrl } from './paths.mjs';

const CHANGE_TOLERANCE_MS = 5000;
const STALE_DAYS_THRESHOLD = 7;
const DRIVE_CACHE_TTL_MS = 5000;
const GH_CACHE_TTL_MS = 60000;
const MAX_CHANGED_FILES_PER_CATEGORY = 8;
const NOISE_PLUGIN_CHANGE_FILES = ['hud_prefs.json'];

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

function parseJsonSafe(rawText) {
  return JSON.parse(String(rawText || '').replace(/^\uFEFF/, ''));
}

function readJsonSafe(filePath) {
  if (!fs.existsSync(filePath)) return null;
  try {
    return parseJsonSafe(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function writeJsonAtomic(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  fs.renameSync(tmpPath, filePath);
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
 * @param {any} manifest
 * @param {number} sinceMs
 * @param {any} [envOverrides]
 */
export function detectLocalChanges(manifest, sinceMs = 0, envOverrides) {
  const env = resolveEnv(envOverrides);
  const m = normalizeManifest(manifest);
  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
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
        '.agy-backup-owner',
        'journal',
        'works',
        'l3-cursors.json',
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
    const st = statLatestInDir(
      path.join(env.localAppData, m.capture.localization.dirName),
      m.excludes.localizationDirs,
      sinceMs
    );
    categories.push({ id: 'localization', label: '汉化融合套件', ...st });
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

function readGuestLockInfo(env) {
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
  const dpapiSupported = isDpapiSupported(env);
  const savedPassphrase = dpapiSupported && hasSavedPassphrase(env);
  const hasSessionPassphrase = Boolean(opts.sessionPassphrase);

  const guestLock = readGuestLockInfo(env);
  const savedManifest = readManifest(env);
  const discovered = discoverLocalProfile(env);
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
    } else if (uiState.lastDestDir && fs.existsSync(uiState.lastDestDir)) {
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
    const changes = detectLocalChanges(manifest, sinceMs, env);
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
  const driveProbe = listCandidateDrives({ env, psRunner: opts.psRunner });
  const drives = (driveProbe.drives || []).map((d) => ({
    ...d,
    inspection: inspectPocketDir(d.pocketDir),
  }));
  const ghReader = opts.ghTokenReader || defaultGhTokenReader;
  let ghReady = false;
  try {
    ghReady = Boolean(ghReader());
  } catch {
    ghReady = false;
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
  const [driveResult, ghReady] = await Promise.all([
    resolveDrivesWithCache(opts, env),
    resolveGhReadyWithCache(opts),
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
  let localizationFileCount = 0;

  for (const entry of unpacked.entries) {
    const rel = entry.relPath;
    if (rel === 'config/config.json') hasConfigJson = true;
    else if (rel === 'config/mcp_config.tpl.json') hasMcpConfig = true;
    else if (rel.startsWith('plugins/')) {
      const seg = rel.split('/')[1];
      if (seg) pluginSet.add(seg);
    } else if (rel.startsWith('memory/')) {
      memoryFileCount += 1;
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
    localizationFileCount,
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
  if (guestLock.locked && !opts.forceInGuestMode) {
    return {
      ok: false,
      code: 'GUEST_LOCKED',
      message: '当前电脑处于临时借机锁定态，已拦截写入以防将借机环境覆盖回 U 盘。请先完成清痕还原。',
    };
  }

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
      runtimeSources: { nodeExe, rcloneExe },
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

  if (opts.rememberPassphrase === true && isDpapiSupported(env)) {
    savePassphraseDpapi(passphrase, env, opts.dpapiRunner);
  }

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
  const base = readManifest(env) || discoverLocalProfile(env).manifest;
  const next = normalizeManifest(base);

  if (patch.configJson !== undefined) next.capture.configJson = Boolean(patch.configJson);
  if (patch.mcpConfig !== undefined) next.capture.mcpConfig = Boolean(patch.mcpConfig);
  if (patch.plugins !== undefined) next.capture.plugins = Boolean(patch.plugins);
  if (patch.memoryData !== undefined) next.capture.memoryData = Boolean(patch.memoryData);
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
 * 清理 U 盘 vault/merged/ 中的历史已合并增量归档，防止长期堆积。
 */
export function cleanMergedDeltasFromPanel(opts = {}) {
  const pocketDirRaw = String(opts.destDir || opts.pocketDir || '').trim();
  if (!pocketDirRaw) {
    throw new Error('请先选择或插入目标 U 盘目录');
  }
  const pocketDir = path.resolve(pocketDirRaw);
  const keep = opts.keep === undefined ? 0 : parseNonNegativeIntStrict(opts.keep, 'keep');
  return pruneMergedDeltas(pocketDir, { keep });
}
