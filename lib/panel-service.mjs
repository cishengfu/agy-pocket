import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { unpackBufferToEntries } from './bundle.mjs';
import { discoverLocalProfile, packPocket } from './collector.mjs';
import { decryptBuffer, decryptJson } from './crypto-vault.mjs';
import { inspectPocketDir, listCandidateDrives } from './drives.mjs';
import { getGuestLockPath } from './guest-guard.mjs';
import { hasSavedPassphrase, isDpapiSupported, loadPassphraseDpapi, savePassphraseDpapi } from './keychain.mjs';
import { getPocketConfigDir, normalizeManifest, readManifest, writeManifest } from './manifest.mjs';
import { resolveEnv } from './paths.mjs';

const CHANGE_TOLERANCE_MS = 5000;
const STALE_DAYS_THRESHOLD = 7;

export function buildNtfsFixCommand(destDir) {
  const resolved = path.resolve(String(destDir || ''));
  return `icacls "${resolved}" /grant "*S-1-1-0:(OI)(CI)F" /T`;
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

function statLatestInDir(rootDir, excludeNames = []) {
  if (!rootDir || !fs.existsSync(rootDir)) {
    return { latestMtime: 0, count: 0 };
  }
  const isExcluded = buildExcludeMatcher(excludeNames);
  let latestMtime = 0;
  let count = 0;

  function walk(dir) {
    let dirents;
    try {
      dirents = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const dirent of dirents) {
      if (isExcluded(dirent.name)) continue;
      const abs = path.join(dir, dirent.name);
      if (dirent.isDirectory()) {
        walk(abs);
      } else if (dirent.isFile()) {
        try {
          const st = fs.statSync(abs);
          count += 1;
          if (st.mtimeMs > latestMtime) {
            latestMtime = st.mtimeMs;
          }
        } catch {
          // 忽略瞬时无法访问的文件
        }
      }
    }
  }

  walk(rootDir);
  return { latestMtime, count };
}

function statSingleFile(filePath) {
  if (!filePath || !fs.existsSync(filePath)) {
    return { latestMtime: 0, count: 0 };
  }
  try {
    const st = fs.statSync(filePath);
    return { latestMtime: st.mtimeMs, count: 1 };
  } catch {
    return { latestMtime: 0, count: 0 };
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
    const st = statSingleFile(path.join(geminiConfigDir, 'config.json'));
    categories.push({ id: 'configJson', label: '客户端设置 (config.json)', ...st });
  }
  if (m.capture.mcpConfig) {
    const st = statSingleFile(path.join(geminiConfigDir, 'mcp_config.json'));
    categories.push({ id: 'mcpConfig', label: '全局 MCP 配置', ...st });
  }
  if (m.capture.plugins) {
    const st = statLatestInDir(path.join(geminiConfigDir, 'plugins'), m.excludes.pluginFiles);
    categories.push({ id: 'plugins', label: '插件目录', ...st });
  }
  if (m.capture.memoryData) {
    const st = statLatestInDir(path.join(env.homeDir, '.agy-memory'), m.excludes.memoryFiles);
    categories.push({ id: 'memoryData', label: '哈基秘书记忆', ...st });
  }
  for (const item of m.capture.extraDataDirs || []) {
    const st = statLatestInDir(path.join(env.homeDir, item.dirName), item.exclude || ['.git', '*.tmp']);
    categories.push({ id: `extra:${item.id}`, label: `插件数据 (${item.dirName})`, ...st });
  }
  if (m.capture.rclone?.enabled) {
    const st = statSingleFile(path.join(env.appData, 'rclone', 'rclone.conf'));
    categories.push({ id: 'rclone', label: 'rclone 云备配置', ...st });
  }
  if (m.capture.localization?.enabled) {
    const st = statLatestInDir(
      path.join(env.localAppData, m.capture.localization.dirName),
      m.excludes.localizationDirs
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
  const finder = process.platform === 'win32' ? 'where' : 'which';
  const res = spawnSync(finder, [exeName], { encoding: 'utf8', windowsHide: true, timeout: 3000 });
  if (res.status !== 0) return '';
  const first = String(res.stdout || '').split(/\r?\n/).map((s) => s.trim()).find(Boolean);
  return first && fs.existsSync(first) ? first : '';
}

function defaultGhTokenReader() {
  const res = spawnSync('gh', ['auth', 'token'], { encoding: 'utf8', windowsHide: true, timeout: 4000 });
  const token = String(res.stdout || '').trim();
  return res.status === 0 && token ? token : '';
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

/**
 * 汇总随身哈基米侧边栏的完整无敏感状态快照。
 */
export function buildPanelStatus(opts = {}) {
  const env = resolveEnv(opts.env);
  const dpapiSupported = isDpapiSupported(env);
  const savedPassphrase = dpapiSupported && hasSavedPassphrase(env);
  const hasSessionPassphrase = Boolean(opts.sessionPassphrase);

  const guestLock = readGuestLockInfo(env);
  const savedManifest = readManifest(env);
  const discovered = discoverLocalProfile(env);
  const manifest = savedManifest || discovered.manifest;
  const uiState = readUiState(env);

  const driveProbe = listCandidateDrives({ env, psRunner: opts.psRunner });
  const drives = (driveProbe.drives || []).map((d) => ({
    ...d,
    inspection: inspectPocketDir(d.pocketDir),
  }));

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
    const inspection = inspectPocketDir(selectedDestDir);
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

  const ghReader = opts.ghTokenReader || defaultGhTokenReader;
  let ghReady = false;
  try {
    ghReady = Boolean(ghReader());
  } catch {
    ghReady = false;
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
    localAssets: discovered.assets,
    drivesSupported: driveProbe.supported,
    drivesError: driveProbe.error || '',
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
  const plainSnap = decryptBuffer(fs.readFileSync(snapshotPath), passphrase);
  const unpacked = unpackBufferToEntries(plainSnap);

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

  return {
    ok: true,
    pocketDir,
    packedAt: String(vaultData.packedAt || unpacked.meta?.packedAt || ''),
    sourceHost: String(vaultData.sourceHost || unpacked.meta?.sourceHost || ''),
    entryCount: unpacked.entries.length,
    snapshotBytes: fs.statSync(snapshotPath).size,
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
 * 面板一键同步/更新 U 盘主流程：含借机态拦截、口令防呆试解、DPAPI 记住口令与清单自动初始化。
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

  // 口令防呆校验：若已有旧包且未确认更换口令，先试解旧 vault.enc.json
  let preservedOldToken = '';
  const existingVaultPath = path.join(destDir, 'vault', 'vault.enc.json');
  if (fs.existsSync(existingVaultPath)) {
    const existingEnvelope = readJsonSafe(existingVaultPath);
    if (existingEnvelope && !opts.allowPassphraseChange) {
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
