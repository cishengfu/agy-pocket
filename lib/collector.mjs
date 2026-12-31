import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { tryAcquireOwnedLock } from './owned-lock.mjs';
import { fileURLToPath } from 'node:url';
import { collectDirEntries, packEntriesToBuffer } from './bundle.mjs';
import { encryptBuffer, encryptJson } from './crypto-vault.mjs';
import { getActiveSessionPath, getGuestLockPath } from './guest-guard.mjs';
import {
  DEFAULT_EXTRA_DATA_DIRS,
  FORCED_LOCALIZATION_EXCLUDES,
  FORCED_MEMORY_EXCLUDES,
  FORCED_PLUGIN_EXCLUDES,
  computeClientPrefsSha256,
  createDefaultManifest,
  extractClientPrefsWhitelist,
  normalizeManifest,
  normalizeRecentL3Days,
  normalizeRecentL3MaxTotalMB,
  resolveStrictHomeSubdir,
} from './manifest.mjs';
import {
  assertNoSymlinkInChain,
  extractGitConfigValue,
  isPathInside,
  resolveEnv,
  sanitizeGitRemoteUrl,
  templatizeMcpConfig,
} from './paths.mjs';
import {
  isSafeAbsoluteDirString,
  isSafeDeviceId,
  isValidCalendarDate,
  readJsonSafe as readJsonFile,
} from './shared-utils.mjs';

const ENGINE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const RECENT_L3_MAX_FILE_BYTES = 32 * 1024 * 1024;
export const RECENT_L3_MAX_TOTAL_BYTES = 256 * 1024 * 1024;
const L3_DATE_FILE_RE = /^(\d{4}-\d{2}-\d{2})\.jsonl$/;

function readJsonStrict(filePath) {
  return readJsonFile(filePath, { throwOnParseError: true });
}

/**
 * 按本地时区计算近 N 个自然日的起始日期（YYYY-MM-DD）。
 * 例如 days = 3 且今天为 2026-12-12 时返回 "2026-12-10"（含今天及前 2 天共 3 天）。
 * @param {number} days
 * @param {number} [nowMs]
 * @returns {string}
 */
export function computeLocalCutoffDate(days, nowMs = Date.now()) {
  const n = Math.max(1, Math.floor(Number(days) || 1));
  const now = new Date(nowMs);
  const cutoff = new Date(now.getFullYear(), now.getMonth(), now.getDate() - (n - 1));
  const y = cutoff.getFullYear();
  const m = String(cutoff.getMonth() + 1).padStart(2, '0');
  const d = String(cutoff.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function computeLocalMaxDate(nowMs = Date.now()) {
  const d = new Date(nowMs);
  d.setDate(d.getDate() + 1);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

/**
 * 只读安全解析本机 L3 归档根目录（优先遵循环境变量 AGY_MEMORY_L3_DIR，其次读取
 * <homeDir>/.agy-memory/config.json 的 l3ArchiveDir，缺失时回退 <homeDir>/.agy-memory），
 * 并严格拦截符号链接逃逸。
 * @param {any} [envOverrides]
 * @returns {{ rootDir: string, fromConfig: boolean, warnings: string[], symlinkBlocked: boolean }}
 */
export function resolveSafeL3Root(envOverrides) {
  const env = resolveEnv(envOverrides);
  const memoryDir = path.join(env.homeDir, '.agy-memory');
  const warnings = [];

  try {
    assertNoSymlinkInChain(memoryDir, env.homeDir);
  } catch (err) {
    warnings.push(`跳过近期 L3 解析：${err?.message || err}`);
    return { rootDir: '', fromConfig: false, warnings, symlinkBlocked: true };
  }

  let candidate = '';
  let fromConfig = false;
  const rawEnvL3Dir =
    typeof envOverrides?.l3ArchiveDir === 'string'
      ? envOverrides.l3ArchiveDir
      : process.env.AGY_MEMORY_L3_DIR;
  if (isSafeAbsoluteDirString(rawEnvL3Dir)) {
    candidate = path.resolve(rawEnvL3Dir.trim());
    fromConfig = true;
  }

  if (!candidate) {
    const cfgPath = path.join(memoryDir, 'config.json');
    const cfgStat = fs.lstatSync(cfgPath, { throwIfNoEntry: false });
    if (cfgStat && cfgStat.isFile() && !cfgStat.isSymbolicLink() && cfgStat.size <= 65536) {
      try {
        const parsed = readJsonStrict(cfgPath);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && isSafeAbsoluteDirString(parsed.l3ArchiveDir)) {
          candidate = path.resolve(parsed.l3ArchiveDir.trim());
          fromConfig = true;
        }
      } catch {
        // 损坏 config.json 静默回退默认 memoryDir
      }
    }
  }

  const rootDir = candidate || memoryDir;
  try {
    if (isPathInside(rootDir, env.homeDir, env.platform)) {
      assertNoSymlinkInChain(rootDir, env.homeDir);
    } else {
      assertNoSymlinkInChain(rootDir);
    }
  } catch (err) {
    warnings.push(`跳过近期 L3 归档根目录 ${rootDir}：${err?.message || err}`);
    return { rootDir: '', fromConfig, warnings, symlinkBlocked: true };
  }

  return { rootDir, fromConfig, warnings, symlinkBlocked: false };
}

/**
 * 扫描近 N 天（按本地自然日）L3 分片列表，严格防符号链接逃逸与非法设备名。
 * @param {any} envOverrides
 * @param {{ journalDays?: number, includeWorks?: boolean }} recentL3Cfg
 * @param {{ nowMs?: number }} [opts]
 */
export function scanRecentL3Shards(envOverrides, recentL3Cfg, opts = {}) {
  const days = normalizeRecentL3Days(recentL3Cfg?.journalDays);
  if (days <= 0) {
    return { rootDir: '', cutoffDate: '', shards: [], digest: '', warnings: [] };
  }
  const includeWorks = recentL3Cfg?.includeWorks === true;
  const cutoffDate = computeLocalCutoffDate(days, opts.nowMs);
  const maxDate = computeLocalMaxDate(opts.nowMs);
  const resolved = resolveSafeL3Root(envOverrides);
  const warnings = [...resolved.warnings];
  if (!resolved.rootDir || !fs.existsSync(resolved.rootDir)) {
    return { rootDir: resolved.rootDir, cutoffDate, shards: [], digest: '', warnings };
  }

  const rootStat = fs.lstatSync(resolved.rootDir, { throwIfNoEntry: false });
  if (!rootStat || !rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    return { rootDir: resolved.rootDir, cutoffDate, shards: [], digest: '', warnings };
  }

  const books = includeWorks ? ['journal', 'works'] : ['journal'];
  const shards = [];

  for (const book of books) {
    const bookDir = path.join(resolved.rootDir, book);
    const bookStat = fs.lstatSync(bookDir, { throwIfNoEntry: false });
    if (!bookStat) continue;
    if (bookStat.isSymbolicLink() || !bookStat.isDirectory()) {
      warnings.push(`跳过非常规 L3 目录：${book}`);
      continue;
    }

    let devEntries;
    try {
      devEntries = fs.readdirSync(bookDir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const devEntry of devEntries) {
      if (!isSafeDeviceId(devEntry.name)) continue;
      const devDir = path.join(bookDir, devEntry.name);
      const devStat = fs.lstatSync(devDir, { throwIfNoEntry: false });
      if (!devStat || devStat.isSymbolicLink() || !devStat.isDirectory()) continue;

      let fileEntries;
      try {
        fileEntries = fs.readdirSync(devDir, { withFileTypes: true });
      } catch {
        continue;
      }

      for (const fileEntry of fileEntries) {
        const m = fileEntry.name.match(L3_DATE_FILE_RE);
        if (!m) continue;
        const dateStr = m[1];
        if (!isValidCalendarDate(dateStr) || dateStr < cutoffDate || dateStr > maxDate) continue;
        const fullPath = path.join(devDir, fileEntry.name);
        const fileStat = fs.lstatSync(fullPath, { throwIfNoEntry: false });
        if (!fileStat || fileStat.isSymbolicLink() || !fileStat.isFile()) continue;
        shards.push({
          book,
          deviceId: devEntry.name,
          date: dateStr,
          relPath: `recent-l3/${book}/${devEntry.name}/${fileEntry.name}`,
          displayRel: `${book}/${devEntry.name}/${fileEntry.name}`,
          fullPath,
          size: fileStat.size,
          mtimeMs: fileStat.mtimeMs,
        });
      }
    }
  }

  // 优先完整保留所有 journal 原话，再按最新日期装入 works，避免大体积 works 挤掉较旧 journal
  const bookPriority = (book) => (book === 'journal' ? 0 : 1);
  shards.sort(
    (a, b) =>
      bookPriority(a.book) - bookPriority(b.book) ||
      b.date.localeCompare(a.date) ||
      a.relPath.localeCompare(b.relPath)
  );
  const digest = shards.length > 0
    ? crypto
        .createHash('sha256')
        .update(shards.map((s) => `${s.displayRel}:${s.size}`).join('\n'), 'utf8')
        .digest('hex')
    : '';
  return { rootDir: resolved.rootDir, cutoffDate, shards, digest, warnings };
}

const ORIGIN_SECTION_RE = /^\[\s*[Rr][Ee][Mm][Oo][Tt][Ee]\s+"origin"\s*\](?:\s*[#;].*)?$/;

function parseGitRemoteUrl(gitConfigText) {
  const lines = String(gitConfigText || '').split(/\r?\n/);
  let inOriginSection = false;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    if (line.startsWith('[')) {
      // Git config 中 section 名（remote）不区分大小写，但 subsection 名（"origin"）精确区分大小写
      inOriginSection = ORIGIN_SECTION_RE.test(line);
      continue;
    }
    if (!inOriginSection) continue;
    const m = line.match(/^url\s*=\s*(.+)$/i);
    if (m) {
      const extracted = extractGitConfigValue(m[1]);
      return sanitizeGitRemoteUrl(extracted, { alreadyExtracted: true });
    }
  }
  return '';
}

function copyFileIfChanged(srcPath, dstPath) {
  if (!fs.existsSync(srcPath)) return false;
  fs.mkdirSync(path.dirname(dstPath), { recursive: true });
  const srcStat = fs.statSync(srcPath);
  if (fs.existsSync(dstPath)) {
    const dstStat = fs.statSync(dstPath);
    if (
      dstStat.size === srcStat.size &&
      Math.abs(dstStat.mtimeMs - srcStat.mtimeMs) < 1000
    ) {
      return false;
    }
  }
  fs.copyFileSync(srcPath, dstPath);
  try {
    fs.utimesSync(dstPath, srcStat.atime, srcStat.mtime);
  } catch {
    // 某些 U 盘文件系统不允许修改时间戳，忽略即可
  }
  return true;
}

function copyFileIfContentChanged(srcPath, dstPath) {
  if (!fs.existsSync(srcPath)) return false;
  fs.mkdirSync(path.dirname(dstPath), { recursive: true });
  const srcBuf = fs.readFileSync(srcPath);
  if (fs.existsSync(dstPath)) {
    try {
      const dstBuf = fs.readFileSync(dstPath);
      if (dstBuf.equals(srcBuf)) {
        return false;
      }
    } catch {
      // 忽略读取异常，直接覆盖写入
    }
  }
  fs.writeFileSync(dstPath, srcBuf);
  return true;
}

function syncDirInPlace(srcDir, dstDir) {
  const rmOpts = { recursive: true, force: true, maxRetries: 5, retryDelay: 80 };
  fs.mkdirSync(dstDir, { recursive: true });
  const srcEntries = fs.readdirSync(srcDir, { withFileTypes: true });
  const expectedNames = new Set(srcEntries.map((e) => e.name));

  for (const existing of fs.readdirSync(dstDir, { withFileTypes: true })) {
    if (!expectedNames.has(existing.name)) {
      fs.rmSync(path.join(dstDir, existing.name), rmOpts);
    }
  }

  for (const entry of srcEntries) {
    const src = path.join(srcDir, entry.name);
    const dst = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      syncDirInPlace(src, dst);
    } else if (entry.isFile()) {
      copyFileIfContentChanged(src, dst);
    }
  }
}

function syncDirByStat(srcDir, dstDir) {
  fs.mkdirSync(dstDir, { recursive: true });
  const srcEntries = fs.readdirSync(srcDir, { withFileTypes: true });
  let updated = false;

  for (const entry of srcEntries) {
    if (entry.isSymbolicLink()) continue;
    const src = path.join(srcDir, entry.name);
    const dst = path.join(dstDir, entry.name);
    const dstStat = fs.lstatSync(dst, { throwIfNoEntry: false });
    if (dstStat?.isSymbolicLink()) {
      throw new Error(`目标路径存在符号链接，已停止同步：${dst}`);
    }
    if (entry.isDirectory()) {
      if (syncDirByStat(src, dst)) updated = true;
    } else if (entry.isFile()) {
      if (copyFileIfContentChanged(src, dst)) updated = true;
    }
  }
  return updated;
}

function hasPortableGitExe(destDir) {
  return (
    fs.existsSync(path.join(destDir, 'runtime', 'git', 'cmd', 'git.exe')) ||
    fs.existsSync(path.join(destDir, 'runtime', 'git', 'bin', 'git.exe'))
  );
}

/**
 * 只读盘点本机 Antigravity 资产并生成建议 manifest。
 * 绝不向返回结果或日志中写入明文密钥或 rclone token。
 * @param {any} [envOverrides]
 */
export function discoverLocalProfile(envOverrides) {
  const env = resolveEnv(envOverrides);
  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
  const pluginsDir = path.join(geminiConfigDir, 'plugins');
  const configJsonPath = path.join(geminiConfigDir, 'config.json');
  const mcpConfigPath = path.join(geminiConfigDir, 'mcp_config.json');
  const memoryDir = path.join(env.homeDir, '.agy-memory');
  const memoryGitCfg = path.join(memoryDir, '.git', 'config');
  const rcloneConfPath = path.join(env.appData, 'rclone', 'rclone.conf');
  const locDir = path.join(env.localAppData, 'AntigravityChineseLocalization');
  const appStoragePath = path.join(env.appData, 'Antigravity', 'app_storage.json');

  const plugins = [];
  if (fs.existsSync(pluginsDir)) {
    for (const dirent of fs.readdirSync(pluginsDir, { withFileTypes: true })) {
      if (dirent.isDirectory()) {
        plugins.push(dirent.name);
      }
    }
    plugins.sort();
  }

  let memoryRepo = '';
  if (fs.existsSync(memoryGitCfg)) {
    memoryRepo = parseGitRemoteUrl(fs.readFileSync(memoryGitCfg, 'utf8'));
  }

  const manifest = createDefaultManifest();
  manifest.platform = env.platform;
  manifest.repos.memoryData.repo = memoryRepo;
  manifest.capture.configJson = fs.existsSync(configJsonPath);
  manifest.capture.mcpConfig = fs.existsSync(mcpConfigPath);
  manifest.capture.plugins = plugins.length > 0;
  manifest.capture.memoryData = fs.existsSync(memoryDir);
  manifest.capture.rclone.enabled = fs.existsSync(rcloneConfPath);
  manifest.capture.localization.enabled = fs.existsSync(locDir);

  const detectedExtraDataDirs = [];
  for (const item of manifest.capture.extraDataDirs || []) {
    const dirPath = path.join(env.homeDir, item.dirName);
    if (fs.existsSync(dirPath)) {
      detectedExtraDataDirs.push(item.dirName);
    }
  }

  return {
    env,
    manifest,
    assets: {
      configJson: fs.existsSync(configJsonPath),
      mcpConfig: fs.existsSync(mcpConfigPath),
      plugins,
      memoryDir: fs.existsSync(memoryDir),
      memoryRepo,
      extraDataDirs: detectedExtraDataDirs,
      rcloneConf: fs.existsSync(rcloneConfPath),
      localization: fs.existsSync(locDir),
      clientPrefs: fs.existsSync(appStoragePath),
    },
  };
}

/**
 * 在 U 盘根目录生成 Windows 双击入口批处理脚本与操作说明。
 * @param {string} destDir
 */
export function generateBatLaunchers(destDir) {
  const descendBat = [
    '@echo off',
    'chcp 65001 >nul',
    'setlocal',
    'set "POCKET_DIR=%~dp0"',
    'if "%POCKET_DIR:~-1%"=="\\" set "POCKET_DIR=%POCKET_DIR:~0,-1%"',
    'set "NODE_BIN=%POCKET_DIR%\\runtime\\node.exe"',
    'if not exist "%NODE_BIN%" set "NODE_BIN=node"',
    '"%NODE_BIN%" "%POCKET_DIR%\\engine\\scripts\\pocket-runner.mjs" descend "%POCKET_DIR%"',
    'set "RC=%ERRORLEVEL%"',
    'echo.',
    'pause',
    'exit /b %RC%',
    '',
  ].join('\r\n');

  const cleanBat = [
    '@echo off',
    'chcp 65001 >nul',
    'setlocal',
    'set "POCKET_DIR=%~dp0"',
    'if "%POCKET_DIR:~-1%"=="\\" set "POCKET_DIR=%POCKET_DIR:~0,-1%"',
    'set "NODE_BIN=%POCKET_DIR%\\runtime\\node.exe"',
    'if not exist "%NODE_BIN%" set "NODE_BIN=node"',
    '"%NODE_BIN%" "%POCKET_DIR%\\engine\\scripts\\pocket-runner.mjs" clean "%POCKET_DIR%"',
    'set "RC=%ERRORLEVEL%"',
    'echo.',
    'pause',
    'exit /b %RC%',
    '',
  ].join('\r\n');

  const readmeTxt = [
    '====================================================',
    '  随身哈基米 · AGY Pocket — U 盘随身转生使用说明',
    '====================================================',
    '',
    '1. 来到新电脑或借用朋友电脑后：',
    '   双击运行：01-一键降临（永久换机或临时借机）.bat',
    '   - 按提示选择模式：[1] 临时借机（推荐在他人电脑使用） / [2] 永久换机',
    '   - 输入你在主力机设置的单个主口令即可自动完成恢复。',
    '',
    '2. 在朋友电脑用完离开前：',
    '   双击运行：02-借机结束一键清痕还原.bat',
    '   - 会先将借机期间产生的新记忆加密保存回 U 盘（或同步云端）',
    '   - 随后彻底清除你的个人记忆、插件与设置，并 100% 还原朋友电脑原有配置。',
    '',
    '3. 安全提示：',
    '   - U 盘 vault/ 目录内均为 AES-256-GCM 强加密文件，不含明文口令或令牌。',
    '   - 请勿在未执行“一键清痕还原”前手动删除 host-backup/ 目录。',
    '',
  ].join('\r\n');

  fs.mkdirSync(destDir, { recursive: true });
  fs.writeFileSync(path.join(destDir, '01-一键降临（永久换机或临时借机）.bat'), descendBat, 'utf8');
  fs.writeFileSync(path.join(destDir, '02-借机结束一键清痕还原.bat'), cleanBat, 'utf8');
  fs.writeFileSync(path.join(destDir, 'README-U盘说明.txt'), readmeTxt, 'utf8');
}

function extractSensitiveNeedles(secrets = {}) {
  const needles = [];
  if (typeof secrets.githubToken === 'string' && secrets.githubToken.trim().length >= 8) {
    needles.push(secrets.githubToken.trim());
  }
  if (typeof secrets.rcloneConf === 'string' && secrets.rcloneConf.trim()) {
    for (const line of secrets.rcloneConf.split(/\r?\n/)) {
      const m = line.match(/^\s*(token|access_token|refresh_token|client_secret)\s*=\s*(.+)$/i);
      if (!m) continue;
      const val = m[2].trim();
      if (val.length >= 8) {
        needles.push(val);
      }
      if (val.startsWith('{')) {
        try {
          const parsed = JSON.parse(val);
          for (const k of ['access_token', 'refresh_token', 'token', 'id_token']) {
            if (typeof parsed?.[k] === 'string' && parsed[k].trim().length >= 8) {
              needles.push(parsed[k].trim());
            }
          }
        } catch {
          // 忽略非 JSON
        }
      }
    }
  }
  return [...new Set(needles)];
}

function isAllowedEncryptedVaultRel(rel) {
  if (
    rel === 'vault/vault.enc.json' ||
    rel === 'vault/snapshot.agyp.enc' ||
    rel === 'vault/pocket-meta.json'
  ) {
    return true;
  }
  if (/^vault\/guest-delta-[^/]+\.agyp\.enc$/i.test(rel)) return true;
  if (/^vault\/merged\/guest-delta-[^/]+\.agyp\.enc$/i.test(rel)) return true;
  if (/^host-backup\/host-[^/]+\.agyp\.enc$/i.test(rel)) return true;
  if (rel === 'host-backup/active-session.json' || rel === 'host-backup/.gitkeep') return true;
  return false;
}

/**
 * 扫描 U 盘目录除已知密文容器与 runtime 二进制外的普通文件，确保零明文敏感凭证泄露。
 * @param {string} destDir
 * @param {string[]} needles
 */
export function scanNoPlaintextSecrets(destDir, needles) {
  if (!needles || needles.length === 0) return;
  const needleBuffers = needles.map((n) => Buffer.from(n, 'utf8'));
  const MAX_SCAN_BYTES = 10 * 1024 * 1024;

  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      const rel = path.relative(destDir, abs).replace(/\\/g, '/');
      if (rel === 'runtime' || rel.startsWith('runtime/')) {
        continue;
      }
      if (entry.isDirectory()) {
        walk(abs);
      } else if (entry.isFile()) {
        if (isAllowedEncryptedVaultRel(rel)) continue;
        const st = fs.statSync(abs);
        if (st.size === 0 || st.size > MAX_SCAN_BYTES) continue;
        const buf = fs.readFileSync(abs);
        for (const nBuf of needleBuffers) {
          if (buf.includes(nBuf)) {
            throw new Error(`安全校验失败：检测到明文敏感凭证泄露于 ${rel}`);
          }
        }
      }
    }
  }

  walk(destDir);
}

function safeRemoveFile(filePath) {
  try {
    fs.rmSync(filePath, { force: true, maxRetries: 5, retryDelay: 50 });
    return true;
  } catch {
    return false;
  }
}

function rollbackPairedArtifact(prevPath, targetPath, movedOld, committedNew, renameSync) {
  if (movedOld && fs.existsSync(prevPath)) {
    try {
      renameSync(prevPath, targetPath);
    } catch {
      safeRemoveFile(targetPath);
      renameSync(prevPath, targetPath);
    }
    return;
  }
  if (committedNew && fs.existsSync(targetPath)) {
    safeRemoveFile(targetPath);
  }
}

/**
 * 成对原子提交 snapshot.agyp.enc 与 vault.enc.json（阶段 A 事务提交点），
 * 再独立提交非敏感摘要 pocket-meta.json（阶段 B），防止并发交错、摘要占用或写满遗留破坏密文。
 * @param {{
 *   vaultDir: string,
 *   encryptedSnapshot: Buffer,
 *   vaultEnvelope: any,
 *   pocketMeta: any,
 *   renameSync?: (src: string, dst: string) => void,
 *   writeFileSync?: (file: string, data: any, options?: any) => void
 * }} opts
 */
export function commitVaultArtifacts({
  vaultDir,
  encryptedSnapshot,
  vaultEnvelope,
  pocketMeta,
  commitLockStaleMs = 60000,
  renameSync = fs.renameSync,
  writeFileSync = fs.writeFileSync,
}) {
  fs.mkdirSync(vaultDir, { recursive: true });
  const snapPath = path.join(vaultDir, 'snapshot.agyp.enc');
  const vaultPath = path.join(vaultDir, 'vault.enc.json');
  const metaPath = path.join(vaultDir, 'pocket-meta.json');
  const commitLockPath = path.join(vaultDir, '.commit.lock');

  const txId = `${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const releaseCommit = tryAcquireOwnedLock(commitLockPath, commitLockStaleMs);
  if (!releaseCommit) {
    const err = new Error(`检测到同一目录正有其他打包/刷新提交进行中（${commitLockPath}），请等待完成后再试`);
    err.code = 'VAULT_BUSY';
    throw err;
  }

  const snapTmp = `${snapPath}.${txId}.tmp`;
  const vaultTmp = `${vaultPath}.${txId}.tmp`;
  const metaTmp = `${metaPath}.${txId}.tmp`;
  const snapPrev = `${snapPath}.${txId}.prev`;
  const vaultPrev = `${vaultPath}.${txId}.prev`;

  let movedOldSnap = false;
  let movedOldVault = false;
  let committedNewSnap = false;
  let committedNewVault = false;
  const warnings = [];

  let mainFailed = false;
  try {
    // 阶段 A：三份临时写入 + 两份密文成对暂存与提交纳入同一清理保护范围
    try {
      writeFileSync(snapTmp, encryptedSnapshot);
      writeFileSync(vaultTmp, JSON.stringify(vaultEnvelope, null, 2) + '\n', 'utf8');
      writeFileSync(metaTmp, JSON.stringify(pocketMeta, null, 2) + '\n', 'utf8');

      if (fs.existsSync(snapPath)) {
        renameSync(snapPath, snapPrev);
        movedOldSnap = true;
      }
      if (fs.existsSync(vaultPath)) {
        renameSync(vaultPath, vaultPrev);
        movedOldVault = true;
      }

      renameSync(snapTmp, snapPath);
      committedNewSnap = true;
      renameSync(vaultTmp, vaultPath);
      committedNewVault = true;
    } catch (err) {
      try {
        rollbackPairedArtifact(snapPrev, snapPath, movedOldSnap, committedNewSnap, renameSync);
      } catch {
        // 尽力还原，保留 .prev 供排查
      }
      try {
        rollbackPairedArtifact(vaultPrev, vaultPath, movedOldVault, committedNewVault, renameSync);
      } catch {
        // 尽力还原，保留 .prev 供排查
      }
      safeRemoveFile(snapTmp);
      safeRemoveFile(vaultTmp);
      safeRemoveFile(metaTmp);
      throw err;
    }

    // 两份新密文已成套落盘：清理旧 .prev，失败仅告警绝不回滚
    if (movedOldSnap && fs.existsSync(snapPrev) && !safeRemoveFile(snapPrev)) {
      warnings.push(`旧快照备份 ${path.basename(snapPrev)} 清理失败（可安全忽略或手动删除）`);
    }
    if (movedOldVault && fs.existsSync(vaultPrev) && !safeRemoveFile(vaultPrev)) {
      warnings.push(`旧保险箱备份 ${path.basename(vaultPrev)} 清理失败（可安全忽略或手动删除）`);
    }

    // 阶段 B：独立更新非敏感摘要 pocket-meta.json，被占用时仅记录告警，绝不回滚密文套件
    let metaUpdated = false;
    try {
      renameSync(metaTmp, metaPath);
      metaUpdated = true;
    } catch (metaErr) {
      safeRemoveFile(metaTmp);
      warnings.push(
        `加密保险箱与快照已成套更新，但状态摘要 pocket-meta.json 更新失败（${metaErr?.message || metaErr}），可稍后重新刷新以同步摘要`
      );
    }

    return { metaUpdated, warnings };
  } catch (err) {
    mainFailed = true;
    throw err;
  } finally {
    try {
      releaseCommit();
    } catch (unlockErr) {
      if (!mainFailed) {
        warnings.push(
          `提交锁 ${path.basename(commitLockPath)} 清理未完成（可稍后手动删除）：${unlockErr?.message || unlockErr}`
        );
      }
    }
  }
}

// 在首次写入前检查。不能把同名目录或旧式 host-*.agyp 当成随身包归属凭据。
export function getPackBlocker(destDir, env) {
  const stat = file => fs.lstatSync(file, { throwIfNoEntry: false });
  if (stat(getGuestLockPath(env))) {
    return { code: 'GUEST_LOCKED', message: '本机仍有借机锁，请先完成清痕还原再打包。' };
  }
  const activePath = getActiveSessionPath(destDir);
  assertNoSymlinkInChain(activePath, destDir);
  if (stat(activePath)) {
    return { code: 'GUEST_LOCKED', message: '目标随身包仍有借机会话，请先在原宿主完成清痕还原。' };
  }
  const engine = path.join(destDir, 'engine');
  if (!stat(engine) && !stat(path.dirname(activePath))) return null;
  const pkg = path.join(engine, 'package.json');
  const vault = path.join(destDir, 'vault');
  assertNoSymlinkInChain(pkg, destDir);
  assertNoSymlinkInChain(vault, destDir);
  const meta = path.join(vault, 'pocket-meta.json');
  const pair = stat(path.join(vault, 'vault.enc.json'))?.isFile() &&
    stat(path.join(vault, 'snapshot.agyp.enc'))?.isFile();
  const marked = pair || (stat(meta)?.isFile() && /^[a-f0-9]{64}$/i.test(readJsonFile(meta)?.snapshotSha256));
  if (!marked || !stat(pkg)?.isFile() || readJsonFile(pkg)?.name !== 'agy-pocket') {
    return { code: 'UNOWNED_DEST', message: '目标含 engine 或 host-backup，无法确认随身包归属。请改用空子目录。' };
  }
  return null;
}

const FAMILY_SERVERS = new Set(['agy-memory', 'agy-pocket', ...DEFAULT_EXTRA_DATA_DIRS.map(item => item.id)]);
const credentialKey = /(?:token|api[-_]?key|password|secret|authorization|cookie|private[-_]?key)$/i;

function warnEmbeddedCredentials(mcp, warnings) {
  const literal = value => typeof value === 'string' && value.trim() &&
    !/^\s*(?:(?:Bearer|Basic)\s+)?(?:\$\{[^}]+\}|\{\{[^}]+\}\}|%[^%]+%)\s*$/i.test(value);
  for (const [name, cfg] of Object.entries(mcp.mcpServers)) {
    if (FAMILY_SERVERS.has(name.toLowerCase())) continue;
    const fields = [cfg, cfg.env, cfg.headers].flatMap(obj => Object.entries(obj || {}));
    const args = Array.isArray(cfg.args) ? cfg.args : [];
    const suspect = fields.some(([k, v]) => credentialKey.test(k) && literal(v)) ||
      args.some((arg, i) => credentialKey.test(arg) && literal(args[i + 1])) ||
      [cfg.url, cfg.httpUrl, cfg.serverUrl, cfg.command, ...args].some(value => {
        if (typeof value !== 'string') return false;
        const match = value.match(/(?:token|api[-_]?key|password|secret|authorization|cookie)\s*[:=]\s*([^&]+)|\bBearer\s+(\S+)/i);
        return /https?:\/\/[^/\s]+:[^/\s]+@/i.test(value) || literal(match?.[1] || match?.[2]);
      });
    if (suspect) {
      warnings.push('第三方 MCP 配置疑似含内嵌凭据，已随包加密保留。借机恢复时可能写入宿主，请先核对配置。');
      return;
    }
  }
}

/**
 * 将本机 Antigravity 资产、个人清单与加密保险箱打包（或增量刷新）到 U 盘目标目录。
 * @param {{
 *   manifest?: any,
 *   secrets?: { githubToken?: string, rcloneConf?: string },
 *   passphrase: string,
 *   destDir: string,
 *   includeRuntime?: boolean,
 *   runtimeSources?: { nodeExe?: string, rcloneExe?: string, gitDir?: string },
 *   sourceRoot?: string,
 *   env?: any
 * }} opts
 */
export function packPocket(opts) {
  const passphrase = String(opts?.passphrase || '');
  if (!passphrase) {
    throw new Error('打包失败：必须提供主口令以加密保险箱');
  }
  const destDir = path.resolve(opts.destDir || '');
  if (!opts.destDir) {
    throw new Error('打包失败：请指定目标目录 destDir');
  }

  const env = resolveEnv(opts.env);
  const blocker = getPackBlocker(destDir, env);
  if (blocker) throw Object.assign(new Error(blocker.message), { code: blocker.code });
  const manifest = normalizeManifest(opts.manifest || discoverLocalProfile(env).manifest);
  const sourceRoot = path.resolve(opts.sourceRoot || ENGINE_ROOT);

  // 1. 原地增量同步纯开源引擎至 <destDir>/engine/（避免删除顶层目录触发 Windows 权限/占用锁）
  const engineDir = path.join(destDir, 'engine');
  const engineScriptsDir = path.join(engineDir, 'scripts');
  syncDirInPlace(path.join(sourceRoot, 'lib'), path.join(engineDir, 'lib'));
  fs.mkdirSync(engineScriptsDir, { recursive: true });
  for (const existing of fs.readdirSync(engineScriptsDir, { withFileTypes: true })) {
    if (existing.name !== 'pocket-runner.mjs') {
      fs.rmSync(path.join(engineScriptsDir, existing.name), {
        recursive: true,
        force: true,
        maxRetries: 5,
        retryDelay: 80,
      });
    }
  }
  copyFileIfContentChanged(
    path.join(sourceRoot, 'scripts', 'pocket-runner.mjs'),
    path.join(engineScriptsDir, 'pocket-runner.mjs')
  );
  copyFileIfContentChanged(path.join(sourceRoot, 'package.json'), path.join(engineDir, 'package.json'));

  // 2. 可选增量拷贝便携运行时至 <destDir>/runtime/
  const runtimeCopied = [];
  if (opts.includeRuntime) {
    const runtimeDir = path.join(destDir, 'runtime');
    fs.mkdirSync(runtimeDir, { recursive: true });
    const nodeSrc = opts.runtimeSources?.nodeExe || env.nodeExe;
    if (nodeSrc && fs.existsSync(nodeSrc)) {
      const updated = copyFileIfChanged(nodeSrc, path.join(runtimeDir, path.basename(nodeSrc)));
      runtimeCopied.push({ name: path.basename(nodeSrc), updated });
    }
    const rcloneSrc = opts.runtimeSources?.rcloneExe || '';
    if (rcloneSrc && fs.existsSync(rcloneSrc)) {
      const updated = copyFileIfChanged(rcloneSrc, path.join(runtimeDir, path.basename(rcloneSrc)));
      runtimeCopied.push({ name: path.basename(rcloneSrc), updated });
    }
    // 保留已有 runtime/git/ 不误删，并支持可选 runtimeSources.gitDir 安全增量更新（防祖先重叠与软链逃逸）
    const gitSrc = opts.runtimeSources?.gitDir ? path.resolve(String(opts.runtimeSources.gitDir)) : '';
    const gitDst = path.join(runtimeDir, 'git');
    if (gitSrc && fs.existsSync(gitSrc)) {
      const gitSrcStat = fs.lstatSync(gitSrc, { throwIfNoEntry: false });
      const overlap =
        isPathInside(gitSrc, gitDst, env.platform) ||
        isPathInside(gitDst, gitSrc, env.platform);
      if (gitSrcStat && gitSrcStat.isDirectory() && !gitSrcStat.isSymbolicLink() && !overlap) {
        assertNoSymlinkInChain(gitDst, destDir);
        const updated = syncDirByStat(gitSrc, gitDst);
        runtimeCopied.push({ name: 'git', updated });
      }
    }
  }

  // 3. 采集配置快照条目
  const snapshotEntries = [];
  const packWarnings = [];
  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
  let packedPluginCount = 0;
  let clientPrefsSha256 = '';
  let recentL3Count = 0;
  let recentL3SkippedCount = 0;
  let recentL3Digest = '';

  if (manifest.capture.configJson) {
    const cfg = readJsonStrict(path.join(geminiConfigDir, 'config.json'));
    if (cfg) {
      const sanitizedCfg = {
        ...(cfg.plugins ? { plugins: cfg.plugins } : {}),
        ...(cfg.sidecars ? { sidecars: cfg.sidecars } : {}),
        ...(cfg.userSettings ? { userSettings: cfg.userSettings } : {}),
      };
      snapshotEntries.push({
        relPath: 'config/config.json',
        data: Buffer.from(JSON.stringify(sanitizedCfg, null, 2) + '\n', 'utf8'),
      });
    }
  }

  if (manifest.capture.mcpConfig) {
    const mcp = readJsonStrict(path.join(geminiConfigDir, 'mcp_config.json'));
    if (mcp) {
      const tplMcp = templatizeMcpConfig(mcp, env);
      warnEmbeddedCredentials(tplMcp, packWarnings);
      snapshotEntries.push({
        relPath: 'config/mcp_config.tpl.json',
        data: Buffer.from(JSON.stringify(tplMcp, null, 2) + '\n', 'utf8'),
      });
    }
  }

  if (manifest.capture.clientPrefs?.enabled) {
    const appStoragePath = path.join(env.appData, 'Antigravity', 'app_storage.json');
    if (fs.existsSync(appStoragePath)) {
      try {
        const rawAppStorage = readJsonStrict(appStoragePath);
        if (!rawAppStorage || typeof rawAppStorage !== 'object' || Array.isArray(rawAppStorage)) {
          packWarnings.push('本机 Antigravity/app_storage.json 不是有效的 JSON 对象，已跳过客户端习惯白名单采集');
        } else {
          const filteredPrefs = extractClientPrefsWhitelist(rawAppStorage);
          clientPrefsSha256 = computeClientPrefsSha256(filteredPrefs);
          if (Object.keys(filteredPrefs).length > 0) {
            snapshotEntries.push({
              relPath: 'config/client_prefs.json',
              data: Buffer.from(JSON.stringify(filteredPrefs, null, 2) + '\n', 'utf8'),
            });
          }
        }
      } catch {
        packWarnings.push(
          '读取或解析本机 Antigravity/app_storage.json 失败（JSON 格式无效），已跳过客户端习惯白名单采集'
        );
      }
    } else {
      clientPrefsSha256 = computeClientPrefsSha256({});
    }
  }

  if (manifest.capture.plugins) {
    const pluginsDir = path.join(geminiConfigDir, 'plugins');
    if (fs.existsSync(pluginsDir)) {
      const pluginExcludes = [
        ...new Set([...(manifest.excludes.pluginFiles || []), ...FORCED_PLUGIN_EXCLUDES]),
      ];
      for (const dirent of fs.readdirSync(pluginsDir, { withFileTypes: true })) {
        if (!dirent.isDirectory()) continue;
        packedPluginCount += 1;
        const pluginName = dirent.name;
        const entries = collectDirEntries(path.join(pluginsDir, pluginName), {
          prefix: `plugins/${pluginName}`,
          excludeNames: pluginExcludes,
        });
        // 内存中自动将插件内部 mcp_config.json 路径模板化（绝不改动源主机原文件）
        for (const entry of entries) {
          if (entry.relPath === `plugins/${pluginName}/mcp_config.json`) {
            try {
              const rawMcp = JSON.parse(entry.data.toString('utf8').replace(/^\uFEFF/, ''));
              const tplMcp = templatizeMcpConfig(rawMcp, env);
              warnEmbeddedCredentials(tplMcp, packWarnings);
              entry.data = Buffer.from(JSON.stringify(tplMcp, null, 2) + '\n', 'utf8');
            } catch {
              // 若非标准 JSON 则保留原样
            }
          }
        }
        snapshotEntries.push(...entries);
      }
    }
  }

  if (manifest.capture.memoryData) {
    const memoryDir = path.join(env.homeDir, '.agy-memory');
    if (fs.existsSync(memoryDir)) {
      const memoryExcludes = [
        ...new Set([...(manifest.excludes.memoryFiles || []), ...FORCED_MEMORY_EXCLUDES]),
      ];
      const entries = collectDirEntries(memoryDir, {
        prefix: 'memory',
        excludeNames: memoryExcludes,
      });
      snapshotEntries.push(...entries);
    }

    // 3.5 可选近期 L3 原话按天随行（独立存放于 recent-l3/ 前缀；优先完整保留 journal，再按日期倒序装入 works）
    const recentL3Days = normalizeRecentL3Days(manifest.capture.recentL3?.journalDays);
    if (recentL3Days > 0) {
      const maxFileBytes =
        Number.isFinite(opts._recentL3MaxFileBytes) && opts._recentL3MaxFileBytes > 0
          ? opts._recentL3MaxFileBytes
          : RECENT_L3_MAX_FILE_BYTES;
      const cfgMaxTotalMB = normalizeRecentL3MaxTotalMB(manifest.capture.recentL3?.maxTotalMB);
      const defaultMaxTotalBytes =
        cfgMaxTotalMB !== undefined ? cfgMaxTotalMB * 1024 * 1024 : RECENT_L3_MAX_TOTAL_BYTES;
      const maxTotalBytes =
        Number.isFinite(opts._recentL3MaxTotalBytes) && opts._recentL3MaxTotalBytes > 0
          ? opts._recentL3MaxTotalBytes
          : defaultMaxTotalBytes;
      const scanRes = scanRecentL3Shards(env, manifest.capture.recentL3, { nowMs: opts._nowMs });
      recentL3Digest = scanRes.digest || '';
      if (scanRes.warnings.length > 0) {
        packWarnings.push(...scanRes.warnings);
      }
      let recentL3TotalBytes = 0;
      for (const shard of scanRes.shards) {
        if (shard.size > maxFileBytes) {
          recentL3SkippedCount += 1;
          packWarnings.push(
            `近期 L3 分片 ${shard.displayRel} 超过单文件上限（${Math.round(shard.size / (1024 * 1024))} MB > ${Math.round(maxFileBytes / (1024 * 1024))} MB），已跳过以保护打包内存`
          );
          continue;
        }
        if (recentL3TotalBytes + shard.size > maxTotalBytes) {
          recentL3SkippedCount += 1;
          packWarnings.push(
            `近期 L3 随行累计体积已达上限（${Math.round(maxTotalBytes / (1024 * 1024))} MB），已跳过较旧分片 ${shard.displayRel}`
          );
          continue;
        }
        try {
          const buf = fs.readFileSync(shard.fullPath);
          if (buf.length > maxFileBytes || recentL3TotalBytes + buf.length > maxTotalBytes) {
            recentL3SkippedCount += 1;
            packWarnings.push(`近期 L3 分片 ${shard.displayRel} 读取时超出体积上限，已安全跳过`);
            continue;
          }
          snapshotEntries.push({ relPath: shard.relPath, data: buf });
          recentL3TotalBytes += buf.length;
          recentL3Count += 1;
        } catch (readErr) {
          recentL3SkippedCount += 1;
          packWarnings.push(`读取近期 L3 分片 ${shard.displayRel} 失败（${readErr?.message || readErr}），已跳过`);
        }
      }
    }
  }

  for (const item of manifest.capture.extraDataDirs || []) {
    const extraDir = resolveStrictHomeSubdir(env.homeDir, item.dirName);
    if (fs.existsSync(extraDir)) {
      const entries = collectDirEntries(extraDir, {
        prefix: `extra-data/${item.id}`,
        excludeNames: item.exclude, // normalizeManifest 已合并内置强排与用户排除
      });
      snapshotEntries.push(...entries);
    }
  }

  if (manifest.capture.localization?.enabled) {
    const locDir = path.join(env.localAppData, manifest.capture.localization.dirName);
    if (fs.existsSync(locDir)) {
      const locExcludes = [
        ...new Set([
          ...(manifest.excludes.localizationDirs || []),
          ...FORCED_LOCALIZATION_EXCLUDES,
        ]),
      ];
      const entries = collectDirEntries(locDir, {
        prefix: 'localization',
        excludeNames: locExcludes,
      });
      snapshotEntries.push(...entries);
    }
  }

  const packedAt = new Date().toISOString();
  const agypBuf = packEntriesToBuffer(snapshotEntries, {
    packedAt,
    sourceHost: env.hostName,
    entryCount: snapshotEntries.length,
  });
  const encryptedSnapshot = encryptBuffer(agypBuf, passphrase);
  const snapshotSha256 = crypto.createHash('sha256').update(encryptedSnapshot).digest('hex');

  const vaultDir = path.join(destDir, 'vault');
  fs.mkdirSync(vaultDir, { recursive: true });

  // 4. 构造并加密 vault.enc.json（先全量写 .tmp 再原子切换，防止写满/中断破坏旧包或新旧混装）
  let rcloneConfText = typeof opts.secrets?.rcloneConf === 'string' ? opts.secrets.rcloneConf : '';
  if (!rcloneConfText && manifest.capture.rclone.enabled) {
    const rcloneFile = path.join(env.appData, 'rclone', 'rclone.conf');
    if (fs.existsSync(rcloneFile)) {
      rcloneConfText = fs.readFileSync(rcloneFile, 'utf8');
    }
  }

  const secretsPayload = {
    githubToken: String(opts.secrets?.githubToken || ''),
    rcloneConf: rcloneConfText,
  };
  const vaultEnvelope = encryptJson(
    {
      schemaVersion: 1,
      packedAt,
      sourceHost: env.hostName,
      snapshotSha256,
      manifest,
      secrets: secretsPayload,
    },
    passphrase
  );

  // 4.5 写入纯非敏感状态摘要 pocket-meta.json（供侧边栏无口令体检）
  const pocketMeta = {
    schemaVersion: 1,
    packedAt,
    snapshotSha256,
    clientPrefsSha256,
    entryCount: snapshotEntries.length,
    snapshotBytes: encryptedSnapshot.length,
    pluginCount: packedPluginCount,
    hasRuntimeNode: fs.existsSync(path.join(destDir, 'runtime', 'node.exe')),
    hasRuntimeRclone: fs.existsSync(path.join(destDir, 'runtime', 'rclone.exe')),
    hasRuntimeGit: hasPortableGitExe(destDir),
    recentL3Count,
    recentL3SkippedCount,
    recentL3Digest,
    capture: {
      configJson: Boolean(manifest.capture.configJson),
      mcpConfig: Boolean(manifest.capture.mcpConfig),
      plugins: Boolean(manifest.capture.plugins),
      memoryData: Boolean(manifest.capture.memoryData),
      recentL3JournalDays: normalizeRecentL3Days(manifest.capture.recentL3?.journalDays),
      recentL3IncludeWorks: manifest.capture.recentL3?.includeWorks === true,
      clientPrefs: Boolean(manifest.capture.clientPrefs?.enabled),
      rclone: Boolean(manifest.capture.rclone?.enabled),
      localization: Boolean(manifest.capture.localization?.enabled),
      extraDataDirIds: (manifest.capture.extraDataDirs || []).map((x) => x.id),
    },
  };

  const commitRes = commitVaultArtifacts({
    vaultDir,
    encryptedSnapshot,
    vaultEnvelope,
    pocketMeta,
    renameSync: opts._renameSync,
    writeFileSync: opts._writeFileSync,
  });

  // 5. 生成双击入口、host-backup 占位目录与清理无活跃会话时的旧版明文 host-*.agyp
  generateBatLaunchers(destDir);
  const hostBackupDir = path.join(destDir, 'host-backup');
  fs.mkdirSync(hostBackupDir, { recursive: true });
  fs.writeFileSync(path.join(hostBackupDir, '.gitkeep'), '', 'utf8');
  if (!fs.existsSync(path.join(hostBackupDir, 'active-session.json'))) {
    for (const entry of fs.readdirSync(hostBackupDir, { withFileTypes: true })) {
      if (entry.isFile() && /^host-.+\.agyp$/i.test(entry.name)) {
        fs.rmSync(path.join(hostBackupDir, entry.name), { force: true });
      }
    }
  }

  // 6. 零明文泄露扫描
  const needles = extractSensitiveNeedles(secretsPayload);
  scanNoPlaintextSecrets(destDir, needles);

  return {
    ok: true,
    destDir,
    entryCount: snapshotEntries.length,
    recentL3Count,
    snapshotBytes: encryptedSnapshot.length,
    runtimeCopied,
    metaUpdated: commitRes.metaUpdated,
    warnings: [...packWarnings, ...commitRes.warnings],
  };
}
