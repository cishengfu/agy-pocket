import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { collectDirEntries, packEntriesToBuffer } from './bundle.mjs';
import { encryptBuffer, encryptJson } from './crypto-vault.mjs';
import { createDefaultManifest, normalizeManifest, resolveStrictHomeSubdir } from './manifest.mjs';
import {
  extractGitConfigValue,
  resolveEnv,
  sanitizeGitRemoteUrl,
  templatizeMcpConfig,
} from './paths.mjs';

const ENGINE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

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

function readJsonSafe(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const raw = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
  return JSON.parse(raw);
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

function releaseCommitLock(commitLockPath, owner) {
  for (let attempt = 0; ; attempt++) {
    try {
      const lock = fs.lstatSync(commitLockPath, { bigint: true, throwIfNoEntry: false });
      if (!lock?.isDirectory() || lock.isSymbolicLink()) return;
      if (owner && (lock.dev !== owner.dev || lock.ino !== owner.ino || lock.birthtimeNs !== owner.birthtimeNs)) return;
      fs.rmdirSync(commitLockPath);
      return;
    } catch (err) {
      if (attempt === 4 || !['EBUSY', 'EACCES', 'EPERM'].includes(err.code)) throw err;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
    }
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
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      fs.mkdirSync(commitLockPath);
      break;
    } catch (lockErr) {
      if (lockErr?.code === 'EEXIST') {
        if (attempt === 0) {
          try {
            const st = fs.lstatSync(commitLockPath, { throwIfNoEntry: false });
            if (
              st &&
              st.isDirectory() &&
              !st.isSymbolicLink() &&
              Date.now() - st.mtimeMs >= commitLockStaleMs &&
              fs.readdirSync(commitLockPath).length === 0
            ) {
              fs.rmdirSync(commitLockPath);
              continue;
            }
          } catch {
            // 清理或读取异常时保留原 lockErr 并抛出 VAULT_BUSY
          }
        }
        const busyErr = new Error(
          `检测到同一目录正有其他打包/刷新提交进行中（${commitLockPath}），请等待完成后再试`
        );
        busyErr.code = 'VAULT_BUSY';
        throw busyErr;
      }
      throw lockErr;
    }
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

  let owner;
  let mainFailed = false;
  try {
    owner = fs.lstatSync(commitLockPath, { bigint: true });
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
      releaseCommitLock(commitLockPath, owner);
    } catch (unlockErr) {
      if (!mainFailed) {
        warnings.push(
          `提交锁 ${path.basename(commitLockPath)} 清理未完成（可稍后手动删除）：${unlockErr?.message || unlockErr}`
        );
      }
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
 *   runtimeSources?: { nodeExe?: string, rcloneExe?: string },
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
  }

  // 3. 采集配置快照条目
  const snapshotEntries = [];
  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
  let packedPluginCount = 0;

  if (manifest.capture.configJson) {
    const cfg = readJsonSafe(path.join(geminiConfigDir, 'config.json'));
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
    const mcp = readJsonSafe(path.join(geminiConfigDir, 'mcp_config.json'));
    if (mcp) {
      const tplMcp = templatizeMcpConfig(mcp, env);
      snapshotEntries.push({
        relPath: 'config/mcp_config.tpl.json',
        data: Buffer.from(JSON.stringify(tplMcp, null, 2) + '\n', 'utf8'),
      });
    }
  }

  if (manifest.capture.plugins) {
    const pluginsDir = path.join(geminiConfigDir, 'plugins');
    if (fs.existsSync(pluginsDir)) {
      for (const dirent of fs.readdirSync(pluginsDir, { withFileTypes: true })) {
        if (!dirent.isDirectory()) continue;
        packedPluginCount += 1;
        const pluginName = dirent.name;
        const entries = collectDirEntries(path.join(pluginsDir, pluginName), {
          prefix: `plugins/${pluginName}`,
          excludeNames: manifest.excludes.pluginFiles,
        });
        // 内存中自动将插件内部 mcp_config.json 路径模板化（绝不改动源主机原文件）
        for (const entry of entries) {
          if (entry.relPath === `plugins/${pluginName}/mcp_config.json`) {
            try {
              const rawMcp = JSON.parse(entry.data.toString('utf8').replace(/^\uFEFF/, ''));
              const tplMcp = templatizeMcpConfig(rawMcp, env);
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
        ...new Set([...(manifest.excludes.memoryFiles || []), 'journal', 'works', 'l3-cursors.json']),
      ];
      const entries = collectDirEntries(memoryDir, {
        prefix: 'memory',
        excludeNames: memoryExcludes,
      });
      snapshotEntries.push(...entries);
    }
  }

  for (const item of manifest.capture.extraDataDirs || []) {
    const extraDir = resolveStrictHomeSubdir(env.homeDir, item.dirName);
    if (fs.existsSync(extraDir)) {
      const entries = collectDirEntries(extraDir, {
        prefix: `extra-data/${item.id}`,
        excludeNames: item.exclude || ['.git', '*.tmp'],
      });
      snapshotEntries.push(...entries);
    }
  }

  if (manifest.capture.localization?.enabled) {
    const locDir = path.join(env.localAppData, manifest.capture.localization.dirName);
    if (fs.existsSync(locDir)) {
      const entries = collectDirEntries(locDir, {
        prefix: 'localization',
        excludeNames: manifest.excludes.localizationDirs,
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
    entryCount: snapshotEntries.length,
    snapshotBytes: encryptedSnapshot.length,
    pluginCount: packedPluginCount,
    hasRuntimeNode: fs.existsSync(path.join(destDir, 'runtime', 'node.exe')),
    hasRuntimeRclone: fs.existsSync(path.join(destDir, 'runtime', 'rclone.exe')),
    capture: {
      configJson: Boolean(manifest.capture.configJson),
      mcpConfig: Boolean(manifest.capture.mcpConfig),
      plugins: Boolean(manifest.capture.plugins),
      memoryData: Boolean(manifest.capture.memoryData),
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
    snapshotBytes: encryptedSnapshot.length,
    runtimeCopied,
    metaUpdated: commitRes.metaUpdated,
    warnings: commitRes.warnings,
  };
}
