import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { normalizeSafeRelPath, unpackBufferToEntries } from './bundle.mjs';
import { decryptBuffer, decryptJson } from './crypto-vault.mjs';
import {
  releaseGuestStaging,
  isOwnedStagingDir,
  withGuestHostOperation,
  markGuestSessionActive,
  recordGuestStagingDir,
  snapshotHostBeforeGuest,
  STAGING_OWNER_FILE,
} from './guest-guard.mjs';
import { resolveStrictHomeSubdir, resolveStrictSubdir } from './manifest.mjs';
import {
  assertNoSymlinkInChain,
  formatHookCommand,
  resolveEnv,
  resolveMcpConfig,
} from './paths.mjs';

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
  return (args, cwd) => {
    const res = spawnSync(gitBin, args, {
      cwd,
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

function parseJsonSafe(rawText) {
  return JSON.parse(String(rawText || '').replace(/^\uFEFF/, ''));
}

function writeJsonAtomic(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  fs.renameSync(tmpPath, filePath);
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
      fs.rmSync(txRoot, { recursive: true, force: true });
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
        fs.rmSync(txRoot, { recursive: true, force: true });
      } catch (rollbackErr) {
        fs.rmSync(stagingDir, { recursive: true, force: true });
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

    fs.rmSync(stagingDir, { recursive: true, force: true });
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

function writeTextAtomic(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, content, 'utf8');
  fs.renameSync(tmpPath, filePath);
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

  const discovered = [];
  for (const entry of entries || []) {
    const rel = String(entry?.relPath || '').replace(/\\/g, '/');
    const m = rel.match(/^plugins\/([^/]+)\/mcp_config\.json$/i);
    if (!m) continue;
    const pluginName = m[1];
    let parsed;
    try {
      parsed = parseJsonSafe(entry.data.toString('utf8'));
    } catch {
      continue;
    }
    const envMap = extractMcpEnvMap(parsed);
    for (const val of Object.values(envMap)) {
      const dirName = extractManagedDotDirName(val);
      if (!dirName) continue;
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
export function rewireInstalledPlugins(pluginsRoot, { nodeExe, memoryDataDir, env }) {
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
          mcpConfig.mcpServers['agy-memory'].args = [path.join(pluginDir, 'scripts', 'mcp-server.mjs')];
          mcpConfig.mcpServers['agy-memory'].env = {
            ...(mcpConfig.mcpServers['agy-memory'].env || {}),
            AGY_MEMORY_HOME: memoryDataDir,
          };
        }
        writeJsonAtomic(mcpPath, mcpConfig);
        pluginEnvMap = extractMcpEnvMap(mcpConfig);
        rewiredSet.add(pluginName);
      } catch {
        // 忽略非标准 JSON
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
  const ghOrigin = isGitHubOriginUrl(repoUrl);
  const headersArgs =
    githubToken && ghOrigin
      ? [
          '-c',
          `http.${ghOrigin}/.extraHeader=Authorization: Basic ${Buffer.from(`x-access-token:${githubToken}`, 'utf8').toString('base64')}`,
        ]
      : [];

  // 绝不把 token 写入 .git/config，且仅针对 GitHub 原点定向注入临时认证头
  const res = gitRunner(
    [...headersArgs, 'clone', '--depth', '1', '--branch', branch || 'main', repoUrl, targetDir],
    path.dirname(targetDir)
  );
  if (!res.ok) {
    return { ok: false, reason: res.stderr || res.stdout || 'git clone 失败' };
  }
  return { ok: true };
}

function writeEntriesWithPrefix(entries, prefix, destDir) {
  let count = 0;
  const normalizedPrefix = prefix.endsWith('/') ? prefix : `${prefix}/`;
  const resolvedDest = path.resolve(destDir);
  for (const entry of entries) {
    if (!entry.relPath.startsWith(normalizedPrefix)) continue;
    const subRel = normalizeSafeRelPath(entry.relPath.slice(normalizedPrefix.length));
    const outPath = path.resolve(resolvedDest, ...subRel.split('/'));
    const relBack = path.relative(resolvedDest, outPath);
    if (relBack.startsWith('..') || path.isAbsolute(relBack)) {
      throw new Error(`检测到还原路径越界：${entry.relPath}`);
    }
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, entry.data);
    count += 1;
  }
  return count;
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
  if (opts.mode === 'permanent') return deployPocket(opts);
  return withGuestHostOperation(opts.env, () => deployPocket(opts));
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

  // 4. 决定目标机 Node 运行时（优先宿主，缺失时回退 U 盘便携 runtime/node.exe）
  const portableNode = path.join(pocketDir, 'runtime', 'node.exe');
  const targetNodeExe =
    env.nodeExe && fs.existsSync(env.nodeExe)
      ? env.nodeExe
      : fs.existsSync(portableNode)
        ? portableNode
        : process.execPath;
  const resolvedTargetEnv = { ...env, nodeExe: targetNodeExe };

  const warnings = [];

  // 5. 恢复记忆账本（按清单管理；先在暂存目录拉取成功再替换目标，避免先删后败）
  let memorySource = 'skipped';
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
            fs.rmSync(`${marker}.${process.pid}.tmp`, { force: true, maxRetries: 5, retryDelay: 80 });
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
        fs.rmSync(memoryDir, { recursive: true, force: true });
        writeEntriesWithPrefix(entries, 'memory', memoryDir);
        memorySource = 'offline-snapshot';
      } else if (mode === 'guest') {
        fs.rmSync(memoryDir, { recursive: true, force: true });
        memorySource = 'offline-snapshot';
      } else {
        warnings.push('离线快照未包含记忆目录，已保留目标机原有记忆目录');
      }
    }
  } else {
    if (mode === 'guest') {
      fs.rmSync(memoryDir, { recursive: true, force: true });
    }
    warnings.push('清单未启用记忆采集，已跳过记忆目录覆盖');
  }

  // 6. 恢复插件与重写本机绝对路径（未采集插件且非借机时不删目标原有插件）
  const hasOfflinePlugins = entries.some((e) => e.relPath.startsWith('plugins/'));
  const managePlugins = manifest.capture?.plugins !== false;
  let restoredPlugins = [];
  let rewiredPlugins = [];

  if (managePlugins && (hasOfflinePlugins || mode === 'guest')) {
    fs.rmSync(pluginsDir, { recursive: true, force: true });
    fs.mkdirSync(pluginsDir, { recursive: true });
    if (hasOfflinePlugins) {
      writeEntriesWithPrefix(entries, 'plugins', pluginsDir);
    }
    restoredPlugins = fs
      .readdirSync(pluginsDir, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort();
    rewiredPlugins = rewireInstalledPlugins(pluginsDir, {
      nodeExe: targetNodeExe,
      memoryDataDir: memoryDir,
      env: resolvedTargetEnv,
    });
  } else {
    if (mode === 'guest') {
      fs.rmSync(pluginsDir, { recursive: true, force: true });
      fs.mkdirSync(pluginsDir, { recursive: true });
    }
    warnings.push(
      managePlugins ? '离线快照未包含任何插件，已保留目标机原有插件目录' : '清单未启用插件采集，已跳过插件目录覆盖'
    );
  }

  // 6.5 恢复声明式 extraDataDirs（如灵感随笔 .agy-scratchpad、上下文哨兵配置 .agy-ctx-guard）
  const restoredExtraDataDirs = [];
  for (const item of resolvedExtraTargets) {
    const hasExtraEntries = entries.some((e) => e.relPath.startsWith(`extra-data/${item.id}/`));
    if (hasExtraEntries || mode === 'guest') {
      fs.rmSync(item.dstExtraDir, { recursive: true, force: true });
      const written = writeEntriesWithPrefix(entries, `extra-data/${item.id}`, item.dstExtraDir);
      if (written > 0) {
        restoredExtraDataDirs.push(item.dirName);
      }
    }
  }

  // 7. 恢复 config.json 与模板化解析后的 mcp_config.json
  const cfgEntry = entries.find((e) => e.relPath === 'config/config.json');
  if (cfgEntry) {
    fs.mkdirSync(geminiConfigDir, { recursive: true });
    fs.writeFileSync(path.join(geminiConfigDir, 'config.json'), cfgEntry.data);
  }

  let skippedMcpServers = [];
  const mcpEntry = entries.find((e) => e.relPath === 'config/mcp_config.tpl.json');
  if (mcpEntry) {
    const tplMcp = parseJsonSafe(mcpEntry.data.toString('utf8'));
    const resolved = resolveMcpConfig(tplMcp, resolvedTargetEnv, { checkExists: true });
    skippedMcpServers = resolved.skippedServers;
    writeJsonAtomic(path.join(geminiConfigDir, 'mcp_config.json'), resolved.config);
  }

  // 8. 双档智能边界：rclone / 计划任务 / 汉化套件
  let rcloneRestored = false;
  let scheduledTaskRegistered = false;
  let localizationRestored = false;

  if (mode === 'permanent') {
    if (secrets.rcloneConf && manifest.capture?.rclone?.enabled) {
      const rcloneDest = path.join(env.appData, 'rclone', 'rclone.conf');
      fs.mkdirSync(path.dirname(rcloneDest), { recursive: true });
      fs.writeFileSync(rcloneDest, secrets.rcloneConf, 'utf8');
      rcloneRestored = true;
    }

    if (manifest.capture?.scheduledTask?.enabled && !opts.skipScheduledTask) {
      const taskCfg = manifest.capture.scheduledTask;
      const autoBackupScript = path.join(pluginsDir, 'agy-memory', 'scripts', 'auto-backup.mjs');
      if (fs.existsSync(autoBackupScript)) {
        const remoteArg = manifest.capture?.rclone?.remote || 'gdrive:AGY-Memory-Backups';
        const tr = `"${targetNodeExe}" "${autoBackupScript}" --dest "${taskCfg.backupDest}" --keep 14 --rclone-remote "${remoteArg}" --cloud-keep-full 30 --cloud-keep-slim 7`;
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
      const count = writeEntriesWithPrefix(entries, 'localization', locDir);
      if (count > 0) localizationRestored = true;
    }
  } else {
    // 借机模式：跳过 rclone、计划任务与改写客户端汉化（已在入口拦截 includeLocalization）
  }

  if (mode === 'guest' && hostSnapshot?.sessionId) {
    markGuestSessionActive(pocketDir, hostSnapshot.sessionId);
  }

  return {
    ok: true,
    mode,
    memorySource,
    targetNodeExe,
    restoredPlugins,
    rewiredPlugins,
    restoredExtraDataDirs,
    skippedMcpServers,
    rcloneRestored,
    scheduledTaskRegistered,
    localizationRestored,
    hostLocked: Boolean(hostSnapshot),
    warnings,
  };
}
