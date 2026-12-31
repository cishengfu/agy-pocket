import { spawnSync } from 'node:child_process';
import net from 'node:net';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  collectDirEntries,
  normalizeSafeRelPath,
  packEntriesToBuffer,
  unpackBufferToEntries,
} from './bundle.mjs';
import {
  decryptBuffer,
  decryptBufferWithRawKey,
  decryptJson,
  encryptBuffer,
  encryptBufferWithRawKey,
  encryptJson,
} from './crypto-vault.mjs';
import { extraTransferExcludes, resolveStrictHomeSubdir } from './manifest.mjs';
import { assertNoSymlinkInChain, resolveEnv } from './paths.mjs';
import { atomicWriteJson } from './shared-utils.mjs';

export function getGuestLockPath(envOverrides) {
  const { homeDir } = resolveEnv(envOverrides);
  return path.join(homeDir, '.agy-pocket-guest.lock');
}

export function getActiveSessionPath(pocketDir) {
  return path.join(path.resolve(pocketDir), 'host-backup', 'active-session.json');
}

function formatStamp(date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-` +
    `${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`
  );
}

function exclusiveCreateJson(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(obj, null, 2) + '\n', {
    encoding: 'utf8',
    flag: 'wx',
    mode: 0o600,
  });
}

function removeOwnLockIfMatched(filePath, sessionId) {
  try {
    if (!fs.existsSync(filePath)) return;
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (raw?.sessionId === sessionId) {
      fs.rmSync(filePath, { force: true });
    }
  } catch {
    // 忽略读取失败，避免误删其他会话的锁
  }
}

function assertManagedHostSymlinkSafe(env, extraDataDirs = []) {
  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
  assertNoSymlinkInChain(path.join(geminiConfigDir, 'config.json'), env.homeDir);
  assertNoSymlinkInChain(path.join(geminiConfigDir, 'mcp_config.json'), env.homeDir);
  assertNoSymlinkInChain(path.join(geminiConfigDir, 'plugins'), env.homeDir);
  assertNoSymlinkInChain(path.join(env.homeDir, '.agy-memory'), env.homeDir);
  for (const item of extraDataDirs || []) {
    if (!item?.id || !item?.dirName) continue;
    const extraPath = resolveStrictHomeSubdir(env.homeDir, item.dirName);
    assertNoSymlinkInChain(extraPath, env.homeDir);
  }
}

function writeEntriesDirectWithPrefix(entries, prefix, destDir, emptyDirs) {
  const normalizedPrefix = prefix.endsWith('/') ? prefix : `${prefix}/`;
  const resolvedDest = path.resolve(destDir);
  for (const name of emptyDirs) {
    if (!name.startsWith(normalizedPrefix)) continue;
    const rel = normalizeSafeRelPath(name.slice(normalizedPrefix.length));
    fs.mkdirSync(path.join(resolvedDest, rel), { recursive: true });
  }
  for (const entry of entries) {
    if (!entry.relPath.startsWith(normalizedPrefix)) continue;
    const subRel = normalizeSafeRelPath(entry.relPath.slice(normalizedPrefix.length));
    const outPath = path.resolve(resolvedDest, ...subRel.split('/'));
    const relBack = path.relative(resolvedDest, outPath);
    if (relBack.startsWith('..') || path.isAbsolute(relBack)) {
      throw new Error(`检测到宿主还原路径越界：${entry.relPath}`);
    }
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, entry.data);
  }
}

/**
 * 借机降临前原子备份宿主原有配置，并加独占双锁防止并发与二次覆盖宿主原备。
 * @param {{ pocketDir: string, env?: any, passphrase?: string, extraDataDirs?: Array<{ id: string, dirName: string }> }} opts
 */
export function snapshotHostBeforeGuest(opts) {
  const pocketDir = path.resolve(opts.pocketDir);
  const env = resolveEnv(opts.env);
  const normalizedHome = path.resolve(env.homeDir);
  const lockPath = getGuestLockPath(env);
  const activeSessionPath = getActiveSessionPath(pocketDir);
  const extraDataDirs = Array.isArray(opts.extraDataDirs) ? opts.extraDataDirs : [];
  assertNoSymlinkInChain(activeSessionPath, path.dirname(activeSessionPath));

  // 先检查宿主受管路径是否安全（不含符号链接/越界 extraDataDirs）
  assertManagedHostSymlinkSafe(env, extraDataDirs);

  if (fs.existsSync(lockPath)) {
    throw new Error(
      `检测到宿主已处于借机降临锁定状态（${lockPath}），拒绝二次覆盖宿主原备！请先执行「借机结束一键清痕还原」。`
    );
  }
  if (fs.existsSync(activeSessionPath)) {
    throw new Error(
      `检测到 U 盘存在未清痕的借机会话记录（${activeSessionPath}），请先在对应电脑完成清痕还原后再继续。`
    );
  }

  const sessionId = crypto.randomBytes(12).toString('hex');
  const createdAt = new Date().toISOString();
  const hostBackupKey = crypto.randomBytes(32);
  const hostBackupKeyBase64 = hostBackupKey.toString('base64');
  const backupName = `host-${env.hostName.replace(/[^A-Za-z0-9._-]/g, '_')}-${formatStamp()}-${sessionId.slice(0, 6)}.agyp.enc`;
  const hostBackupDir = path.join(pocketDir, 'host-backup');
  const backupPath = path.join(hostBackupDir, backupName);

  // 固定顺序独占获取双锁，阻止并发降临竞态覆盖
  let hostLockAcquired = false;
  let pocketLockAcquired = false;
  let backupWritten = false;
  try {
    try {
      exclusiveCreateJson(lockPath, {
        schemaVersion: 2,
        status: 'preparing',
        sessionId,
        pocketDir,
        hostName: env.hostName,
        userName: env.userName,
        homeDir: normalizedHome,
        createdAt,
        backupFile: backupName,
        hostBackupKeyBase64,
      });
      hostLockAcquired = true;
    } catch (err) {
      if (err?.code === 'EEXIST') {
        throw new Error(
          `检测到宿主已处于借机降临锁定状态（${lockPath}），拒绝二次覆盖宿主原备！请先执行「借机结束一键清痕还原」。`
        );
      }
      throw err;
    }

    try {
      exclusiveCreateJson(activeSessionPath, {
        schemaVersion: 2,
        status: 'preparing',
        mode: 'guest',
        sessionId,
        hostName: env.hostName,
        userName: env.userName,
        homeDir: normalizedHome,
        createdAt,
        backupFile: backupName,
      });
      pocketLockAcquired = true;
    } catch (err) {
      if (err?.code === 'EEXIST') {
        throw new Error(
          `检测到 U 盘存在未清痕的借机会话记录（${activeSessionPath}），请先在对应电脑完成清痕还原后再继续。`
        );
      }
      throw err;
    }

    const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
    const configJsonPath = path.join(geminiConfigDir, 'config.json');
    const mcpConfigPath = path.join(geminiConfigDir, 'mcp_config.json');
    const pluginsDir = path.join(geminiConfigDir, 'plugins');
    const memoryDir = path.join(env.homeDir, '.agy-memory');

    const entries = [];
    const hostEmptyDirs = [];
    const extraDataStates = [];
    for (const item of extraDataDirs) {
      if (!item?.id || !item?.dirName) continue;
      const extraPath = resolveStrictHomeSubdir(env.homeDir, item.dirName);
      const hadDir = fs.existsSync(extraPath);
      const exclude = Array.isArray(item.exclude) ? item.exclude.map(String) : ['.git', '*.tmp'];
      extraDataStates.push({ id: item.id, dirName: item.dirName, hadDir, exclude });
      if (hadDir) {
        // 原备完整收录宿主文件与空目录。随行排除仅在采集访客增量时生效。
        entries.push(...collectDirEntries(extraPath, { prefix: `extra-data/${item.id}`, hostEmptyDirs }));
      }
    }

    const flags = {
      hadGeminiConfigDir: fs.existsSync(geminiConfigDir),
      hadConfigJson: fs.existsSync(configJsonPath),
      hadMcpConfig: fs.existsSync(mcpConfigPath),
      hadPluginsDir: fs.existsSync(pluginsDir),
      hadMemoryDir: fs.existsSync(memoryDir),
    };

    if (flags.hadConfigJson) {
      entries.push({
        relPath: 'gemini-config/config.json',
        data: fs.readFileSync(configJsonPath),
      });
    }
    if (flags.hadMcpConfig) {
      entries.push({
        relPath: 'gemini-config/mcp_config.json',
        data: fs.readFileSync(mcpConfigPath),
      });
    }
    if (flags.hadPluginsDir) {
      entries.push(...collectDirEntries(pluginsDir, { prefix: 'gemini-config/plugins', hostEmptyDirs }));
    }
    if (flags.hadMemoryDir) {
      entries.push(...collectDirEntries(memoryDir, { prefix: 'agy-memory', hostEmptyDirs }));
    }

    const agypBuf = packEntriesToBuffer(entries, {
      sessionId,
      hostName: env.hostName,
      userName: env.userName,
      homeDir: normalizedHome,
      capturedAt: new Date().toISOString(),
      flags,
      hostEmptyDirs,
      extraDataDirs: extraDataStates,
    });
    const encHostBuf = encryptBufferWithRawKey(agypBuf, hostBackupKey);

    fs.mkdirSync(hostBackupDir, { recursive: true });
    fs.writeFileSync(backupPath, encHostBuf, { flag: 'wx' });
    backupWritten = true;
    const sha256 = crypto.createHash('sha256').update(encHostBuf).digest('hex');

    const wrappedHostKey =
      typeof opts.passphrase === 'string' && opts.passphrase
        ? encryptJson({ hostBackupKeyBase64 }, opts.passphrase)
        : null;

    const sessionMeta = {
      schemaVersion: 2,
      status: 'active',
      stage: 'deploying',
      mode: 'guest',
      sessionId,
      hostName: env.hostName,
      userName: env.userName,
      homeDir: normalizedHome,
      createdAt,
      backupFile: backupName,
      backupEncrypted: true,
      wrappedHostKey,
      sha256,
      entryCount: entries.length,
      flags,
      extraDataDirs: extraDataStates,
      managedPaths: {
        configJsonPath,
        mcpConfigPath,
        pluginsDir,
        memoryDir,
      },
    };

    atomicWriteJson(activeSessionPath, sessionMeta);
    atomicWriteJson(lockPath, {
      schemaVersion: 2,
      status: 'active',
      sessionId,
      pocketDir,
      hostName: env.hostName,
      userName: env.userName,
      homeDir: normalizedHome,
      createdAt,
      backupFile: backupName,
      hostBackupKeyBase64,
    });

    return {
      ok: true,
      sessionId,
      backupPath,
      sha256,
      entryCount: entries.length,
      flags,
    };
  } catch (err) {
    // 仅撤销本进程创建的锁与实际写出的备份，绝不影响其他并发会话
    if (backupWritten) {
      try {
        if (fs.existsSync(backupPath)) fs.rmSync(backupPath, { force: true });
      } catch {
        // 清理备份失败绝不吞掉主流程原始错误
      }
    }
    if (pocketLockAcquired) {
      removeOwnLockIfMatched(activeSessionPath, sessionId);
    }
    if (hostLockAcquired) {
      removeOwnLockIfMatched(lockPath, sessionId);
    }
    throw err;
  }
}

function isPlainObject(val) {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function isValidUnitBaselines(raw) {
  if (!isPlainObject(raw) || raw.schemaVersion !== 1) return false;
  if (raw.projects !== undefined && !isPlainObject(raw.projects)) return false;
  if (raw.preferences !== undefined && !isPlainObject(raw.preferences)) return false;
  if (raw.topics !== undefined && !isPlainObject(raw.topics)) return false;
  return true;
}

/**
 * 标记借机会话已完整部署就绪（在此之前若失败清痕，只回滚宿主不采集增量）。
 * 可选随会话持久化出发 unitBaselines（有口令时以 AES-256-GCM 密文存入 U 盘 active-session.json，宿主机零残留）。
 * @param {string} pocketDir
 * @param {string} sessionId
 * @param {{ unitBaselines?: any, passphrase?: string }} [opts]
 */
export function markGuestSessionActive(pocketDir, sessionId, opts = {}) {
  const activeSessionPath = getActiveSessionPath(pocketDir);
  assertNoSymlinkInChain(activeSessionPath, path.dirname(activeSessionPath));
  const st = fs.lstatSync(activeSessionPath, { throwIfNoEntry: false });
  if (!st || !st.isFile()) return;
  const session = JSON.parse(fs.readFileSync(activeSessionPath, 'utf8'));
  if (session.sessionId && sessionId && session.sessionId !== sessionId) return;
  session.stage = 'active';
  if (isValidUnitBaselines(opts?.unitBaselines)) {
    if (typeof opts.passphrase === 'string' && opts.passphrase) {
      session.wrappedUnitBaselines = encryptJson(opts.unitBaselines, opts.passphrase);
      delete session.unitBaselines;
    } else {
      session.unitBaselines = opts.unitBaselines;
    }
  }
  atomicWriteJson(activeSessionPath, session);
}

export const STAGING_OWNER_FILE = '.agy-pocket-owner.json';
const STAGING_DIR_NAME_RE = /^\.agy-memory\.staging-[A-Za-z0-9._-]+$/;

function resolveTrackedStagingPath(env, session) {
  if (typeof session?.stagingMemoryDir !== 'string') return '';
  if (!STAGING_DIR_NAME_RE.test(session.stagingMemoryDir)) return '';
  return resolveStrictHomeSubdir(env.homeDir, session.stagingMemoryDir);
}

export function isOwnedStagingDir(stagingPath, sessionId) {
  if (!stagingPath || !sessionId) return false;
  const dir = fs.lstatSync(stagingPath, { throwIfNoEntry: false });
  if (!dir?.isDirectory() || dir.isSymbolicLink()) return false;
  const marker = path.join(stagingPath, STAGING_OWNER_FILE);
  const file = fs.lstatSync(marker, { throwIfNoEntry: false });
  if (!file?.isFile() || file.isSymbolicLink()) return false;
  const text = fs.readFileSync(marker, 'utf8');
  try {
    return JSON.parse(text)?.sessionId === sessionId;
  } catch (err) {
    if (err instanceof SyntaxError) return false;
    throw err;
  }
}

/**
 * 在借机在线克隆前登记本次会话实际创建的暂存目录名，清痕时仅删除该精确路径。
 * @param {string} pocketDir
 * @param {string} sessionId
 * @param {string} stagingDirName
 */
export function recordGuestStagingDir(pocketDir, sessionId, stagingDirName) {
  if (typeof stagingDirName !== 'string' || !STAGING_DIR_NAME_RE.test(stagingDirName)) {
    throw new Error(`非法的借机暂存目录名称：${stagingDirName}`);
  }
  const activeSessionPath = getActiveSessionPath(pocketDir);
  assertNoSymlinkInChain(activeSessionPath, path.dirname(activeSessionPath));
  if (!fs.existsSync(activeSessionPath)) return;
  const session = JSON.parse(fs.readFileSync(activeSessionPath, 'utf8'));
  if (session.sessionId && sessionId && session.sessionId !== sessionId) return;
  session.stagingMemoryDir = stagingDirName;
  atomicWriteJson(activeSessionPath, session);
}

/**
 * 在暂存目录已完整删除并确认后注销登记，避免宿主后续在原址新建同名目录被误删。
 * @param {string} pocketDir
 * @param {string} sessionId
 * @param {string} [expectedStagingDirName]
 */
export function clearGuestStagingDir(pocketDir, sessionId, expectedStagingDirName) {
  const activeSessionPath = getActiveSessionPath(pocketDir);
  assertNoSymlinkInChain(activeSessionPath, path.dirname(activeSessionPath));
  if (!fs.existsSync(activeSessionPath)) return;
  const session = JSON.parse(fs.readFileSync(activeSessionPath, 'utf8'));
  if (session.sessionId && sessionId && session.sessionId !== sessionId) return;
  if (
    expectedStagingDirName &&
    session.stagingMemoryDir &&
    session.stagingMemoryDir !== expectedStagingDirName
  ) {
    return;
  }
  if ('stagingMemoryDir' in session) {
    delete session.stagingMemoryDir;
    atomicWriteJson(activeSessionPath, session);
  }
}

export function withGuestHostOperation(envOverrides, operation) {
  const { homeDir } = resolveEnv(envOverrides);
  const windows = process.platform === 'win32';
  const home = fs.existsSync(homeDir) ? fs.realpathSync.native(homeDir) : path.resolve(homeDir);
  const key = crypto.createHash('sha256').update(windows ? home.toLowerCase() : home).digest('hex').slice(0, 32);
  const prefix = 'agy-guest-' + key + '-';
  const [nodeMajor, nodeMinor] = process.versions.node.split('.').map(Number);
  const linuxAbstract =
    process.platform === 'linux' && (nodeMajor > 20 || (nodeMajor === 20 && nodeMinor >= 8));
  const endpoint = windows ? '\\\\.\\pipe\\' + prefix + 'live' :
    linuxAbstract ? '\0' + prefix + 'live' :
    path.join('/tmp', prefix + process.pid + '-' + crypto.randomUUID());
  const busy = () =>
    new Error('宿主正在降临或清痕（或当前环境无法创建本地互斥通道），请在当前操作结束后重试');
  const server = net.createServer(socket => socket.destroy());
  // listen(path) 同步占用本地地址，绑定失败的 error 事件在下一轮分发。
  server.once('error', () => {});
  server.listen(endpoint);
  if (!server.listening) throw busy();
  try {
    if (!windows && !linuxAbstract) {
      // 普通 Unix socket 异常退出后会留名。每个调用先发布独有端点，再检查同宿主的其他端点。
      const probe = "const s=require('node:net').connect(process.argv[1]);" +
        "s.on('connect',()=>process.exit(1));" +
        "s.on('error',e=>process.exit(['ENOENT','ECONNREFUSED'].includes(e.code)?0:2))";
      for (const entry of fs.readdirSync('/tmp', { withFileTypes: true })) {
        if (!entry.isSocket() || !entry.name.startsWith(prefix)) continue;
        const other = path.join('/tmp', entry.name);
        if (other === endpoint) continue;
        const result = spawnSync(process.execPath, ['-e', probe, other], {
          timeout: 2000, stdio: 'ignore', env: { ...process.env, NODE_OPTIONS: '' },
        });
        if (result.status !== 0) throw busy();
      }
    }
    return operation();
  } finally {
    server.close();
  }
}

export function releaseGuestStaging(pocketDir, env, session, stagingName) {
  const root = resolveTrackedStagingPath(env, { stagingMemoryDir: stagingName });
  if (!root || !session.sessionId) throw new Error('借机暂存目录登记无效');
  const dir = fs.lstatSync(root, { throwIfNoEntry: false });
  if (dir && !isOwnedStagingDir(root, session.sessionId)) {
    clearGuestStagingDir(pocketDir, session.sessionId, stagingName);
    return false;
  }
  if (dir) {
    assertNoSymlinkInChain(root, env.homeDir);
    // Windows 占用内容时保留标记和登记，下一次清痕仍能认领。
    for (const name of fs.readdirSync(root)) {
      if (name === STAGING_OWNER_FILE) continue;
      fs.rmSync(path.join(root, name), { recursive: true, force: true });
    }
    fs.unlinkSync(path.join(root, STAGING_OWNER_FILE));
    fs.rmdirSync(root);
  }
  if (isOwnedStagingDir(root, session.sessionId)) {
    throw new Error(`本会话暂存目录未清理：${root}`);
  }
  clearGuestStagingDir(pocketDir, session.sessionId, stagingName);
  return true;
}

// 非交互或输入中断绝不代表同意丢弃。已保存的重试和未完成的部署由恢复入口判断。
export async function promptCleanOptions(promptHidden, interactive = process.stdin.isTTY) {
  if (!interactive) return {};
  const passphrase = await promptHidden('请输入主口令保存借机增量（留空将询问是否放弃）: ');
  if (passphrase) return { passphrase };
  const reply = await promptHidden('放弃保存将删除本次借机新增内容。确认放弃请输入 YES，其他输入取消清痕: ');
  if (reply !== 'YES') throw new Error('已取消清痕，工作副本与宿主原备均已保留');
  return { discardDelta: true };
}

/**
 * 借机结束：校验口令/双锁 -> 保存新产生记忆（幂等防重） -> 彻底清除个人注入痕迹 -> 内存中 100% 原子还原宿主原有配置 -> 零残留校验。
 * @param {{
 *   pocketDir: string,
 *   env?: any,
 *   passphrase?: string,
 *   syncBackFn?: (args: { memoryDir: string, pocketDir: string }) => { ok: boolean, message?: string },
 *   discardDelta?: boolean,
 *   force?: boolean
 * }} opts
 */
export function restoreHostAndClean(opts) {
  return withGuestHostOperation(opts.env, () => restoreGuestHost(opts));
}

function resolveHostBackupPath(pocketDir, backupFile) {
  const name = typeof backupFile === 'string' ? backupFile.trim() : '';
  if (
    !name ||
    name === '.' ||
    name === '..' ||
    name.includes('..') ||
    name.includes('/') ||
    name.includes('\\') ||
    name.includes('\0') ||
    name.includes(':') ||
    !/\.agyp(?:\.enc)?$/i.test(name)
  ) {
    throw new Error(`非法的宿主备份文件名：${backupFile}`);
  }
  const hostBackupDir = path.resolve(pocketDir, 'host-backup');
  const resolved = path.resolve(hostBackupDir, name);
  if (path.dirname(resolved) !== hostBackupDir) {
    throw new Error(`宿主备份路径越界：${resolved}`);
  }
  return resolved;
}

function finishRestoredHost(pocketDir, env, receipt) {
  const activePath = getActiveSessionPath(pocketDir);
  if (!fs.existsSync(path.dirname(activePath))) throw new Error('收尾时未找到原随身包，请重新接入后重试');
  assertNoSymlinkInChain(activePath, path.dirname(activePath));
  const active = fs.existsSync(activePath) ? JSON.parse(fs.readFileSync(activePath, 'utf8')) : null;
  const samePocket = receipt.pocketDir && path.relative(receipt.pocketDir, pocketDir) === '';
  if (receipt.hostName !== env.hostName || receipt.userName !== env.userName ||
      (active ? active.sessionId !== receipt.sessionId || active.backupFile !== receipt.backupFile ||
        active.sha256 !== receipt.sha256 : !samePocket)) {
    throw new Error('已还原宿主的收尾记录与当前账户或随身包不一致，请使用原随身包');
  }
  const result = receipt.restoreResult;
  const backup = resolveHostBackupPath(pocketDir, receipt.backupFile);
  assertNoSymlinkInChain(backup, path.dirname(backup));
  if (active) fs.rmSync(activePath, { force: true, maxRetries: 5, retryDelay: 80 });
  try {
    fs.rmSync(backup, { force: true, maxRetries: 5, retryDelay: 80 });
  } catch (err) {
    result.warnings.push(`宿主原备包删除未完成（可手动删除 ${backup}）：${err?.message || err}`);
  }
  fs.rmSync(getGuestLockPath(env), { force: true, maxRetries: 5, retryDelay: 80 });
  return result;
}

function restoreGuestHost(opts) {
  const pocketDir = path.resolve(opts.pocketDir);
  const env = resolveEnv(opts.env);
  const normalizedHome = path.resolve(env.homeDir);
  const activeSessionPath = getActiveSessionPath(pocketDir);
  const lockPath = getGuestLockPath(env);
  assertNoSymlinkInChain(activeSessionPath, path.dirname(activeSessionPath));
  assertNoSymlinkInChain(lockPath, env.homeDir);

  let hostLock = null;
  if (fs.existsSync(lockPath)) {
    try {
      hostLock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    } catch {
      if (!opts.force) {
        throw new Error(`宿主机借机锁文件损坏（${lockPath}），如确需应急恢复请传 --force 并输入主口令`);
      }
    }
    if (hostLock?.status === 'restored' && hostLock.restoreResult?.ok) {
      return finishRestoredHost(pocketDir, env, hostLock);
    }
  }

  if (!fs.existsSync(activeSessionPath)) {
    if (opts.force && hostLock) {
      const staleLock = hostLock;
      if (staleLock?.status === 'preparing' && staleLock.pocketDir &&
          path.relative(path.resolve(staleLock.pocketDir), pocketDir) === '' &&
          staleLock.hostName === env.hostName && staleLock.userName === env.userName) {
        fs.rmSync(lockPath, { force: true, maxRetries: 5, retryDelay: 80 });
        return {
          ok: true,
          recoveredPreparing: true,
          deltaSavedPath: '',
          warnings: ['检测到残留的借机准备阶段宿主锁，已安全清理（宿主配置未被改写）。'],
        };
      }
    }
    if (fs.existsSync(lockPath)) throw new Error('未找到当前包的借机会话记录，宿主借机锁仍在，请换回原随身包清痕');
    throw new Error(`未找到借机会话记录（${activeSessionPath}），无需还原或已清痕完成`);
  }

  const session = JSON.parse(fs.readFileSync(activeSessionPath, 'utf8'));

  // 强制恢复用于本会话丢失锁或损坏锁，不能覆盖另一会话的有效宿主锁。
  if (hostLock?.sessionId && session.sessionId !== hostLock.sessionId) {
    throw new Error('宿主机借机锁会话 ID 与 U 盘不一致，拒绝误还原其他借机会话！');
  }

  if (!opts.force) {
    if (session.hostName && session.hostName !== env.hostName) {
      throw new Error(
        `主机名不匹配：快照属于「${session.hostName}」，当前主机为「${env.hostName}」（如确认强行执行请传 --force）`
      );
    }
    if (session.userName && session.userName !== env.userName) {
      throw new Error(
        `系统账户不匹配：快照属于「${session.userName}」，当前账户为「${env.userName}」，拒绝跨账户清痕还原！`
      );
    }
    if (session.homeDir && path.resolve(session.homeDir).toLowerCase() !== normalizedHome.toLowerCase()) {
      throw new Error(
        `用户主目录不匹配：快照属于「${session.homeDir}」，当前主目录为「${normalizedHome}」，已中止清痕！`
      );
    }
    if (!hostLock) {
      throw new Error(
        `未检测到宿主机借机锁（${lockPath}），无法确认当前账户与借机会话归属（如确需应急强行恢复请传 --force）`
      );
    }
    if (hostLock.userName && hostLock.userName !== env.userName) {
      throw new Error('宿主机借机锁账户与当前账户不一致，已中止清痕！');
    }
  }

  if (session.status === 'preparing') {
    if (hostLock?.status !== 'preparing' || !session.sessionId ||
        hostLock.sessionId !== session.sessionId || hostLock.backupFile !== session.backupFile) {
      throw new Error('准备记录与宿主锁状态或备份归属不一致，已保留两端记录及原备');
    }
    let candidateBackup = '';
    if (session.backupFile) {
      candidateBackup = resolveHostBackupPath(pocketDir, session.backupFile);
      assertNoSymlinkInChain(candidateBackup, path.dirname(candidateBackup));
    }
    if (!session.sha256 || !candidateBackup || !fs.existsSync(candidateBackup)) {
      if (candidateBackup && fs.existsSync(candidateBackup)) {
        try { fs.rmSync(candidateBackup, { force: true }); } catch {}
      }
      fs.rmSync(activeSessionPath, { force: true, maxRetries: 5, retryDelay: 80 });
      fs.rmSync(lockPath, { force: true, maxRetries: 5, retryDelay: 80 });
      return {
        ok: true,
        recoveredPreparing: true,
        deltaSavedPath: '',
        warnings: ['检测到上次借机在准备快照阶段中断，已安全清理残留准备锁（宿主配置未被改写）。'],
      };
    }
  }

  // 若提供了主口令，必须优先验证与当前 U 盘保险箱/快照/备用包裹匹配，严防错误口令加密增量后删除工作目录
  if (opts.passphrase) {
    const vaultPath = path.join(pocketDir, 'vault', 'vault.enc.json');
    const snapshotPath = path.join(pocketDir, 'vault', 'snapshot.agyp.enc');
    if (fs.existsSync(vaultPath)) {
      let vaultEnvelope;
      try {
        vaultEnvelope = JSON.parse(fs.readFileSync(vaultPath, 'utf8').replace(/^\uFEFF/, ''));
      } catch {
        throw new Error('U 盘 vault.enc.json 格式损坏，无法验证主口令！');
      }
      decryptJson(vaultEnvelope, opts.passphrase);
    } else if (fs.existsSync(snapshotPath)) {
      decryptBuffer(fs.readFileSync(snapshotPath), opts.passphrase);
    } else if (session.wrappedHostKey) {
      decryptJson(session.wrappedHostKey, opts.passphrase);
    }
  }

  const backupPath = resolveHostBackupPath(pocketDir, session.backupFile);
  assertNoSymlinkInChain(backupPath, path.dirname(backupPath));
  if (hostLock?.backupFile && hostLock.backupFile !== session.backupFile) {
    throw new Error('宿主锁登记的备份文件与 U 盘不一致，已保留原备');
  }
  if ((hostLock?.hostBackupKeyBase64 || session.wrappedHostKey || /\.enc$/i.test(backupPath))
      && !session.backupEncrypted) {
    throw new Error('宿主原备的加密标记不一致，已中止清痕');
  }
  if (!fs.existsSync(backupPath)) {
    throw new Error(`宿主备份包丢失：${backupPath}`);
  }
  const backupRawBuf = fs.readFileSync(backupPath);
  const actualSha = crypto.createHash('sha256').update(backupRawBuf).digest('hex');
  if (actualSha !== session.sha256) {
    throw new Error('宿主备份包 SHA-256 校验失败，已中止还原以保护宿主数据');
  }

  // 解密宿主备份包（兼容旧版未加密 .agyp，新版支持宿主锁密钥与 --force 主口令备用密钥回退）
  let plainGzBuf = backupRawBuf;
  if (session.backupEncrypted) {
    let lockKeyBase64 = '';
    if (
      hostLock?.hostBackupKeyBase64 &&
      (!session.sessionId || !hostLock.sessionId || hostLock.sessionId === session.sessionId)
    ) {
      lockKeyBase64 = String(hostLock.hostBackupKeyBase64);
    }

    let decrypted = false;
    if (lockKeyBase64) {
      try {
        plainGzBuf = decryptBufferWithRawKey(backupRawBuf, Buffer.from(lockKeyBase64, 'base64'));
        decrypted = true;
      } catch (err) {
        if (!(opts.force && session.wrappedHostKey && opts.passphrase)) {
          throw err;
        }
      }
    }
    if (!decrypted && session.wrappedHostKey && opts.passphrase) {
      const unwrapped = decryptJson(session.wrappedHostKey, opts.passphrase);
      const wrappedKeyBase64 = String(unwrapped?.hostBackupKeyBase64 || '');
      if (wrappedKeyBase64) {
        plainGzBuf = decryptBufferWithRawKey(backupRawBuf, Buffer.from(wrappedKeyBase64, 'base64'));
        decrypted = true;
      }
    }
    if (!decrypted) {
      throw new Error(
        '无法获取宿主备份解密密钥：宿主锁文件缺失/无效且未提供有效主口令解锁备用密钥'
      );
    }
  }

  // 预先在内存中解包验证宿主快照合法性（优先采信加密校验后的 unpacked.meta，防止 U 盘明文 session 被篡改越权）
  const unpacked = unpackBufferToEntries(plainGzBuf);
  if (unpacked.meta?.sessionId && unpacked.meta.sessionId !== session.sessionId) {
    throw new Error('宿主原备与借机会话不一致，已中止清痕');
  }
  const flags = unpacked.meta?.flags || session.flags || {};
  const emptyDirs = (Array.isArray(unpacked.meta?.hostEmptyDirs) ? unpacked.meta.hostEmptyDirs : [])
    .map(normalizeSafeRelPath);
  const extraDataDirs = Array.isArray(unpacked.meta?.extraDataDirs)
    ? unpacked.meta.extraDataDirs
    : !session.backupEncrypted && Array.isArray(session.extraDataDirs)
      ? session.extraDataDirs
      : [];

  // 清除/还原前再次检查宿主受管路径无符号链接且 extraDataDirs 为严格子目录
  assertManagedHostSymlinkSafe(env, extraDataDirs);
  const trackedStagingPath = resolveTrackedStagingPath(env, session);

  const warnings = [];
  let deltaSavedPath = String(session.deltaSavedPath || '');
  const memoryDir = path.join(env.homeDir, '.agy-memory');
  const alreadyCompletedDeltaStage =
    session.deltaStage === 'saved' || session.deltaStage === 'skipped';
  const interruptedDeploying = session.stage === 'deploying';

  if (interruptedDeploying) {
    warnings.push('检测到上次借机降临未部署完成，已跳过增量采集直接回滚宿主以确保不误带宿主记忆。');
    session.deltaStage = 'skipped';
    session.deltaSavedPath = '';
    atomicWriteJson(activeSessionPath, session);
  } else if (alreadyCompletedDeltaStage) {
    warnings.push('检测到上次清痕中断恢复：已跳过增量二次采集，直接继续宿主还原以确保安全。');
  } else {
    if (!opts.passphrase && opts.discardDelta !== true) {
      throw new Error('缺少主口令，已停止清痕并保留工作副本与宿主原备。请在交互终端输入主口令，确认放弃增量才可传 --discard-delta');
    }
    // 1. 优先保留/回传借机期间新增的个人记忆及额外插件数据（如灵感随笔）
    if (fs.existsSync(memoryDir) && typeof opts.syncBackFn === 'function') {
      try {
        const syncRes = opts.syncBackFn({ memoryDir, pocketDir });
        if (!syncRes?.ok) {
          warnings.push(`云端回传未完成：${syncRes?.message || '未知原因'}，将继续加密保存离线增量`);
        }
      } catch (err) {
        warnings.push(`云端回传异常：${err?.message || err}，将继续加密保存离线增量`);
      }
    }

    if (opts.passphrase) {
      const deltaEntries = [];
      if (fs.existsSync(memoryDir)) {
        deltaEntries.push(
          ...collectDirEntries(memoryDir, {
            prefix: 'memory',
            excludeNames: [
              '.git',
              '.agy-memory.lock',
              '.agy-backup-owner',
              'backup.log',
              'config.json',
              'device.json',
              'state.json',
              'sessions.jsonl',
              'l3-cursors.json',
              'session-privacy.json',
              '.guest-l3-cache',
              '.guest-mode.json',
              'works',
              '*.bak',
              '*.tmp',
            ],
          })
        );
      }
      for (const item of extraDataDirs) {
        const extraPath = resolveStrictHomeSubdir(env.homeDir, item.dirName);
        if (fs.existsSync(extraPath)) {
          const deltaExcludes = ['.git', ...extraTransferExcludes(item)];
          deltaEntries.push(
            ...collectDirEntries(extraPath, {
              prefix: `extra-data/${item.id}`,
              excludeNames: deltaExcludes,
            })
          );
        }
      }
      if (deltaEntries.length > 0) {
        let unitBaselines = null;
        if (session.wrappedUnitBaselines) {
          try {
            const unwrapped = decryptJson(session.wrappedUnitBaselines, opts.passphrase);
            if (isValidUnitBaselines(unwrapped)) {
              unitBaselines = unwrapped;
            } else {
              warnings.push('借机会话出发基线格式无效，归巢将回退保守二方合并逻辑。');
            }
          } catch {
            warnings.push('借机会话出发基线解密失败，归巢将回退保守二方合并逻辑。');
          }
        } else if (isValidUnitBaselines(session.unitBaselines)) {
          unitBaselines = session.unitBaselines;
        }

        const deltaMeta = {
          capturedAt: new Date().toISOString(),
          fromGuestHost: env.hostName,
          ...(unitBaselines ? { unitBaselines } : {}),
        };
        const deltaBuf = packEntriesToBuffer(deltaEntries, deltaMeta);
        const encDelta = encryptBuffer(deltaBuf, opts.passphrase);
        const vaultDir = path.join(pocketDir, 'vault');
        fs.mkdirSync(vaultDir, { recursive: true });
        const randSuffix = crypto.randomBytes(2).toString('hex');
        const finalDeltaPath = path.join(
          vaultDir,
          `guest-delta-${formatStamp()}-${randSuffix}.agyp.enc`
        );
        const tmpDeltaPath = `${finalDeltaPath}.${process.pid}.tmp`;
        fs.writeFileSync(tmpDeltaPath, encDelta);
        try {
          // 落盘后强制回读并解密解包验证，确认完整再提交
          const verifyEnc = fs.readFileSync(tmpDeltaPath);
          const verifyPlain = decryptBuffer(verifyEnc, opts.passphrase);
          unpackBufferToEntries(verifyPlain);
          fs.renameSync(tmpDeltaPath, finalDeltaPath);
        } catch (verifyErr) {
          try { fs.rmSync(tmpDeltaPath, { force: true }); } catch {}
          throw new Error(`借机增量包回读验证失败，已中止清痕以防丢失新增记忆：${verifyErr?.message || verifyErr}`);
        }
        deltaSavedPath = finalDeltaPath;
      }
    }

    // 在删除任何宿主数据前持久化 deltaStage，保证重试幂等不带走宿主私记
    session.deltaStage = deltaSavedPath ? 'saved' : 'skipped';
    session.deltaSavedPath = deltaSavedPath;
    atomicWriteJson(activeSessionPath, session);
  }

  // 2. 彻底清除本次借机注入的个人数据与配置（锁保留到还原完成后再解）
  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
  const configJsonPath = path.join(geminiConfigDir, 'config.json');
  const mcpConfigPath = path.join(geminiConfigDir, 'mcp_config.json');
  const pluginsDir = path.join(geminiConfigDir, 'plugins');

  fs.rmSync(pluginsDir, { recursive: true, force: true });
  fs.rmSync(configJsonPath, { force: true });
  fs.rmSync(mcpConfigPath, { force: true });
  fs.rmSync(memoryDir, { recursive: true, force: true });
  if (trackedStagingPath) {
    const removed = releaseGuestStaging(pocketDir, env, session, session.stagingMemoryDir);
    if (!removed) warnings.push(`同址目录 ${path.basename(trackedStagingPath)} 不含本会话归属标记，已保留宿主数据`);
  }
  for (const item of extraDataDirs) {
    fs.rmSync(resolveStrictHomeSubdir(env.homeDir, item.dirName), { recursive: true, force: true });
  }

  // 3. 直接从内存条目原子还原宿主原有文件与目录（绝不在 U 盘写明文暂存目录）
  if (flags.hadConfigJson) {
    const cfgEntry = unpacked.entries.find((e) => e.relPath === 'gemini-config/config.json');
    if (cfgEntry) {
      fs.mkdirSync(geminiConfigDir, { recursive: true });
      fs.writeFileSync(configJsonPath, cfgEntry.data);
    }
  }
  if (flags.hadMcpConfig) {
    const mcpEntry = unpacked.entries.find((e) => e.relPath === 'gemini-config/mcp_config.json');
    if (mcpEntry) {
      fs.mkdirSync(geminiConfigDir, { recursive: true });
      fs.writeFileSync(mcpConfigPath, mcpEntry.data);
    }
  }
  if (flags.hadPluginsDir) {
    fs.mkdirSync(pluginsDir, { recursive: true });
    writeEntriesDirectWithPrefix(unpacked.entries, 'gemini-config/plugins', pluginsDir, emptyDirs);
  }
  if (flags.hadMemoryDir) {
    fs.mkdirSync(memoryDir, { recursive: true });
    writeEntriesDirectWithPrefix(unpacked.entries, 'agy-memory', memoryDir, emptyDirs);
  }
  for (const item of extraDataDirs) {
    if (!item.hadDir) continue;
    const dstExtra = resolveStrictHomeSubdir(env.homeDir, item.dirName);
    fs.mkdirSync(dstExtra, { recursive: true });
    writeEntriesDirectWithPrefix(unpacked.entries, `extra-data/${item.id}`, dstExtra, emptyDirs);
  }

  // 在写入还原完成回执之前校验宿主目录，之后的重试只处理两端记录。
  if (!flags.hadMemoryDir && fs.existsSync(memoryDir)) {
    throw new Error('零残留校验失败：原宿主无记忆目录但清痕后仍存在 .agy-memory');
  }
  for (const item of extraDataDirs) {
    if (!item.hadDir && fs.existsSync(resolveStrictHomeSubdir(env.homeDir, item.dirName))) {
      throw new Error(`零残留校验失败：原宿主不存在 ${item.dirName}，但清痕后仍有残留`);
    }
  }

  const restoreResult = {
    ok: true,
    restoredEntryCount: unpacked.entries.length,
    deltaSavedPath,
    warnings,
    flags,
  };
  const receipt = {
    status: 'restored', sessionId: session.sessionId, backupFile: session.backupFile,
    sha256: session.sha256, pocketDir, hostName: env.hostName, userName: env.userName, restoreResult,
  };
  atomicWriteJson(lockPath, receipt);
  return finishRestoredHost(pocketDir, env, receipt);
}
