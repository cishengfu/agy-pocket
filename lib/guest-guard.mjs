import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  collectDirEntries,
  extractBundleToDir,
  packEntriesToBuffer,
  unpackBufferToEntries,
} from './bundle.mjs';
import { encryptBuffer } from './crypto-vault.mjs';
import { resolveEnv } from './paths.mjs';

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

function atomicWriteJson(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  fs.renameSync(tmpPath, filePath);
}

/**
 * 借机降临前原子备份宿主原有配置，并加双锁防止二次覆盖宿主原备。
 * @param {{ pocketDir: string, env?: any, extraDataDirs?: Array<{ id: string, dirName: string }> }} opts
 */
export function snapshotHostBeforeGuest(opts) {
  const pocketDir = path.resolve(opts.pocketDir);
  const env = resolveEnv(opts.env);
  const lockPath = getGuestLockPath(env);
  const activeSessionPath = getActiveSessionPath(pocketDir);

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

  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
  const configJsonPath = path.join(geminiConfigDir, 'config.json');
  const mcpConfigPath = path.join(geminiConfigDir, 'mcp_config.json');
  const pluginsDir = path.join(geminiConfigDir, 'plugins');
  const memoryDir = path.join(env.homeDir, '.agy-memory');

  const entries = [];
  const extraDataStates = [];
  for (const item of opts.extraDataDirs || []) {
    if (!item?.id || !item?.dirName) continue;
    const extraPath = path.join(env.homeDir, item.dirName);
    const hadDir = fs.existsSync(extraPath);
    extraDataStates.push({ id: item.id, dirName: item.dirName, hadDir });
    if (hadDir) {
      entries.push(...collectDirEntries(extraPath, { prefix: `extra-data/${item.id}` }));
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
    entries.push(...collectDirEntries(pluginsDir, { prefix: 'gemini-config/plugins' }));
  }
  if (flags.hadMemoryDir) {
    entries.push(...collectDirEntries(memoryDir, { prefix: 'agy-memory' }));
  }

  const backupName = `host-${env.hostName.replace(/[^A-Za-z0-9._-]/g, '_')}-${formatStamp()}.agyp`;
  const hostBackupDir = path.join(pocketDir, 'host-backup');
  fs.mkdirSync(hostBackupDir, { recursive: true });
  const backupPath = path.join(hostBackupDir, backupName);

  const agypBuf = packEntriesToBuffer(entries, {
    hostName: env.hostName,
    userName: env.userName,
    capturedAt: new Date().toISOString(),
    flags,
    extraDataDirs: extraDataStates,
  });
  fs.writeFileSync(backupPath, agypBuf);
  const sha256 = crypto.createHash('sha256').update(agypBuf).digest('hex');

  const sessionMeta = {
    schemaVersion: 1,
    mode: 'guest',
    hostName: env.hostName,
    userName: env.userName,
    createdAt: new Date().toISOString(),
    backupFile: backupName,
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
    pocketDir,
    hostName: env.hostName,
    createdAt: sessionMeta.createdAt,
    backupFile: backupName,
  });

  return {
    ok: true,
    backupPath,
    sha256,
    entryCount: entries.length,
    flags,
  };
}

/**
 * 借机结束：保存新产生记忆 -> 彻底清除个人注入痕迹 -> 100% 原子还原宿主原有配置 -> 零残留校验。
 * @param {{
 *   pocketDir: string,
 *   env?: any,
 *   passphrase?: string,
 *   syncBackFn?: (args: { memoryDir: string, pocketDir: string }) => { ok: boolean, message?: string },
 *   force?: boolean
 * }} opts
 */
export function restoreHostAndClean(opts) {
  const pocketDir = path.resolve(opts.pocketDir);
  const env = resolveEnv(opts.env);
  const activeSessionPath = getActiveSessionPath(pocketDir);
  const lockPath = getGuestLockPath(env);

  if (!fs.existsSync(activeSessionPath)) {
    throw new Error(`未找到借机会话记录（${activeSessionPath}），无需还原或已清痕完成`);
  }

  const session = JSON.parse(fs.readFileSync(activeSessionPath, 'utf8'));
  if (!opts.force && session.hostName && session.hostName !== env.hostName) {
    throw new Error(
      `主机名不匹配：快照属于「${session.hostName}」，当前主机为「${env.hostName}」（如确认强行执行请传 --force）`
    );
  }

  const backupPath = path.join(pocketDir, 'host-backup', session.backupFile);
  if (!fs.existsSync(backupPath)) {
    throw new Error(`宿主备份包丢失：${backupPath}`);
  }
  const backupBuf = fs.readFileSync(backupPath);
  const actualSha = crypto.createHash('sha256').update(backupBuf).digest('hex');
  if (actualSha !== session.sha256) {
    throw new Error('宿主备份包 SHA-256 校验失败，已中止还原以保护宿主数据');
  }

  // 预先在内存中解包验证宿主快照合法性
  const unpacked = unpackBufferToEntries(backupBuf);
  const flags = session.flags || unpacked.meta?.flags || {};
  const extraDataDirs = Array.isArray(session.extraDataDirs)
    ? session.extraDataDirs
    : unpacked.meta?.extraDataDirs || [];

  const warnings = [];
  let deltaSavedPath = '';
  const memoryDir = path.join(env.homeDir, '.agy-memory');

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
            'backup.log',
            'device.json',
            'state.json',
            'sessions.jsonl',
            '*.bak',
            '*.tmp',
          ],
        })
      );
    }
    for (const item of extraDataDirs) {
      const extraPath = path.join(env.homeDir, item.dirName);
      if (fs.existsSync(extraPath)) {
        deltaEntries.push(
          ...collectDirEntries(extraPath, {
            prefix: `extra-data/${item.id}`,
            excludeNames: ['.git', '*.tmp'],
          })
        );
      }
    }
    if (deltaEntries.length > 0) {
      const deltaBuf = packEntriesToBuffer(deltaEntries, {
        capturedAt: new Date().toISOString(),
        fromGuestHost: env.hostName,
      });
      const encDelta = encryptBuffer(deltaBuf, opts.passphrase);
      const vaultDir = path.join(pocketDir, 'vault');
      fs.mkdirSync(vaultDir, { recursive: true });
      deltaSavedPath = path.join(vaultDir, `guest-delta-${formatStamp()}.agyp.enc`);
      fs.writeFileSync(deltaSavedPath, encDelta);
    }
  }

  // 2. 彻底清除本次借机注入的个人数据与配置
  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
  const configJsonPath = path.join(geminiConfigDir, 'config.json');
  const mcpConfigPath = path.join(geminiConfigDir, 'mcp_config.json');
  const pluginsDir = path.join(geminiConfigDir, 'plugins');

  fs.rmSync(pluginsDir, { recursive: true, force: true });
  fs.rmSync(configJsonPath, { force: true });
  fs.rmSync(mcpConfigPath, { force: true });
  fs.rmSync(memoryDir, { recursive: true, force: true });
  for (const item of extraDataDirs) {
    fs.rmSync(path.join(env.homeDir, item.dirName), { recursive: true, force: true });
  }
  fs.rmSync(lockPath, { force: true });

  // 3. 100% 原子还原宿主原有的文件与目录
  const tempStage = path.join(pocketDir, 'host-backup', `.restore-${process.pid}`);
  fs.rmSync(tempStage, { recursive: true, force: true });
  try {
    extractBundleToDir(backupBuf, tempStage);

    if (flags.hadConfigJson && fs.existsSync(path.join(tempStage, 'gemini-config', 'config.json'))) {
      fs.mkdirSync(geminiConfigDir, { recursive: true });
      fs.copyFileSync(path.join(tempStage, 'gemini-config', 'config.json'), configJsonPath);
    }
    if (flags.hadMcpConfig && fs.existsSync(path.join(tempStage, 'gemini-config', 'mcp_config.json'))) {
      fs.mkdirSync(geminiConfigDir, { recursive: true });
      fs.copyFileSync(path.join(tempStage, 'gemini-config', 'mcp_config.json'), mcpConfigPath);
    }
    if (flags.hadPluginsDir) {
      const restoredPlugins = path.join(tempStage, 'gemini-config', 'plugins');
      if (fs.existsSync(restoredPlugins)) {
        fs.cpSync(restoredPlugins, pluginsDir, { recursive: true });
      } else {
        fs.mkdirSync(pluginsDir, { recursive: true });
      }
    }
    if (flags.hadMemoryDir) {
      const restoredMemory = path.join(tempStage, 'agy-memory');
      if (fs.existsSync(restoredMemory)) {
        fs.cpSync(restoredMemory, memoryDir, { recursive: true });
      } else {
        fs.mkdirSync(memoryDir, { recursive: true });
      }
    }
    for (const item of extraDataDirs) {
      if (!item.hadDir) continue;
      const dstExtra = path.join(env.homeDir, item.dirName);
      const restoredExtra = path.join(tempStage, 'extra-data', item.id);
      if (fs.existsSync(restoredExtra)) {
        fs.cpSync(restoredExtra, dstExtra, { recursive: true });
      } else {
        fs.mkdirSync(dstExtra, { recursive: true });
      }
    }
  } finally {
    fs.rmSync(tempStage, { recursive: true, force: true });
  }

  // 4. 清理活跃会话标志（归档保留备份包历史以便追溯）
  fs.rmSync(activeSessionPath, { force: true });

  // 5. 零残留校验
  if (fs.existsSync(lockPath)) {
    throw new Error('零残留校验失败：宿主锁定文件未被删除');
  }
  if (!flags.hadMemoryDir && fs.existsSync(memoryDir)) {
    throw new Error('零残留校验失败：原宿主无记忆目录但清痕后仍存在 .agy-memory');
  }
  for (const item of extraDataDirs) {
    if (!item.hadDir && fs.existsSync(path.join(env.homeDir, item.dirName))) {
      throw new Error(`零残留校验失败：原宿主不存在 ${item.dirName}，但清痕后仍有残留`);
    }
  }

  return {
    ok: true,
    restoredEntryCount: unpacked.entries.length,
    deltaSavedPath,
    warnings,
    flags,
  };
}
