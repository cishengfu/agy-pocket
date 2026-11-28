import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { extractBundleToDir, unpackBufferToEntries } from './bundle.mjs';
import { decryptBuffer, decryptJson } from './crypto-vault.mjs';
import { snapshotHostBeforeGuest } from './guest-guard.mjs';
import { formatHookCommand, resolveEnv, resolveMcpConfig } from './paths.mjs';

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
 * 重写已安装插件内部的绝对路径（mcp_config.json / hooks.json），使其精确适配当前目标机与 Node 运行时。
 * 1) 通用遍历所有插件子目录的 mcp_config.json，还原所有占位符（兼容灵感随笔与未来任意 MCP 插件）；
 * 2) 定向兜底重写 agy-memory 与 agy-ctx-guard 的 hooks.json 与环境变量。
 * @param {string} pluginsRoot
 * @param {{ nodeExe: string, memoryDataDir: string, env?: any }} opts
 */
export function rewireInstalledPlugins(pluginsRoot, { nodeExe, memoryDataDir, env }) {
  const rewiredSet = new Set();
  if (!fs.existsSync(pluginsRoot)) return [];
  const resolvedTargetEnv = resolveEnv({ ...(env || {}), nodeExe });

  // 1. 通用扫描全部插件下的 mcp_config.json（还原 {{NODE_EXE}} / {{USERPROFILE}} 等占位符）
  for (const dirent of fs.readdirSync(pluginsRoot, { withFileTypes: true })) {
    if (!dirent.isDirectory()) continue;
    const pluginDir = path.join(pluginsRoot, dirent.name);
    const mcpPath = path.join(pluginDir, 'mcp_config.json');
    if (fs.existsSync(mcpPath)) {
      try {
        const rawMcp = parseJsonSafe(fs.readFileSync(mcpPath, 'utf8'));
        const resolved = resolveMcpConfig(rawMcp, resolvedTargetEnv, { checkExists: false });
        writeJsonAtomic(mcpPath, resolved.config);
        rewiredSet.add(dirent.name);
      } catch {
        // 忽略非标准 JSON
      }
    }
  }

  // 2. agy-memory：定向兜底重写 mcp_config.json 与 hooks.json
  const agyMemoryDir = path.join(pluginsRoot, 'agy-memory');
  if (fs.existsSync(agyMemoryDir)) {
    const mcpPath = path.join(agyMemoryDir, 'mcp_config.json');
    if (fs.existsSync(mcpPath)) {
      const mcp = parseJsonSafe(fs.readFileSync(mcpPath, 'utf8'));
      if (mcp?.mcpServers?.['agy-memory']) {
        mcp.mcpServers['agy-memory'].command = nodeExe;
        mcp.mcpServers['agy-memory'].args = [path.join(agyMemoryDir, 'scripts', 'mcp-server.mjs')];
        mcp.mcpServers['agy-memory'].env = {
          ...(mcp.mcpServers['agy-memory'].env || {}),
          AGY_MEMORY_HOME: memoryDataDir,
        };
        writeJsonAtomic(mcpPath, mcp);
      }
    }
    const hooksPath = path.join(agyMemoryDir, 'hooks.json');
    if (fs.existsSync(hooksPath)) {
      const hooks = {
        'agy-memory': {
          SessionStart: [
            {
              type: 'command',
              command: formatHookCommand(nodeExe, 'scripts/hook-session-start.mjs'),
              timeout: 10,
            },
          ],
          PreInvocation: [
            {
              type: 'command',
              command: formatHookCommand(nodeExe, 'scripts/hook-pre-invocation.mjs'),
              timeout: 10,
            },
          ],
          Stop: [
            {
              type: 'command',
              command: formatHookCommand(nodeExe, 'scripts/hook-stop.mjs'),
              timeout: 10,
            },
          ],
        },
      };
      writeJsonAtomic(hooksPath, hooks);
    }
    rewiredSet.add('agy-memory');
  }

  // 3. agy-ctx-guard：重写 hooks.json
  const ctxGuardDir = path.join(pluginsRoot, 'agy-ctx-guard');
  if (fs.existsSync(ctxGuardDir)) {
    const hooksPath = path.join(ctxGuardDir, 'hooks.json');
    if (fs.existsSync(hooksPath)) {
      const hooks = {
        'agy-ctx-guard': {
          PreInvocation: [
            {
              type: 'command',
              command: formatHookCommand(nodeExe, 'scripts/hook-pre-invocation.mjs'),
              timeout: 5,
            },
          ],
          Stop: [
            {
              type: 'command',
              command: formatHookCommand(nodeExe, 'scripts/hook-stop.mjs'),
              timeout: 5,
            },
          ],
        },
      };
      writeJsonAtomic(hooksPath, hooks);
    }
    rewiredSet.add('agy-ctx-guard');
  }

  return [...rewiredSet].sort();
}

function tryLiveMemoryPull({ repoUrl, branch, githubToken, targetDir, gitRunner }) {
  if (!repoUrl) return { ok: false, reason: '未配置私有记忆仓 URL' };
  const headersArgs = githubToken
    ? [
        '-c',
        `http.extraHeader=Authorization: Basic ${Buffer.from(`x-access-token:${githubToken}`, 'utf8').toString('base64')}`,
      ]
    : [];

  // 绝不把 token 写入 .git/config，仅通过单次命令行 header 注入
  const res = gitRunner(
    [...headersArgs, 'clone', '--depth', '1', '--branch', branch || 'main', repoUrl, targetDir],
    path.dirname(targetDir)
  );
  if (!res.ok) {
    fs.rmSync(targetDir, { recursive: true, force: true });
    return { ok: false, reason: res.stderr || res.stdout || 'git clone 失败' };
  }
  return { ok: true };
}

function writeEntriesWithPrefix(entries, prefix, destDir) {
  let count = 0;
  const normalizedPrefix = prefix.endsWith('/') ? prefix : `${prefix}/`;
  for (const entry of entries) {
    if (!entry.relPath.startsWith(normalizedPrefix)) continue;
    const subRel = entry.relPath.slice(normalizedPrefix.length);
    if (!subRel) continue;
    const outPath = path.join(destDir, ...subRel.split('/'));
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
  const pocketDir = path.resolve(opts.pocketDir || '');
  const mode = opts.mode === 'permanent' ? 'permanent' : 'guest';
  const source = opts.source || 'auto';
  const passphrase = String(opts.passphrase || '');
  if (!passphrase) {
    throw new Error('降临失败：必须提供主口令');
  }

  const env = resolveEnv(opts.env);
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

  // 2. 在内存中解密离线快照
  const snapshotGz = decryptBuffer(fs.readFileSync(snapshotEncPath), passphrase);
  const { entries } = unpackBufferToEntries(snapshotGz);

  // 3. 若为临时借机模式，强制先给宿主拍原子快照（带防重复覆盖双锁）
  const extraDataDirs = Array.isArray(manifest.capture?.extraDataDirs)
    ? manifest.capture.extraDataDirs
    : [];
  let hostSnapshot = null;
  if (mode === 'guest') {
    hostSnapshot = snapshotHostBeforeGuest({ pocketDir, env, extraDataDirs });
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
  const memoryDir = path.join(env.homeDir, '.agy-memory');
  const geminiConfigDir = path.join(env.homeDir, '.gemini', 'config');
  const pluginsDir = path.join(geminiConfigDir, 'plugins');

  // 5. 恢复记忆账本（auto/online 尝试实时 Git 拉取；借机模式绝不保存凭证，失败自动降级离线快照）
  let memorySource = 'offline-snapshot';
  fs.rmSync(memoryDir, { recursive: true, force: true });
  if (source !== 'offline' && manifest.repos?.memoryData?.repo) {
    const pullRes = tryLiveMemoryPull({
      repoUrl: manifest.repos.memoryData.repo,
      branch: manifest.repos.memoryData.branch,
      githubToken: secrets.githubToken,
      targetDir: memoryDir,
      gitRunner,
    });
    if (pullRes.ok) {
      memorySource = 'git-live';
      // 借机模式清除 .git 以进一步减小宿主残留并避免任何历史信息留存
      if (mode === 'guest') {
        fs.rmSync(path.join(memoryDir, '.git'), { recursive: true, force: true });
      }
    } else if (source === 'online') {
      throw new Error(`强制在线拉取记忆失败：${pullRes.reason}`);
    } else {
      warnings.push(`实时拉取记忆未成功（${pullRes.reason}），已自动切换为加密离线快照恢复`);
    }
  }
  if (memorySource === 'offline-snapshot') {
    writeEntriesWithPrefix(entries, 'memory', memoryDir);
  }

  // 6. 恢复插件与重写本机绝对路径
  fs.rmSync(pluginsDir, { recursive: true, force: true });
  fs.mkdirSync(pluginsDir, { recursive: true });
  writeEntriesWithPrefix(entries, 'plugins', pluginsDir);

  const restoredPlugins = fs
    .readdirSync(pluginsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();
  const rewiredPlugins = rewireInstalledPlugins(pluginsDir, {
    nodeExe: targetNodeExe,
    memoryDataDir: memoryDir,
    env: resolvedTargetEnv,
  });

  // 6.5 恢复声明式 extraDataDirs（如灵感随笔 .agy-scratchpad、上下文哨兵配置 .agy-ctx-guard）
  const restoredExtraDataDirs = [];
  for (const item of extraDataDirs) {
    if (!item?.id || !item?.dirName) continue;
    const dstExtraDir = path.join(env.homeDir, item.dirName);
    fs.rmSync(dstExtraDir, { recursive: true, force: true });
    const written = writeEntriesWithPrefix(entries, `extra-data/${item.id}`, dstExtraDir);
    if (written > 0) {
      restoredExtraDataDirs.push(item.dirName);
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
      const locDir = path.join(
        env.localAppData,
        manifest.capture.localization.dirName || 'AntigravityChineseLocalization'
      );
      const count = writeEntriesWithPrefix(entries, 'localization', locDir);
      if (count > 0) localizationRestored = true;
    }
  } else {
    // 借机模式：默认跳过 rclone、计划任务与改写客户端汉化（除非用户显式勾选 includeLocalization）
    if (opts.includeLocalization === true && manifest.capture?.localization?.enabled) {
      const locDir = path.join(
        env.localAppData,
        manifest.capture.localization.dirName || 'AntigravityChineseLocalization'
      );
      const count = writeEntriesWithPrefix(entries, 'localization', locDir);
      if (count > 0) localizationRestored = true;
    }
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
