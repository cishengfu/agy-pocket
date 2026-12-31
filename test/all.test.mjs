import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import {
  collectDirEntries,
  extractBundleToDir,
  packEntriesToBuffer,
  unpackBufferToEntries,
} from '../lib/bundle.mjs';
import { commitVaultArtifacts, discoverLocalProfile, packPocket, scanNoPlaintextSecrets } from '../lib/collector.mjs';
import {
  decryptBuffer,
  decryptBufferWithRawKey,
  decryptJson,
  encryptBuffer,
  encryptBufferWithRawKey,
  encryptJson,
} from '../lib/crypto-vault.mjs';
import { checkDirWritable, ejectRemovableDrive, inspectPocketDir, openFolderInExplorer } from '../lib/drives.mjs';
import {
  applyDeltaMerge,
  parseNonNegativeIntStrict,
  planDeltaMerge,
  pruneMergedDeltas,
  withMemoryLock,
} from '../lib/delta-merge.mjs';
import {
  getActiveSessionPath,
  getGuestLockPath,
  recordGuestStagingDir,
  restoreHostAndClean,
  snapshotHostBeforeGuest,
  STAGING_OWNER_FILE,
} from '../lib/guest-guard.mjs';
import {
  clearSavedPassphrase,
  getKeychainPath,
  hasSavedPassphrase,
  loadPassphraseDpapi,
  savePassphraseDpapi,
} from '../lib/keychain.mjs';
import {
  createDefaultManifest,
  DEFAULT_EXTRA_DATA_DIRS,
  normalizeManifest,
  readManifest,
  writeManifest,
} from '../lib/manifest.mjs';
import {
  buildNtfsFixCommand,
  buildPanelStatus,
  buildPanelStatusAsync,
  cleanMergedDeltasFromPanel,
  detectLocalChanges,
  invalidatePanelCache,
  mergeGuestDeltasFromPanel,
  previewGuestDeltasFromPanel,
  saveManifestFromPanel,
  syncPocketFromPanel,
  verifyPocketVault,
} from '../lib/panel-service.mjs';
import {
  resolveMcpConfig,
  resolveTemplatedPath,
  sanitizeGitRemoteUrl,
  templatizeMcpConfig,
  templatizePath,
} from '../lib/paths.mjs';
import {
  descendPocket,
  discoverPluginExtraDataDirs,
  replaceDirWithBackup,
  resolveGitBinary,
  rewireInstalledPlugins,
} from '../lib/rebirth.mjs';
import { installPlugin, resolveNodeRuntime } from '../scripts/install.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function buildSimulatedMainHost(root) {
  const homeDir = path.join(root, 'home');
  const localAppData = path.join(root, 'local');
  const appData = path.join(root, 'roaming');
  const nodeExe = path.join(root, 'runtime-src', 'node.exe');
  const rcloneExe = path.join(root, 'runtime-src', 'rclone.exe');

  fs.mkdirSync(path.dirname(nodeExe), { recursive: true });
  fs.writeFileSync(nodeExe, 'FAKE_NODE_BINARY', 'utf8');
  fs.writeFileSync(rcloneExe, 'FAKE_RCLONE_BINARY', 'utf8');

  const geminiCfg = path.join(homeDir, '.gemini', 'config');
  const pluginsDir = path.join(geminiCfg, 'plugins');
  fs.mkdirSync(pluginsDir, { recursive: true });

  fs.writeFileSync(
    path.join(geminiCfg, 'config.json'),
    JSON.stringify(
      {
        plugins: { swarm: { enabled: true } },
        userSettings: { themeMode: 'THEME_MODE_LIGHT', permissionPreset: 'AGENT_PERMISSION_PRESET_TURBO' },
      },
      null,
      2
    )
  );

  // 一个有效 MCP（将指向目标插件），一个仅本机存在的外部 MCP
  const externalToolPath = path.join(homeDir, '.dsh-baton', 'app', 'src', 'server.mjs');
  fs.mkdirSync(path.dirname(externalToolPath), { recursive: true });
  fs.writeFileSync(externalToolPath, '// dsh baton', 'utf8');
  fs.writeFileSync(
    path.join(geminiCfg, 'mcp_config.json'),
    JSON.stringify(
      {
        mcpServers: {
          'dsh-baton': {
            command: nodeExe,
            args: [externalToolPath],
          },
          'portable-tool': {
            command: 'npx',
            args: ['-y', 'demo-mcp-pkg'],
          },
        },
      },
      null,
      2
    )
  );

  // agy-memory 插件
  const agyMemPlugin = path.join(pluginsDir, 'agy-memory');
  fs.mkdirSync(path.join(agyMemPlugin, 'scripts'), { recursive: true });
  fs.writeFileSync(path.join(agyMemPlugin, 'plugin.json'), JSON.stringify({ name: 'agy-memory' }));
  fs.writeFileSync(path.join(agyMemPlugin, 'scripts', 'auto-backup.mjs'), '// mock auto-backup\n');
  fs.writeFileSync(path.join(agyMemPlugin, 'scripts', 'mcp-server.mjs'), '// mock mcp-server\n');
  fs.writeFileSync(
    path.join(agyMemPlugin, 'mcp_config.json'),
    JSON.stringify({
      mcpServers: {
        'agy-memory': {
          command: nodeExe,
          args: [path.join(agyMemPlugin, 'scripts', 'mcp-server.mjs')],
          env: { AGY_MEMORY_HOME: path.join(homeDir, '.agy-memory') },
        },
      },
    })
  );
  fs.writeFileSync(
    path.join(agyMemPlugin, 'hooks.json'),
    JSON.stringify({
      'agy-memory': {
        SessionStart: [{ type: 'command', command: `${nodeExe} scripts/hook-session-start.mjs` }],
      },
    })
  );

  // agy-ctx-guard 插件
  const ctxPlugin = path.join(pluginsDir, 'agy-ctx-guard');
  fs.mkdirSync(ctxPlugin, { recursive: true });
  fs.writeFileSync(
    path.join(ctxPlugin, 'hooks.json'),
    JSON.stringify({
      'agy-ctx-guard': {
        PreInvocation: [{ type: 'command', command: `${nodeExe} scripts/hook-pre-invocation.mjs` }],
      },
    })
  );

  // gemini-neko-cockpit（含应排除的 runtime_server.json）
  const nekoPlugin = path.join(pluginsDir, 'gemini-neko-cockpit');
  fs.mkdirSync(nekoPlugin, { recursive: true });
  fs.writeFileSync(path.join(nekoPlugin, 'hud_prefs.json'), JSON.stringify({ x: 10 }));
  fs.writeFileSync(path.join(nekoPlugin, 'runtime_server.json'), JSON.stringify({ port: 9999 }));

  // 第 7 号插件 agy-scratchpad（含绝对路径 mcp_config.json 与 ~/.agy-scratchpad 数据）
  const scratchPlugin = path.join(pluginsDir, 'agy-scratchpad');
  fs.mkdirSync(path.join(scratchPlugin, 'scripts'), { recursive: true });
  fs.writeFileSync(path.join(scratchPlugin, 'plugin.json'), JSON.stringify({ name: 'agy-scratchpad' }));
  fs.writeFileSync(
    path.join(scratchPlugin, 'mcp_config.json'),
    JSON.stringify({
      mcpServers: {
        'agy-scratchpad': {
          command: nodeExe,
          args: [path.join(scratchPlugin, 'scripts', 'mcp-server.mjs')],
          env: { AGY_SCRATCHPAD_HOME: path.join(homeDir, '.agy-scratchpad') },
        },
      },
    })
  );
  const scratchDataDir = path.join(homeDir, '.agy-scratchpad');
  fs.mkdirSync(path.join(scratchDataDir, 'notes'), { recursive: true });
  fs.writeFileSync(path.join(scratchDataDir, 'notes', 'idea-1.md'), '# 随笔灵感1\n', 'utf8');
  fs.writeFileSync(path.join(scratchDataDir, 'draft.tmp'), 'should-exclude', 'utf8');

  // .agy-memory 账本（含应排除的 device.json / state.json / backup.log）
  const memDir = path.join(homeDir, '.agy-memory');
  fs.mkdirSync(path.join(memDir, 'memories'), { recursive: true });
  fs.mkdirSync(path.join(memDir, 'topics'), { recursive: true });
  fs.writeFileSync(path.join(memDir, 'preferences.md'), '# 偏好\n- 简体中文\n', 'utf8');
  fs.writeFileSync(path.join(memDir, 'projects.md'), '## [演示项目]\n- 现状：OK\n', 'utf8');
  fs.writeFileSync(
    path.join(memDir, 'memories', 'd-host1.jsonl'),
    JSON.stringify({ id: 'mem-1', summary: '主机测试记忆' }) + '\n',
    'utf8'
  );
  fs.writeFileSync(path.join(memDir, 'topics', '中文主题.md'), '# 中文主题\n内容\n', 'utf8');
  fs.writeFileSync(path.join(memDir, 'device.json'), '{"deviceId":"d-host1"}', 'utf8');
  fs.writeFileSync(path.join(memDir, 'state.json'), '{"onboardingShown":true}', 'utf8');
  fs.writeFileSync(path.join(memDir, 'backup.log'), 'log line\n', 'utf8');

  // rclone.conf
  const rcloneDir = path.join(appData, 'rclone');
  fs.mkdirSync(rcloneDir, { recursive: true });
  fs.writeFileSync(
    path.join(rcloneDir, 'rclone.conf'),
    '[gdrive]\ntype = drive\ntoken = {"access_token":"SECRET_RCLONE_ACCESS_TOKEN_123456"}\n',
    'utf8'
  );

  // 汉化目录（含应排除的 backups/）
  const locDir = path.join(localAppData, 'AntigravityChineseLocalization');
  fs.mkdirSync(path.join(locDir, 'scripts'), { recursive: true });
  fs.mkdirSync(path.join(locDir, 'backups'), { recursive: true });
  fs.writeFileSync(path.join(locDir, '一键更新汉化.bat'), 'echo ok', 'utf8');
  fs.writeFileSync(path.join(locDir, 'backups', 'app.asar.bak'), 'BIG_BAK', 'utf8');

  return {
    env: {
      homeDir,
      localAppData,
      appData,
      nodeExe,
      hostName: 'MAIN-PC',
      userName: 'alice',
      platform: 'win32',
    },
    rcloneExe,
  };
}

test('crypto-vault: JSON 与二进制加解密往返、错误口令与篡改密文均拒绝', () => {
  const payload = { secret: 'ghp_test_token_abcdefg', nested: [1, 2, 3] };
  const env = encryptJson(payload, 'pass-123');
  assert.deepEqual(decryptJson(env, 'pass-123'), payload);

  assert.throws(() => decryptJson(env, 'wrong-pass'), /口令错误|解密失败/);

  const tampered = { ...env, ciphertext: Buffer.from('corrupted').toString('base64') };
  assert.throws(() => decryptJson(tampered, 'pass-123'), /解密失败/);

  const rawBuf = Buffer.from('随身哈基米二进制测试内容', 'utf8');
  const encBuf = encryptBuffer(rawBuf, 'pass-123');
  assert.deepEqual(decryptBuffer(encBuf, 'pass-123'), rawBuf);
  assert.throws(() => decryptBuffer(encBuf, 'bad-pass'), /解密失败/);

  const flipped = Buffer.from(encBuf);
  flipped[flipped.length - 1] ^= 0xff;
  assert.throws(() => decryptBuffer(flipped, 'pass-123'), /解密失败/);
});

test('bundle: 中文文件名归档往返、SHA-256 篡改检测与路径穿越拦截', () => {
  const dir = makeTempDir('agyp-bundle-');
  try {
    const srcDir = path.join(dir, 'src');
    const outDir = path.join(dir, 'out');
    fs.mkdirSync(path.join(srcDir, '中文子目录'), { recursive: true });
    fs.writeFileSync(path.join(srcDir, '中文子目录', '笔记说明.md'), '测试中文内容 🚀', 'utf8');
    fs.writeFileSync(path.join(srcDir, '忽略.tmp'), 'skip', 'utf8');

    const entries = collectDirEntries(srcDir, { prefix: 'root', excludeNames: ['忽略.tmp'] });
    assert.equal(entries.length, 1);
    assert.equal(entries[0].relPath, 'root/中文子目录/笔记说明.md');

    const packed = packEntriesToBuffer(entries, { tag: 'v1' });
    const res = extractBundleToDir(packed, outDir);
    assert.equal(res.count, 1);
    assert.equal(
      fs.readFileSync(path.join(outDir, 'root', '中文子目录', '笔记说明.md'), 'utf8'),
      '测试中文内容 🚀'
    );

    assert.throws(
      () => packEntriesToBuffer([{ relPath: '../escape.txt', data: 'bad' }]),
      /路径穿越/
    );
    assert.throws(
      () => packEntriesToBuffer([{ relPath: 'C:\\Windows\\system32\\x', data: 'bad' }]),
      /非法/
    );

    // 验证内容校验防篡改
    const unpacked = unpackBufferToEntries(packed);
    assert.equal(unpacked.meta.tag, 'v1');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('paths: 路径模板化与异机 MCP 解析自动跳过不存在的外部服务', () => {
  const dir = makeTempDir('agyp-paths-');
  try {
    const hostEnv = {
      homeDir: 'C:\\Users\\SourceUser',
      localAppData: 'C:\\Users\\SourceUser\\AppData\\Local',
      appData: 'C:\\Users\\SourceUser\\AppData\\Roaming',
      nodeExe: 'C:\\Program Files\\nodejs\\node.exe',
    };

    assert.equal(
      templatizePath('C:\\Users\\SourceUser\\.dsh-baton\\server.mjs', hostEnv),
      '{{USERPROFILE}}/.dsh-baton/server.mjs'
    );
    assert.equal(templatizePath('C:\\Program Files\\nodejs\\node.exe', hostEnv), '{{NODE_EXE}}');

    const targetHome = path.join(dir, 'target-home');
    const existingScript = path.join(targetHome, '.valid-mcp', 'index.mjs');
    fs.mkdirSync(path.dirname(existingScript), { recursive: true });
    fs.writeFileSync(existingScript, '// ok', 'utf8');

    const targetEnv = {
      homeDir: targetHome,
      localAppData: path.join(dir, 'local'),
      appData: path.join(dir, 'roaming'),
      nodeExe: process.execPath,
    };

    const tpl = templatizeMcpConfig(
      {
        mcpServers: {
          missingOne: {
            command: hostEnv.nodeExe,
            args: ['C:\\Users\\SourceUser\\.dsh-baton\\server.mjs'],
          },
          presentOne: {
            command: hostEnv.nodeExe,
            args: ['C:\\Users\\SourceUser\\.valid-mcp\\index.mjs', '--flag'],
          },
        },
      },
      hostEnv
    );

    assert.equal(tpl.mcpServers.missingOne.command, '{{NODE_EXE}}');
    const resolved = resolveMcpConfig(tpl, targetEnv, { checkExists: true });
    assert.equal(Boolean(resolved.config.mcpServers.missingOne), false);
    assert.equal(Boolean(resolved.config.mcpServers.presentOne), true);
    assert.equal(resolved.skippedServers.length, 1);
    assert.equal(resolved.skippedServers[0].name, 'missingOne');
    assert.equal(
      resolveTemplatedPath('{{USERPROFILE}}/.agy-memory', targetEnv),
      path.join(targetHome, '.agy-memory')
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('端到端借机模式仿真: 打包 -> 零明文校验 -> 朋友电脑降临 -> 防重入双锁 -> 增量回存与 100% 清痕还原', () => {
  const dir = makeTempDir('agyp-guest-e2e-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'MyStrongPocketPassword!';
    const secretPat = 'ghp_FAKE_SUPER_SECRET_PAT_987654321';

    // 1. 打包到 U 盘（含便携 runtime）
    const discovered = discoverLocalProfile(mainHost.env);
    assert.equal(discovered.assets.plugins.includes('agy-memory'), true);
    assert.equal(discovered.assets.rcloneConf, true);

    const manifest = createDefaultManifest();
    manifest.repos.memoryData.repo = 'https://github.com/example/agy-memory-data.git';
    const packRes = packPocket({
      manifest,
      secrets: { githubToken: secretPat },
      passphrase,
      destDir: pocketDir,
      includeRuntime: true,
      runtimeSources: {
        nodeExe: mainHost.env.nodeExe,
        rcloneExe: mainHost.rcloneExe,
      },
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });
    assert.equal(packRes.ok, true);
    assert.equal(fs.existsSync(path.join(pocketDir, '01-一键降临（永久换机或临时借机）.bat')), true);
    assert.equal(fs.existsSync(path.join(pocketDir, '02-借机结束一键清痕还原.bat')), true);
    assert.equal(fs.existsSync(path.join(pocketDir, 'runtime', 'node.exe')), true);
    assert.equal(fs.existsSync(path.join(pocketDir, 'runtime', 'rclone.exe')), true);

    // 确认 runtime_server.json、device.json、backups/ 均未被打包进去
    const encSnap = decryptBuffer(
      fs.readFileSync(path.join(pocketDir, 'vault', 'snapshot.agyp.enc')),
      passphrase
    );
    const snapEntries = unpackBufferToEntries(encSnap).entries.map((e) => e.relPath);
    assert.equal(snapEntries.some((p) => p.endsWith('runtime_server.json')), false);
    assert.equal(snapEntries.some((p) => p.endsWith('device.json')), false);
    assert.equal(snapEntries.some((p) => p.endsWith('draft.tmp')), false);
    assert.equal(snapEntries.some((p) => p.includes('localization/backups/')), false);
    assert.equal(snapEntries.includes('memory/topics/中文主题.md'), true);
    assert.equal(snapEntries.includes('extra-data/agy-scratchpad/notes/idea-1.md'), true);

    // 2. 构造朋友电脑（有朋友自己的 config.json 与 1 个原有插件，无 node_modules，无 .agy-memory）
    const friendRoot = path.join(dir, 'friend-pc');
    const friendEnv = {
      homeDir: path.join(friendRoot, 'home'),
      localAppData: path.join(friendRoot, 'local'),
      appData: path.join(friendRoot, 'roaming'),
      nodeExe: path.join(friendRoot, 'missing-system-node.exe'), // 故意缺失系统 node，验证自动回退 U 盘便携 node
      hostName: 'FRIEND-PC',
      userName: 'bob',
      platform: 'win32',
    };
    const friendGeminiCfg = path.join(friendEnv.homeDir, '.gemini', 'config');
    const friendPluginDir = path.join(friendGeminiCfg, 'plugins', 'friend-custom-plugin');
    fs.mkdirSync(friendPluginDir, { recursive: true });
    const friendOriginalConfig = JSON.stringify(
      { userSettings: { themeMode: 'THEME_MODE_DARK', friendFlag: 42 } },
      null,
      2
    );
    fs.writeFileSync(path.join(friendGeminiCfg, 'config.json'), friendOriginalConfig, 'utf8');
    fs.writeFileSync(path.join(friendPluginDir, 'plugin.json'), '{"name":"friend-custom-plugin"}', 'utf8');

    // 3. 在朋友电脑以借机模式降临（离线快照模式模拟无网，或模拟 git 失败自动降级）
    const descendRes = descendPocket({
      pocketDir,
      passphrase,
      mode: 'guest',
      source: 'auto',
      env: friendEnv,
      gitRunner: () => ({ ok: false, stderr: 'offline' }),
    });
    assert.equal(descendRes.mode, 'guest');
    assert.equal(descendRes.memorySource, 'offline-snapshot');
    assert.equal(descendRes.hostLocked, true);
    assert.equal(descendRes.rcloneRestored, false);
    assert.equal(descendRes.scheduledTaskRegistered, false);
    assert.equal(descendRes.localizationRestored, false);
    // 验证回退使用 U 盘便携 node.exe 并重写 agy-memory / agy-ctx-guard 路径
    assert.equal(descendRes.targetNodeExe, path.join(pocketDir, 'runtime', 'node.exe'));
    const rewiredAgyMcp = JSON.parse(
      fs.readFileSync(
        path.join(friendGeminiCfg, 'plugins', 'agy-memory', 'mcp_config.json'),
        'utf8'
      )
    );
    assert.equal(
      rewiredAgyMcp.mcpServers['agy-memory'].command,
      path.join(pocketDir, 'runtime', 'node.exe')
    );
    assert.equal(
      rewiredAgyMcp.mcpServers['agy-memory'].env.AGY_MEMORY_HOME,
      path.join(friendEnv.homeDir, '.agy-memory')
    );

    // 验证第 7 号插件 agy-scratchpad 的 mcp_config.json 也被通用重写且数据目录恢复
    const rewiredScratchMcp = JSON.parse(
      fs.readFileSync(
        path.join(friendGeminiCfg, 'plugins', 'agy-scratchpad', 'mcp_config.json'),
        'utf8'
      )
    );
    assert.equal(
      rewiredScratchMcp.mcpServers['agy-scratchpad'].command,
      path.join(pocketDir, 'runtime', 'node.exe')
    );
    assert.equal(
      rewiredScratchMcp.mcpServers['agy-scratchpad'].args[0],
      path.join(friendGeminiCfg, 'plugins', 'agy-scratchpad', 'scripts', 'mcp-server.mjs')
    );
    assert.equal(
      rewiredScratchMcp.mcpServers['agy-scratchpad'].env.AGY_SCRATCHPAD_HOME,
      path.join(friendEnv.homeDir, '.agy-scratchpad')
    );
    assert.equal(
      fs.readFileSync(path.join(friendEnv.homeDir, '.agy-scratchpad', 'notes', 'idea-1.md'), 'utf8'),
      '# 随笔灵感1\n'
    );

    // 验证缺少 dsh-baton 的朋友电脑自动跳过了该外部 MCP，保留了 portable-tool
    assert.equal(descendRes.skippedMcpServers.some((s) => s.name === 'dsh-baton'), true);
    const friendMcpNow = JSON.parse(
      fs.readFileSync(path.join(friendGeminiCfg, 'mcp_config.json'), 'utf8')
    );
    assert.equal(Boolean(friendMcpNow.mcpServers['dsh-baton']), false);
    assert.equal(Boolean(friendMcpNow.mcpServers['portable-tool']), true);

    // 验证朋友电脑绝没有写入 rclone.conf 或汉化目录
    assert.equal(fs.existsSync(path.join(friendEnv.appData, 'rclone', 'rclone.conf')), false);
    assert.equal(
      fs.existsSync(path.join(friendEnv.localAppData, 'AntigravityChineseLocalization')),
      false
    );

    // 4. 验证防重入双锁：再次降临必须报错拒绝覆盖宿主原备
    assert.throws(
      () =>
        descendPocket({
          pocketDir,
          passphrase,
          mode: 'guest',
          env: friendEnv,
        }),
      /借机降临锁定状态|拒绝二次覆盖/
    );

    // 5. 模拟在朋友电脑写了一条新记忆和一条新灵感随笔
    fs.writeFileSync(
      path.join(friendEnv.homeDir, '.agy-memory', 'memories', 'guest-new.jsonl'),
      JSON.stringify({ id: 'mem-guest-1', summary: '借机期间的新灵感' }) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(friendEnv.homeDir, '.agy-scratchpad', 'notes', 'idea-guest.md'),
      '# 借机新随笔\n',
      'utf8'
    );

    // 6. 执行借机结束一键清痕还原
    const cleanRes = restoreHostAndClean({
      pocketDir,
      passphrase,
      env: friendEnv,
    });
    assert.equal(cleanRes.ok, true);
    assert.equal(Boolean(cleanRes.deltaSavedPath && fs.existsSync(cleanRes.deltaSavedPath)), true);

    // 验证增量记忆解密后包含刚才的新灵感与新随笔
    const deltaEntries = unpackBufferToEntries(
      decryptBuffer(fs.readFileSync(cleanRes.deltaSavedPath), passphrase)
    ).entries;
    assert.equal(
      deltaEntries.some((e) => e.relPath === 'memory/memories/guest-new.jsonl'),
      true
    );
    assert.equal(
      deltaEntries.some((e) => e.relPath === 'extra-data/agy-scratchpad/notes/idea-guest.md'),
      true
    );

    // 验证朋友电脑 100% 还原原貌 & 零残留
    assert.equal(fs.readFileSync(path.join(friendGeminiCfg, 'config.json'), 'utf8'), friendOriginalConfig);
    assert.equal(
      fs.readFileSync(path.join(friendPluginDir, 'plugin.json'), 'utf8'),
      '{"name":"friend-custom-plugin"}'
    );
    assert.equal(fs.existsSync(path.join(friendGeminiCfg, 'plugins', 'agy-memory')), false);
    assert.equal(fs.existsSync(path.join(friendGeminiCfg, 'mcp_config.json')), false);
    assert.equal(fs.existsSync(path.join(friendEnv.homeDir, '.agy-memory')), false);
    assert.equal(fs.existsSync(path.join(friendEnv.homeDir, '.agy-scratchpad')), false);
    assert.equal(fs.existsSync(getGuestLockPath(friendEnv)), false);
    assert.equal(fs.existsSync(getActiveSessionPath(pocketDir)), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('端到端永久换机模式仿真: 全量恢复记忆、插件、rclone.conf、汉化套件与计划任务回调', () => {
  const dir = makeTempDir('agyp-perm-e2e-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'PermanentPassword#2026';

    const manifest = createDefaultManifest();
    manifest.repos.memoryData.repo = 'https://github.com/example/agy-memory-data.git';
    packPocket({
      manifest,
      secrets: { githubToken: 'ghp_perm_test_999' },
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    const newRoot = path.join(dir, 'new-pc');
    const newNode = path.join(newRoot, 'bin', 'node.exe');
    fs.mkdirSync(path.dirname(newNode), { recursive: true });
    fs.writeFileSync(newNode, 'NEW_PC_NODE', 'utf8');

    const newEnv = {
      homeDir: path.join(newRoot, 'home'),
      localAppData: path.join(newRoot, 'local'),
      appData: path.join(newRoot, 'roaming'),
      nodeExe: newNode,
      hostName: 'BRAND-NEW-PC',
      userName: 'charlie',
      platform: 'win32',
    };

    let taskArgsReceived = null;
    let gitHeaderSeen = '';
    let gitArgsHadSecret = false;
    const res = descendPocket({
      pocketDir,
      passphrase,
      mode: 'permanent',
      source: 'auto',
      env: newEnv,
      gitRunner: (args, _cwd, extraEnv = {}) => {
        if (args.some((a) => /Authorization:|extraHeader|ghp_/i.test(String(a)))) {
          gitArgsHadSecret = true;
        }
        if (extraEnv?.GIT_CONFIG_KEY_0 === 'http.https://github.com/.extraHeader') {
          gitHeaderSeen = String(extraEnv.GIT_CONFIG_VALUE_0 || '');
        }
        const targetDir = args[args.length - 1];
        fs.mkdirSync(targetDir, { recursive: true });
        fs.writeFileSync(path.join(targetDir, 'preferences.md'), '# live git\n', 'utf8');
        return { ok: true };
      },
      taskRunner: (args) => {
        taskArgsReceived = args;
        return { ok: true };
      },
    });

    assert.equal(res.mode, 'permanent');
    assert.equal(res.memorySource, 'git-live');
    assert.equal(res.rcloneRestored, true);
    assert.equal(res.scheduledTaskRegistered, true);
    assert.equal(res.localizationRestored, true);
    assert.equal(res.hostLocked, false);
    assert.equal(gitArgsHadSecret, false, 'GitHub PAT 不得暴露在 git CLI 参数中');
    assert.match(gitHeaderSeen, /Authorization: Basic /);
    assert.equal(Array.isArray(taskArgsReceived), true);
    assert.equal(taskArgsReceived.includes('AGY-Memory-AutoBackup'), true);
    assert.equal(
      fs.existsSync(path.join(newEnv.appData, 'rclone', 'rclone.conf')),
      true
    );
    assert.equal(
      fs.existsSync(path.join(newEnv.localAppData, 'AntigravityChineseLocalization', '一键更新汉化.bat')),
      true
    );
    assert.equal(fs.existsSync(getGuestLockPath(newEnv)), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('resolveGitBinary: 存在便携 runtime/git 时优先命中，缺失时回退系统 git', () => {
  const dir = makeTempDir('agyp-git-bin-');
  try {
    assert.equal(resolveGitBinary(dir), 'git');
    const portableGit = path.join(dir, 'runtime', 'git', 'cmd', 'git.exe');
    fs.mkdirSync(path.dirname(portableGit), { recursive: true });
    fs.writeFileSync(portableGit, 'FAKE_GIT', 'utf8');
    assert.equal(resolveGitBinary(dir), portableGit);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('install.mjs 与 manifest 读写隔离测试 + 开源脱敏扫描', () => {
  const dir = makeTempDir('agyp-install-');
  try {
    const targetDir = path.join(dir, 'plugins', 'agy-pocket');
    const dataDir = path.join(dir, 'agy-pocket-data');
    installPlugin({ targetDir, dataDir });

    assert.equal(fs.existsSync(path.join(targetDir, 'plugin.json')), true);
    assert.equal(fs.existsSync(path.join(targetDir, 'skills', 'agy-pocket', 'SKILL.md')), true);
    assert.equal(fs.existsSync(path.join(targetDir, 'lib', 'rebirth.mjs')), true);
    assert.equal(fs.existsSync(path.join(targetDir, 'scripts', 'mcp-server.mjs')), true);
    assert.equal(fs.existsSync(path.join(targetDir, 'mcp_config.json')), true);
    assert.equal(fs.existsSync(path.join(targetDir, 'node_modules')), false);
    assert.equal(fs.existsSync(dataDir), true);

    const env = { homeDir: dir };
    const m = createDefaultManifest();
    m.repos.memoryData.repo = 'https://github.com/demo/repo.git';
    writeManifest(m, env);
    const loaded = readManifest(env);
    assert.equal(loaded?.repos.memoryData.repo, 'https://github.com/demo/repo.git');

    // 开源脱敏扫描：确保仓库不含个人隐私路径或硬编码令牌
    const forbiddenPatterns = [
      /C:\\Users\\zhaoz/i,
      /cishengfu/i,
      /ghp_[A-Za-z0-9]{10,}/,
      /github_pat_[A-Za-z0-9_]{10,}/,
      /taotls/i,
    ];
    const checkFiles = [];
    function walk(d) {
      for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
        if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'test' || entry.name === 'ui') continue;
        const abs = path.join(d, entry.name);
        if (entry.isDirectory()) walk(abs);
        else if (entry.isFile()) checkFiles.push(abs);
      }
    }
    walk(REPO_ROOT);
    for (const file of checkFiles) {
      let text = fs.readFileSync(file, 'utf8');
      const base = path.basename(file);
      if (base === 'README.md' || base === 'INSTALL_AGENT.md' || base === 'plugin.json') {
        text = text.replace(
          /https:\/\/github\.com\/cishengfu\/(?:agy-(?:memory|pocket|scratchpad|pulse|ctx-guard|engineer|teacher|porter)|farsight|haji-agy-family)\b/gi,
          ''
        );
      }
      if (base === 'README.md') {
        text = text.replace(
          /https:\/\/raw\.githubusercontent\.com\/cishengfu\/haji-agy-family\/main\/showcase\//gi,
          ''
        );
      }
      if (base === 'plugin.json') {
        text = text
          .replace('"name": "cishengfu"', '"name": "author"')
          .replace('"url": "https://github.com/cishengfu"', '"url": "https://github.com/author"');
      }
      for (const re of forbiddenPatterns) {
        assert.equal(re.test(text), false, `检测到脱敏违禁词 ${re} 于 ${file}`);
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('drives: inspectPocketDir 体检、老包向后兼容、guest-delta 识别与弹出安全拦截', () => {
  const dir = makeTempDir('agyp-drives-');
  try {
    const emptyRes = inspectPocketDir(path.join(dir, 'missing'));
    assert.equal(emptyRes.exists, false);

    // 模拟无 pocket-meta.json 的老包结构
    const oldPocket = path.join(dir, 'old-pocket');
    fs.mkdirSync(path.join(oldPocket, 'vault'), { recursive: true });
    fs.mkdirSync(path.join(oldPocket, 'host-backup'), { recursive: true });
    fs.writeFileSync(path.join(oldPocket, 'vault', 'vault.enc.json'), '{}', 'utf8');
    fs.writeFileSync(path.join(oldPocket, 'vault', 'snapshot.agyp.enc'), 'RAW', 'utf8');
    fs.writeFileSync(path.join(oldPocket, 'vault', 'guest-delta-20261129-010000.agyp.enc'), 'DELTA', 'utf8');
    fs.writeFileSync(
      path.join(oldPocket, 'host-backup', 'active-session.json'),
      JSON.stringify({ hostName: 'FRIEND-PC', createdAt: '2026-11-29T00:00:00Z', backupFile: 'x.agyp' }),
      'utf8'
    );

    const inspected = inspectPocketDir(oldPocket);
    assert.equal(inspected.exists, true);
    assert.equal(inspected.hasVault, true);
    assert.equal(inspected.hasSnapshot, true);
    assert.equal(Boolean(inspected.lastPackedAt), true);
    assert.equal(inspected.guestDeltas.length, 1);
    assert.equal(inspected.activeGuestSession?.hostName, 'FRIEND-PC');

    // 安全拦截：拒绝弹出固定磁盘 C:；并验证 openFolderInExplorer 与 cfgmgr32 弹出逻辑
    if (process.platform === 'win32') {
      let spawnArgs = null;
      const openRes = openFolderInExplorer(oldPocket, {
        spawnFn: (bin, args, opts) => {
          spawnArgs = { bin, args, opts };
          return { unref() {} };
        },
      });
      assert.equal(openRes.ok, true);
      assert.equal(spawnArgs?.opts?.windowsHide, false);
      assert.equal(spawnArgs?.args?.[0], oldPocket);

      const mockDiskRunner = () => ({
        ok: true,
        stdout: JSON.stringify([{ DeviceID: 'C:', VolumeName: '系统', DriveType: 3, Size: 100, FreeSpace: 50 }]),
        stderr: '',
      });
      assert.throws(() => ejectRemovableDrive('C:', { psRunner: mockDiskRunner }), /未检测到可移动磁盘|安全拦截/);

      // 模拟可移动 U 盘：弹出成功与占用否决
      let callIdx = 0;
      const ejectSuccessRunner = (script) => {
        if (script.includes('Select-Object DeviceID, VolumeName')) {
          callIdx += 1;
          return {
            ok: true,
            stdout:
              callIdx === 1
                ? JSON.stringify([{ DeviceID: 'Z:', VolumeName: 'USB', DriveType: 2, Size: 1000, FreeSpace: 500 }])
                : '[]',
            stderr: '',
          };
        }
        return {
          ok: true,
          stdout: JSON.stringify({ ok: true, cr: 0, vetoType: 0, vetoName: '', targetId: 'USB\\VID_1&PID_2' }),
          stderr: '',
        };
      };
      const ejOk = ejectRemovableDrive('Z:', { psRunner: ejectSuccessRunner, waitMs: 0 });
      assert.equal(ejOk.ok, true);
      assert.equal(ejOk.ejected, true);

      const ejectVetoRunner = (script) => {
        if (script.includes('Select-Object DeviceID, VolumeName')) {
          return {
            ok: true,
            stdout: JSON.stringify([{ DeviceID: 'Z:', VolumeName: 'USB', DriveType: 2, Size: 1000, FreeSpace: 500 }]),
            stderr: '',
          };
        }
        return {
          ok: true,
          stdout: JSON.stringify({ ok: false, cr: 23, vetoType: 6, vetoName: 'explorer.exe' }),
          stderr: '',
        };
      };
      const ejVeto = ejectRemovableDrive('Z:', { psRunner: ejectVetoRunner, waitMs: 0 });
      assert.equal(ejVeto.ok, false);
      assert.equal(ejVeto.message.includes('explorer.exe'), true);
    }

    // 可写性探针：正常目录可写，只读 vault.enc.json 应检出 writable=false
    assert.equal(checkDirWritable(oldPocket).writable, true);
    const encPath = path.join(oldPocket, 'vault', 'vault.enc.json');
    fs.chmodSync(encPath, 0o444);
    try {
      const ro = checkDirWritable(oldPocket);
      assert.equal(ro.writable, false);
      assert.equal(ro.blockedPath, encPath);
    } finally {
      fs.chmodSync(encPath, 0o666);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('collector: packPocket 连续两次打包原地更新 engine 并清理多余旧文件', () => {
  const dir = makeTempDir('agyp-inplace-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const manifest = createDefaultManifest();
    const passphrase = 'InPlaceSyncPassword!1';

    packPocket({ manifest, passphrase, destDir: pocketDir, sourceRoot: REPO_ROOT, env: mainHost.env });
    const staleFile = path.join(pocketDir, 'engine', 'lib', 'obsolete-old.mjs');
    const staleScript = path.join(pocketDir, 'engine', 'scripts', 'obsolete-script.mjs');
    fs.writeFileSync(staleFile, '// should remove', 'utf8');
    fs.writeFileSync(staleScript, '// should remove', 'utf8');

    packPocket({ manifest, passphrase, destDir: pocketDir, sourceRoot: REPO_ROOT, env: mainHost.env });
    assert.equal(fs.existsSync(staleFile), false);
    assert.equal(fs.existsSync(staleScript), false);
    assert.equal(fs.existsSync(path.join(pocketDir, 'engine', 'lib', 'collector.mjs')), true);
    assert.equal(fs.existsSync(path.join(pocketDir, 'engine', 'scripts', 'pocket-runner.mjs')), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('keychain: Windows DPAPI 加密记住与清除往返，且磁盘文件不含明文口令', () => {
  if (process.platform !== 'win32') return;
  const dir = makeTempDir('agyp-keychain-');
  try {
    const env = { homeDir: dir, platform: 'win32' };
    const secret = 'PocketDPAPI#中文口令_2026!';
    assert.equal(hasSavedPassphrase(env), false);

    savePassphraseDpapi(secret, env);
    assert.equal(hasSavedPassphrase(env), true);

    const rawOnDisk = fs.readFileSync(getKeychainPath(env), 'utf8');
    assert.equal(rawOnDisk.includes(secret), false);
    assert.equal(loadPassphraseDpapi(env), secret);

    clearSavedPassphrase(env);
    assert.equal(hasSavedPassphrase(env), false);
    assert.equal(loadPassphraseDpapi(env), '');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('panel-service: 无盘提示、新改动检测、口令防呆拦截、验包零泄漏与借机锁拦截', () => {
  const dir = makeTempDir('agyp-panel-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb', 'AGY-Pocket');
    const passphrase = 'PanelSecretPassword!99';
    const secretPat = 'ghp_PANEL_TEST_SECRET_TOKEN_XYZ12345';
    const noDrivesRunner = () => ({ ok: true, stdout: '[]', stderr: '' });

    // 1. 未插 U 盘态
    const noUsb = buildPanelStatus({
      env: mainHost.env,
      psRunner: noDrivesRunner,
      ghTokenReader: () => '',
      exeProbe: () => '',
    });
    assert.equal(noUsb.statusLevel, 'no_usb');
    assert.equal(noUsb.drives.length, 0);

    const mockRemovableInspector = () => ({
      supported: true,
      deviceId: 'J:',
      driveType: 2,
      volumeName: 'TEST_USB',
      isRemovable: true,
      isFixedDrive: false,
      isSystemDrive: false,
    });

    // 2. 首次从面板同步（包含写入 pocket-meta.json）
    const sync1 = syncPocketFromPanel({
      destDir: pocketDir,
      passphrase,
      withRuntime: true,
      useGhToken: true,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
      ghTokenReader: () => secretPat,
      exeProbe: () => mainHost.rcloneExe,
      driveInspector: mockRemovableInspector,
    });
    assert.equal(sync1.ok, true);
    assert.equal(sync1.manifestAutoCreated, true);
    assert.equal(fs.existsSync(path.join(pocketDir, 'vault', 'pocket-meta.json')), true);

    // 3. 修改本机记忆文件后，detectLocalChanges 应捕获改动
    const memFile = path.join(mainHost.env.homeDir, '.agy-memory', 'memories', 'd-host1.jsonl');
    const futureMs = Date.now() + 15000;
    fs.writeFileSync(memFile, JSON.stringify({ id: 'mem-2', summary: '新改动' }) + '\n', 'utf8');
    fs.utimesSync(memFile, new Date(futureMs), new Date(futureMs));

    const statusAfterEdit = buildPanelStatus({
      destDir: pocketDir,
      env: mainHost.env,
      psRunner: noDrivesRunner,
      ghTokenReader: () => '',
      exeProbe: () => '',
    });
    assert.equal(statusAfterEdit.statusLevel, 'changes_pending');
    assert.equal(statusAfterEdit.selectedPocket.localChanges.changedCategories.some((c) => c.id === 'memoryData'), true);

    // 4. 口令防呆校验：输错口令拒绝覆盖且原包保持完好
    const mismatchRes = syncPocketFromPanel({
      destDir: pocketDir,
      passphrase: 'WrongPassword!',
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
      ghTokenReader: () => '',
      exeProbe: () => '',
      driveInspector: mockRemovableInspector,
    });
    assert.equal(mismatchRes.ok, false);
    assert.equal(mismatchRes.code, 'PASSPHRASE_MISMATCH');

    // 用原口令仍可正常验包，且返回值不含任何明文凭证
    const verifyRes = verifyPocketVault({
      pocketDir,
      passphrase,
      env: mainHost.env,
    });
    assert.equal(verifyRes.ok, true);
    assert.equal(verifyRes.hasGithubToken, true);
    assert.equal(verifyRes.hasRcloneConf, true);
    assert.equal(verifyRes.plugins.includes('agy-memory'), true);
    const verifyJson = JSON.stringify(verifyRes);
    assert.equal(verifyJson.includes(secretPat), false);
    assert.equal(verifyJson.includes('SECRET_RCLONE_ACCESS_TOKEN_123456'), false);
    assert.equal(verifyJson.includes(passphrase), false);

    // 5. 确认更换新口令覆盖成功
    const newPass = 'NewPassphrase!2026';
    const forceRes = syncPocketFromPanel({
      destDir: pocketDir,
      passphrase: newPass,
      allowPassphraseChange: true,
      useGhToken: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
      ghTokenReader: () => '',
      exeProbe: () => '',
      driveInspector: mockRemovableInspector,
    });
    assert.equal(forceRes.ok, true);
    assert.equal(verifyPocketVault({ pocketDir, passphrase: newPass, env: mainHost.env }).ok, true);

    // 6. 可视化清单保存不丢失原有 repos 与 excludes
    const savedManifest = saveManifestFromPanel({ localizationEnabled: false }, mainHost.env);
    assert.equal(savedManifest.manifest.capture.localization.enabled, false);
    assert.equal(Array.isArray(savedManifest.manifest.excludes.memoryFiles), true);

    // 7. 借机锁态拦截写入
    fs.writeFileSync(getGuestLockPath(mainHost.env), JSON.stringify({ hostName: 'FRIEND-PC' }), 'utf8');
    const guestBlocked = syncPocketFromPanel({
      destDir: pocketDir,
      passphrase: newPass,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
      driveInspector: mockRemovableInspector,
    });
    assert.equal(guestBlocked.ok, false);
    assert.equal(guestBlocked.code, 'GUEST_LOCKED');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('mcp-server: initialize / tools/list / resources/read / pocket_status JSON-RPC 冒烟测试', () => {
  const uiHtmlPath = path.join(REPO_ROOT, 'ui', 'pocket.html');
  assert.equal(fs.existsSync(uiHtmlPath), true, '运行单测前需先执行 npm run build:ui 生成 ui/pocket.html');

  const dir = makeTempDir('agyp-mcp-');
  try {
    const requests = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
      { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
      { jsonrpc: '2.0', id: 3, method: 'resources/read', params: { uri: 'ui://agy-pocket/panel.html' } },
      { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'pocket_status', arguments: {} } },
    ].map((x) => JSON.stringify(x)).join('\n') + '\n';

    const res = spawnSync(process.execPath, [path.join(REPO_ROOT, 'scripts', 'mcp-server.mjs')], {
      input: requests,
      encoding: 'utf8',
      windowsHide: true,
      env: { ...process.env, USERPROFILE: dir, HOME: dir },
      timeout: 10000,
    });

    assert.equal(res.status, 0, `MCP Server stderr: ${res.stderr}`);
    const lines = String(res.stdout || '').trim().split(/\r?\n/).map((l) => JSON.parse(l));
    assert.equal(lines.length, 4);

    const tools = lines[1].result.tools;
    const panelTool = tools.find((t) => t.name === 'pocket_panel');
    assert.equal(panelTool?._meta?.ui?.resourceUri, 'ui://agy-pocket/panel.html');
    assert.equal(panelTool?._meta?.['com.google.antigravity/ui']?.entrypoints?.length, 2);
    const uiSyncTool = tools.find((t) => t.name === 'pocket_ui_sync');
    assert.deepEqual(uiSyncTool?._meta?.ui?.visibility, ['app']);

    const htmlText = lines[2].result.contents[0].text;
    assert.equal(htmlText.includes('随身哈基米'), true);
    assert.equal(Buffer.byteLength(htmlText, 'utf8') < 1024 * 1024, true);

    const statusText = lines[3].result.content[0].text;
    assert.equal(statusText.includes('随身哈基米状态'), true);
    const uiMergeTool = tools.find((t) => t.name === 'pocket_ui_merge_deltas');
    assert.deepEqual(uiMergeTool?._meta?.ui?.visibility, ['app']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function writeEncryptedDeltaFile(pocketDir, fileName, entries, meta, passphrase) {
  const vaultDir = path.join(pocketDir, 'vault');
  fs.mkdirSync(vaultDir, { recursive: true });
  const buf = packEntriesToBuffer(entries, meta);
  const enc = encryptBuffer(buf, passphrase);
  const outPath = path.join(vaultDir, fileName);
  fs.writeFileSync(outPath, enc);
  return outPath;
}

test('delta-merge: 核心去重合并、墓碑事件、防杂文件、.pre-merge.bak、冲突保留与 Git 容错', () => {
  const dir = makeTempDir('agyp-merge-core-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb', 'AGY-Pocket');
    const passphrase = 'MergeTestPassword!2026';
    const memDir = path.join(mainHost.env.homeDir, '.agy-memory');
    const scratchNotesDir = path.join(mainHost.env.homeDir, '.agy-scratchpad', 'notes');

    // 给主力机补充更丰富基线数据
    fs.mkdirSync(path.join(memDir, '.git'), { recursive: true });
    fs.writeFileSync(
      path.join(memDir, 'preferences.md'),
      '# 跨工作区协作偏好\n\n- 沟通语言 — 简体中文（更新：2026-11-27）\n- 代码风格 — 保持函数简洁（更新：2026-11-28）\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(memDir, 'projects.md'),
      [
        '# 跨工作区项目地图',
        '',
        '## [演示项目]',
        '- **现状**：主力机旧状态',
        '- **更新时间**：2026-11-27 10:00',
        '',
        '## [主力更新项目]',
        '- **现状**：主力机刚更新过的新状态',
        '- **更新时间**：2026-11-29 01:30',
        '',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(memDir, 'topics', '中文主题.md'),
      '---\ntitle: 中文主题\nupdated: 2026-11-27\n---\n\n主力机旧主题正文\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(memDir, 'topics', '同日冲突主题.md'),
      '---\ntitle: 同日冲突主题\nupdated: 2026-11-29\n---\n\n主力机版本段落A\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(scratchNotesDir, 'idea-1.md'),
      [
        '---',
        'id: "idea-1"',
        'title: "随笔灵感1"',
        'status: "pending"',
        'updatedAt: "2026-11-27T10:00:00+08:00"',
        '---',
        '',
        '旧版随笔正文',
      ].join('\n') + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(scratchNotesDir, 'idea-local-newer.md'),
      [
        '---',
        'id: "idea-local-newer"',
        'title: "主力较新随笔"',
        'status: "discussing"',
        'updatedAt: "2026-11-29T02:00:00+08:00"',
        '---',
        '',
        '主力机最新补充内容',
      ].join('\n') + '\n',
      'utf8'
    );

    const origDeviceJson = fs.readFileSync(path.join(memDir, 'device.json'), 'utf8');
    const origStateJson = fs.readFileSync(path.join(memDir, 'state.json'), 'utf8');

    // 构造第 1 份借机增量包
    writeEncryptedDeltaFile(
      pocketDir,
      'guest-delta-20261129-001000.agyp.enc',
      [
        {
          relPath: 'memory/memories/d-host1.jsonl',
          data: JSON.stringify({ id: 'mem-1', summary: '主机测试记忆' }) + '\n',
        },
        {
          relPath: 'memory/memories/d-guestA.jsonl',
          data: [
            JSON.stringify({ id: 'mem-g1', workspace: 'demo', summary: '借机新增第一条' }),
            JSON.stringify({ type: 'forget', targetId: 'mem-1', ts: '2026-11-29T00:05:00+08:00', reason: '借机已废弃' }),
          ].join('\n') + '\n',
        },
        {
          relPath: 'memory/device.json',
          data: '{"deviceId":"d-guestA-pollute"}',
        },
        {
          relPath: 'memory/state.json',
          data: '{"onboardingShown":false}',
        },
        {
          relPath: 'memory/projects.md',
          data: [
            '## [演示项目]',
            '- **现状**：借机第1次更新',
            '- **更新时间**：2026-11-28 12:00',
            '',
            '## [主力更新项目]',
            '- **现状**：借机较旧版本不应覆盖',
            '- **更新时间**：2026-11-28 20:00',
            '',
          ].join('\n'),
        },
      ],
      { capturedAt: '2026-11-29T00:10:00Z', fromGuestHost: 'GUEST-A' },
      passphrase
    );

    // 构造第 2 份更新的借机增量包（覆盖第1份中同项目较旧版本、新增第2条记忆、更新随笔与主题页）
    writeEncryptedDeltaFile(
      pocketDir,
      'guest-delta-20261129-010000.agyp.enc',
      [
        {
          relPath: 'memory/memories/d-guestA.jsonl',
          data: [
            JSON.stringify({ id: 'mem-g1', workspace: 'demo', summary: '借机新增第一条' }), // 跨包重复 id
            JSON.stringify({ id: 'mem-g2', workspace: 'demo', summary: '借机新增第二条' }),
            JSON.stringify({ type: 'forget', targetId: 'mem-1', ts: '2026-11-29T00:05:00+08:00', reason: '借机已废弃' }), // 跨包重复事件
          ].join('\n') + '\n',
        },
        {
          relPath: 'memory/projects.md',
          data: [
            '## [演示项目]',
            '- **现状**：借机第2次最新状态',
            '- **更新时间**：2026-11-29 00:50',
            '',
            '## [借机新开项目]',
            '- **现状**：全新工作区',
            '- **更新时间**：2026-11-29 00:55',
            '',
          ].join('\n'),
        },
        {
          relPath: 'memory/preferences.md',
          data: [
            '- 沟通语言 — 简体中文（更新：2026-11-27）',
            '- 代码风格 — 保持函数简洁与单测全绿（更新：2026-11-29）',
            '- 睡前收尾 — 写完再睡（更新：2026-11-29）',
          ].join('\n') + '\n',
        },
        {
          relPath: 'memory/topics/中文主题.md',
          data: '---\ntitle: 中文主题\nupdated: 2026-11-29\n---\n\n借机扩写后的最新主题正文\n',
        },
        {
          relPath: 'memory/topics/同日冲突主题.md',
          data: '---\ntitle: 同日冲突主题\nupdated: 2026-11-29\n---\n\n借机版本另一段话B\n',
        },
        {
          relPath: 'memory/topics/全新主题.md',
          data: '---\ntitle: 全新主题\nupdated: 2026-11-29\n---\n\n借机新建主题\n',
        },
        {
          relPath: 'extra-data/agy-scratchpad/notes/idea-1.md',
          data: '---\nid: "idea-1"\ntitle: "随笔灵感1"\nupdatedAt: "2026-11-29T00:40:00+08:00"\n---\n\n借机更新后的随笔正文\n',
        },
        {
          relPath: 'extra-data/agy-scratchpad/notes/idea-local-newer.md',
          data: '---\nid: "idea-local-newer"\ntitle: "主力较新随笔"\nupdatedAt: "2026-11-28T10:00:00+08:00"\n---\n\n较旧版本不应覆盖\n',
        },
        {
          relPath: 'extra-data/agy-scratchpad/notes/idea-guest-only.md',
          data: '---\nid: "idea-guest-only"\ntitle: "借机新灵感"\nupdatedAt: "2026-11-29T00:45:00+08:00"\n---\n\n全新随笔\n',
        },
      ],
      { capturedAt: '2026-11-29T01:00:00Z', fromGuestHost: 'GUEST-B' },
      passphrase
    );

    // 1. 先跑只读预演，确认绝不修改本地与 U 盘
    const plan = planDeltaMerge({ pocketDir, passphrase, env: mainHost.env });
    assert.equal(plan.ok, true);
    assert.equal(plan.summary.deltaCount, 2);
    assert.equal(plan.summary.memoryRecordsAdd, 2); // mem-g1, mem-g2
    assert.equal(plan.summary.memoryEventsAdd, 1); // forget mem-1
    assert.equal(plan.summary.projectsAdd, 1);
    assert.equal(plan.summary.projectsUpdate, 1);
    assert.equal(plan.summary.preferencesAdd, 1);
    assert.equal(plan.summary.preferencesUpdate, 1);
    assert.equal(plan.summary.topicsAdd, 1);
    assert.equal(plan.summary.topicsUpdate, 1);
    assert.equal(plan.summary.scratchpadAdd, 1);
    assert.equal(plan.summary.scratchpadUpdate, 1);
    assert.equal(plan.summary.conflictsKeptLocal >= 1, true);
    assert.equal(fs.existsSync(path.join(memDir, 'memories', 'd-guestA.jsonl')), false);

    // 2. 真实合并归巢（同时测试 git push 失败不回滚本地数据）
    const gitCalls = [];
    const mergeRes = applyDeltaMerge({
      pocketDir,
      passphrase,
      env: mainHost.env,
      gitPush: true,
      gitRunner: (args) => {
        gitCalls.push(args.join(' '));
        if (args[0] === 'status') return { ok: true, stdout: 'M projects.md\n' };
        if (args[0] === 'push') return { ok: false, stderr: 'network timeout' };
        return { ok: true, stdout: '' };
      },
    });
    assert.equal(mergeRes.ok, true);
    assert.deepEqual(mergeRes.archivedFiles, ['guest-delta-20261129-001000.agyp.enc']);
    assert.match(mergeRes.warnings.join('\n'), /待处理区.*010000/);
    assert.equal(mergeRes.gitSync.attempted, true);
    assert.equal(mergeRes.gitSync.ok, false);
    assert.equal(mergeRes.warnings.some((w) => w.includes('network timeout')), true);
    const addCall = gitCalls.find((c) => c.startsWith('add -- '));
    assert.equal(Boolean(addCall), true);
    assert.equal(addCall.includes(':(literal)projects.md'), true);
    assert.equal(addCall.includes('.pre-merge.bak'), false);
    assert.equal(gitCalls.includes('add -A'), false);

    // 3. 验证主力机落盘内容：device.json/state.json 完好，新增记忆/墓碑精确，无重复
    assert.equal(fs.readFileSync(path.join(memDir, 'device.json'), 'utf8'), origDeviceJson);
    assert.equal(fs.readFileSync(path.join(memDir, 'state.json'), 'utf8'), origStateJson);
    const guestShardLines = fs
      .readFileSync(path.join(memDir, 'memories', 'd-guestA.jsonl'), 'utf8')
      .trim()
      .split(/\r?\n/)
      .map((l) => JSON.parse(l));
    assert.equal(guestShardLines.length, 3); // mem-g1, forget(mem-1), mem-g2

    const projectsNow = fs.readFileSync(path.join(memDir, 'projects.md'), 'utf8');
    assert.equal(projectsNow.includes('借机第2次最新状态'), true);
    assert.equal(projectsNow.includes('主力机刚更新过的新状态'), true);
    assert.equal(projectsNow.includes('借机新开项目'), true);
    assert.equal(fs.existsSync(path.join(memDir, 'projects.md.pre-merge.bak')), true);

    const prefsNow = fs.readFileSync(path.join(memDir, 'preferences.md'), 'utf8');
    assert.equal(prefsNow.includes('保持函数简洁与单测全绿'), true);
    assert.equal(prefsNow.includes('写完再睡'), true);
    assert.equal(fs.existsSync(path.join(memDir, 'preferences.md.pre-merge.bak')), true);

    // 主题页：新旧更新 + 同日冲突保守保留主力机 + .pre-merge.bak
    assert.equal(
      fs.readFileSync(path.join(memDir, 'topics', '中文主题.md'), 'utf8').includes('借机扩写后的最新主题正文'),
      true
    );
    assert.equal(
      fs.readFileSync(path.join(memDir, 'topics', '同日冲突主题.md'), 'utf8').includes('主力机版本段落A'),
      true
    );
    assert.equal(fs.existsSync(path.join(memDir, 'topics', '全新主题.md')), true);
    assert.equal(fs.existsSync(path.join(memDir, 'topics', '中文主题.md.pre-merge.bak')), true);

    // 灵感随笔：更新 + .merge-backups 备份（notes/ 下无 .bak 污染） + 保留主力较新
    assert.equal(
      fs.readFileSync(path.join(scratchNotesDir, 'idea-1.md'), 'utf8').includes('借机更新后的随笔正文'),
      true
    );
    assert.equal(
      fs.readFileSync(path.join(scratchNotesDir, 'idea-local-newer.md'), 'utf8').includes('主力机最新补充内容'),
      true
    );
    assert.equal(fs.existsSync(path.join(scratchNotesDir, 'idea-guest-only.md')), true);
    assert.equal(
      fs.existsSync(path.join(mainHost.env.homeDir, '.agy-scratchpad', '.merge-backups', 'idea-1.pre-merge.bak')),
      true
    );
    assert.equal(
      fs.readdirSync(scratchNotesDir).some((f) => f.endsWith('.bak')),
      false
    );

    // 4. 仅无冲突包归档，重试不重复写入。手工取回冲突稿后，余包才可归档。
    assert.equal(fs.existsSync(path.join(pocketDir, 'vault', 'merged', 'guest-delta-20261129-001000.agyp.enc')), true);
    const pending = path.join(pocketDir, 'vault', 'guest-delta-20261129-010000.agyp.enc');
    const topic = 'memory/topics/同日冲突主题.md';
    const guestDraft = unpackBufferToEntries(decryptBuffer(fs.readFileSync(pending), passphrase))
      .entries.find(entry => entry.relPath === topic);
    assert.match(guestDraft.data.toString(), /借机版本另一段话B/);
    const secondPlan = planDeltaMerge({ pocketDir, passphrase, env: mainHost.env });
    assert.equal(secondPlan.summary.deltaCount, 1);
    assert.equal(secondPlan.summary.totalAdd + secondPlan.summary.totalUpdate, 0);
    assert.equal(secondPlan.summary.conflictsKeptLocal, 1);
    fs.writeFileSync(path.join(memDir, 'topics', '同日冲突主题.md'), guestDraft.data);
    assert.deepEqual(applyDeltaMerge({ pocketDir, passphrase, env: mainHost.env }).archivedFiles, [path.basename(pending)]);
    assert.equal(fs.existsSync(path.join(pocketDir, 'vault', 'merged', path.basename(pending))), true);
    assert.equal(planDeltaMerge({ pocketDir, passphrase, env: mainHost.env }).empty, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('delta-merge: 历史归档自动轮转保留最近 10 份，并支持一键清空防止尾大不掉', () => {
  const dir = makeTempDir('agyp-merge-prune-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb', 'AGY-Pocket');
    const passphrase = 'PrunePassword!2026';
    const mergedDir = path.join(pocketDir, 'vault', 'merged');
    fs.mkdirSync(mergedDir, { recursive: true });

    // 预先放置 12 份历史归档（000001 ~ 000012）
    for (let i = 1; i <= 12; i++) {
      const hh = String(i).padStart(2, '0');
      const name = `guest-delta-20261128-${hh}0000.agyp.enc`;
      fs.writeFileSync(path.join(mergedDir, name), `ARCHIVE_${i}`, 'utf8');
    }

    // 放入 1 份待合并新增量包，执行 merge（默认 keepMerged=10）
    writeEncryptedDeltaFile(
      pocketDir,
      'guest-delta-20261129-020000.agyp.enc',
      [
        {
          relPath: 'memory/memories/d-guestP.jsonl',
          data: JSON.stringify({ id: 'mem-prune-1', summary: '新归档触发轮转' }) + '\n',
        },
      ],
      { capturedAt: '2026-11-29T02:00:00Z', fromGuestHost: 'GUEST-P' },
      passphrase
    );

    const mergeRes = applyDeltaMerge({
      pocketDir,
      passphrase,
      env: mainHost.env,
      keepMerged: 10,
    });
    assert.equal(mergeRes.ok, true);
    assert.equal(mergeRes.prunedMerged.removedFiles.length, 3); // 12 + 1 - 10 = 3 份最老被清
    assert.equal(mergeRes.prunedMerged.remainingCount, 10);
    assert.equal(fs.existsSync(path.join(mergedDir, 'guest-delta-20261128-010000.agyp.enc')), false);
    assert.equal(fs.existsSync(path.join(mergedDir, 'guest-delta-20261129-020000.agyp.enc')), true);

    // 面板/API 一键清空全部历史归档
    const cleanRes = pruneMergedDeltas(pocketDir, { keep: 0 });
    assert.equal(cleanRes.removedFiles.length, 10);
    assert.equal(cleanRes.remainingCount, 0);
    assert.equal(inspectPocketDir(pocketDir).mergedDeltas.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('panel-service: 借机增量预览/合并/清理与借机锁安全拦截', () => {
  const dir = makeTempDir('agyp-panel-merge-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb', 'AGY-Pocket');
    const passphrase = 'PanelMergePass!2026';

    writeEncryptedDeltaFile(
      pocketDir,
      'guest-delta-20261129-030000.agyp.enc',
      [
        {
          relPath: 'memory/memories/d-guestPanel.jsonl',
          data: JSON.stringify({ id: 'mem-panel-1', summary: '面板合并测试记忆' }) + '\n',
        },
      ],
      { capturedAt: '2026-11-29T03:00:00Z', fromGuestHost: 'GUEST-UI' },
      passphrase
    );

    // 1. 缺口令拦截
    assert.throws(
      () => previewGuestDeltasFromPanel({ destDir: pocketDir, env: mainHost.env }),
      (err) => err?.code === 'PASSPHRASE_REQUIRED'
    );
    const noPassMerge = mergeGuestDeltasFromPanel({ destDir: pocketDir, env: mainHost.env });
    assert.equal(noPassMerge.ok, false);
    assert.equal(noPassMerge.code, 'PASSPHRASE_REQUIRED');

    // 2. 借机锁态拦截合并
    const lockPath = getGuestLockPath(mainHost.env);
    fs.writeFileSync(lockPath, JSON.stringify({ hostName: 'FRIEND-PC' }), 'utf8');
    const lockedMerge = mergeGuestDeltasFromPanel({
      destDir: pocketDir,
      passphrase,
      env: mainHost.env,
    });
    assert.equal(lockedMerge.ok, false);
    assert.equal(lockedMerge.code, 'GUEST_LOCKED');
    fs.rmSync(lockPath, { force: true });

    // 3. 正常预览 + 合并 + 清空历史归档，且返回值不暴露 _internalPlan 与明文口令
    const preview = previewGuestDeltasFromPanel({
      destDir: pocketDir,
      passphrase,
      env: mainHost.env,
    });
    assert.equal(preview.ok, true);
    assert.equal(preview.summary.memoryRecordsAdd, 1);
    assert.equal('_internalPlan' in preview, false);

    const merged = mergeGuestDeltasFromPanel({
      destDir: pocketDir,
      passphrase,
      env: mainHost.env,
    });
    assert.equal(merged.ok, true);
    assert.equal(merged.archivedFiles.length, 1);

    const inspected = inspectPocketDir(pocketDir);
    assert.equal(inspected.guestDeltas.length, 0);
    assert.equal(inspected.mergedDeltas.length, 1);

    const cleaned = cleanMergedDeltasFromPanel({ destDir: pocketDir, keep: 0 });
    assert.equal(cleaned.removedFiles.length, 1);
    assert.equal(inspectPocketDir(pocketDir).mergedDeltas.length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('panel-service: buildPanelStatusAsync 并发去重、短缓存命中与强制刷新失效', async () => {
  const dir = makeTempDir('agyp-async-cache-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    invalidatePanelCache({ includeGh: true });

    let psCalls = 0;
    const asyncMockPs = async () => {
      psCalls += 1;
      await new Promise((r) => setTimeout(r, 20));
      return { ok: true, stdout: '[]', stderr: '' };
    };

    // 并发发起 3 次状态请求，应共享同一次在途探测
    const [s1, s2, s3] = await Promise.all([
      buildPanelStatusAsync({
        env: mainHost.env,
        psRunner: asyncMockPs,
        ghTokenReader: () => '',
        useCache: true,
      }),
      buildPanelStatusAsync({
        env: mainHost.env,
        psRunner: asyncMockPs,
        ghTokenReader: () => '',
        useCache: true,
      }),
      buildPanelStatusAsync({
        env: mainHost.env,
        psRunner: asyncMockPs,
        ghTokenReader: () => '',
        useCache: true,
      }),
    ]);
    assert.equal(psCalls, 1);
    assert.equal(s1.statusLevel, 'no_usb');
    assert.equal(s2.statusLevel, 'no_usb');
    assert.equal(s3.statusLevel, 'no_usb');

    // 5 秒内再次调用应直接命中缓存，不拉起新探测
    await buildPanelStatusAsync({
      env: mainHost.env,
      psRunner: asyncMockPs,
      ghTokenReader: () => '',
      useCache: true,
    });
    assert.equal(psCalls, 1);

    // 传入 forceRefresh: true 或 invalidatePanelCache() 应触发新一轮扫描
    await buildPanelStatusAsync({
      env: mainHost.env,
      psRunner: asyncMockPs,
      ghTokenReader: () => '',
      useCache: true,
      forceRefresh: true,
    });
    assert.equal(psCalls, 2);

    invalidatePanelCache();
    await buildPanelStatusAsync({
      env: mainHost.env,
      psRunner: asyncMockPs,
      ghTokenReader: () => '',
      useCache: true,
    });
    assert.equal(psCalls, 3);
  } finally {
    invalidatePanelCache({ includeGh: true });
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('安全审计回归 #1 #2 #4 #5: 宿主原备加密清理、错误口令拦截、中断幂等重试、换账户拦截', () => {
  const dir = makeTempDir('agyp-audit-guest-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'CorrectGuestPass#2026';

    packPocket({
      manifest: mainHost.manifest,
      secrets: { githubToken: 'ghp_FAKE_TOKEN_FOR_AUDIT_1' },
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    const guestRoot = path.join(dir, 'guest-pc');
    const guestHome = path.join(guestRoot, 'home');
    fs.mkdirSync(path.join(guestHome, '.agy-memory', 'memories'), { recursive: true });
    fs.writeFileSync(
      path.join(guestHome, '.agy-memory', 'memories', 'host-secret.jsonl'),
      '{"id":"host-private-1","summary":"friend secret"}\n',
      'utf8'
    );
    const guestEnvA = {
      homeDir: guestHome,
      localAppData: path.join(guestRoot, 'local'),
      appData: path.join(guestRoot, 'roaming'),
      nodeExe: process.execPath,
      hostName: 'SHARED-PC',
      userName: 'friendA',
      platform: 'win32',
    };

    descendPocket({
      pocketDir,
      passphrase,
      mode: 'guest',
      source: 'offline',
      env: guestEnvA,
    });

    // #1：U 盘上的宿主备份必须是加密的，不能包含明文 friend secret
    const hostBackupDir = path.join(pocketDir, 'host-backup');
    const hostBackupFiles = fs.readdirSync(hostBackupDir).filter((f) => f.startsWith('host-'));
    assert.equal(hostBackupFiles.length, 1);
    assert.equal(hostBackupFiles[0].endsWith('.agyp.enc'), true);
    const encHostBuf = fs.readFileSync(path.join(hostBackupDir, hostBackupFiles[0]));
    assert.equal(encHostBuf.includes(Buffer.from('friend secret', 'utf8')), false);

    // #2：同机换账户 B 清痕必须被拒绝
    const guestEnvB = {
      ...guestEnvA,
      homeDir: path.join(guestRoot, 'home-b'),
      userName: 'friendB',
    };
    assert.throws(
      () => restoreHostAndClean({ pocketDir, passphrase, env: guestEnvB }),
      /系统账户不匹配/
    );

    // 借机期间写入一条个人记忆
    fs.writeFileSync(
      path.join(guestHome, '.agy-memory', 'memories', 'guest-new.jsonl'),
      JSON.stringify({ id: 'mem-audit-new', summary: '借机新产出', createdAt: '2026-11-29T10:00:00Z' }) + '\n',
      'utf8'
    );

    // #5：清痕输入错误口令必须报错并拒绝删除工作副本
    assert.throws(
      () => restoreHostAndClean({ pocketDir, passphrase: 'WRONG-PASSWORD', env: guestEnvA }),
      /口令错误|解密失败/
    );
    assert.equal(fs.existsSync(path.join(guestHome, '.agy-memory', 'memories', 'guest-new.jsonl')), true);

    // #4：模拟首次清痕在 deltaStage 持久化后中断（提前已恢复部分现场但会话记录还在），重试不应把宿主记忆打包进新的增量
    const sessionFile = getActiveSessionPath(pocketDir);
    const preSess = JSON.parse(fs.readFileSync(sessionFile, 'utf8'));
    preSess.deltaStage = 'skipped';
    fs.writeFileSync(sessionFile, JSON.stringify(preSess, null, 2), 'utf8');
    fs.writeFileSync(
      path.join(guestHome, '.agy-memory', 'memories', 'host-secret.jsonl'),
      '{"id":"host-private-1","summary":"friend secret"}\n',
      'utf8'
    );
    const retryRes = restoreHostAndClean({ pocketDir, passphrase, env: guestEnvA });
    assert.equal(retryRes.ok, true);
    assert.equal(retryRes.deltaSavedPath, '');
    assert.equal(retryRes.warnings.some((w) => w.includes('中断恢复')), true);
    // 清痕成功后宿主原备已清理，且无明文临时目录残留
    assert.equal(fs.existsSync(path.join(hostBackupDir, hostBackupFiles[0])), false);
    assert.equal(
      fs.existsSync(path.join(guestHome, '.agy-memory', 'memories', 'host-secret.jsonl')),
      true
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('安全审计回归 #1(无口令还原): 借机仅明确放弃保存增量后才可无口令还原宿主', () => {
  const dir = makeTempDir('agyp-audit-nokey-clean-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'MainPass#2026';

    packPocket({
      manifest: mainHost.manifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    const guestHome = path.join(dir, 'guest-home');
    fs.mkdirSync(path.join(guestHome, '.gemini', 'config'), { recursive: true });
    fs.writeFileSync(path.join(guestHome, '.gemini', 'config', 'config.json'), '{"friend":true}\n', 'utf8');
    const guestEnv = {
      homeDir: guestHome,
      localAppData: path.join(dir, 'guest-local'),
      appData: path.join(dir, 'guest-roaming'),
      nodeExe: process.execPath,
      hostName: 'FRIEND-PC',
      userName: 'friend',
      platform: 'win32',
    };

    descendPocket({ pocketDir, passphrase, mode: 'guest', source: 'offline', env: guestEnv });
    assert.throws(() => restoreHostAndClean({ pocketDir, env: guestEnv }), /--discard-delta/);
    const cleanRes = restoreHostAndClean({ pocketDir, env: guestEnv, discardDelta: true });
    assert.equal(cleanRes.ok, true);
    assert.equal(
      JSON.parse(fs.readFileSync(path.join(guestHome, '.gemini', 'config', 'config.json'), 'utf8')).friend,
      true
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('安全审计回归 #3 #6 #7 #8 #9 #14: 并发独占锁、符号链接拦截、extraDataDirs=.、关闭采集开关、借机汉化拒绝与非GitHub不发PAT', () => {
  const dir = makeTempDir('agyp-audit-guards-');
  try {
    // #7：extraDataDirs 包含 "." 必须被拒绝
    assert.throws(
      () => normalizeManifest({ capture: { extraDataDirs: [{ id: 'bad', dirName: '.' }] } }),
      /非法相对名称/
    );

    // #18：非法 KDF 参数在 decryptJson 阶段被拦截
    const enc = encryptJson({ hello: 1 }, 'Pass#123');
    assert.throws(() => decryptJson({ ...enc, kdf: 'none' }, 'Pass#123'), /不支持的保险箱/);
    assert.throws(
      () => decryptJson({ ...enc, kdfParams: { N: 16384, r: 8, p: 0 } }, 'Pass#123'),
      /KDF 参数无效/
    );
    assert.throws(
      () => decryptBufferWithRawKey(encryptBufferWithRawKey(Buffer.from('ok'), Buffer.alloc(32, 1)), Buffer.alloc(32, 2)),
      /密钥不匹配/
    );

    // #3：独占建锁重复调用报错但不破坏既有锁
    const lockEnv = {
      homeDir: path.join(dir, 'lock-home'),
      localAppData: path.join(dir, 'lock-local'),
      appData: path.join(dir, 'lock-roaming'),
      hostName: 'LOCK-PC',
      userName: 'tester',
      platform: 'win32',
    };
    fs.mkdirSync(lockEnv.homeDir, { recursive: true });
    const pocketA = path.join(dir, 'pocket-a');
    snapshotHostBeforeGuest({ pocketDir: pocketA, env: lockEnv });
    assert.throws(() => snapshotHostBeforeGuest({ pocketDir: pocketA, env: lockEnv }), /锁定状态/);

    // #6：符号链接拦截（若系统支持创建目录/文件 symlink 则实测）
    const symHome = path.join(dir, 'sym-home');
    const symCfgDir = path.join(symHome, '.gemini', 'config');
    fs.mkdirSync(symCfgDir, { recursive: true });
    const outsideTarget = path.join(dir, 'outside-shared.json');
    fs.writeFileSync(outsideTarget, '{"shared":true}', 'utf8');
    let symlinkCreated = false;
    try {
      fs.symlinkSync(outsideTarget, path.join(symCfgDir, 'config.json'), 'file');
      symlinkCreated = true;
    } catch {
      // 无管理员/开发者模式权限时跳过符号链接系统调用，不误判失败
    }
    if (symlinkCreated) {
      assert.throws(
        () =>
          snapshotHostBeforeGuest({
            pocketDir: path.join(dir, 'pocket-sym'),
            env: { ...lockEnv, homeDir: symHome },
          }),
        /符号链接/
      );
    }

    // #8 #9 #14：关闭记忆与插件采集时不删目标、借机拒绝 includeLocalization、非 GitHub 远端不发 PAT
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const minimalManifest = createDefaultManifest();
    minimalManifest.capture.memoryData = false;
    minimalManifest.capture.plugins = false;
    minimalManifest.repos.memoryData.repo = 'https://git.corp.example.com/team/mem.git';

    const pocketMin = path.join(dir, 'pocket-min');
    packPocket({
      manifest: minimalManifest,
      secrets: { githubToken: 'ghp_ONLY_FOR_GITHUB_12345' },
      passphrase: 'Pass#Min',
      destDir: pocketMin,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    // #9：借机开启 includeLocalization 直接拒绝
    assert.throws(
      () =>
        descendPocket({
          pocketDir: pocketMin,
          passphrase: 'Pass#Min',
          mode: 'guest',
          includeLocalization: true,
          env: { ...lockEnv, homeDir: path.join(dir, 'guest-loc-home') },
        }),
      /借机模式不支持写入或覆盖宿主汉化/
    );

    // #8：永久换机关闭 memoryData & plugins 时保留目标原有目录
    const targetHome = path.join(dir, 'perm-keep-home');
    fs.mkdirSync(path.join(targetHome, '.agy-memory'), { recursive: true });
    fs.writeFileSync(path.join(targetHome, '.agy-memory', 'keep.txt'), 'KEEP_ME', 'utf8');
    fs.mkdirSync(path.join(targetHome, '.gemini', 'config', 'plugins', 'existing-plugin'), {
      recursive: true,
    });
    const permRes = descendPocket({
      pocketDir: pocketMin,
      passphrase: 'Pass#Min',
      mode: 'permanent',
      source: 'offline',
      skipScheduledTask: true,
      env: { ...lockEnv, homeDir: targetHome },
    });
    assert.equal(fs.readFileSync(path.join(targetHome, '.agy-memory', 'keep.txt'), 'utf8'), 'KEEP_ME');
    assert.equal(
      fs.existsSync(path.join(targetHome, '.gemini', 'config', 'plugins', 'existing-plugin')),
      true
    );
    assert.equal(permRes.warnings.length >= 2, true);

    // #14：非 GitHub HTTPS 远端在线拉取绝不带入 Authorization header
    const nonGhManifest = createDefaultManifest();
    nonGhManifest.repos.memoryData.repo = 'https://git.corp.example.com/team/mem.git';
    const pocketCorp = path.join(dir, 'pocket-corp');
    packPocket({
      manifest: nonGhManifest,
      secrets: { githubToken: 'ghp_DO_NOT_LEAK_TO_CORP' },
      passphrase: 'Pass#Corp',
      destDir: pocketCorp,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });
    let seenAuthHeader = false;
    descendPocket({
      pocketDir: pocketCorp,
      passphrase: 'Pass#Corp',
      mode: 'permanent',
      source: 'online',
      skipScheduledTask: true,
      env: { ...lockEnv, homeDir: path.join(dir, 'corp-home') },
      gitRunner: (args, _cwd, extraEnv = {}) => {
        if (
          args.some((a) => /Authorization:\s*Basic/i.test(a)) ||
          Object.values(extraEnv || {}).some((v) => /Authorization:\s*Basic/i.test(String(v)))
        ) {
          seenAuthHeader = true;
        }
        const target = args[args.length - 1];
        fs.mkdirSync(target, { recursive: true });
        return { ok: true };
      },
    });
    assert.equal(seenAuthHeader, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('安全审计回归 #10 #11 #12 #13 #21 #23: 代次绑定、损坏保险箱拦截、零明文扫描盲区、URL脱敏、验包降级与PowerShell命令', () => {
  const dir = makeTempDir('agyp-audit-panel-');
  try {
    // #13：Git URL 脱敏
    assert.equal(
      sanitizeGitRemoteUrl('https://user:ghp_SECRET_PAT@github.com/org/repo.git'),
      'https://github.com/org/repo.git'
    );

    // #23：PowerShell 修复命令防止 %USERNAME% 在 CMD 下展开
    const cmd = buildNtfsFixCommand("E:\\Test\\%USERNAME%'s Pocket");
    assert.equal(cmd.startsWith('& icacls.exe '), true);
    assert.equal(cmd.includes("''s Pocket"), true);

    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'PanelAudit#2026';

    packPocket({
      manifest: mainHost.manifest,
      secrets: {
        githubToken: 'ghp_AUDIT_TOKEN_987654321',
        rcloneConf: '[gdrive]\ntype = drive\ntoken = {"access_token":"ya29.AUDIT_ACCESS_1234","refresh_token":"1//AUDIT_REFRESH_5678"}\n',
      },
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    // #12：零明文扫描应检出滞留在 vault/rclone.conf 或根目录 .log 的令牌及 rclone access_token
    const leakedLog = path.join(pocketDir, 'debug.log');
    fs.writeFileSync(leakedLog, 'leak ya29.AUDIT_ACCESS_1234', 'utf8');
    assert.throws(
      () => scanNoPlaintextSecrets(pocketDir, ['ya29.AUDIT_ACCESS_1234']),
      /明文敏感凭证泄露于 debug\.log/
    );
    fs.rmSync(leakedLog, { force: true });

    const leakedVaultConf = path.join(pocketDir, 'vault', 'rclone.conf');
    fs.writeFileSync(leakedVaultConf, 'ghp_AUDIT_TOKEN_987654321', 'utf8');
    assert.throws(
      () => scanNoPlaintextSecrets(pocketDir, ['ghp_AUDIT_TOKEN_987654321']),
      /明文敏感凭证泄露于 vault\/rclone\.conf/
    );
    fs.rmSync(leakedVaultConf, { force: true });

    // #21：含坏增量包时 verifyPocketVault 应返回 ok:false, vaultOk:true, failedDeltaCount:1
    fs.writeFileSync(
      path.join(pocketDir, 'vault', 'guest-delta-20261129-bad.agyp.enc'),
      Buffer.from('CORRUPT'),
    );
    const verifyPartial = verifyPocketVault({ pocketDir, passphrase, env: mainHost.env });
    assert.equal(verifyPartial.vaultOk, true);
    assert.equal(verifyPartial.failedDeltaCount, 1);
    assert.equal(verifyPartial.ok, false);
    fs.rmSync(path.join(pocketDir, 'vault', 'guest-delta-20261129-bad.agyp.enc'), { force: true });

    // #10：新旧代次混装（换用另一份完整快照替换 snapshot.agyp.enc）应被验包与降临拦截
    const otherPocket = path.join(dir, 'other-pocket');
    packPocket({
      manifest: mainHost.manifest,
      passphrase,
      destDir: otherPocket,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });
    const origSnap = fs.readFileSync(path.join(pocketDir, 'vault', 'snapshot.agyp.enc'));
    fs.copyFileSync(
      path.join(otherPocket, 'vault', 'snapshot.agyp.enc'),
      path.join(pocketDir, 'vault', 'snapshot.agyp.enc')
    );
    assert.throws(
      () => verifyPocketVault({ pocketDir, passphrase, env: mainHost.env }),
      /不属于同一打包代次|代次不一致/
    );
    fs.writeFileSync(path.join(pocketDir, 'vault', 'snapshot.agyp.enc'), origSnap);

    // #11：vault.enc.json 损坏时，未确认覆盖前必须返回 VAULT_CORRUPTED
    fs.writeFileSync(path.join(pocketDir, 'vault', 'vault.enc.json'), '{truncated', 'utf8');
    const corruptSync = syncPocketFromPanel({
      destDir: pocketDir,
      passphrase: 'NewPass#999',
      env: mainHost.env,
      useGhToken: false,
      withRuntime: false,
      sourceRoot: REPO_ROOT,
      driveInspector: () => ({
        supported: true,
        deviceId: 'J:',
        driveType: 2,
        volumeName: 'TEST_USB',
        isRemovable: true,
        isFixedDrive: false,
        isSystemDrive: false,
      }),
    });
    assert.equal(corruptSync.ok, false);
    assert.equal(corruptSync.code, 'VAULT_CORRUPTED');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('安全审计回归 #17 #19 #20: keep参数严格校验、Windows大小写主题归并、JSONL坏行保留不归档', () => {
  const dir = makeTempDir('agyp-audit-merge-');
  try {
    // #17：非法参数不能静默回退为 0
    assert.throws(() => parseNonNegativeIntStrict('1O', '--keep-merged'), /非负整数/);
    assert.throws(() => parseNonNegativeIntStrict('-1', '--keep'), /非负整数/);
    assert.equal(parseNonNegativeIntStrict('10', '--keep'), 10);

    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'MergeAudit#2026';

    // 写入两份增量：第一份含较新 Notes.md + 一行损坏 JSONL；第二份含较旧 notes.md + 完好记录
    const delta1 = encryptBuffer(
      packEntriesToBuffer(
        [
          {
            relPath: 'memory/topics/Notes.md',
            data: '---\ntitle: Notes\nupdated: 2026-11-29\n---\n最新正文\n',
          },
          {
            relPath: 'memory/memories/d-test.jsonl',
            data: '{"id":"mem-ok-1","summary":"完好行"}\n{"id":"broken-half\n',
          },
        ],
        { capturedAt: '2026-11-29T08:00:00Z' }
      ),
      passphrase
    );
    const delta2 = encryptBuffer(
      packEntriesToBuffer(
        [
          {
            relPath: 'memory/topics/notes.md',
            data: '---\ntitle: notes\nupdated: 2026-11-20\n---\n较旧正文\n',
          },
          {
            relPath: 'memory/memories/d-clean.jsonl',
            data: '{"id":"mem-ok-2","summary":"干净包"}\n',
          },
        ],
        { capturedAt: '2026-11-29T09:00:00Z' }
      ),
      passphrase
    );
    fs.mkdirSync(path.join(pocketDir, 'vault'), { recursive: true });
    fs.writeFileSync(path.join(pocketDir, 'vault', 'guest-delta-20261129-080000.agyp.enc'), delta1);
    fs.writeFileSync(path.join(pocketDir, 'vault', 'guest-delta-20261129-090000.agyp.enc'), delta2);

    const plan = planDeltaMerge({ pocketDir, passphrase, env: mainHost.env });
    assert.equal(plan.summary.corruptLineCount, 1);
    assert.equal(plan.corruptLines[0].lineNumber, 2);
    assert.equal(plan.summary.topicsAdd, 1);

    const mergeRes = applyDeltaMerge({
      pocketDir,
      passphrase,
      env: mainHost.env,
      keepMerged: 0,
    });
    assert.equal(mergeRes.ok, true);
    // #19：较新 Notes.md 胜出，不被较旧 notes.md 覆盖
    const topicContent = fs.readFileSync(
      path.join(mainHost.env.homeDir, '.agy-memory', 'topics', 'Notes.md'),
      'utf8'
    );
    assert.equal(topicContent.includes('最新正文'), true);
    // #20：含坏行的 delta1 留在待处理区，不参与归档和 keepMerged=0 清空；完好包正常归档清理
    assert.equal(
      fs.existsSync(path.join(pocketDir, 'vault', 'guest-delta-20261129-080000.agyp.enc')),
      true
    );
    assert.equal(
      fs.existsSync(path.join(pocketDir, 'vault', 'guest-delta-20261129-090000.agyp.enc')),
      false
    );
    assert.equal(mergeRes.archivedFiles.includes('guest-delta-20261129-090000.agyp.enc'), true);
    assert.equal(mergeRes.archivedFiles.includes('guest-delta-20261129-080000.agyp.enc'), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('二轮复审终版加固回归: deploying防误带私记、清理暂存目录、缺vault验密、锁损坏应急还原、引号URL、旧明文清理与panel参数校验', () => {
  const dir = makeTempDir('agyp-audit-r2-');
  try {
    // 1. 带引号的 git config URL 脱敏
    assert.equal(
      sanitizeGitRemoteUrl('"https://user:ghp_QUOTED_SECRET@github.com/org/mem.git"'),
      'https://github.com/org/mem.git'
    );

    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'Round2Pass#2026';

    // 先生成确属随身包的旧目录，模拟遗留旧版明文 host-OLD.agyp，刷新时仍须清理
    packPocket({ manifest: mainHost.manifest, passphrase, destDir: pocketDir, env: mainHost.env });
    fs.writeFileSync(path.join(pocketDir, 'host-backup', 'host-OLDPC-20260101.agyp'), 'OLD_PLAIN', 'utf8');

    const ghManifest = createDefaultManifest();
    ghManifest.repos.memoryData.repo = 'https://github.com/example/mem.git';
    packPocket({
      manifest: ghManifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });
    assert.equal(
      fs.existsSync(path.join(pocketDir, 'host-backup', 'host-OLDPC-20260101.agyp')),
      false
    );

    // 2. 面板参数严格校验：拒绝 -1 / 0.5
    assert.throws(
      () => mergeGuestDeltasFromPanel({ destDir: pocketDir, passphrase, env: mainHost.env, keepMerged: -1 }),
      /非负整数/
    );
    assert.throws(
      () => cleanMergedDeltasFromPanel({ destDir: pocketDir, keep: 0.5 }),
      /非负整数/
    );

    // 3. 借机降临中途失败（stage === deploying 且残留 .agy-memory.staging-*）时清痕：跳过增量不带宿主私记，且清干净 staging 目录
    const guestRoot = path.join(dir, 'guest-pc');
    const guestHome = path.join(guestRoot, 'home');
    fs.mkdirSync(path.join(guestHome, '.agy-memory', 'memories'), { recursive: true });
    fs.writeFileSync(
      path.join(guestHome, '.agy-memory', 'memories', 'host-only.jsonl'),
      '{"id":"host-1","summary":"friend private memory"}\n',
      'utf8'
    );
    const guestEnv = {
      homeDir: guestHome,
      localAppData: path.join(guestRoot, 'local'),
      appData: path.join(guestRoot, 'roaming'),
      nodeExe: process.execPath,
      hostName: 'GUEST-R2',
      userName: 'friend',
      platform: 'win32',
    };

    assert.throws(
      () =>
        descendPocket({
          pocketDir,
          passphrase,
          mode: 'guest',
          source: 'online',
          env: guestEnv,
          gitRunner: (args) => {
            const target = args[args.length - 1];
            fs.mkdirSync(target, { recursive: true });
            fs.writeFileSync(path.join(target, 'partial.txt'), 'LEAK_STAGING', 'utf8');
            return { ok: false, stderr: 'simulated clone abort' };
          },
        }),
      /强制在线拉取记忆失败/
    );

    // 确认此刻处于 deploying 阶段，且宿主暂存目录仍在；执行清痕回滚
    const activeSess = JSON.parse(fs.readFileSync(getActiveSessionPath(pocketDir), 'utf8'));
    assert.equal(activeSess.stage, 'deploying');
    const cleanInterrupted = restoreHostAndClean({ pocketDir, passphrase, env: guestEnv });
    assert.equal(cleanInterrupted.ok, true);
    assert.equal(cleanInterrupted.deltaSavedPath, '');
    assert.equal(cleanInterrupted.warnings.some((w) => w.includes('未部署完成')), true);
    assert.equal(
      fs.readdirSync(guestHome).some((n) => n.startsWith('.agy-memory.staging-')),
      false
    );
    assert.equal(
      fs.existsSync(path.join(guestHome, '.agy-memory', 'memories', 'host-only.jsonl')),
      true
    );

    // 4. 正常借机后：单独删掉 vault.enc.json 仍拒绝错误口令；宿主锁损坏时 --force + 正确口令可走 wrappedHostKey 应急还原
    descendPocket({
      pocketDir,
      passphrase,
      mode: 'guest',
      source: 'offline',
      env: guestEnv,
    });
    const savedVaultBuf = fs.readFileSync(path.join(pocketDir, 'vault', 'vault.enc.json'));
    fs.rmSync(path.join(pocketDir, 'vault', 'vault.enc.json'), { force: true });
    assert.throws(
      () => restoreHostAndClean({ pocketDir, passphrase: 'WRONG', env: guestEnv }),
      /解密失败|口令错误/
    );
    fs.writeFileSync(path.join(pocketDir, 'vault', 'vault.enc.json'), savedVaultBuf);

    // 破坏宿主锁文件后用 --force + 正确主口令应急还原
    fs.writeFileSync(getGuestLockPath(guestEnv), '{broken-lock', 'utf8');
    const emergencyRes = restoreHostAndClean({
      pocketDir,
      passphrase,
      env: guestEnv,
      force: true,
    });
    assert.equal(emergencyRes.ok, true);
    assert.equal(
      fs.existsSync(path.join(guestHome, '.agy-memory', 'memories', 'host-only.jsonl')),
      true
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('三轮 FINAL 验收回归 P0-1/B1: 清痕仅删本会话带归属标记的精确暂存目录，失败自动注销登记且绝不误删宿主新建目录', () => {
  const dir = makeTempDir('agyp-final-b1-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'FinalB1Pass#2026';

    const ghManifest = createDefaultManifest();
    ghManifest.repos.memoryData.repo = 'https://github.com/example/mem.git';
    packPocket({
      manifest: ghManifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    const guestRoot = path.join(dir, 'guest-pc');
    const guestHome = path.join(guestRoot, 'home');
    const manualDir = path.join(guestHome, '.agy-memory.staging-manual');
    fs.mkdirSync(manualDir, { recursive: true });
    fs.writeFileSync(path.join(manualDir, 'unique.txt'), 'HOST_UNIQUE_KEEP', 'utf8');

    const guestEnv = {
      homeDir: guestHome,
      localAppData: path.join(guestRoot, 'local'),
      appData: path.join(guestRoot, 'roaming'),
      nodeExe: process.execPath,
      hostName: 'GUEST-FINAL-B1',
      userName: 'friend',
      platform: 'win32',
    };

    // 1. 离线借机并正常清痕：宿主原有的 .agy-memory.staging-manual 必须完好无损
    descendPocket({
      pocketDir,
      passphrase,
      mode: 'guest',
      source: 'offline',
      env: guestEnv,
    });
    const offlineClean = restoreHostAndClean({ pocketDir, passphrase, env: guestEnv });
    assert.equal(offlineClean.ok, true);
    assert.equal(fs.readFileSync(path.join(manualDir, 'unique.txt'), 'utf8'), 'HOST_UNIQUE_KEEP');

    // 2. 在线借机中途失败正常返回后：暂存目录已删除且 stagingMemoryDir 已自动注销，宿主同前缀新建目录不被误删
    let seenStagingParentName = '';
    assert.throws(
      () =>
        descendPocket({
          pocketDir,
          passphrase,
          mode: 'guest',
          source: 'online',
          env: guestEnv,
          gitRunner: (args) => {
            const target = args[args.length - 1];
            seenStagingParentName = path.basename(path.dirname(target));
            fs.mkdirSync(target, { recursive: true });
            fs.writeFileSync(path.join(target, 'partial.txt'), 'SESSION_STAGING', 'utf8');
            return { ok: false, stderr: 'simulated clone abort' };
          },
        }),
      /强制在线拉取记忆失败/
    );
    const activeSessAfterFail = JSON.parse(fs.readFileSync(getActiveSessionPath(pocketDir), 'utf8'));
    assert.equal('stagingMemoryDir' in activeSessAfterFail, false);
    const rebuiltSamePath = path.join(guestHome, seenStagingParentName);
    fs.mkdirSync(rebuiltSamePath, { recursive: true });
    fs.writeFileSync(path.join(rebuiltSamePath, 'host-new-file.txt'), 'HOST_REBUILT_KEEP', 'utf8');

    const cleanAfterDeregister = restoreHostAndClean({ pocketDir, passphrase, env: guestEnv });
    assert.equal(cleanAfterDeregister.ok, true);
    assert.equal(fs.readFileSync(path.join(rebuiltSamePath, 'host-new-file.txt'), 'utf8'), 'HOST_REBUILT_KEEP');
    assert.equal(fs.readFileSync(path.join(manualDir, 'unique.txt'), 'utf8'), 'HOST_UNIQUE_KEEP');

    // 3. 模拟强杀遗留（active-session.json 仍登记着 stagingMemoryDir）：
    // 3a) 无归属标记（已被宿主替换成自己的目录）-> 绝不误删，仅警告保留
    assert.throws(
      () =>
        descendPocket({
          pocketDir,
          passphrase,
          mode: 'guest',
          source: 'online',
          env: guestEnv,
          gitRunner: () => ({ ok: false, stderr: 'abort' }),
        }),
      /强制在线拉取记忆失败/
    );
    const sessKill = JSON.parse(fs.readFileSync(getActiveSessionPath(pocketDir), 'utf8'));
    const orphanStagingName = `.agy-memory.staging-${sessKill.sessionId}-orphan`;
    const orphanStagingDir = path.join(guestHome, orphanStagingName);
    recordGuestStagingDir(pocketDir, sessKill.sessionId, orphanStagingName);
    fs.mkdirSync(orphanStagingDir, { recursive: true });
    fs.writeFileSync(path.join(orphanStagingDir, 'host-owned.txt'), 'NO_OWNER_MARKER', 'utf8');

    const cleanNoOwner = restoreHostAndClean({ pocketDir, passphrase, env: guestEnv });
    assert.equal(cleanNoOwner.ok, true);
    assert.equal(fs.readFileSync(path.join(orphanStagingDir, 'host-owned.txt'), 'utf8'), 'NO_OWNER_MARKER');
    assert.equal(cleanNoOwner.warnings.some((w) => w.includes('不含本会话归属标记')), true);

    // 3b) 带匹配归属标记（确实是本会话强杀遗留）-> 精准删除并零残留
    assert.throws(
      () =>
        descendPocket({
          pocketDir,
          passphrase,
          mode: 'guest',
          source: 'online',
          env: guestEnv,
          gitRunner: () => ({ ok: false, stderr: 'abort' }),
        }),
      /强制在线拉取记忆失败/
    );
    const sessKillOwned = JSON.parse(fs.readFileSync(getActiveSessionPath(pocketDir), 'utf8'));
    const ownedStagingName = `.agy-memory.staging-${sessKillOwned.sessionId}-owned`;
    const ownedStagingDir = path.join(guestHome, ownedStagingName);
    recordGuestStagingDir(pocketDir, sessKillOwned.sessionId, ownedStagingName);
    fs.mkdirSync(ownedStagingDir, { recursive: true });
    fs.writeFileSync(
      path.join(ownedStagingDir, STAGING_OWNER_FILE),
      JSON.stringify({ sessionId: sessKillOwned.sessionId }),
      'utf8'
    );
    fs.writeFileSync(path.join(ownedStagingDir, 'leak.txt'), 'SHOULD_REMOVE', 'utf8');

    const cleanOwned = restoreHostAndClean({ pocketDir, passphrase, env: guestEnv });
    assert.equal(cleanOwned.ok, true);
    assert.equal(fs.existsSync(ownedStagingDir), false);
    assert.equal(fs.readFileSync(path.join(manualDir, 'unique.txt'), 'utf8'), 'HOST_UNIQUE_KEEP');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('三轮 FINAL 验收回归 P0-2/B5: 永久换机不误删既有 .prev-<pid> 与外部 staging，提交被抢占时自动移开冲突并还原原目录', () => {
  const dir = makeTempDir('agyp-final-b5-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'FinalB5Pass#2026';

    const ghManifest = createDefaultManifest();
    ghManifest.repos.memoryData.repo = 'https://github.com/example/mem.git';
    packPocket({
      manifest: ghManifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    const targetRoot = path.join(dir, 'target-pc');
    const targetHome = path.join(targetRoot, 'home');
    const targetMem = path.join(targetHome, '.agy-memory');
    const existingPrevPid = path.join(targetHome, `.agy-memory.prev-${process.pid}`);
    const existingExternalStaging = path.join(targetHome, '.agy-memory.staging-external');
    fs.mkdirSync(targetMem, { recursive: true });
    fs.writeFileSync(path.join(targetMem, 'current.txt'), 'OLD_TARGET_MEMORY', 'utf8');
    fs.mkdirSync(existingPrevPid, { recursive: true });
    fs.writeFileSync(path.join(existingPrevPid, 'old-recovery.txt'), 'KEEP_OLD_RECOVERY', 'utf8');
    fs.mkdirSync(existingExternalStaging, { recursive: true });
    fs.writeFileSync(path.join(existingExternalStaging, 'ext.txt'), 'KEEP_EXTERNAL_STAGING', 'utf8');

    const targetEnv = {
      homeDir: targetHome,
      localAppData: path.join(targetRoot, 'local'),
      appData: path.join(targetRoot, 'roaming'),
      nodeExe: process.execPath,
      hostName: 'TARGET-FINAL-B5',
      userName: 'user',
      platform: 'win32',
    };

    // 1. 永久模式在线克隆失败与成功：绝不删除外部 staging 与既有的 .agy-memory.prev-<pid>
    assert.throws(
      () =>
        descendPocket({
          pocketDir,
          passphrase,
          mode: 'permanent',
          source: 'online',
          skipScheduledTask: true,
          env: targetEnv,
          gitRunner: () => ({ ok: false, stderr: 'fail' }),
        }),
      /强制在线拉取记忆失败/
    );
    assert.equal(fs.readFileSync(path.join(existingExternalStaging, 'ext.txt'), 'utf8'), 'KEEP_EXTERNAL_STAGING');

    const permRes = descendPocket({
      pocketDir,
      passphrase,
      mode: 'permanent',
      source: 'online',
      skipScheduledTask: true,
      env: targetEnv,
      gitRunner: (args) => {
        const target = args[args.length - 1];
        fs.mkdirSync(path.join(target, 'memories'), { recursive: true });
        fs.writeFileSync(path.join(target, 'memories', 'cloned.jsonl'), '{"id":"cloned"}\n', 'utf8');
        return { ok: true };
      },
    });
    assert.equal(permRes.ok, true);
    assert.equal(fs.readFileSync(path.join(existingPrevPid, 'old-recovery.txt'), 'utf8'), 'KEEP_OLD_RECOVERY');
    assert.equal(fs.readFileSync(path.join(existingExternalStaging, 'ext.txt'), 'utf8'), 'KEEP_EXTERNAL_STAGING');
    assert.equal(fs.existsSync(path.join(targetMem, 'memories', 'cloned.jsonl')), true);

    // 2. 提交阶段客户端重建非空 .agy-memory 抢占目标位：移入原子冲突容器 .conflict-*/captured 并把原目录完整迁回
    const stagingDir = path.join(targetHome, '.agy-memory.staging-race');
    fs.mkdirSync(stagingDir, { recursive: true });
    fs.writeFileSync(path.join(stagingDir, 'new.txt'), 'NEW_DATA', 'utf8');
    fs.writeFileSync(path.join(targetMem, 'precious-old.txt'), 'PRECIOUS_OLD', 'utf8');

    assert.throws(
      () =>
        replaceDirWithBackup(stagingDir, targetMem, {
          renameSync: (src, dst) => {
            if (src === stagingDir && dst === targetMem) {
              // 模拟客户端在原目录移出后、新目录移入前重建了非空 .agy-memory
              fs.mkdirSync(targetMem, { recursive: true });
              fs.writeFileSync(path.join(targetMem, 'client-rebuilt.txt'), 'CLIENT_REBUILT', 'utf8');
              const err = new Error('EEXIST: target recreated by client');
              err.code = 'EEXIST';
              throw err;
            }
            return fs.renameSync(src, dst);
          },
        }),
      /完整恢复原目录/
    );
    assert.equal(fs.readFileSync(path.join(targetMem, 'precious-old.txt'), 'utf8'), 'PRECIOUS_OLD');
    const conflictRoots = fs.readdirSync(targetHome).filter((n) => n.startsWith('.agy-memory.conflict-'));
    assert.equal(conflictRoots.length, 1);
    assert.equal(
      fs.readFileSync(path.join(targetHome, conflictRoots[0], 'captured', 'client-rebuilt.txt'), 'utf8'),
      'CLIENT_REBUILT'
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('三轮 FINAL 验收回归 P0-3/#10 + P1: 并发发布互斥、写满ENOSPC无残留、摘要占用不拆散两代密文与成对回滚', () => {
  const dir = makeTempDir('agyp-final-p0-3-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'FinalMetaPass#2026';

    // 第一代正常打包
    packPocket({
      manifest: mainHost.manifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    // 并发发布互斥：第一个发布者在提交途中，第二个同时打包同一目标必须立即报 VAULT_BUSY
    const vaultDir = path.join(pocketDir, 'vault');
    const snapPath = path.join(vaultDir, 'snapshot.agyp.enc');
    let concurrentErr = null;
    let triedConcurrent = false;
    packPocket({
      manifest: mainHost.manifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
      _renameSync: (src, dst) => {
        if (!triedConcurrent && dst === snapPath && src.endsWith('.tmp')) {
          triedConcurrent = true;
          try {
            packPocket({
              manifest: mainHost.manifest,
              passphrase,
              destDir: pocketDir,
              includeRuntime: false,
              sourceRoot: REPO_ROOT,
              env: mainHost.env,
            });
          } catch (err) {
            concurrentErr = err;
          }
        }
        return fs.renameSync(src, dst);
      },
    });
    assert.equal(triedConcurrent, true);
    assert.equal(concurrentErr?.code, 'VAULT_BUSY');
    assert.equal(fs.existsSync(path.join(vaultDir, '.commit.lock')), false);

    // P1：模拟写完 snapTmp 后写入 vaultTmp 时遇到 ENOSPC，不得留下任何 .tmp 或 .commit.lock
    const vaultPath = path.join(vaultDir, 'vault.enc.json');
    assert.throws(
      () =>
        packPocket({
          manifest: mainHost.manifest,
          passphrase,
          destDir: pocketDir,
          includeRuntime: false,
          sourceRoot: REPO_ROOT,
          env: mainHost.env,
          _writeFileSync: (file, data, options) => {
            if (typeof file === 'string' && file.startsWith(`${vaultPath}.`) && file.endsWith('.tmp')) {
              const err = new Error('ENOSPC: no space left on device');
              err.code = 'ENOSPC';
              throw err;
            }
            return fs.writeFileSync(file, data, options);
          },
        }),
      /ENOSPC/
    );
    const leftoverAfterEnospc = fs
      .readdirSync(vaultDir)
      .filter((n) => n.endsWith('.tmp') || n.endsWith('.prev') || n === '.commit.lock');
    assert.deepEqual(leftoverAfterEnospc, []);
    assert.equal(verifyPocketVault({ pocketDir, passphrase, env: mainHost.env }).ok, true);

    // 第二代打包：新配置写入，仅 pocket-meta.json 模拟 EBUSY 失败
    const cfgPath = path.join(mainHost.env.homeDir, '.gemini', 'config', 'config.json');
    fs.writeFileSync(cfgPath, JSON.stringify({ userSettings: { gen: 2 } }, null, 2), 'utf8');
    const metaPath = path.join(vaultDir, 'pocket-meta.json');
    const gen2Res = packPocket({
      manifest: mainHost.manifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
      _renameSync: (src, dst) => {
        if (dst === metaPath) {
          const err = new Error('EBUSY: pocket-meta.json locked');
          err.code = 'EBUSY';
          throw err;
        }
        return fs.renameSync(src, dst);
      },
    });
    assert.equal(gen2Res.ok, true);
    assert.equal(gen2Res.metaUpdated, false);
    assert.equal(gen2Res.warnings.some((w) => w.includes('pocket-meta.json')), true);

    // 验证第二代两份密文成套生效：验包与降临均能还原 gen: 2
    const verifyGen2 = verifyPocketVault({ pocketDir, passphrase, env: mainHost.env });
    assert.equal(verifyGen2.ok, true);
    const descendHome2 = path.join(dir, 'descend-gen2');
    descendPocket({
      pocketDir,
      passphrase,
      mode: 'permanent',
      source: 'offline',
      skipScheduledTask: true,
      env: {
        ...mainHost.env,
        homeDir: descendHome2,
        localAppData: path.join(descendHome2, 'local'),
        appData: path.join(descendHome2, 'roaming'),
      },
    });
    assert.equal(
      JSON.parse(fs.readFileSync(path.join(descendHome2, '.gemini', 'config', 'config.json'), 'utf8'))
        .userSettings.gen,
      2
    );

    // 第三代打包：snapshot 已提交，模拟 vault.enc.json 替换失败 -> 必须成对回滚到第二代
    fs.writeFileSync(cfgPath, JSON.stringify({ userSettings: { gen: 3 } }, null, 2), 'utf8');
    assert.throws(
      () =>
        packPocket({
          manifest: mainHost.manifest,
          passphrase,
          destDir: pocketDir,
          includeRuntime: false,
          sourceRoot: REPO_ROOT,
          env: mainHost.env,
          _renameSync: (src, dst) => {
            if (dst === vaultPath && src.endsWith('.tmp')) {
              const err = new Error('EBUSY: vault.enc.json locked');
              err.code = 'EBUSY';
              throw err;
            }
            return fs.renameSync(src, dst);
          },
        }),
      /vault\.enc\.json locked/
    );

    // 验证第二代未受损：验包通过且降临还原仍是 gen: 2
    const verifyAfterRollback = verifyPocketVault({ pocketDir, passphrase, env: mainHost.env });
    assert.equal(verifyAfterRollback.ok, true);
    const descendHomeRollback = path.join(dir, 'descend-rollback');
    descendPocket({
      pocketDir,
      passphrase,
      mode: 'permanent',
      source: 'offline',
      skipScheduledTask: true,
      env: {
        ...mainHost.env,
        homeDir: descendHomeRollback,
        localAppData: path.join(descendHomeRollback, 'local'),
        appData: path.join(descendHomeRollback, 'roaming'),
      },
    });
    assert.equal(
      JSON.parse(
        fs.readFileSync(path.join(descendHomeRollback, '.gemini', 'config', 'config.json'), 'utf8')
      ).userSettings.gen,
      2
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('三轮 FINAL 验收回归 #13: Git config 引号+行尾注释(#/;)及含#凭据单次解析脱敏、origin精确大小写匹配', () => {
  const dir = makeTempDir('agyp-final-13-');
  try {
    assert.equal(
      sanitizeGitRemoteUrl('"https://user:ghp_HASH_COMMENT@github.com/org/repo.git" # trailing comment'),
      'https://github.com/org/repo.git'
    );
    assert.equal(
      sanitizeGitRemoteUrl('"https://user:ghp_SEMI_COMMENT@github.com/org/repo.git" ; semicolon comment'),
      'https://github.com/org/repo.git'
    );
    assert.equal(
      sanitizeGitRemoteUrl("'https://user:ghp_SINGLE_QUOTED@github.com/org/repo.git' # comment"),
      'https://github.com/org/repo.git'
    );
    assert.equal(
      sanitizeGitRemoteUrl('https://user:ghp_UNQUOTED@github.com/org/repo.git # comment'),
      'https://github.com/org/repo.git'
    );
    assert.equal(
      sanitizeGitRemoteUrl('"https://user:pass#withhash@github.com/org/repo.git" # comment'),
      'https://github.com/org/repo.git'
    );

    const homeDir = path.join(dir, 'home');
    const gitDir = path.join(homeDir, '.agy-memory', '.git');
    fs.mkdirSync(gitDir, { recursive: true });
    fs.writeFileSync(
      path.join(gitDir, 'config'),
      [
        '[core]',
        '\trepositoryformatversion = 0',
        '[remote "origin"]',
        '\turl = "https://alice:pass#withhash@github.com/alice/mem.git" # origin url',
        '\tfetch = +refs/heads/*:refs/remotes/origin/*',
        '',
      ].join('\n'),
      'utf8'
    );
    const prof = discoverLocalProfile({
      homeDir,
      localAppData: path.join(dir, 'local'),
      appData: path.join(dir, 'roaming'),
      nodeExe: process.execPath,
    });
    assert.equal(prof.assets.memoryRepo, 'https://github.com/alice/mem.git');

    // [remote "origin"] 无 url 时，绝不跨节误读 [remote "Origin"] 或 [remote "upstream"]
    fs.writeFileSync(
      path.join(gitDir, 'config'),
      [
        '[remote "origin"]',
        '\tfetch = +refs/heads/*:refs/remotes/origin/*',
        '[remote "Origin"]',
        '\turl = "https://eve:ghp_UPPER_ORIGIN_PAT@github.com/eve/mem.git"',
        '[remote "upstream"]',
        '\turl = "https://bob:ghp_UPSTREAM_PAT@github.com/bob/mem.git"',
        '',
      ].join('\n'),
      'utf8'
    );
    const profNoOriginUrl = discoverLocalProfile({
      homeDir,
      localAppData: path.join(dir, 'local'),
      appData: path.join(dir, 'roaming'),
      nodeExe: process.execPath,
    });
    assert.equal(profNoOriginUrl.assets.memoryRepo, '');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('借机降临与清痕互斥，克隆退出后立即注销，保留同址宿主文件', () => {
  const dir = makeTempDir('agyp-staging-owner-');
  try {
    const { env } = buildSimulatedMainHost(path.join(dir, 'host'));
    const pocketDir = path.join(dir, 'pocket');
    const passphrase = 'test-staging-owner';
    const manifest = createDefaultManifest();
    manifest.repos.memoryData.repo = 'https://example.org/demo.git';
    packPocket({ manifest, passphrase, destDir: pocketDir, includeRuntime: false, env });
    const opts = { pocketDir, passphrase, env };
    let root;
    assert.throws(() => descendPocket({
      ...opts, mode: 'guest', source: 'online',
      gitRunner(args) {
        root = path.dirname(args.at(-1));
        assert.throws(() => restoreHostAndClean(opts), /宿主正在降临或清痕/);
        const script = "import {restoreHostAndClean} from './lib/guest-guard.mjs';" +
          "try { restoreHostAndClean(JSON.parse(process.argv[1])); process.exitCode=2; }" +
          "catch(e) { if(!/宿主正在降临或清痕/.test(e.message)) throw e; }";
        const child = spawnSync(process.execPath,
          ['--input-type=module', '-e', script, JSON.stringify(opts)],
          { cwd: REPO_ROOT, encoding: 'utf8', windowsHide: true, timeout: 10000 });
        assert.equal(child.status, 0, child.stderr);
        assert.equal(fs.existsSync(path.join(root, STAGING_OWNER_FILE)), true);
        return { ok: false, stderr: 'fixture offline' };
      },
    }), /fixture offline/);
    const session = JSON.parse(fs.readFileSync(getActiveSessionPath(pocketDir), 'utf8'));
    assert.equal(Object.hasOwn(session, 'stagingMemoryDir'), false);
    fs.mkdirSync(root);
    fs.writeFileSync(path.join(root, 'host.txt'), 'keep');
    assert.equal(restoreHostAndClean(opts).ok, true);
    assert.equal(fs.readFileSync(path.join(root, 'host.txt'), 'utf8'), 'keep');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('占用时保留暂存归属，清理成功即注销，后续恢复失败也可重试', t => {
  const dir = makeTempDir('agyp-staging-retry-');
  try {
    const { env } = buildSimulatedMainHost(path.join(dir, 'host'));
    const pocketDir = path.join(dir, 'pocket');
    const passphrase = 'test-staging-retry';
    const extra = { id: 'retry-data', dirName: '.retry-data' };
    const opts = { env, pocketDir, passphrase };
    const { sessionId } = snapshotHostBeforeGuest({ ...opts, extraDataDirs: [extra] });
    const name = '.agy-memory.staging-' + sessionId;
    const root = path.join(env.homeDir, name);
    const marker = path.join(root, STAGING_OWNER_FILE);
    const child = path.join(root, 'repo');
    fs.mkdirSync(child, { recursive: true });
    fs.writeFileSync(marker, JSON.stringify({ sessionId }));
    recordGuestStagingDir(pocketDir, sessionId, name);
    const read = () => JSON.parse(fs.readFileSync(getActiveSessionPath(pocketDir), 'utf8'));
    const realRm = fs.rmSync;
    let blocked = child;
    t.mock.method(fs, 'rmSync', (file, options) => {
      if (file === blocked) throw Object.assign(new Error('fixture busy'), { code: 'EBUSY' });
      return realRm(file, options);
    });
    assert.throws(() => restoreHostAndClean(opts), { code: 'EBUSY' });
    assert.equal(read().stagingMemoryDir, name);
    assert.equal(JSON.parse(fs.readFileSync(marker, 'utf8')).sessionId, sessionId);
    blocked = path.join(env.homeDir, extra.dirName);
    assert.throws(() => restoreHostAndClean(opts), { code: 'EBUSY' });
    assert.equal(fs.existsSync(root), false);
    assert.equal(Object.hasOwn(read(), 'stagingMemoryDir'), false);
    blocked = '';
    assert.equal(restoreHostAndClean(opts).ok, true);
  } finally {
    t.mock.restoreAll();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('提交锁写满与 I/O 错误可重试，竞争者保留原锁', async t => {
  const { commitVaultArtifacts } = await import('../lib/collector.mjs');
  const vaultDir = makeTempDir('agyp-commit-lock-');
  const lock = path.join(vaultDir, '.commit.lock');
  const commit = () => commitVaultArtifacts({
    vaultDir, encryptedSnapshot: Buffer.from('fixture'), vaultEnvelope: {}, pocketMeta: {},
  });
  try {
    const mkdir = fs.mkdirSync;
    const write = fs.writeFileSync;
    let fault = 'ENOSPC';
    t.mock.method(fs, 'mkdirSync', (file, options) => {
      if (file === lock && fault) throw Object.assign(new Error(fault), { code: fault });
      return mkdir(file, options);
    });
    t.mock.method(fs, 'writeFileSync', (file, data, options) => {
      if (file === lock) {
        const fd = fs.openSync(file, 'wx');
        fs.closeSync(fd);
        throw Object.assign(new Error('fixture full after create'), { code: 'ENOSPC' });
      }
      return write(file, data, options);
    });
    for (const code of ['ENOSPC', 'EIO']) {
      fault = code;
      assert.throws(commit, { code });
      assert.equal(fs.existsSync(lock), false);
    }
    fault = '';
    assert.equal(commit().metaUpdated, true);
    assert.equal(fs.existsSync(lock), false);
    write(lock, 'existing R5 lock', { flag: 'wx' });
    assert.throws(commit, { code: 'VAULT_BUSY' });
    assert.equal(fs.readFileSync(lock, 'utf8'), 'existing R5 lock');
  } finally {
    t.mock.restoreAll();
    fs.rmSync(vaultDir, { recursive: true, force: true });
  }
});

test('提交锁遇瞬时占用重试，并保留已换入的锁', async t => {
  const { commitVaultArtifacts } = await import('../lib/collector.mjs');
  const vaultDir = makeTempDir('agyp-lock-release-');
  const lock = path.join(vaultDir, '.commit.lock');
  const old = path.join(vaultDir, 'old-lock');
  const rmdir = fs.rmdirSync;
  let calls = 0;
  try {
    t.mock.method(fs, 'rmdirSync', (file, options) => {
      if (file === lock && ++calls === 1) {
        fs.renameSync(lock, old);
        fs.mkdirSync(lock);
        throw Object.assign(new Error('fixture busy'), { code: 'EBUSY' });
      }
      return rmdir(file, options);
    });
    commitVaultArtifacts({ vaultDir, encryptedSnapshot: Buffer.from('fixture'), vaultEnvelope: {}, pocketMeta: {} });
    assert.equal(calls, 1);
    assert.equal(fs.statSync(lock).isDirectory(), true);
  } finally {
    t.mock.restoreAll();
    fs.rmSync(vaultDir, { recursive: true, force: true });
  }
});

test('清痕保留替换暂存根的目录链接和宿主文件', () => {
  const dir = makeTempDir('agyp-staging-junction-');
  try {
    const { env } = buildSimulatedMainHost(path.join(dir, 'host'));
    const opts = { env, pocketDir: path.join(dir, 'pocket'), passphrase: 'test-junction' };
    const { sessionId } = snapshotHostBeforeGuest(opts);
    const name = '.agy-memory.staging-' + sessionId;
    const root = path.join(env.homeDir, name);
    const external = path.join(dir, 'external');
    fs.mkdirSync(external);
    fs.writeFileSync(path.join(external, STAGING_OWNER_FILE), JSON.stringify({ sessionId }));
    fs.writeFileSync(path.join(external, 'host.txt'), 'keep');
    fs.symlinkSync(external, root, process.platform === 'win32' ? 'junction' : 'dir');
    recordGuestStagingDir(opts.pocketDir, sessionId, name);
    assert.equal(restoreHostAndClean(opts).ok, true);
    assert.equal(fs.lstatSync(root).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(path.join(external, 'host.txt'), 'utf8'), 'keep');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('install: resolveNodeRuntime 在 agy-node 模式下透传 ELECTRON_RUN_AS_NODE=1', () => {
  const normal = resolveNodeRuntime({}, '/usr/bin/node');
  assert.deepEqual(normal, { mcpCommand: '/usr/bin/node', mcpEnvExtra: {} });

  const agyMode = resolveNodeRuntime({ ELECTRON_RUN_AS_NODE: '1' }, 'C:\\Fake\\Antigravity.exe');
  assert.equal(agyMode.mcpCommand, 'C:\\Fake\\Antigravity.exe');
  assert.deepEqual(agyMode.mcpEnvExtra, { ELECTRON_RUN_AS_NODE: '1' });
});

test('默认清单纳管 .agy-pulse、.agy-engineer 与 .agy-teacher 并排除敏感/锁与备份标记文件', () => {
  const pulse = DEFAULT_EXTRA_DATA_DIRS.find((d) => d.id === 'agy-pulse');
  const eng = DEFAULT_EXTRA_DATA_DIRS.find((d) => d.id === 'agy-engineer');
  const teacher = DEFAULT_EXTRA_DATA_DIRS.find((d) => d.id === 'agy-teacher');
  const porter = DEFAULT_EXTRA_DATA_DIRS.find((d) => d.id === 'agy-porter');
  assert.ok(pulse, '应默认纳管 agy-pulse');
  assert.equal(pulse.dirName, '.agy-pulse');
  for (const ex of ['secrets.json', '.write-locks', 'notify-state.json', 'state.json']) {
    assert.equal(pulse.exclude.includes(ex), true, `agy-pulse 应排除 ${ex}`);
  }
  assert.ok(eng, '应默认纳管 agy-engineer');
  assert.equal(eng.dirName, '.agy-engineer');
  assert.equal(eng.exclude.includes('.write-locks'), true);
  assert.ok(teacher, '应默认纳管 agy-teacher');
  assert.equal(teacher.dirName, '.agy-teacher');
  assert.equal(teacher.exclude.includes('.write-locks'), true);
  assert.ok(porter, '应默认纳管 agy-porter');
  assert.equal(porter.dirName, '.agy-porter');
  for (const ex of [
    'secrets.json',
    'staging',
    '.agy-porter.lock',
    'locks',
    'logs',
    'auto-archive',
    'pipeline.json',
    'state.json',
  ]) {
    assert.equal(porter.exclude.includes(ex), true, `agy-porter 应排除 ${ex}`);
  }

  const def = createDefaultManifest();
  for (const ex of ['.agy-backup-owner', 'l3-cursors.json', 'journal', 'works']) {
    assert.equal(def.excludes.memoryFiles.includes(ex), true, `默认 memoryFiles 应排除 ${ex}`);
  }
});

test('rewireInstalledPlugins 通用重写全插件 hooks.json 与历史硬编码 hook-*.mjs 首行', () => {
  const dir = makeTempDir('agyp-rewire-hooks-');
  try {
    const pluginsRoot = path.join(dir, 'plugins');
    const targetHome = path.join(dir, 'guest-home');
    const targetMem = path.join(targetHome, '.agy-memory');
    const targetNode = path.join(dir, 'runtime', 'node.exe');
    fs.mkdirSync(path.dirname(targetNode), { recursive: true });
    fs.writeFileSync(targetNode, 'NODE', 'utf8');

    const writePlugin = (name, { mcpEnv, hooks, hookFiles }) => {
      const pDir = path.join(pluginsRoot, name);
      fs.mkdirSync(path.join(pDir, 'scripts'), { recursive: true });
      if (mcpEnv) {
        fs.writeFileSync(
          path.join(pDir, 'mcp_config.json'),
          JSON.stringify({ mcpServers: { [name]: { command: '{{NODE_EXE}}', args: [], env: mcpEnv } } }),
          'utf8'
        );
      }
      if (hooks) {
        fs.writeFileSync(path.join(pDir, 'hooks.json'), JSON.stringify(hooks), 'utf8');
      }
      for (const [fName, content] of Object.entries(hookFiles || {})) {
        fs.writeFileSync(path.join(pDir, 'scripts', fName), content, 'utf8');
      }
    };

    const srcUser = 'SourceOwner';
    writePlugin('agy-memory', {
      mcpEnv: { AGY_MEMORY_HOME: '{{USERPROFILE}}/.agy-memory' },
      hooks: {
        'agy-memory': {
          SessionStart: [{ type: 'command', command: `"C:\\Users\\${srcUser}\\node.exe" scripts/hook-session-start.mjs`, timeout: 10 }],
          Stop: [{ type: 'command', command: `"C:\\Users\\${srcUser}\\node.exe" scripts/hook-stop.mjs`, timeout: 10 }],
        },
      },
      hookFiles: {
        'hook-session-start.mjs': `process.env.AGY_MEMORY_HOME = "C:\\\\Users\\\\${srcUser}\\\\.agy-memory";\nconsole.log("{}");\n`,
        'hook-stop.mjs': `process.env.AGY_MEMORY_HOME = "C:\\\\Users\\\\${srcUser}\\\\.agy-memory";\nconsole.log("{}");\n`,
      },
    });

    writePlugin('agy-ctx-guard', {
      hooks: {
        'agy-ctx-guard': {
          PreInvocation: [{ type: 'command', command: 'node scripts/hook-pre-invocation.mjs', timeout: 5 }],
        },
      },
      hookFiles: {
        'hook-pre-invocation.mjs':
          `if (!process.env.AGY_CTX_GUARD_HOME?.trim()) process.env.AGY_CTX_GUARD_HOME = "C:\\\\Users\\\\${srcUser}\\\\.agy-ctx-guard";\nconsole.log("{}");\n`,
      },
    });

    writePlugin('agy-engineer', {
      mcpEnv: { AGY_ENGINEER_DATA_DIR: '{{USERPROFILE}}/.agy-engineer' },
      hooks: {
        'agy-engineer': {
          SessionStart: [{ type: 'command', command: '"C:\\Program Files\\nodejs\\node.exe" scripts/hook-session-start.mjs', timeout: 5 }],
        },
      },
      hookFiles: {
        'hook-session-start.mjs': `process.env.AGY_ENGINEER_DATA_DIR = "C:\\\\Users\\\\${srcUser}\\\\.agy-engineer";\nconsole.log("{}");\n`,
      },
    });

    writePlugin('agy-pulse', {
      mcpEnv: { AGY_PULSE_HOME: '{{USERPROFILE}}/.agy-pulse' },
      hooks: {
        'agy-pulse': {
          SessionStart: [{ type: 'command', command: '"C:\\Program Files\\nodejs\\node.exe" scripts/hook-session-start.mjs', timeout: 10 }],
          PreInvocation: [{ type: 'command', command: '"C:\\Program Files\\nodejs\\node.exe" scripts/hook-pre-invocation.mjs', timeout: 5 }],
        },
      },
    });

    const rewired = rewireInstalledPlugins(pluginsRoot, {
      nodeExe: targetNode,
      memoryDataDir: targetMem,
      env: { homeDir: targetHome, nodeExe: targetNode },
    });
    assert.deepEqual(rewired, ['agy-ctx-guard', 'agy-engineer', 'agy-memory', 'agy-pulse']);

    const memHook = fs.readFileSync(path.join(pluginsRoot, 'agy-memory', 'scripts', 'hook-session-start.mjs'), 'utf8');
    assert.equal(memHook.includes(srcUser), false);
    assert.equal(memHook.split('\n')[0], `process.env.AGY_MEMORY_HOME = ${JSON.stringify(targetMem)};`);

    const ctxHook = fs.readFileSync(path.join(pluginsRoot, 'agy-ctx-guard', 'scripts', 'hook-pre-invocation.mjs'), 'utf8');
    assert.equal(ctxHook.includes(srcUser), false);
    assert.match(ctxHook.split('\n')[0], /^if \(!process\.env\.AGY_CTX_GUARD_HOME\?\.trim\(\)\) process\.env\.AGY_CTX_GUARD_HOME = /);
    assert.equal(ctxHook.includes(JSON.stringify(path.join(targetHome, '.agy-ctx-guard'))), true);

    const engHook = fs.readFileSync(path.join(pluginsRoot, 'agy-engineer', 'scripts', 'hook-session-start.mjs'), 'utf8');
    assert.equal(engHook.includes(srcUser), false);
    assert.equal(engHook.split('\n')[0], `process.env.AGY_ENGINEER_DATA_DIR = ${JSON.stringify(path.join(targetHome, '.agy-engineer'))};`);

    const pulseHooks = JSON.parse(fs.readFileSync(path.join(pluginsRoot, 'agy-pulse', 'hooks.json'), 'utf8'));
    assert.equal(pulseHooks['agy-pulse'].SessionStart[0].command.includes(targetNode), true);
    assert.equal(pulseHooks['agy-pulse'].SessionStart[0].timeout, 10);
    const engHooks = JSON.parse(fs.readFileSync(path.join(pluginsRoot, 'agy-engineer', 'hooks.json'), 'utf8'));
    assert.equal(engHooks['agy-engineer'].SessionStart[0].command.includes(targetNode), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('借机自动探测插件 .agy-* 目录防漏清痕，且 guest-delta 绝不包含 secrets.json', () => {
  const dir = makeTempDir('agyp-guest-autodiscover-');
  try {
    const main = buildSimulatedMainHost(path.join(dir, 'main'));
    // 主力机安装 agy-pulse 与 agy-engineer，但 manifest.capture.extraDataDirs 故意只留 agy-scratchpad
    for (const [pluginName, envVar, dotDir] of [
      ['agy-pulse', 'AGY_PULSE_HOME', '.agy-pulse'],
      ['agy-engineer', 'AGY_ENGINEER_DATA_DIR', '.agy-engineer'],
    ]) {
      const pDir = path.join(main.env.homeDir, '.gemini', 'config', 'plugins', pluginName);
      fs.mkdirSync(pDir, { recursive: true });
      fs.writeFileSync(path.join(pDir, 'plugin.json'), JSON.stringify({ name: pluginName }), 'utf8');
      fs.writeFileSync(
        path.join(pDir, 'mcp_config.json'),
        JSON.stringify({
          mcpServers: {
            [pluginName]: {
              command: main.env.nodeExe,
              args: [path.join(pDir, 'scripts', 'mcp-server.mjs')],
              env: { [envVar]: path.join(main.env.homeDir, dotDir) },
            },
          },
        }),
        'utf8'
      );
    }

    const slimManifest = normalizeManifest({
      capture: {
        extraDataDirs: [{ id: 'agy-scratchpad', dirName: '.agy-scratchpad', exclude: ['.git', '*.tmp'] }],
      },
    });
    const pocketDir = path.join(dir, 'pocket');
    const passphrase = 'pass-autodiscover';
    packPocket({ manifest: slimManifest, passphrase, destDir: pocketDir, includeRuntime: true, env: main.env });

    // 验证 discoverPluginExtraDataDirs 纯函数能发现未纳管插件目录
    const found = discoverPluginExtraDataDirs(
      [
        {
          relPath: 'plugins/agy-pulse/mcp_config.json',
          data: Buffer.from(JSON.stringify({ mcpServers: { s: { env: { AGY_PULSE_HOME: '{{USERPROFILE}}/.agy-pulse' } } } })),
        },
      ],
      slimManifest.capture.extraDataDirs
    );
    assert.deepEqual(found.map((d) => d.dirName), ['.agy-pulse']);

    // 借机降临到一台干净的朋友电脑
    const friendHome = path.join(dir, 'friend-home');
    fs.mkdirSync(friendHome, { recursive: true });
    const friendEnv = {
      homeDir: friendHome,
      localAppData: path.join(dir, 'friend-local'),
      appData: path.join(dir, 'friend-roaming'),
      nodeExe: '',
      hostName: 'FRIEND-PC',
      userName: 'friend',
    };
    descendPocket({ pocketDir, passphrase, mode: 'guest', source: 'offline', env: friendEnv });

    // 模拟借机启动宿主后，插件自动创建了 .agy-pulse（含 secrets.json）和 .agy-engineer
    fs.mkdirSync(path.join(friendHome, '.agy-pulse'), { recursive: true });
    fs.writeFileSync(path.join(friendHome, '.agy-pulse', 'secrets.json'), '{"token":"TOP_SECRET"}', 'utf8');
    fs.writeFileSync(path.join(friendHome, '.agy-pulse', 'config.json'), '{"watch":[]}', 'utf8');
    fs.mkdirSync(path.join(friendHome, '.agy-engineer', 'projects'), { recursive: true });
    fs.writeFileSync(path.join(friendHome, '.agy-engineer', 'projects', 'p1.json'), '{"id":"p1"}', 'utf8');

    const cleanRes = restoreHostAndClean({ pocketDir, passphrase, env: friendEnv });
    assert.equal(cleanRes.ok, true);
    assert.equal(fs.existsSync(path.join(friendHome, '.agy-pulse')), false, '借机清痕后不应残留 .agy-pulse');
    assert.equal(fs.existsSync(path.join(friendHome, '.agy-engineer')), false, '借机清痕后不应残留 .agy-engineer');
    assert.ok(cleanRes.deltaSavedPath);

    const deltaPlain = decryptBuffer(fs.readFileSync(cleanRes.deltaSavedPath), passphrase);
    const { entries: deltaEntries } = unpackBufferToEntries(deltaPlain);
    assert.equal(
      deltaEntries.some((e) => e.relPath.includes('secrets.json')),
      false,
      'guest-delta 绝不能包含 secrets.json'
    );
    assert.equal(
      deltaEntries.some((e) => e.relPath === 'extra-data/agy-engineer/projects/p1.json'),
      true
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('审计回归1: restoreHostAndClean 拒绝越界 session.backupFile 防路径穿越删除', () => {
  const dir = makeTempDir('pocket-audit-backupfile-');
  try {
    const main = buildSimulatedMainHost(path.join(dir, 'main'));
    const pocketDir = path.join(dir, 'pocket');
    const passphrase = 'pass-audit-1';
    packPocket({ manifest: createDefaultManifest(), passphrase, destDir: pocketDir, includeRuntime: true, env: main.env });

    const friendHome = path.join(dir, 'friend-home');
    fs.mkdirSync(friendHome, { recursive: true });
    const friendEnv = {
      homeDir: friendHome,
      localAppData: path.join(dir, 'friend-local'),
      appData: path.join(dir, 'friend-roaming'),
      nodeExe: '',
      hostName: 'FRIEND-PC',
      userName: 'friend',
    };
    descendPocket({ pocketDir, passphrase, mode: 'guest', source: 'offline', env: friendEnv });

    const activePath = getActiveSessionPath(pocketDir);
    const session = JSON.parse(fs.readFileSync(activePath, 'utf8'));
    const sentinel = path.join(pocketDir, 'vault', 'snapshot.agyp.enc');
    assert.equal(fs.existsSync(sentinel), true);
    session.backupFile = '../vault/snapshot.agyp.enc';
    fs.writeFileSync(activePath, JSON.stringify(session, null, 2), 'utf8');

    assert.throws(
      () => restoreHostAndClean({ pocketDir, passphrase, env: friendEnv }),
      /非法的宿主备份文件名|宿主备份路径越界/
    );
    assert.equal(fs.existsSync(sentinel), true, '越界路径绝不能被读取或删除');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('审计回归2: restoreHostAndClean 优先采信加密校验的 unpacked.meta.extraDataDirs，不受明文 session 篡改越权删除', () => {
  const dir = makeTempDir('pocket-audit-extradirs-');
  try {
    const main = buildSimulatedMainHost(path.join(dir, 'main'));
    const pocketDir = path.join(dir, 'pocket');
    const passphrase = 'pass-audit-2';
    packPocket({ manifest: createDefaultManifest(), passphrase, destDir: pocketDir, includeRuntime: true, env: main.env });

    const friendHome = path.join(dir, 'friend-home');
    const untouchedDir = path.join(friendHome, '.host-private-untouched');
    fs.mkdirSync(untouchedDir, { recursive: true });
    fs.writeFileSync(path.join(untouchedDir, 'keep.txt'), 'DO_NOT_DELETE', 'utf8');

    const friendEnv = {
      homeDir: friendHome,
      localAppData: path.join(dir, 'friend-local'),
      appData: path.join(dir, 'friend-roaming'),
      nodeExe: '',
      hostName: 'FRIEND-PC',
      userName: 'friend',
    };
    descendPocket({ pocketDir, passphrase, mode: 'guest', source: 'offline', env: friendEnv });

    const activePath = getActiveSessionPath(pocketDir);
    const session = JSON.parse(fs.readFileSync(activePath, 'utf8'));
    session.extraDataDirs = [
      ...(session.extraDataDirs || []),
      { id: 'injected', dirName: '.host-private-untouched', hadDir: false },
    ];
    fs.writeFileSync(activePath, JSON.stringify(session, null, 2), 'utf8');

    const res = restoreHostAndClean({ pocketDir, passphrase, env: friendEnv });
    assert.equal(res.ok, true);
    assert.equal(fs.readFileSync(path.join(untouchedDir, 'keep.txt'), 'utf8'), 'DO_NOT_DELETE');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('审计回归3: normalizeManifest 与 descendPocket 均拦截越界 localization.dirName', () => {
  assert.throws(
    () => normalizeManifest({ capture: { localization: { enabled: true, dirName: '../../evil' } } }),
    /localization\.dirName 包含非法目录名/
  );

  const dir = makeTempDir('pocket-audit-locdir-');
  try {
    const main = buildSimulatedMainHost(path.join(dir, 'main'));
    const pocketDir = path.join(dir, 'pocket');
    const passphrase = 'pass-audit-3';
    packPocket({ manifest: createDefaultManifest(), passphrase, destDir: pocketDir, includeRuntime: true, env: main.env });

    // 手工污染目标机清单（模拟被篡改清单传入永久换机路径）
    const targetHome = path.join(dir, 'target-home');
    const targetLocal = path.join(dir, 'target-local');
    fs.mkdirSync(targetHome, { recursive: true });
    fs.mkdirSync(targetLocal, { recursive: true });
    const targetEnv = {
      homeDir: targetHome,
      localAppData: targetLocal,
      appData: path.join(dir, 'target-roaming'),
      nodeExe: '',
      hostName: 'NEW-PC',
      userName: 'newuser',
    };

    const badManifest = createDefaultManifest();
    badManifest.capture.localization.enabled = true;
    badManifest.capture.localization.dirName = '../escape';
    // 直接通过 vault 里的 manifest.json 或降临参数难以注入非法 dirName（packPocket 会先规范化），
    // 验证 normalizeManifest 已拦截且显式污染的清单文件亦在 readManifest 时被拦截：
    const cfgDir = path.join(targetHome, '.agy-pocket');
    fs.mkdirSync(cfgDir, { recursive: true });
    fs.writeFileSync(path.join(cfgDir, 'manifest.json'), JSON.stringify(badManifest), 'utf8');
    assert.throws(() => readManifest(targetEnv), /localization\.dirName 包含非法目录名/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('审计回归4: restoreHostAndClean 安全清理 status=preparing 残锁解除死锁', () => {
  const dir = makeTempDir('pocket-audit-preparing-');
  try {
    const pocketDir = path.join(dir, 'pocket');
    const friendHome = path.join(dir, 'friend-home');
    fs.mkdirSync(pocketDir, { recursive: true });
    fs.mkdirSync(friendHome, { recursive: true });
    const friendEnv = {
      homeDir: friendHome,
      localAppData: path.join(dir, 'friend-local'),
      appData: path.join(dir, 'friend-roaming'),
      nodeExe: '',
      hostName: 'FRIEND-PC',
      userName: 'friend',
    };

    const lockPath = getGuestLockPath(friendEnv);
    const activePath = getActiveSessionPath(pocketDir);
    fs.mkdirSync(path.dirname(activePath), { recursive: true });
    fs.writeFileSync(
      lockPath,
      JSON.stringify({
        schemaVersion: 2,
        status: 'preparing',
        sessionId: 'sess-prep-1',
        hostName: 'FRIEND-PC',
        userName: 'friend',
        homeDir: friendHome,
        backupFile: 'host-FRIEND-PC-20261201-sess-p.agyp.enc',
      }),
      'utf8'
    );
    fs.writeFileSync(
      activePath,
      JSON.stringify({
        schemaVersion: 2,
        status: 'preparing',
        mode: 'guest',
        sessionId: 'sess-prep-1',
        hostName: 'FRIEND-PC',
        userName: 'friend',
        homeDir: friendHome,
        backupFile: 'host-FRIEND-PC-20261201-sess-p.agyp.enc',
      }),
      'utf8'
    );

    const res = restoreHostAndClean({ pocketDir, env: friendEnv });
    assert.equal(res.ok, true);
    assert.equal(res.recoveredPreparing, true);
    assert.equal(fs.existsSync(lockPath), false);
    assert.equal(fs.existsSync(activePath), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('审计回归5: deployPocket 在线拉取失败时 finally 清理异常绝不吞掉原始报错', () => {
  const dir = makeTempDir('pocket-audit-finally-');
  try {
    const main = buildSimulatedMainHost(path.join(dir, 'main'));
    const manifest = normalizeManifest({
      repos: {
        memoryData: { repo: 'https://github.com/example/private-mem.git', branch: 'main' },
      },
    });
    const pocketDir = path.join(dir, 'pocket');
    const passphrase = 'pass-audit-5';
    packPocket({
      manifest,
      secrets: { githubToken: 'ghp_test_token_123456' },
      passphrase,
      destDir: pocketDir,
      includeRuntime: true,
      env: main.env,
    });

    const friendHome = path.join(dir, 'friend-home');
    fs.mkdirSync(friendHome, { recursive: true });
    const friendEnv = {
      homeDir: friendHome,
      localAppData: path.join(dir, 'friend-local'),
      appData: path.join(dir, 'friend-roaming'),
      nodeExe: '',
      hostName: 'FRIEND-PC',
      userName: 'friend',
    };

    assert.throws(
      () =>
        descendPocket({
          pocketDir,
          passphrase,
          mode: 'guest',
          source: 'online',
          env: friendEnv,
          gitRunner: () => {
            // 故意让 active-session.json 损坏，使 finally 中的 releaseGuestStaging 抛 SyntaxError
            fs.writeFileSync(getActiveSessionPath(pocketDir), '{corrupt-json', 'utf8');
            return { ok: false, stderr: 'auth_failed_sentinel' };
          },
        }),
      /强制在线拉取记忆失败/
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('L3 随身边界: U盘快照强排 journal/works，借机清痕仅带回 journal/ 并归巢去重且绝不污染 Git', () => {
  const dir = makeTempDir('pocket-l3-');
  try {
    const main = buildSimulatedMainHost(path.join(dir, 'main'));
    const memDir = path.join(main.env.homeDir, '.agy-memory');
    fs.mkdirSync(path.join(memDir, 'journal', 'main-dev'), { recursive: true });
    fs.mkdirSync(path.join(memDir, 'works', 'main-dev'), { recursive: true });
    fs.writeFileSync(
      path.join(memDir, 'journal', 'main-dev', '2026-11-30.jsonl'),
      JSON.stringify({ ts: '2026-11-30T10:00:00+08:00', stepIndex: 0, convId: 'c-old', role: 'user', text: '主力机旧日记' }) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(memDir, 'works', 'main-dev', '2026-11-30.jsonl'),
      JSON.stringify({ ts: '2026-11-30T10:00:05+08:00', stepIndex: 1, convId: 'c-old', type: 'GENERIC', content: '主力机旧事记' }) + '\n',
      'utf8'
    );
    fs.writeFileSync(path.join(memDir, 'l3-cursors.json'), '{"schemaVersion":1,"conversations":{}}\n', 'utf8');

    // 故意传入不含 journal/works 的旧版 manifest，验证 collector 仍保底排除 L3
    const legacyManifest = createDefaultManifest();
    legacyManifest.excludes.memoryFiles = ['.git', 'state.json'];

    const pocketDir = path.join(dir, 'pocket');
    const passphrase = 'Pocket#L3Test2026';
    packPocket({
      manifest: legacyManifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: main.env,
    });

    const snapPlain = decryptBuffer(
      fs.readFileSync(path.join(pocketDir, 'vault', 'snapshot.agyp.enc')),
      passphrase
    );
    const snapEntries = unpackBufferToEntries(snapPlain).entries.map((e) => e.relPath);
    assert.equal(snapEntries.some((p) => p.startsWith('memory/journal/') || p.startsWith('memory/works/') || p === 'memory/l3-cursors.json'), false);

    // 模拟借机降临 -> 在朋友电脑新产生 journal/ 与 works/ -> 清痕打包 guest-delta
    const friendHome = path.join(dir, 'friend-home');
    fs.mkdirSync(friendHome, { recursive: true });
    const friendEnv = {
      homeDir: friendHome,
      localAppData: path.join(dir, 'friend-local'),
      appData: path.join(dir, 'friend-roaming'),
      nodeExe: process.execPath,
      hostName: 'FRIEND-L3',
      userName: 'friend',
    };

    descendPocket({
      pocketDir,
      passphrase,
      mode: 'guest',
      source: 'offline',
      env: friendEnv,
    });

    const guestMemDir = path.join(friendHome, '.agy-memory');
    fs.mkdirSync(path.join(guestMemDir, 'journal', 'guest-dev'), { recursive: true });
    fs.mkdirSync(path.join(guestMemDir, 'works', 'guest-dev'), { recursive: true });
    const guestJournalLine = JSON.stringify({
      schemaVersion: 1,
      ts: '2026-12-01T21:00:00+08:00',
      stepIndex: 0,
      convId: 'conv-guest-1',
      workspace: 'travel',
      deviceId: 'guest-dev',
      role: 'user',
      model: '',
      text: '借机期间在朋友电脑写的原话灵感',
    });
    fs.writeFileSync(path.join(guestMemDir, 'journal', 'guest-dev', '2026-12-01.jsonl'), guestJournalLine + '\n', 'utf8');
    fs.writeFileSync(
      path.join(guestMemDir, 'works', 'guest-dev', '2026-12-01.jsonl'),
      JSON.stringify({ type: 'GENERIC', content: '不应拖慢小U盘的works流水' }) + '\n',
      'utf8'
    );
    fs.writeFileSync(path.join(guestMemDir, 'l3-cursors.json'), '{"schemaVersion":1,"conversations":{}}\n', 'utf8');

    const cleanRes = restoreHostAndClean({
      pocketDir,
      env: friendEnv,
      passphrase,
    });
    assert.equal(cleanRes.ok, true);
    assert.ok(cleanRes.deltaSavedPath);

    const deltaPlain = decryptBuffer(fs.readFileSync(cleanRes.deltaSavedPath), passphrase);
    const deltaPaths = unpackBufferToEntries(deltaPlain).entries.map((e) => e.relPath);
    assert.equal(deltaPaths.includes('memory/journal/guest-dev/2026-12-01.jsonl'), true);
    assert.equal(deltaPaths.some((p) => p.startsWith('memory/works/') || p === 'memory/l3-cursors.json'), false);

    // 回到主力机：预览与合并归巢（且 gitPush 时绝不将 journal/ 传给 git add）
    const preview = planDeltaMerge({
      pocketDir,
      passphrase,
      env: main.env,
    });
    assert.equal(preview.summary.journalAdd, 1);
    assert.equal(preview.previewItems.some((i) => i.kind === 'journal' && i.action === 'add'), true);

    fs.mkdirSync(path.join(memDir, '.git'), { recursive: true });
    const gitCalls = [];
    const mergeRes = applyDeltaMerge({
      pocketDir,
      passphrase,
      env: main.env,
      gitPush: true,
      gitRunner: (args) => {
        gitCalls.push(args);
        return { ok: true, stdout: '' };
      },
    });
    assert.equal(mergeRes.ok, true);
    assert.equal(mergeRes.summary.journalAdd, 1);

    const mergedJournalPath = path.join(memDir, 'journal', 'guest-dev', '2026-12-01.jsonl');
    assert.equal(fs.existsSync(mergedJournalPath), true);
    assert.match(fs.readFileSync(mergedJournalPath, 'utf8'), /借机期间在朋友电脑写的原话灵感/);
    assert.equal(gitCalls.some((args) => args.some((a) => a.includes('journal'))), false);

    // 幂等去重：把归档的增量包拷回待处理区再预览，应全部跳过
    const archivedDelta = path.join(pocketDir, 'vault', 'merged', path.basename(cleanRes.deltaSavedPath));
    fs.copyFileSync(archivedDelta, path.join(pocketDir, 'vault', path.basename(cleanRes.deltaSavedPath)));
    const previewDup = planDeltaMerge({
      pocketDir,
      passphrase,
      env: main.env,
    });
    assert.equal(previewDup.summary.journalAdd, 0);
    assert.equal(previewDup.summary.totalSkip >= 1, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('审计回归: commitVaultArtifacts .commit.lock 过期自愈与非空/软链保护', () => {
  const dir = makeTempDir('agyp-commit-lock-');
  try {
    const vaultDir = path.join(dir, 'vault');
    fs.mkdirSync(vaultDir, { recursive: true });
    const lockPath = path.join(vaultDir, '.commit.lock');

    // 1. 超过阈值的空 .commit.lock 自动自愈并完成成套提交
    fs.mkdirSync(lockPath);
    const twoMinAgo = new Date(Date.now() - 120_000);
    fs.utimesSync(lockPath, twoMinAgo, twoMinAgo);
    const res = commitVaultArtifacts({
      vaultDir,
      encryptedSnapshot: Buffer.from('snap-v1'),
      vaultEnvelope: { v: 1 },
      pocketMeta: { updatedAt: '2026-12-01' },
      commitLockStaleMs: 30_000,
    });
    assert.equal(res.metaUpdated, true);
    assert.equal(fs.existsSync(lockPath), false);
    assert.equal(fs.readFileSync(path.join(vaultDir, 'snapshot.agyp.enc'), 'utf8'), 'snap-v1');

    // 2. 新建未过期的 .commit.lock 仍触发 VAULT_BUSY
    fs.mkdirSync(lockPath);
    assert.throws(
      () =>
        commitVaultArtifacts({
          vaultDir,
          encryptedSnapshot: Buffer.from('snap-v2'),
          vaultEnvelope: { v: 2 },
          pocketMeta: { updatedAt: '2026-12-01' },
          commitLockStaleMs: 60_000,
        }),
      (err) => err?.code === 'VAULT_BUSY'
    );

    // 3. 即使已过期但目录非空，绝不递归误删（仍报 VAULT_BUSY 且内部文件保留）
    const sentinelFile = path.join(lockPath, 'keep.txt');
    fs.writeFileSync(sentinelFile, 'keep', 'utf8');
    fs.utimesSync(lockPath, twoMinAgo, twoMinAgo);
    assert.throws(
      () =>
        commitVaultArtifacts({
          vaultDir,
          encryptedSnapshot: Buffer.from('snap-v3'),
          vaultEnvelope: { v: 3 },
          pocketMeta: { updatedAt: '2026-12-01' },
          commitLockStaleMs: 30_000,
        }),
      (err) => err?.code === 'VAULT_BUSY'
    );
    assert.equal(fs.existsSync(sentinelFile), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('审计回归: withMemoryLock 持续占用按超时退出不死循环 & L3 路径边界校验', () => {
  const dir = makeTempDir('agyp-memlock-l3-');
  try {
    const memDir = path.join(dir, 'memory');
    fs.mkdirSync(memDir, { recursive: true });
    const lockDir = path.join(memDir, '.agy-memory.lock');
    fs.mkdirSync(lockDir);

    const start = Date.now();
    assert.throws(
      () => withMemoryLock(memDir, () => {}, { timeoutMs: 80, staleMs: 60_000 }),
      /获取记忆账本写锁超时/
    );
    assert.equal(Date.now() - start < 2000, true);
    fs.rmSync(lockDir, { recursive: true, force: true });

    // 验证相对路径 l3Dir 回退默认 memoryDir，且含保留设备名 CON 的 journal 分片被忽略
    const pocketDir = path.join(dir, 'pocket');
    const vaultDir = path.join(pocketDir, 'vault');
    fs.mkdirSync(vaultDir, { recursive: true });
    const pass = 'Pass#AuditL3';
    const deltaBuf = packEntriesToBuffer(
      [
        {
          relPath: 'memory/journal/CON/2026-12-01.jsonl',
          data: Buffer.from(JSON.stringify({ ts: '2026-12-01T10:00:00', convId: 'c1', stepIndex: 1, role: 'user', text: 'bad' }) + '\n', 'utf8'),
        },
        {
          relPath: 'memory/journal/good-dev/2026-12-01.jsonl',
          data: Buffer.from(JSON.stringify({ ts: '2026-12-01T10:00:00', convId: 'c2', stepIndex: 1, role: 'user', text: 'good' }) + '\n', 'utf8'),
        },
      ],
      { kind: 'guest-delta', capturedAt: '2026-12-01T10:05:00' }
    );
    fs.writeFileSync(path.join(vaultDir, 'guest-delta-20261201-100500.agyp.enc'), encryptBuffer(deltaBuf, pass));

    const env = { homeDir: dir, localAppData: dir, appData: dir, hostName: 'MAIN', userName: 'u', platform: 'win32' };
    fs.mkdirSync(path.join(dir, '.agy-memory'), { recursive: true });
    const mergeRes = applyDeltaMerge({
      pocketDir,
      passphrase: pass,
      env,
      l3Dir: 'relative/should-ignore',
    });
    assert.equal(mergeRes.summary.journalAdd, 1);
    assert.equal(fs.existsSync(path.join(dir, '.agy-memory', 'journal', 'good-dev', '2026-12-01.jsonl')), true);
    assert.equal(fs.existsSync(path.join(dir, '.agy-memory', 'journal', 'CON')), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('panel-service: 变动检测忽略高频猫娘偏好 hud_prefs.json，但打包快照仍完整保留且其他插件改动仍被捕获', () => {
  const dir = makeTempDir('agyp-hud-prefs-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'Pass#HudPrefs2026';

    packPocket({
      manifest: mainHost.manifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    const packedMeta = JSON.parse(
      fs.readFileSync(path.join(pocketDir, 'vault', 'pocket-meta.json'), 'utf8')
    );
    const sinceMs = Date.parse(packedMeta.packedAt);

    // 1. 验证快照仍包含 hud_prefs.json（不丢失猫娘配置）
    const verifyRes = verifyPocketVault({ pocketDir, passphrase, env: mainHost.env });
    assert.equal(verifyRes.ok, true);
    assert.equal(verifyRes.plugins.includes('gemini-neko-cockpit'), true);
    const encSnap = fs.readFileSync(path.join(pocketDir, 'vault', 'snapshot.agyp.enc'));
    const unpacked = unpackBufferToEntries(decryptBuffer(encSnap, passphrase));
    assert.equal(
      unpacked.entries.some((e) => e.relPath === 'plugins/gemini-neko-cockpit/hud_prefs.json'),
      true
    );

    // 2. 仅更新 hud_prefs.json 的 mtime 到未来，不应触发本机有新改动告警
    const hudPrefsPath = path.join(
      mainHost.env.homeDir,
      '.gemini',
      'config',
      'plugins',
      'gemini-neko-cockpit',
      'hud_prefs.json'
    );
    const futureMs = sinceMs + 15000;
    fs.writeFileSync(hudPrefsPath, JSON.stringify({ x: 10, patCount: 199 }), 'utf8');
    fs.utimesSync(hudPrefsPath, new Date(futureMs), new Date(futureMs));

    const diffOnlyHud = detectLocalChanges(mainHost.manifest, sinceMs, mainHost.env);
    assert.equal(diffOnlyHud.hasChanges, false);
    assert.deepEqual(diffOnlyHud.changedCategories, []);

    // 3. 真正修改普通插件文件时，detectLocalChanges 仍应准确捕获 plugins 类别
    const pluginManifestPath = path.join(
      mainHost.env.homeDir,
      '.gemini',
      'config',
      'plugins',
      'agy-memory',
      'plugin.json'
    );
    fs.writeFileSync(pluginManifestPath, JSON.stringify({ name: 'agy-memory', version: '0.6.1' }), 'utf8');
    fs.utimesSync(pluginManifestPath, new Date(futureMs), new Date(futureMs));

    const diffRealPlugin = detectLocalChanges(mainHost.manifest, sinceMs, mainHost.env);
    assert.equal(diffRealPlugin.hasChanges, true);
    assert.equal(diffRealPlugin.changedCategories.some((c) => c.id === 'plugins'), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('ui: 切回可见/聚焦静默刷新（force:true）、编辑态不打断、teardown 清理定时器', async () => {
  const appSrc = fs
    .readFileSync(new URL('../ui/src/app.js', import.meta.url), 'utf8')
    .replace(/^import\s*\{[^}]*\}\s*from\s*['"][^'"]+['"];/, '');

  const calls = [];
  let currentLevel = 'changes_pending';
  const docListeners = new Map();
  const winListeners = new Map();
  const timeouts = new Map();
  const clearedTimeouts = [];
  let nextTimerId = 1;

  const rootEl = { innerHTML: '', addEventListener() {} };
  const toastEl = { className: 'toast hidden', textContent: '' };

  class MockApp {
    async connect() {}
    getHostContext() { return {}; }
    async callServerTool(call) {
      calls.push(JSON.parse(JSON.stringify(call)));
      if (call.name === 'pocket_ui_status') {
        return {
          structuredContent: {
            selectedDestDir: 'I:\\AGY-Pocket',
            statusLevel: currentLevel,
            statusMessage: currentLevel === 'fresh' ? '已同步' : '有新改动',
            drives: [],
            selectedPocket: {
              exists: true,
              hasVault: true,
              hasSnapshot: true,
              localChanges: { hasChanges: currentLevel !== 'fresh', changedCategories: [] },
            },
            manifest: { capture: {}, excludes: {} },
            uiState: { withRuntime: true, useGhToken: true },
          },
        };
      }
      return { structuredContent: {} };
    }
  }

  const document = {
    visibilityState: 'hidden',
    activeElement: null,
    getElementById(id) {
      if (id === 'root') return rootEl;
      if (id === 'toast-box') return toastEl;
      return null;
    },
    addEventListener(ev, fn) {
      const list = docListeners.get(ev) || [];
      list.push(fn);
      docListeners.set(ev, list);
    },
  };

  const window = {
    addEventListener(ev, fn) {
      const list = winListeners.get(ev) || [];
      list.push(fn);
      winListeners.set(ev, list);
    },
  };

  const ui = vm.runInNewContext(
    appSrc + '\n;({ state, app, scheduleFocusRefresh })',
    {
      App: MockApp,
      document,
      window,
      setTimeout(fn, ms) {
        const id = nextTimerId++;
        timeouts.set(id, { fn, ms });
        return id;
      },
      clearTimeout(id) {
        clearedTimeouts.push(id);
        timeouts.delete(id);
      },
      applyDocumentTheme() {},
      applyHostFonts() {},
      applyHostStyleVariables() {},
    }
  );

  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(docListeners.has('visibilitychange'), true);
  assert.equal(winListeners.has('focus'), true);

  // 1. 首次 600ms 兜底拉取带 force: true
  for (const [id, entry] of [...timeouts.entries()]) {
    if (entry.ms === 600) {
      timeouts.delete(id);
      await entry.fn();
    }
  }
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0], { name: 'pocket_ui_status', arguments: { force: true } });
  assert.equal(ui.state.status.statusLevel, 'changes_pending');

  // 2. 外部完成同步后切回可见态，300ms 防抖静默刷新拿回最新 fresh 状态
  currentLevel = 'fresh';
  document.visibilityState = 'visible';
  for (const fn of docListeners.get('visibilitychange')) fn();
  for (const [id, entry] of [...timeouts.entries()]) {
    if (entry.ms === 300) {
      timeouts.delete(id);
      await entry.fn();
    }
  }
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[1], {
    name: 'pocket_ui_status',
    arguments: { destDir: 'I:\\AGY-Pocket', force: true },
  });
  assert.equal(ui.state.status.statusLevel, 'fresh');

  // 3. 在资产清单 tab 或输入口令时跳过静默刷新，避免打断编辑
  ui.state.activeTab = 'manifest';
  for (const fn of winListeners.get('focus')) fn();
  for (const [id, entry] of [...timeouts.entries()]) {
    if (entry.ms === 300) {
      timeouts.delete(id);
      await entry.fn();
    }
  }
  assert.equal(calls.length, 2);

  ui.state.activeTab = 'sync';
  document.activeElement = { tagName: 'INPUT' };
  ui.scheduleFocusRefresh();
  for (const [id, entry] of [...timeouts.entries()]) {
    if (entry.ms === 300) {
      timeouts.delete(id);
      await entry.fn();
    }
  }
  assert.equal(calls.length, 2);
  document.activeElement = null;

  // 4. teardown 时清理挂起的防抖定时器
  ui.scheduleFocusRefresh();
  assert.equal(timeouts.size, 1);
  await ui.app.onteardown();
  assert.equal(timeouts.size, 0);
  assert.equal(ui.state.focusRefreshTimer, null);
});

test('打包与改动检测强排 .agy-memory/.agy-backup-owner，避免每晚定时备份触发误报或外带本机标记', () => {
  const dir = makeTempDir('agyp-backup-owner-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'Pass#BackupOwner2026';

    // 刻意模拟未显式包含 .agy-backup-owner 的旧版 manifest
    const baseManifest = discoverLocalProfile(mainHost.env).manifest;
    const legacyManifest = normalizeManifest({
      ...baseManifest,
      excludes: {
        ...baseManifest.excludes,
        memoryFiles: ['.git', '.agy-memory.lock', 'backup.log', 'device.json', 'sessions.jsonl', 'state.json'],
      },
    });

    const ownerDir = path.join(mainHost.env.homeDir, '.agy-memory', '.agy-backup-owner');
    fs.mkdirSync(ownerDir, { recursive: true });
    const markerPath = path.join(ownerDir, 'agy-memory-backup-20261209-220000.tar.gz');
    fs.writeFileSync(markerPath, '{"owner":"main-pc"}\n', 'utf8');

    packPocket({
      manifest: legacyManifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    const encSnap = fs.readFileSync(path.join(pocketDir, 'vault', 'snapshot.agyp.enc'));
    const unpacked = unpackBufferToEntries(decryptBuffer(encSnap, passphrase));
    assert.equal(
      unpacked.entries.some((e) => e.relPath.startsWith('memory/.agy-backup-owner/')),
      false,
      '快照不应包含本机定时备份归属标记目录 .agy-backup-owner'
    );

    // 模拟每晚 22:00 定时备份新增标记文件，不应触发本机有新改动提醒
    const packedMeta = JSON.parse(
      fs.readFileSync(path.join(pocketDir, 'vault', 'pocket-meta.json'), 'utf8')
    );
    const sinceMs = Date.parse(packedMeta.packedAt);
    const futureMs = sinceMs + 20000;
    const nextMarker = path.join(ownerDir, 'agy-memory-backup-20261210-220000.tar.gz');
    fs.writeFileSync(nextMarker, '{"owner":"main-pc"}\n', 'utf8');
    fs.utimesSync(nextMarker, new Date(futureMs), new Date(futureMs));

    const diffOnlyOwner = detectLocalChanges(legacyManifest, sinceMs, mainHost.env);
    assert.equal(diffOnlyOwner.hasChanges, false);
    assert.deepEqual(diffOnlyOwner.changedCategories, []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('panel-service: 旧版清单也强排插件运行态噪声(*.log/*.pid/*.tmp/.bundle-cache)，并对真实变动输出最新文件明细', () => {
  const dir = makeTempDir('agyp-plugin-noise-detail-');
  try {
    const mainHost = buildSimulatedMainHost(path.join(dir, 'main-pc'));
    const pocketDir = path.join(dir, 'usb-pocket');
    const passphrase = 'Pass#NoiseDetail2026';

    const baseManifest = discoverLocalProfile(mainHost.env).manifest;
    const legacyManifest = normalizeManifest({
      ...baseManifest,
      excludes: {
        ...baseManifest.excludes,
        pluginFiles: ['runtime_server.json', '.git', 'node_modules'],
      },
    });

    const prismDir = path.join(mainHost.env.homeDir, '.gemini', 'config', 'plugins', 'obsidian-prism');
    fs.mkdirSync(path.join(prismDir, '.bundle-cache'), { recursive: true });
    fs.writeFileSync(path.join(prismDir, 'plugin.json'), '{"name":"obsidian-prism","version":"1.0.9"}\n', 'utf8');
    fs.writeFileSync(path.join(prismDir, 'config.json'), '{"palette":"obsidian"}\n', 'utf8');
    fs.writeFileSync(path.join(prismDir, 'daemon.log'), '[daemon] started\n', 'utf8');
    fs.writeFileSync(path.join(prismDir, '.daemon.pid'), '12345\n', 'utf8');
    fs.writeFileSync(path.join(prismDir, 'state.tmp'), 'tmp\n', 'utf8');
    fs.writeFileSync(path.join(prismDir, '.bundle-cache', 'shard-1.bin'), 'cache\n', 'utf8');

    packPocket({
      manifest: legacyManifest,
      passphrase,
      destDir: pocketDir,
      includeRuntime: false,
      sourceRoot: REPO_ROOT,
      env: mainHost.env,
    });

    // 1. 快照保留插件真实文件，强排运行态日志/PID/临时/缓存文件
    const encSnap = fs.readFileSync(path.join(pocketDir, 'vault', 'snapshot.agyp.enc'));
    const unpacked = unpackBufferToEntries(decryptBuffer(encSnap, passphrase));
    const relPaths = unpacked.entries.map((e) => e.relPath);
    assert.equal(relPaths.includes('plugins/obsidian-prism/config.json'), true);
    assert.equal(relPaths.includes('plugins/obsidian-prism/daemon.log'), false);
    assert.equal(relPaths.includes('plugins/obsidian-prism/.daemon.pid'), false);
    assert.equal(relPaths.includes('plugins/obsidian-prism/state.tmp'), false);
    assert.equal(relPaths.some((p) => p.includes('.bundle-cache')), false);

    // 2. 仅运行态噪声文件更新 mtime 时，不应触发“有新改动”
    const packedMeta = JSON.parse(
      fs.readFileSync(path.join(pocketDir, 'vault', 'pocket-meta.json'), 'utf8')
    );
    const sinceMs = Date.parse(packedMeta.packedAt);
    const noiseMs = sinceMs + 20000;
    for (const rel of ['daemon.log', '.daemon.pid', 'state.tmp', '.bundle-cache/shard-1.bin']) {
      const target = path.join(prismDir, rel);
      fs.writeFileSync(target, `updated-${rel}\n`, 'utf8');
      fs.utimesSync(target, new Date(noiseMs), new Date(noiseMs));
    }

    const diffOnlyNoise = detectLocalChanges(legacyManifest, sinceMs, mainHost.env);
    assert.equal(diffOnlyNoise.hasChanges, false);
    assert.deepEqual(diffOnlyNoise.changedCategories, []);

    // 3. 修改真实插件文件后，应返回按时间倒序排列的具体相对路径与变动计数
    const olderMs = sinceMs + 25000;
    const newerMs = sinceMs + 35000;
    const cfgPath = path.join(prismDir, 'config.json');
    const pkgPath = path.join(prismDir, 'plugin.json');
    fs.writeFileSync(cfgPath, '{"palette":"crystal"}\n', 'utf8');
    fs.utimesSync(cfgPath, new Date(olderMs), new Date(olderMs));
    fs.writeFileSync(pkgPath, '{"name":"obsidian-prism","version":"1.0.10"}\n', 'utf8');
    fs.utimesSync(pkgPath, new Date(newerMs), new Date(newerMs));

    const diffReal = detectLocalChanges(legacyManifest, sinceMs, mainHost.env);
    assert.equal(diffReal.hasChanges, true);
    const pluginCat = diffReal.changedCategories.find((c) => c.id === 'plugins');
    assert.ok(pluginCat);
    assert.equal(pluginCat.changedCount, 2);
    assert.deepEqual(
      pluginCat.changedFiles.map((f) => f.path),
      ['obsidian-prism/plugin.json', 'obsidian-prism/config.json']
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
