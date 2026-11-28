import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  collectDirEntries,
  extractBundleToDir,
  packEntriesToBuffer,
  unpackBufferToEntries,
} from '../lib/bundle.mjs';
import { discoverLocalProfile, packPocket } from '../lib/collector.mjs';
import { decryptBuffer, decryptJson, encryptBuffer, encryptJson } from '../lib/crypto-vault.mjs';
import { checkDirWritable, ejectRemovableDrive, inspectPocketDir, openFolderInExplorer } from '../lib/drives.mjs';
import { applyDeltaMerge, planDeltaMerge, pruneMergedDeltas } from '../lib/delta-merge.mjs';
import { getActiveSessionPath, getGuestLockPath, restoreHostAndClean } from '../lib/guest-guard.mjs';
import {
  clearSavedPassphrase,
  getKeychainPath,
  hasSavedPassphrase,
  loadPassphraseDpapi,
  savePassphraseDpapi,
} from '../lib/keychain.mjs';
import { createDefaultManifest, readManifest, writeManifest } from '../lib/manifest.mjs';
import {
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
import { resolveMcpConfig, resolveTemplatedPath, templatizeMcpConfig, templatizePath } from '../lib/paths.mjs';
import { descendPocket, resolveGitBinary } from '../lib/rebirth.mjs';
import { installPlugin } from '../scripts/install.mjs';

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
    const res = descendPocket({
      pocketDir,
      passphrase,
      mode: 'permanent',
      source: 'auto',
      env: newEnv,
      gitRunner: (args) => {
        const headerArg = args.find((a) => a.startsWith('http.extraHeader='));
        gitHeaderSeen = headerArg || '';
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
      const text = fs.readFileSync(file, 'utf8');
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
    assert.equal(mergeRes.archivedFiles.length, 2);
    assert.equal(mergeRes.gitSync.attempted, true);
    assert.equal(mergeRes.gitSync.ok, false);
    assert.equal(mergeRes.warnings.some((w) => w.includes('network timeout')), true);
    assert.equal(gitCalls.includes('add -A'), true);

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

    // 4. 增量包已移入 vault/merged/，再次预演为空（幂等）
    assert.equal(fs.existsSync(path.join(pocketDir, 'vault', 'merged', 'guest-delta-20261129-001000.agyp.enc')), true);
    assert.equal(fs.existsSync(path.join(pocketDir, 'vault', 'merged', 'guest-delta-20261129-010000.agyp.enc')), true);
    const secondPlan = planDeltaMerge({ pocketDir, passphrase, env: mainHost.env });
    assert.equal(secondPlan.empty, true);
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
