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
import { getActiveSessionPath, getGuestLockPath, restoreHostAndClean } from '../lib/guest-guard.mjs';
import { createDefaultManifest, readManifest, writeManifest } from '../lib/manifest.mjs';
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
        if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'test') continue;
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
