import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { packPocket } from '../lib/collector.mjs';
import { descendPocket } from '../lib/rebirth.mjs';
import { restoreHostAndClean } from '../lib/guest-guard.mjs';
import { applyDeltaMerge } from '../lib/delta-merge.mjs';
import { decryptBuffer, encryptBuffer, encryptJson } from '../lib/crypto-vault.mjs';
import { packEntriesToBuffer, unpackBufferToEntries } from '../lib/bundle.mjs';
import { formatHookCommand, isPathInside, probeHostNodeExe } from '../lib/paths.mjs';
import {
  CLIENT_PREF_WHITELIST,
  computeClientPrefsSha256,
  extractClientPrefsWhitelist,
} from '../lib/manifest.mjs';
import {
  buildPanelStatus,
  detectLocalChanges,
  saveManifestFromPanel,
  verifyPocketVault,
} from '../lib/panel-service.mjs';

test('两个插件实走一次借机往返，主机能搜到日记，宿主原件复原，工具记录不随包带回', async t => {
  const l3Module = new URL('../../agy-memory/lib/l3.mjs', import.meta.url);
  const l3 = await import(l3Module).catch(error => {
    if (error.code === 'ERR_MODULE_NOT_FOUND' && error.url === l3Module.href) return null;
    throw error;
  });
  if (!l3) return t.skip('此联审用例需要并排放置两个仓库');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-memory-roundtrip-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const extra = process.env.AGY_MEMORY_L3_EXTRA_DIRS;
  delete process.env.AGY_MEMORY_L3_EXTRA_DIRS;
  t.after(() => {
    if (extra !== undefined) process.env.AGY_MEMORY_L3_EXTRA_DIRS = extra;
  });
  function host(name) {
    const homeDir = path.join(root, name);
    fs.mkdirSync(homeDir);
    return { homeDir, appData: path.join(homeDir, 'roaming'), localAppData: path.join(homeDir, 'local'),
      nodeExe: process.execPath, userName: 'tester', hostName: name };
  }
  const main = host('main'), guest = host('guest');
  const ledger = path.join(main.homeDir, '.agy-memory');
  fs.mkdirSync(ledger);
  fs.writeFileSync(path.join(ledger, 'preferences.md'), '# 偏好\n');
  const guestLedger = path.join(guest.homeDir, '.agy-memory');
  fs.mkdirSync(guestLedger);
  fs.writeFileSync(path.join(guestLedger, 'original.txt'), '宿主原件');
  const pocketDir = path.join(root, 'pocket'), passphrase = '隔离测试口令';
  const manifest = { capture: { extraDataDirs: [], rclone: { enabled: false }, localization: { enabled: false } } };
  packPocket({ destDir: pocketDir, env: main, passphrase, manifest });
  const options = { pocketDir, env: guest, passphrase, source: 'offline', mode: 'guest', skipScheduledTask: true };
  descendPocket(options);
  const brainDir = path.join(guest.homeDir, 'brain'), conversationId = 'test-roundtrip';
  const transcriptPath = path.join(brainDir, conversationId, '.system_generated', 'logs', 'transcript.jsonl');
  fs.mkdirSync(path.dirname(transcriptPath), { recursive: true });
  const rows = [
    { type: 'USER_INPUT', source: 'USER_EXPLICIT', content: '<USER_REQUEST>归巢原话</USER_REQUEST>' },
    { type: 'GENERIC', source: 'MODEL', content: '仅在借机记录的工具结果' },
  ].map((row, index) => JSON.stringify({ ...row, step_index: index, created_at: '2026-12-01T08:00:00Z' }));
  fs.writeFileSync(transcriptPath, rows.join('\n') + '\n');
  const saved = l3.syncTranscriptToL3(guestLedger, { l3Dir: guestLedger, deviceId: 'guest-unit',
    brainDir, conversationId, transcriptPath });
  assert.deepEqual([saved.journalAdded, saved.worksAdded], [1, 1]);
  const { deltaSavedPath } = restoreHostAndClean(options);
  assert.equal(fs.readFileSync(path.join(guestLedger, 'original.txt'), 'utf8'), '宿主原件');
  const { entries } = unpackBufferToEntries(decryptBuffer(fs.readFileSync(deltaSavedPath), passphrase));
  assert.ok(entries.some(e => e.relPath.startsWith('memory/journal/guest-unit/')));
  assert.ok(entries.every(e => !e.relPath.startsWith('memory/works/') && e.relPath !== 'memory/l3-cursors.json'));
  const merge = { pocketDir, passphrase, env: main, manifest, l3Dir: ledger };
  assert.equal(applyDeltaMerge(merge).summary.journalAdd, 1);
  const result = l3.queryL3Entries(ledger, { book: 'journal', l3Dir: ledger, conversationId });
  assert.equal(result.items.length, 1);
  assert.equal(result.items[0].fullText, '归巢原话');
  assert.equal(result.items[0].deviceId, 'guest-unit');
  assert.equal(applyDeltaMerge(merge).empty, true);
});

test('Slice 2A: isPathInside 段边界与 Windows 大小写不敏感判定', () => {
  assert.equal(isPathInside('I:\\AGY-Pocket\\runtime\\node.exe', 'I:\\AGY-Pocket', 'win32'), true);
  assert.equal(isPathInside('i:/agy-pocket/Runtime/Node.EXE', 'I:\\AGY-Pocket', 'win32'), true);
  assert.equal(isPathInside('I:\\AGY-Pocket', 'I:\\AGY-Pocket', 'win32'), true);
  // 严防前缀碰撞：I:\AGY-Pocket2 绝不能误命中 I:\AGY-Pocket
  assert.equal(isPathInside('I:\\AGY-Pocket2\\runtime\\node.exe', 'I:\\AGY-Pocket', 'win32'), false);
  assert.equal(isPathInside('C:\\Program Files\\nodejs\\node.exe', 'I:\\AGY-Pocket', 'win32'), false);
  assert.equal(isPathInside('', 'I:\\AGY-Pocket', 'win32'), false);
});

test('Slice 2A: probeHostNodeExe 显式透传、过滤 pocketDir/旧版/坏码与标准候选隔离', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-probe-node-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));

  const pocketDir = path.join(root, 'AGY-Pocket');
  const pocketNode = path.join(pocketDir, 'runtime', 'node.exe');
  const explicitHostNode = path.join(root, 'host-explicit', 'node.exe');
  const oldNode = path.join(root, 'path-old', 'node.exe');
  const brokenNode = path.join(root, 'path-broken', 'node.exe');
  const goodNode = path.join(root, 'path-good', 'node.exe');
  const stdNode = path.join(root, 'std-node', 'node.exe');

  for (const p of [pocketNode, explicitHostNode, oldNode, brokenNode, goodNode, stdNode]) {
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, 'BINARY_STUB', 'utf8');
  }

  // 1. 显式传入位于 pocketDir 外的 nodeExe 且存在 -> 直接采用，不调用 spawnSyncFn
  let spawnCalls = 0;
  const hitExplicit = probeHostNodeExe({
    pocketDir,
    env: { nodeExe: explicitHostNode, platform: 'win32' },
    pathEnv: '',
    standardCandidates: [],
    spawnSyncFn: () => {
      spawnCalls += 1;
      return { status: 0, stdout: '22.0.0\n' };
    },
  });
  assert.equal(hitExplicit, path.resolve(explicitHostNode));
  assert.equal(spawnCalls, 0);

  // 2. 显式传入 pocketDir 内 nodeExe（模拟双击 U 盘批处理）-> 过滤 pocketDir 与 < 20 与非 0 退出码，命中合法 >= 20
  const probed = [];
  const hitPath = probeHostNodeExe({
    pocketDir,
    env: { nodeExe: pocketNode, platform: 'win32' },
    pathEnv: [
      path.dirname(pocketNode),
      path.dirname(oldNode),
      path.dirname(brokenNode),
      path.dirname(goodNode),
    ].join(';'),
    standardCandidates: [],
    spawnSyncFn: (candidate) => {
      probed.push(candidate);
      if (candidate === path.resolve(oldNode)) return { status: 0, stdout: '18.20.4\n' };
      if (candidate === path.resolve(brokenNode)) return { status: 1, stdout: '22.0.0\n' };
      if (candidate === path.resolve(goodNode)) return { status: 0, stdout: '22.14.0\n' };
      return { status: 1, stdout: '' };
    },
  });
  assert.equal(hitPath, path.resolve(goodNode));
  assert.equal(probed.includes(path.resolve(pocketNode)), false);
  assert.equal(probed.includes(path.resolve(oldNode)), true);
  assert.equal(probed.includes(path.resolve(brokenNode)), true);

  // 3. PATH 为空但 standardCandidates 命中 >= 20
  const hitStd = probeHostNodeExe({
    pocketDir,
    env: { nodeExe: pocketNode, platform: 'win32' },
    pathEnv: '',
    standardCandidates: [pocketNode, stdNode],
    spawnSyncFn: (candidate) =>
      candidate === path.resolve(stdNode)
        ? { status: 0, stdout: '20.11.1\n' }
        : { status: 1, stdout: '' },
  });
  assert.equal(hitStd, path.resolve(stdNode));

  // 4. 纯裸机（PATH 与标准候选均无合法宿主机 Node）-> 返回空串
  const bare = probeHostNodeExe({
    pocketDir,
    env: { nodeExe: pocketNode, platform: 'win32' },
    pathEnv: '',
    standardCandidates: [],
    spawnSyncFn: () => ({ status: 1, stdout: '' }),
  });
  assert.equal(bare, '');
});

test('Slice 2A: 永久换机解绑 U 盘 Node（宿主机优先、纯裸机原子落盘与软链拦截）及借机优先 U 盘', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-unbind-node-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));

  function makeHost(name, extraEnv = {}) {
    const homeDir = path.join(root, name);
    fs.mkdirSync(homeDir, { recursive: true });
    return {
      homeDir,
      appData: path.join(homeDir, 'roaming'),
      localAppData: path.join(homeDir, 'local'),
      hostName: name.toUpperCase(),
      userName: 'tester',
      platform: 'win32',
      ...extraEnv,
    };
  }

  // 构造带插件 hooks.json + mcp_config.json 的主力机，打包时携带便携 node.exe 与 rclone.exe
  const mainEnv = makeHost('main', { nodeExe: process.execPath });
  const fakeRcloneSrc = path.join(root, 'src-bin', 'rclone.exe');
  fs.mkdirSync(path.dirname(fakeRcloneSrc), { recursive: true });
  fs.writeFileSync(fakeRcloneSrc, 'FAKE_RCLONE_BIN_V1', 'utf8');

  const pluginDir = path.join(mainEnv.homeDir, '.gemini', 'config', 'plugins', 'agy-memory');
  fs.mkdirSync(path.join(pluginDir, 'scripts'), { recursive: true });
  fs.writeFileSync(path.join(pluginDir, 'scripts', 'mcp-server.mjs'), '// stub\n', 'utf8');
  fs.writeFileSync(path.join(pluginDir, 'scripts', 'hook-stop.mjs'), '// stub\n', 'utf8');
  fs.writeFileSync(
    path.join(pluginDir, 'mcp_config.json'),
    JSON.stringify({
      mcpServers: {
        'agy-memory': {
          command: mainEnv.nodeExe,
          args: [path.join(pluginDir, 'scripts', 'mcp-server.mjs')],
          env: { AGY_MEMORY_HOME: path.join(mainEnv.homeDir, '.agy-memory') },
        },
      },
    }),
    'utf8'
  );
  fs.writeFileSync(
    path.join(pluginDir, 'hooks.json'),
    JSON.stringify({
      hooks: {
        Stop: [{ type: 'command', command: formatHookCommand(mainEnv.nodeExe, 'scripts/hook-stop.mjs') }],
      },
    }),
    'utf8'
  );
  fs.mkdirSync(path.join(mainEnv.homeDir, '.agy-memory'), { recursive: true });
  fs.writeFileSync(path.join(mainEnv.homeDir, '.agy-memory', 'preferences.md'), '# test\n', 'utf8');

  const pocketDir = path.join(root, 'AGY-Pocket');
  const passphrase = 'unbind-node-passphrase';
  const manifest = {
    capture: {
      extraDataDirs: [],
      rclone: { enabled: false },
      localization: { enabled: false },
      scheduledTask: { enabled: false },
    },
  };
  packPocket({
    destDir: pocketDir,
    env: mainEnv,
    passphrase,
    manifest,
    includeRuntime: true,
    runtimeSources: { nodeExe: process.execPath, rcloneExe: fakeRcloneSrc },
  });

  const pocketNode = path.join(pocketDir, 'runtime', 'node.exe');
  const pocketRclone = path.join(pocketDir, 'runtime', 'rclone.exe');
  assert.equal(fs.existsSync(pocketNode), true);
  assert.equal(fs.existsSync(pocketRclone), true);

  // 分支 1：借机模式即使宿主有真实 Node，也优先使用 U 盘 runtime/node.exe
  const guestEnv = makeHost('guest-host', { nodeExe: process.execPath });
  const guestRes = descendPocket({
    pocketDir,
    passphrase,
    mode: 'guest',
    source: 'offline',
    skipScheduledTask: true,
    env: guestEnv,
  });
  assert.equal(guestRes.targetNodeExe, pocketNode);
  assert.equal(guestRes.localRuntimeProvisioned, false);

  // 分支 2：永久换机且宿主机存在真实 Node (>= 20) — 即使 env.nodeExe 指向 U 盘 Node（模拟双击批处理），仍自动解绑为宿主机 Node
  const hostWithNodeEnv = makeHost('perm-with-host-node', {
    nodeExe: pocketNode,
    pathEnv: path.dirname(process.execPath),
    nodeStandardCandidates: [],
  });
  const permHostRes = descendPocket({
    pocketDir,
    passphrase,
    mode: 'permanent',
    source: 'offline',
    skipScheduledTask: true,
    env: hostWithNodeEnv,
  });
  assert.equal(permHostRes.targetNodeExe.toLowerCase(), path.resolve(process.execPath).toLowerCase());
  assert.equal(isPathInside(permHostRes.targetNodeExe, pocketDir), false);
  assert.equal(permHostRes.localRuntimeProvisioned, false);
  assert.equal(fs.existsSync(path.join(hostWithNodeEnv.homeDir, '.agy-pocket', 'runtime', 'node.exe')), false);

  // 分支 3：永久换机纯裸机（宿主机无 >= 20 Node）-> 自动原子落盘至 <homeDir>/.agy-pocket/runtime/{node.exe,rclone.exe}
  const bareEnv = makeHost('perm-bare-metal', {
    nodeExe: pocketNode,
    pathEnv: '',
    nodeStandardCandidates: [],
  });
  const bareRes = descendPocket({
    pocketDir,
    passphrase,
    mode: 'permanent',
    source: 'offline',
    skipScheduledTask: true,
    env: bareEnv,
  });
  const expectedLocalRuntimeDir = path.join(bareEnv.homeDir, '.agy-pocket', 'runtime');
  const expectedLocalNode = path.join(expectedLocalRuntimeDir, 'node.exe');
  const expectedLocalRclone = path.join(expectedLocalRuntimeDir, 'rclone.exe');
  assert.equal(bareRes.targetNodeExe, expectedLocalNode);
  assert.equal(bareRes.localRuntimeProvisioned, true);
  assert.equal(fs.existsSync(expectedLocalNode), true);
  assert.equal(fs.existsSync(expectedLocalRclone), true);
  assert.equal(fs.readFileSync(expectedLocalRclone, 'utf8'), 'FAKE_RCLONE_BIN_V1');
  assert.equal(
    fs.readdirSync(expectedLocalRuntimeDir).some((n) => n.endsWith('.tmp')),
    false
  );
  assert.equal(
    bareRes.warnings.some((w) => w.includes('.agy-pocket') && w.includes('拔出 U 盘')),
    true
  );
  // 插件 mcp_config.json 与 hooks.json 均已解绑指向本地落盘 node.exe
  const rewiredMcp = JSON.parse(
    fs.readFileSync(
      path.join(bareEnv.homeDir, '.gemini', 'config', 'plugins', 'agy-memory', 'mcp_config.json'),
      'utf8'
    )
  );
  assert.equal(rewiredMcp.mcpServers['agy-memory'].command, expectedLocalNode);
  const rewiredHooks = JSON.parse(
    fs.readFileSync(
      path.join(bareEnv.homeDir, '.gemini', 'config', 'plugins', 'agy-memory', 'hooks.json'),
      'utf8'
    )
  );
  assert.equal(rewiredHooks.hooks.Stop[0].command.includes(expectedLocalNode), true);

  // 分支 4：安全红线 — 若 <homeDir>/.agy-pocket/runtime 为联接点/符号链接，裸机落盘必须拒绝且不污染外部目录
  const linkHostEnv = makeHost('perm-bare-symlink', {
    nodeExe: pocketNode,
    pathEnv: '',
    nodeStandardCandidates: [],
  });
  const outsideDir = path.join(root, 'outside-runtime-target');
  fs.mkdirSync(outsideDir, { recursive: true });
  fs.mkdirSync(path.join(linkHostEnv.homeDir, '.agy-pocket'), { recursive: true });
  fs.symlinkSync(outsideDir, path.join(linkHostEnv.homeDir, '.agy-pocket', 'runtime'), 'junction');
  assert.throws(
    () =>
      descendPocket({
        pocketDir,
        passphrase,
        mode: 'permanent',
        source: 'offline',
        skipScheduledTask: true,
        env: linkHostEnv,
      }),
    /符号链接|联接点/
  );
  assert.deepEqual(fs.readdirSync(outsideDir), []);
});

test('Slice 2A: app_storage.json 7 项白名单打包、哈希防 mtime 假阳性、借机零触碰与损坏 JSON 防覆写', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-client-prefs-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));

  assert.equal(CLIENT_PREF_WHITELIST.length, 7);

  function makeHost(name) {
    const homeDir = path.join(root, name);
    const appData = path.join(homeDir, 'roaming');
    const localAppData = path.join(homeDir, 'local');
    fs.mkdirSync(appData, { recursive: true });
    fs.mkdirSync(localAppData, { recursive: true });
    return {
      homeDir,
      appData,
      localAppData,
      nodeExe: process.execPath,
      hostName: name.toUpperCase(),
      userName: 'tester',
      platform: 'win32',
    };
  }

  const mainEnv = makeHost('main');
  const mainAppStoragePath = path.join(mainEnv.appData, 'Antigravity', 'app_storage.json');
  fs.mkdirSync(path.dirname(mainAppStoragePath), { recursive: true });
  const overlongStr = 'x'.repeat(257);
  const initialAppStorage = {
    runInBackground: 'true',
    keepComputerAwake: 'false',
    sendMessageShortcut: 'enter',
    defaultLinkOpenTarget: 'browser',
    contextUsageIndicatorEnabled: 'true',
    'jetski.typeface': 'sans',
    // 超长字符串与非字符串值均必须被过滤
    'jetski.contrast': overlongStr,
    zoomLevel: '1.5',
    windowBounds: '{"x":10,"y":20}',
    sessionToken: 'SECRET_DO_NOT_PACK',
    nestedObj: { a: 1 },
  };
  fs.writeFileSync(mainAppStoragePath, JSON.stringify(initialAppStorage, null, 2), 'utf8');

  // 创建一点基础记忆文件，确保打包产物完整
  fs.mkdirSync(path.join(mainEnv.homeDir, '.agy-memory'), { recursive: true });
  fs.writeFileSync(path.join(mainEnv.homeDir, '.agy-memory', 'preferences.md'), '# prefs\n', 'utf8');

  const pocketDir = path.join(root, 'AGY-Pocket');
  const passphrase = 'client-prefs-passphrase';
  const manifest = {
    capture: {
      configJson: false,
      mcpConfig: false,
      plugins: false,
      memoryData: true,
      clientPrefs: { enabled: true },
      extraDataDirs: [],
      rclone: { enabled: false },
      localization: { enabled: false },
      scheduledTask: { enabled: false },
    },
  };

  packPocket({
    destDir: pocketDir,
    env: mainEnv,
    passphrase,
    manifest,
  });

  // 1. 核对 pocket-meta.json 写入 clientPrefsSha256 与 capture.clientPrefs，且 verifyPocketVault 返回 hasClientPrefs=true
  const meta = JSON.parse(fs.readFileSync(path.join(pocketDir, 'vault', 'pocket-meta.json'), 'utf8'));
  const expectedExtracted = extractClientPrefsWhitelist(initialAppStorage);
  assert.deepEqual(Object.keys(expectedExtracted), [
    'runInBackground',
    'keepComputerAwake',
    'sendMessageShortcut',
    'defaultLinkOpenTarget',
    'contextUsageIndicatorEnabled',
    'jetski.typeface',
  ]);
  assert.equal(meta.clientPrefsSha256, computeClientPrefsSha256(expectedExtracted));
  assert.equal(meta.capture.clientPrefs, true);

  const verified = verifyPocketVault({ pocketDir, passphrase, env: mainEnv });
  assert.equal(verified.hasClientPrefs, true);

  // 2. 高危红线验证：聊天高频改写 app_storage.json 非白名单键并推进 mtime 到未来 -> 绝不触发假阳性告警，也不污染 latestLocalMtime
  const sinceMs = Date.parse(meta.packedAt);
  const futureDate = new Date(sinceMs + 120_000);
  fs.writeFileSync(
    mainAppStoragePath,
    JSON.stringify(
      {
        ...initialAppStorage,
        zoomLevel: '2.0',
        recentChatWindow: 'chat-999',
        'jetski.contrast': 12345, // 非字符串也仍被忽略，白名单哈希不变
      },
      null,
      2
    ),
    'utf8'
  );
  fs.utimesSync(mainAppStoragePath, futureDate, futureDate);

  const diffNoiseOnly = detectLocalChanges(manifest, sinceMs, mainEnv, { pocketDir });
  assert.equal(diffNoiseOnly.hasChanges, false);
  assert.deepEqual(diffNoiseOnly.changedCategories, []);
  // latestLocalMtime 绝不能被 app_storage.json 的未来 mtime 污染
  assert.equal(
    diffNoiseOnly.latestLocalMtime ? Date.parse(diffNoiseOnly.latestLocalMtime) < futureDate.getTime() : true,
    true
  );

  // 通过 buildPanelStatus 端到端验证也是 fresh，无假阳性
  const panelFresh = buildPanelStatus({
    destDir: pocketDir,
    env: mainEnv,
    psRunner: () => ({ ok: true, stdout: '[]', stderr: '' }),
    ghTokenReader: () => '',
  });
  assert.equal(panelFresh.statusLevel, 'fresh');

  // 3. 真正修改白名单键后 -> 精准捕获 clientPrefs 变更（changedCount: 1）
  fs.writeFileSync(
    mainAppStoragePath,
    JSON.stringify({ ...initialAppStorage, runInBackground: 'false', 'jetski.contrast': 'high' }, null, 2),
    'utf8'
  );
  const diffRealPref = detectLocalChanges(manifest, sinceMs, mainEnv, { pocketDir });
  assert.equal(diffRealPref.hasChanges, true);
  assert.equal(diffRealPref.changedCategories.length, 1);
  assert.equal(diffRealPref.changedCategories[0].id, 'clientPrefs');
  assert.equal(diffRealPref.changedCategories[0].changedCount, 1);

  // 4. saveManifestFromPanel 关闭 clientPrefsEnabled 后提醒重打包移除旧配置；重打包后不再触发 clientPrefs 差异
  const savedOff = saveManifestFromPanel({ clientPrefsEnabled: false }, mainEnv);
  assert.equal(savedOff.manifest.capture.clientPrefs.enabled, false);
  const diffPendingRepack = detectLocalChanges(savedOff.manifest, sinceMs, mainEnv, { pocketDir });
  assert.equal(diffPendingRepack.changedCategories.some((c) => c.id === 'clientPrefs'), true);
  const pocketOffDir = path.join(root, 'pocket-off');
  const repackOff = packPocket({
    manifest: savedOff.manifest,
    passphrase,
    destDir: pocketOffDir,
    includeRuntime: false,
    env: mainEnv,
  });
  const sinceOffMs = Date.parse(repackOff.packedAt);
  const diffWhenDisabled = detectLocalChanges(savedOff.manifest, sinceOffMs, mainEnv, { pocketDir: pocketOffDir });
  assert.equal(diffWhenDisabled.changedCategories.some((c) => c.id === 'clientPrefs'), false);

  // 5. 借机模式（guest）绝对零触碰宿主 app_storage.json
  const guestEnv = makeHost('guest-untouched');
  const guestAppStorage = path.join(guestEnv.appData, 'Antigravity', 'app_storage.json');
  fs.mkdirSync(path.dirname(guestAppStorage), { recursive: true });
  const guestRawBefore = '{"runInBackground":"false","zoomLevel":"0.9"}\n';
  fs.writeFileSync(guestAppStorage, guestRawBefore, 'utf8');

  const guestRes = descendPocket({
    pocketDir,
    passphrase,
    mode: 'guest',
    source: 'offline',
    skipScheduledTask: true,
    env: guestEnv,
  });
  assert.equal(guestRes.clientPrefsRestored, false);
  assert.equal(fs.readFileSync(guestAppStorage, 'utf8'), guestRawBefore);

  // 6. 永久换机（permanent）安全合并到已有 app_storage.json，保留宿主自有键并仅写入合法白名单键
  const permEnv = makeHost('perm-merge');
  const permAppStorage = path.join(permEnv.appData, 'Antigravity', 'app_storage.json');
  fs.mkdirSync(path.dirname(permAppStorage), { recursive: true });
  fs.writeFileSync(
    permAppStorage,
    JSON.stringify({ zoomLevel: '1.25', hostOnlyKey: 'keep-me', runInBackground: 'false' }, null, 2),
    'utf8'
  );

  const permRes = descendPocket({
    pocketDir,
    passphrase,
    mode: 'permanent',
    source: 'offline',
    skipScheduledTask: true,
    env: permEnv,
  });
  assert.equal(permRes.clientPrefsRestored, true);
  const mergedObj = JSON.parse(fs.readFileSync(permAppStorage, 'utf8'));
  assert.equal(mergedObj.zoomLevel, '1.25');
  assert.equal(mergedObj.hostOnlyKey, 'keep-me');
  assert.equal(mergedObj.runInBackground, 'true');
  assert.equal(mergedObj.sendMessageShortcut, 'enter');
  assert.equal(mergedObj['jetski.typeface'], 'sans');
  assert.equal('jetski.contrast' in mergedObj, false);
  assert.equal('sessionToken' in mergedObj, false);
  assert.equal('windowBounds' in mergedObj, false);

  // 7. 永久换机损坏 JSON 与非对象 JSON 防空覆写红线
  const brokenEnv = makeHost('perm-broken-json');
  const brokenPath = path.join(brokenEnv.appData, 'Antigravity', 'app_storage.json');
  fs.mkdirSync(path.dirname(brokenPath), { recursive: true });
  fs.writeFileSync(brokenPath, '{"runInBackground": "false", BROKEN', 'utf8');
  const brokenRes = descendPocket({
    pocketDir,
    passphrase,
    mode: 'permanent',
    source: 'offline',
    skipScheduledTask: true,
    env: brokenEnv,
  });
  assert.equal(brokenRes.clientPrefsRestored, false);
  assert.equal(fs.readFileSync(brokenPath, 'utf8'), '{"runInBackground": "false", BROKEN');
  assert.equal(
    brokenRes.warnings.some((w) => w.includes('app_storage.json')),
    true
  );

  const arrayEnv = makeHost('perm-array-json');
  const arrayPath = path.join(arrayEnv.appData, 'Antigravity', 'app_storage.json');
  fs.mkdirSync(path.dirname(arrayPath), { recursive: true });
  fs.writeFileSync(arrayPath, '[1, 2, 3]', 'utf8');
  const arrayRes = descendPocket({
    pocketDir,
    passphrase,
    mode: 'permanent',
    source: 'offline',
    skipScheduledTask: true,
    env: arrayEnv,
  });
  assert.equal(arrayRes.clientPrefsRestored, false);
  assert.equal(fs.readFileSync(arrayPath, 'utf8'), '[1, 2, 3]');
  assert.equal(
    arrayRes.warnings.some((w) => w.includes('app_storage.json')),
    true
  );

  // 8. 二次白名单过滤：即便快照 config/client_prefs.json 被人为混入非法键，还原端仍严格剔除
  const taintedPocket = path.join(root, 'Tainted-Pocket');
  fs.mkdirSync(path.join(taintedPocket, 'vault'), { recursive: true });
  const taintedPackedAt = new Date().toISOString();
  const taintedSnap = packEntriesToBuffer(
    [
      {
        relPath: 'config/client_prefs.json',
        data: Buffer.from(
          JSON.stringify({
            runInBackground: 'true',
            zoomLevel: '9.9',
            evilKey: 'nope',
            'jetski.contrast': 'a'.repeat(300),
          }),
          'utf8'
        ),
      },
    ],
    { packedAt: taintedPackedAt, sourceHost: 'TAINTED', entryCount: 1 }
  );
  const taintedEncSnap = encryptBuffer(taintedSnap, passphrase);
  fs.writeFileSync(path.join(taintedPocket, 'vault', 'snapshot.agyp.enc'), taintedEncSnap);
  const taintedVault = encryptJson(
    {
      schemaVersion: 1,
      packedAt: taintedPackedAt,
      sourceHost: 'TAINTED',
      manifest: {
        capture: {
          configJson: false,
          mcpConfig: false,
          plugins: false,
          memoryData: false,
          clientPrefs: { enabled: true },
          extraDataDirs: [],
          rclone: { enabled: false },
          localization: { enabled: false },
          scheduledTask: { enabled: false },
        },
      },
      secrets: {},
    },
    passphrase
  );
  fs.writeFileSync(
    path.join(taintedPocket, 'vault', 'vault.enc.json'),
    JSON.stringify(taintedVault, null, 2),
    'utf8'
  );
  const cleanHostEnv = makeHost('perm-tainted-filter');
  const cleanRes = descendPocket({
    pocketDir: taintedPocket,
    passphrase,
    mode: 'permanent',
    source: 'offline',
    skipScheduledTask: true,
    env: cleanHostEnv,
  });
  assert.equal(cleanRes.clientPrefsRestored, true);
  const cleanWritten = JSON.parse(
    fs.readFileSync(path.join(cleanHostEnv.appData, 'Antigravity', 'app_storage.json'), 'utf8')
  );
  assert.deepEqual(cleanWritten, { runInBackground: 'true' });

  // 9. 安全红线：目标机 %APPDATA%\Antigravity 为联接点时，永久换机必须拦截且绝不写入外部目录
  const linkAppEnv = makeHost('perm-appstorage-symlink');
  const outsideAppDir = path.join(root, 'outside-antigravity');
  fs.mkdirSync(outsideAppDir, { recursive: true });
  fs.symlinkSync(outsideAppDir, path.join(linkAppEnv.appData, 'Antigravity'), 'junction');
  assert.throws(
    () =>
      descendPocket({
        pocketDir,
        passphrase,
        mode: 'permanent',
        source: 'offline',
        skipScheduledTask: true,
        env: linkAppEnv,
      }),
    /符号链接|联接点/
  );
  assert.deepEqual(fs.readdirSync(outsideAppDir), []);
});
