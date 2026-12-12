import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { packEntriesToBuffer, unpackBufferToEntries } from '../lib/bundle.mjs';
import { computeLocalCutoffDate, packPocket, scanRecentL3Shards } from '../lib/collector.mjs';
import { decryptBuffer, encryptBuffer, encryptJson } from '../lib/crypto-vault.mjs';
import { inspectPocketDir } from '../lib/drives.mjs';
import {
  getActiveSessionPath,
  getGuestLockPath,
  restoreHostAndClean,
  snapshotHostBeforeGuest,
  withGuestHostOperation,
} from '../lib/guest-guard.mjs';
import {
  buildSanitizedRcloneEnv,
  parseRcloneConfToEnv,
  parseWindowsSystemProxy,
  pullCloudL3ForGuest,
  redactSensitiveText,
} from '../lib/guest-l3-pull.mjs';
import { getKeychainPath } from '../lib/keychain.mjs';
import { normalizeManifest, normalizeRecentL3Days } from '../lib/manifest.mjs';
import {
  buildPanelStatus,
  cleanMergedDeltasFromPanel,
  collectRecent24hSessions,
  detectLocalChanges,
  forgetPassphraseFromPanel,
  pullCloudL3ForGuestFromPanel,
  resolveEffectivePassphrase,
  saveManifestFromPanel,
  verifyPocketVault,
} from '../lib/panel-service.mjs';
import { descendPocket, mergeL3JsonlContent } from '../lib/rebirth.mjs';

const POCKET_REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function write(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, data);
}

function fixture(t, manifest = {}, entries = []) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-final-guest-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const env = {
    homeDir: path.join(root, 'home'), appData: path.join(root, 'roaming'),
    localAppData: path.join(root, 'local'), userName: 'tester', hostName: 'test-host',
    nodeExe: process.execPath,
  };
  fs.mkdirSync(env.homeDir);
  const pocketDir = path.join(root, 'pocket');
  const vault = path.join(pocketDir, 'vault');
  const passphrase = 'local-test-passphrase';
  write(path.join(vault, 'vault.enc.json'), JSON.stringify(encryptJson({ manifest }, passphrase)));
  write(path.join(vault, 'snapshot.agyp.enc'), encryptBuffer(packEntriesToBuffer(entries), passphrase));
  return { env, pocketDir, passphrase, source: 'offline', skipScheduledTask: true };
}

test('自动发现的目录先隔离宿主内容，借机清痕带回新文件并还原旧文件和空目录', t => {
  const mcp = { mcpServers: { 'agy-notes': { env: { AGY_NOTES_HOME: '{{USERPROFILE}}/.agy-notes' } } } };
  const opts = fixture(t, { capture: { extraDataDirs: [] } }, [
    { relPath: 'plugins/agy-notes/mcp_config.json', data: JSON.stringify(mcp) },
  ]);
  const dir = path.join(opts.env.homeDir, '.agy-notes');
  write(path.join(dir, 'host.txt'), '宿主资料');
  fs.mkdirSync(path.join(dir, 'empty', 'leaf'), { recursive: true });
  descendPocket(opts);
  assert.equal(fs.existsSync(path.join(dir, 'host.txt')), false);
  write(path.join(dir, 'guest.txt'), '本次借机资料');
  const result = restoreHostAndClean(opts);
  const delta = unpackBufferToEntries(decryptBuffer(fs.readFileSync(result.deltaSavedPath), opts.passphrase));
  assert.deepEqual(delta.entries.map(e => e.relPath), ['extra-data/agy-notes/guest.txt']);
  assert.equal(fs.readFileSync(path.join(dir, 'host.txt'), 'utf8'), '宿主资料');
  assert.equal(fs.statSync(path.join(dir, 'empty', 'leaf')).isDirectory(), true);
  assert.equal(fs.existsSync(path.join(dir, 'guest.txt')), false);
});

test('借机 L3 停止钩子、全局与插件 MCP 使用同一本地账册，清除源机检索路径', t => {
  const mcp = { mcpServers: { 'agy-memory': { command: '{{NODE_EXE}}', env: { AGY_MEMORY_L3_DIR: 'other' } } } };
  const opts = fixture(t, {}, [
    { relPath: 'memory/config.json', data: JSON.stringify({ l3ArchiveDir: 'external', l3ExtraDirs: ['extra'], theme: 1 }) },
    { relPath: 'plugins/agy-memory/mcp_config.json', data: JSON.stringify(mcp) },
    { relPath: 'config/mcp_config.tpl.json', data: JSON.stringify(mcp) },
    { relPath: 'plugins/agy-memory/scripts/hook-stop.mjs',
      data: 'console.log(JSON.stringify([process.env.AGY_MEMORY_HOME,process.env.AGY_MEMORY_L3_DIR,process.env.AGY_MEMORY_L3_EXTRA_DIRS]));' },
  ]);
  descendPocket(opts);
  const cfg = path.join(opts.env.homeDir, '.gemini', 'config');
  const plugin = path.join(cfg, 'plugins', 'agy-memory');
  const ledger = path.join(opts.env.homeDir, '.agy-memory');
  const expected = [ledger, ledger, path.join(ledger, '.guest-l3-cache')];
  for (const base of [cfg, plugin]) {
    const e = JSON.parse(fs.readFileSync(path.join(base, 'mcp_config.json'))).mcpServers['agy-memory'].env;
    assert.deepEqual([e.AGY_MEMORY_HOME, e.AGY_MEMORY_L3_DIR, e.AGY_MEMORY_L3_EXTRA_DIRS], expected);
  }
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(ledger, 'config.json'))), { theme: 1, l3SyncEnabled: false });
  const proc = spawnSync(process.execPath, [path.join(plugin, 'scripts', 'hook-stop.mjs')], {
    cwd: plugin, encoding: 'utf8',
    env: { ...process.env, NODE_OPTIONS: '', AGY_MEMORY_L3_DIR: 'previous', AGY_MEMORY_L3_EXTRA_DIRS: 'old' },
  });
  assert.equal(proc.status, 0, proc.stderr);
  assert.deepEqual(JSON.parse(proc.stdout), expected);
  write(path.join(ledger, 'memories', 'd-guest.jsonl'), '{"summary":"guest-note"}\n');
  const { deltaSavedPath } = restoreHostAndClean(opts);
  assert.ok(deltaSavedPath);
});

for (const source of ['offline', 'online']) {
  test(`永久换机 ${source} 保留目标机独有双册、游标和未随包的插件凭据`, t => {
    const manifest = { repos: { memoryData: { repo: 'https://example.invalid/memory' } },
      capture: { extraDataDirs: [{ id: 'agy-pulse', dirName: '.agy-pulse', exclude: ['secrets.json'] }] } };
    const opts = fixture(t, manifest, [
      { relPath: 'memory/preferences.md', data: '新偏好' },
      { relPath: 'extra-data/agy-pulse/watch.json', data: '[]' },
    ]);
    const ledger = path.join(opts.env.homeDir, '.agy-memory');
    const extra = path.join(opts.env.homeDir, '.agy-pulse');
    const localFiles = ['journal/dev/2026-12-01.jsonl', 'works/dev/2026-12-01.jsonl', 'l3-cursors.json'];
    for (const file of localFiles) write(path.join(ledger, file), file);
    write(path.join(extra, 'secrets.json'), '{"fixture":true}');
    descendPocket({ ...opts, mode: 'permanent', source, gitRunner: args => {
      write(path.join(args.at(-1), 'preferences.md'), '新偏好');
      return { ok: true };
    } });
    for (const file of localFiles) assert.equal(fs.readFileSync(path.join(ledger, file), 'utf8'), file);
    assert.equal(fs.readFileSync(path.join(ledger, 'preferences.md'), 'utf8'), '新偏好');
    assert.equal(fs.readFileSync(path.join(extra, 'secrets.json'), 'utf8'), '{"fixture":true}');
    assert.equal(fs.readFileSync(path.join(extra, 'watch.json'), 'utf8'), '[]');
  });
}

test('永久换机旧包与目标机都已有同名本地账册时保留双方，目标机账本仍可读取', t => {
  const opts = fixture(t, {}, [{ relPath: 'memory/journal/local/file.jsonl', data: '来自旧快照' }]);
  const ledger = path.join(opts.env.homeDir, '.agy-memory');
  write(path.join(ledger, 'journal', 'local', 'file.jsonl'), '目标机记忆');
  assert.throws(() => descendPocket({ ...opts, mode: 'permanent' }), /两份 journal/);
  assert.equal(fs.readFileSync(path.join(ledger, 'journal', 'local', 'file.jsonl'), 'utf8'), '目标机记忆');
  assert.equal(fs.existsSync(path.join(opts.pocketDir, 'vault', 'snapshot.agyp.enc')), true);
});

test('永久换机保留账本内配置的归档主根、额外检索根与目标机读取配置', t => {
  const opts = fixture(t, {}, [{ relPath: 'memory/config.json', data: '{"theme":"blue"}' }]);
  const ledger = path.join(opts.env.homeDir, '.agy-memory');
  const mainRoot = path.join(ledger, 'store', 'local');
  const extraRoot = path.join(ledger, 'archives', 'extra');
  write(path.join(ledger, 'config.json'), JSON.stringify({ l3ArchiveDir: mainRoot, l3ExtraDirs: [extraRoot] }));
  write(path.join(mainRoot, 'journal', 'device', 'notes.jsonl'), '主归档');
  write(path.join(extraRoot, 'works', 'device', 'work.jsonl'), '额外归档');
  descendPocket({ ...opts, mode: 'permanent' });
  assert.equal(fs.readFileSync(path.join(mainRoot, 'journal', 'device', 'notes.jsonl'), 'utf8'), '主归档');
  assert.equal(fs.readFileSync(path.join(extraRoot, 'works', 'device', 'work.jsonl'), 'utf8'), '额外归档');
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(ledger, 'config.json'))), {
    theme: 'blue', l3ArchiveDir: mainRoot, l3ExtraDirs: [extraRoot],
  });
});

test('准备阶段中断后，只有原随身包可回收相符的宿主准备锁', t => {
  const opts = fixture(t);
  const lockPath = getGuestLockPath(opts.env);
  write(lockPath, JSON.stringify({ status: 'preparing', sessionId: 'fixture',
    pocketDir: opts.pocketDir, hostName: opts.env.hostName, userName: opts.env.userName }));
  assert.throws(() => restoreHostAndClean({ ...opts, pocketDir: path.join(opts.env.homeDir, 'other'), force: true }), /未找到/);
  assert.equal(fs.existsSync(lockPath), true);
  assert.equal(restoreHostAndClean({ ...opts, force: true }).recoveredPreparing, true);
  assert.equal(fs.existsSync(lockPath), false);
});

test('强制恢复遇到另一会话的有效锁时保留原备与两端记录', t => {
  const opts = fixture(t);
  const snap = snapshotHostBeforeGuest(opts);
  const lockPath = getGuestLockPath(opts.env);
  const originalLock = fs.readFileSync(lockPath);
  write(lockPath, JSON.stringify({ ...JSON.parse(originalLock), sessionId: 'another-session' }));
  assert.throws(() => restoreHostAndClean({ ...opts, force: true }), /会话 ID/);
  assert.equal(fs.existsSync(snap.backupPath), true);
  assert.equal(fs.existsSync(getActiveSessionPath(opts.pocketDir)), true);
  assert.equal(JSON.parse(fs.readFileSync(lockPath)).sessionId, 'another-session');
  write(lockPath, originalLock);
  assert.equal(restoreHostAndClean(opts).ok, true);
});

test('永久换机被现有借机会话拦住，借机宿主仍可正常清痕', t => {
  const opts = fixture(t, {}, [{ relPath: 'memory/preferences.md', data: '随身偏好' }]);
  descendPocket(opts);
  assert.throws(() => descendPocket({ ...opts, mode: 'permanent' }), /先清痕还原/);
  assert.equal(restoreHostAndClean(opts).ok, true);
});

test('清痕完成后 U 盘收尾写入失败，重试只清理记录并保留宿主后续编辑', t => {
  const opts = fixture(t, {}, [{ relPath: 'memory/preferences.md', data: '借机偏好' }]);
  const local = path.join(opts.env.homeDir, '.agy-memory', 'preferences.md');
  write(local, '原宿主资料');
  descendPocket(opts);
  const active = getActiveSessionPath(opts.pocketDir);
  const remove = fs.rmSync;
  let fail = true;
  t.mock.method(fs, 'rmSync', (file, options) => {
    if (file === active && fail) {
      fail = false;
      throw new Error('模拟 U 盘暂时只读');
    }
    return remove(file, options);
  });
  assert.throws(() => restoreHostAndClean(opts), /暂时只读/);
  assert.equal(fs.readFileSync(local, 'utf8'), '原宿主资料');
  write(local, '宿主后来编辑');
  assert.equal(restoreHostAndClean(opts).ok, true);
  assert.equal(fs.readFileSync(local, 'utf8'), '宿主后来编辑');
  assert.equal(fs.existsSync(active), false);
  assert.equal(fs.existsSync(getGuestLockPath(opts.env)), false);
});

test('插件提交遇到可恢复的磁盘错误时还原原插件，重试后使用正式安装路径', t => {
  const mcp = JSON.stringify({ mcpServers: { 'agy-memory': { command: '{{NODE_EXE}}' } } });
  const opts = fixture(t, {}, [{ relPath: 'plugins/agy-memory/mcp_config.json', data: mcp }]);
  const plugins = path.join(opts.env.homeDir, '.gemini', 'config', 'plugins');
  write(path.join(plugins, 'old-plugin', 'notes.txt'), '原插件资料');
  const restore = { ...opts, mode: 'permanent' };
  assert.throws(() => descendPocket({ ...restore, _renameSync(src, dst) {
    if (dst === plugins && path.basename(src).startsWith('plugins.staging-')) {
      throw Object.assign(new Error('测试磁盘空间不足'), { code: 'ENOSPC' });
    }
    return fs.renameSync(src, dst);
  } }), /空间不足/);
  assert.equal(fs.readFileSync(path.join(plugins, 'old-plugin', 'notes.txt'), 'utf8'), '原插件资料');
  descendPocket(restore);
  const cfg = JSON.parse(fs.readFileSync(path.join(plugins, 'agy-memory', 'mcp_config.json')));
  assert.deepEqual(cfg.mcpServers['agy-memory'].args, [path.join(plugins, 'agy-memory', 'scripts', 'mcp-server.mjs')]);
});

test('宿主原备碰到无法表示的特殊目录项时，取消借机且保留宿主文件', t => {
  const opts = fixture(t);
  const ledger = path.join(opts.env.homeDir, '.agy-memory');
  write(path.join(ledger, 'readme.txt'), '原文件');
  const readDir = fs.readdirSync;
  t.mock.method(fs, 'readdirSync', (dir, options) => {
    const result = readDir(dir, options);
    if (dir === ledger && options?.withFileTypes) {
      return [...result, { name: 'virtual-special', isDirectory: () => false, isFile: () => false }];
    }
    return result;
  });
  assert.throws(() => snapshotHostBeforeGuest(opts), /无法原样还原/);
  assert.equal(fs.existsSync(getGuestLockPath(opts.env)), false);
  assert.equal(fs.readFileSync(path.join(ledger, 'readme.txt'), 'utf8'), '原文件');
});

test('永久换机恢复汉化和云备配置只替换指定文件，保留旁边的既有资料', t => {
  const manifest = { capture: { localization: { enabled: true, dirName: 'locale' }, rclone: { enabled: true } } };
  const opts = fixture(t, manifest, [{ relPath: 'localization/menu.json', data: '{"save":"保存"}' }]);
  const loc = path.join(opts.env.localAppData, 'locale');
  write(path.join(loc, 'notes.txt'), '现有资料');
  write(path.join(loc, 'menu.json'), 'old');
  const vault = path.join(opts.pocketDir, 'vault', 'vault.enc.json');
  write(vault, JSON.stringify(encryptJson({ manifest, secrets: { rcloneConf: '[fixture]\n' } }, opts.passphrase)));
  const result = descendPocket({ ...opts, mode: 'permanent' });
  assert.equal(result.rcloneRestored, true);
  assert.equal(fs.readFileSync(path.join(opts.env.appData, 'rclone', 'rclone.conf'), 'utf8'), '[fixture]\n');
  assert.equal(fs.readFileSync(path.join(loc, 'notes.txt'), 'utf8'), '现有资料');
  assert.equal(fs.readFileSync(path.join(loc, 'menu.json'), 'utf8'), '{"save":"保存"}');
});

test('Slice 2B: recentL3 清单规范化、按天采集（含自定义归档根/体积护栏/软链跳过）与差异检测', t => {
  // 1. 清单规范化：仅允许 0 | 3 | 7，非法值严格回退 0
  assert.equal(normalizeRecentL3Days(0), 0);
  assert.equal(normalizeRecentL3Days(3), 3);
  assert.equal(normalizeRecentL3Days('7'), 7);
  for (const bad of [-3, 1, 2, 5, 14, '3d', '', null, undefined, true, NaN]) {
    assert.equal(normalizeRecentL3Days(bad), 0, `非法值 ${String(bad)} 应回退 0`);
  }
  const norm = normalizeManifest({ capture: { recentL3: { journalDays: 5, includeWorks: true } } });
  assert.deepEqual(norm.capture.recentL3, { journalDays: 0, includeWorks: true });
  const normNonBool = normalizeManifest({ capture: { recentL3: { journalDays: 3, includeWorks: 'false' } } });
  assert.deepEqual(normNonBool.capture.recentL3, { journalDays: 3, includeWorks: false });

  const nowMs = new Date(2026, 11, 12, 18, 0, 0).getTime();
  assert.equal(computeLocalCutoffDate(3, nowMs), '2026-12-10');
  assert.equal(computeLocalCutoffDate(7, nowMs), '2026-12-06');

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-s2b-recent-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const env = {
    homeDir: path.join(root, 'home'),
    appData: path.join(root, 'roaming'),
    localAppData: path.join(root, 'local'),
    userName: 'tester',
    hostName: 'main-host',
    nodeExe: process.execPath,
  };
  fs.mkdirSync(env.homeDir, { recursive: true });
  const memoryDir = path.join(env.homeDir, '.agy-memory');
  const customL3Root = path.join(root, 'custom-l3');
  write(path.join(memoryDir, 'preferences.md'), '# 偏好\n');
  write(path.join(memoryDir, 'config.json'), JSON.stringify({ l3ArchiveDir: customL3Root }));

  // 准备多天 journal、works 与 1 个软链越界目标
  const row = (text) => JSON.stringify({ schemaVersion: 1, ts: '2026-12-12T10:00:00+08:00', convId: 'c1', role: 'user', text }) + '\n';
  write(path.join(customL3Root, 'journal', 'd-main', '2026-12-09.jsonl'), row('超出3天窗口'));
  write(path.join(customL3Root, 'journal', 'd-main', '2026-12-10.jsonl'), row('第1天-边界命中'));
  write(path.join(customL3Root, 'journal', 'd-main', '2026-12-11.jsonl'), row('第2天-大文件').repeat(20));
  write(path.join(customL3Root, 'journal', 'd-main', '2026-12-12.jsonl'), row('今天最新'));
  write(path.join(customL3Root, 'works', 'd-main', '2026-12-12.jsonl'), row('默认不采集works'));
  const outsideSecretDir = path.join(root, 'outside-secret');
  write(path.join(outsideSecretDir, '2026-12-12.jsonl'), row('外部绝密不应被软链带入'));
  fs.symlinkSync(outsideSecretDir, path.join(customL3Root, 'journal', 'd-link'), 'junction');

  // 2. 通过面板保存清单开关并打包（验证单文件上限跳过超大文件、软链跳过与 works 默认排除）
  const saved = saveManifestFromPanel({ recentL3JournalDays: 3, recentL3IncludeWorks: false }, env);
  assert.equal(saved.manifest.capture.recentL3.journalDays, 3);
  assert.equal(saved.manifest.capture.recentL3.includeWorks, false);

  const pocketDir = path.join(root, 'pocket');
  const passphrase = 's2b-test-passphrase';
  const packRes = packPocket({
    manifest: saved.manifest,
    passphrase,
    destDir: pocketDir,
    env,
    _nowMs: nowMs,
    _recentL3MaxFileBytes: 512,
    _recentL3MaxTotalBytes: 2048,
  });
  assert.equal(packRes.ok, true);
  assert.equal(packRes.recentL3Count, 2);
  assert.equal(packRes.warnings.some((w) => w.includes('2026-12-11.jsonl') && w.includes('超过单文件上限')), true);

  const meta = JSON.parse(fs.readFileSync(path.join(pocketDir, 'vault', 'pocket-meta.json'), 'utf8'));
  assert.equal(meta.recentL3Count, 2);
  assert.equal(meta.capture.recentL3JournalDays, 3);
  assert.equal(meta.capture.recentL3IncludeWorks, false);

  const verify = verifyPocketVault({ pocketDir, passphrase, env });
  assert.equal(verify.ok, true);
  assert.equal(verify.recentL3FileCount, 2);

  const unpacked = unpackBufferToEntries(
    decryptBuffer(fs.readFileSync(path.join(pocketDir, 'vault', 'snapshot.agyp.enc')), passphrase)
  );
  const recentPaths = unpacked.entries.filter((e) => e.relPath.startsWith('recent-l3/')).map((e) => e.relPath).sort();
  assert.deepEqual(recentPaths, [
    'recent-l3/journal/d-main/2026-12-10.jsonl',
    'recent-l3/journal/d-main/2026-12-12.jsonl',
  ]);

  // 3. 验证累计体积护栏优先保留最新日期分片、跳过较旧分片
  const capRes = packPocket({
    manifest: saved.manifest,
    passphrase,
    destDir: path.join(root, 'pocket-cap'),
    env,
    _nowMs: nowMs,
    _recentL3MaxFileBytes: 512,
    _recentL3MaxTotalBytes: 150,
  });
  assert.equal(capRes.recentL3Count, 1);
  assert.equal(capRes.warnings.some((w) => w.includes('累计体积已达上限') && w.includes('2026-12-10.jsonl')), true);

  // 4. 差异检测：未改动无变更 -> 仅切档位 3->7 触发变更 -> 切回 3 后改写分片 mtime 触发变更
  const packedAtMs = Date.parse(meta.packedAt);
  const oldTime = new Date(packedAtMs - 60000);
  for (const f of ['2026-12-10.jsonl', '2026-12-11.jsonl', '2026-12-12.jsonl']) {
    fs.utimesSync(path.join(customL3Root, 'journal', 'd-main', f), oldTime, oldTime);
  }
  const noDiff = detectLocalChanges(saved.manifest, packedAtMs, env, { pocketDir, nowMs });
  assert.equal(noDiff.changedCategories.some((c) => c.id === 'recentL3'), false);

  const manifest7 = normalizeManifest({ ...saved.manifest, capture: { ...saved.manifest.capture, recentL3: { journalDays: 7, includeWorks: false } } });
  const tierDiff = detectLocalChanges(manifest7, packedAtMs, env, { pocketDir, nowMs });
  assert.equal(tierDiff.changedCategories.some((c) => c.id === 'recentL3'), true);

  const futureTime = new Date(packedAtMs + 20000);
  fs.utimesSync(path.join(customL3Root, 'journal', 'd-main', '2026-12-12.jsonl'), futureTime, futureTime);
  const mtimeDiff = detectLocalChanges(saved.manifest, packedAtMs, env, { pocketDir, nowMs });
  const recentCat = mtimeDiff.changedCategories.find((c) => c.id === 'recentL3');
  assert.ok(recentCat);
  assert.equal(recentCat.changedFiles[0].path, 'journal/d-main/2026-12-12.jsonl');
});

test('Slice 2B: 借机模式 recent-l3 落入 .guest-l3-cache 零回流隔离，guest-delta 排除且清痕彻底抹除', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-s2b-guest-cache-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const makeHost = (name) => {
    const homeDir = path.join(root, name);
    fs.mkdirSync(homeDir, { recursive: true });
    return {
      homeDir,
      appData: path.join(homeDir, 'roaming'),
      localAppData: path.join(homeDir, 'local'),
      userName: 'tester',
      hostName: name,
      nodeExe: process.execPath,
    };
  };
  const mainEnv = makeHost('main');
  const guestEnv = makeHost('guest');
  const nowMs = new Date(2026, 11, 12, 18, 0, 0).getTime();

  const mainMem = path.join(mainEnv.homeDir, '.agy-memory');
  write(path.join(mainMem, 'preferences.md'), '# 主力机偏好\n');
  write(
    path.join(mainMem, 'journal', 'd-main', '2026-12-12.jsonl'),
    JSON.stringify({ schemaVersion: 1, ts: '2026-12-12T11:00:00+08:00', convId: 'c-main', role: 'user', text: '主力机刚调好的BIOS参数' }) + '\n'
  );
  // 宿主原本的记忆，清痕后须 100% 复原
  const guestMem = path.join(guestEnv.homeDir, '.agy-memory');
  write(path.join(guestMem, 'preferences.md'), '# 朋友原有偏好\n');

  const manifest = normalizeManifest({
    capture: {
      configJson: false,
      mcpConfig: false,
      plugins: false,
      memoryData: true,
      recentL3: { journalDays: 3, includeWorks: false },
      clientPrefs: { enabled: false },
      extraDataDirs: [],
      rclone: { enabled: false },
      localization: { enabled: false },
      scheduledTask: { enabled: false },
    },
  });
  const pocketDir = path.join(root, 'pocket');
  const passphrase = 's2b-guest-passphrase';
  const packRes = packPocket({ manifest, passphrase, destDir: pocketDir, env: mainEnv, _nowMs: nowMs });
  assert.equal(packRes.recentL3Count, 1);

  const descRes = descendPocket({
    pocketDir,
    passphrase,
    mode: 'guest',
    source: 'offline',
    skipScheduledTask: true,
    env: guestEnv,
  });
  assert.equal(descRes.recentL3RestoredCount, 1);

  const cacheFile = path.join(guestMem, '.guest-l3-cache', 'journal', 'd-main', '2026-12-12.jsonl');
  assert.equal(fs.existsSync(cacheFile), true);
  assert.equal(fs.readFileSync(cacheFile, 'utf8').includes('BIOS参数'), true);

  // 模拟借机期间产生 1 条新原话 + 1 条临时云端拉取缓存
  write(
    path.join(guestMem, 'journal', 'd-guest', '2026-12-12.jsonl'),
    JSON.stringify({ schemaVersion: 1, ts: '2026-12-12T15:00:00+08:00', convId: 'c-guest', role: 'user', text: '借机新增对话' }) + '\n'
  );
  write(
    path.join(guestMem, '.guest-l3-cache', 'journal', 'd-cloud', '2026-12-01.jsonl'),
    JSON.stringify({ schemaVersion: 1, ts: '2026-12-01T09:00:00+08:00', convId: 'c-cloud', role: 'user', text: '临时云端拉取历史' }) + '\n'
  );

  // 清痕还原：guest-delta 绝不带回 .guest-l3-cache（零回流膨胀），且清痕后宿主 .guest-l3-cache 彻底抹除
  const cleanRes = restoreHostAndClean({ pocketDir, passphrase, env: guestEnv });
  assert.equal(cleanRes.ok, true);
  assert.ok(cleanRes.deltaSavedPath);

  const delta = unpackBufferToEntries(decryptBuffer(fs.readFileSync(cleanRes.deltaSavedPath), passphrase));
  const deltaPaths = delta.entries.map((e) => e.relPath);
  assert.equal(deltaPaths.includes('memory/journal/d-guest/2026-12-12.jsonl'), true);
  assert.equal(deltaPaths.some((p) => p.includes('.guest-l3-cache')), false);

  assert.equal(fs.existsSync(path.join(guestMem, '.guest-l3-cache')), false);
  assert.equal(fs.existsSync(path.join(guestMem, 'journal', 'd-guest', '2026-12-12.jsonl')), false);
  assert.equal(fs.readFileSync(path.join(guestMem, 'preferences.md'), 'utf8'), '# 朋友原有偏好\n');
});

test('Slice 2B: 永久换机同名 L3 分片（含 preserveLocalLedger 与 recent-l3）行级无损去重合并', t => {
  // 1. 单元测试 mergeL3JsonlContent：基准保留原字节前缀、等价不同键序去重、追加新行、跳过快照坏行
  const baseLine1 = '{"convId":"c1","stepIndex":1,"text":"本地已有A"}';
  const baseLine2 = '{"convId":"c1","stepIndex":2,"text":"本地已有B"}';
  const incomingDupDifferentKeyOrder = '{"text":"本地已有A","stepIndex":1,"convId":"c1"}';
  const incomingNew = '{"convId":"c1","stepIndex":3,"text":"快照新增C"}';
  const merged = mergeL3JsonlContent(
    `${baseLine1}\n${baseLine2}\n`,
    `${incomingDupDifferentKeyOrder}\nnot-json\n[1,2,3]\n${incomingNew}\n`
  );
  assert.equal(merged.hasDamagedBase, false);
  assert.equal(merged.baseCount, 2);
  assert.equal(merged.addedCount, 1);
  assert.equal(merged.skippedMalformed, 2);
  assert.deepEqual(merged.content.trim().split('\n'), [baseLine1, baseLine2, incomingNew]);

  // 2. preserveLocalLedger 同名标准 YYYY-MM-DD.jsonl 自动行级合并（不再抛错）
  const opts = fixture(t, {}, [
    { relPath: 'memory/preferences.md', data: '# 新偏好\n' },
    { relPath: 'memory/journal/d-main/2026-12-12.jsonl', data: `${incomingDupDifferentKeyOrder}\n${incomingNew}\n` },
  ]);
  const ledger = path.join(opts.env.homeDir, '.agy-memory');
  write(path.join(ledger, 'journal', 'd-main', '2026-12-12.jsonl'), `${baseLine1}\n${baseLine2}\n`);
  const res1 = descendPocket({ ...opts, mode: 'permanent' });
  assert.equal(res1.ok, true);
  assert.deepEqual(
    fs.readFileSync(path.join(ledger, 'journal', 'd-main', '2026-12-12.jsonl'), 'utf8').trim().split('\n'),
    [baseLine1, baseLine2, incomingNew]
  );

  // 3. 永久换机释放 recent-l3/ 到自定义 l3ArchiveDir 并行级去重合并
  const customRoot = path.join(opts.env.homeDir, 'custom-l3-archive');
  write(path.join(ledger, 'config.json'), JSON.stringify({ l3ArchiveDir: customRoot }));
  const rowLocal = '{"convId":"c2","stepIndex":1,"text":"副机已有"}';
  const rowSnapNew = '{"convId":"c2","stepIndex":2,"text":"主力机新增"}';
  write(path.join(customRoot, 'journal', 'd-main', '2026-12-12.jsonl'), `${rowLocal}\n`);

  const opts2 = fixture(t, {}, [
    { relPath: 'memory/preferences.md', data: '# 新偏好2\n' },
    { relPath: 'recent-l3/journal/d-main/2026-12-12.jsonl', data: `{"text":"副机已有","stepIndex":1,"convId":"c2"}\n${rowSnapNew}\n{bad\n` },
    { relPath: 'recent-l3/journal/d-main/2026-12-11.jsonl', data: '{"convId":"c3","stepIndex":1,"text":"新日期分片"}\n' },
  ]);
  // 复用已有 ledger/config.json 环境的 homeDir
  const res2 = descendPocket({ ...opts2, env: opts.env, mode: 'permanent' });
  assert.equal(res2.recentL3RestoredCount, 2);
  assert.equal(res2.recentL3MergedCount, 1);
  assert.deepEqual(
    fs.readFileSync(path.join(customRoot, 'journal', 'd-main', '2026-12-12.jsonl'), 'utf8').trim().split('\n'),
    [rowLocal, rowSnapNew]
  );
  assert.equal(
    fs.readFileSync(path.join(customRoot, 'journal', 'd-main', '2026-12-11.jsonl'), 'utf8').includes('新日期分片'),
    true
  );

  // 4. 恶意非法 recent-l3 路径拒绝拦截
  const badOpts = fixture(t, {}, [
    { relPath: 'memory/preferences.md', data: '# x\n' },
    { relPath: 'recent-l3/journal/con/2026-12-12.jsonl', data: '{"text":"reserved"}\n' },
  ]);
  assert.throws(() => descendPocket({ ...badOpts, mode: 'permanent' }), /非法/);
});

test('Slice 2B: collectRecent24hSessions 近 24h 筛选、坏行容错、多凭据脱敏与同区记忆标记', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-s2b-sessions-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const env = {
    homeDir: path.join(root, 'home'),
    appData: path.join(root, 'roaming'),
    localAppData: path.join(root, 'local'),
    userName: 'tester',
    hostName: 'main-host',
    nodeExe: process.execPath,
  };
  fs.mkdirSync(env.homeDir, { recursive: true });
  const nowMs = Date.parse('2026-12-12T18:00:00+08:00');

  // 缺失目录时安全返回空数组
  assert.deepEqual(collectRecent24hSessions(env, nowMs), []);

  const memDir = path.join(env.homeDir, '.agy-memory');
  const sessionsLines = [
    '{corrupted-line-should-be-ignored',
    JSON.stringify({
      conversationId: 'c-old',
      workspace: 'OldWS',
      updatedAt: '2026-12-11T10:00:00+08:00',
      turns: 2,
      lastUserInput: '超过 24h 不应出现',
    }),
    JSON.stringify({
      conversationId: 'c-1',
      workspace: 'Alpha',
      updatedAt: '2026-12-12T17:50:00+08:00',
      turns: 5,
      lastUserInput:
        '<USER_REQUEST>\n帮我用 sk-proj-1234567890abcdef 和 ghp_1234567890abcdef1234 以及 AIzaSyD1234567890abcdef12345 --api-key "topsecret999" token=mysecrettok1234 测试连接\n</USER_REQUEST>',
    }),
    JSON.stringify({
      conversationId: 'c-2',
      workspace: 'Beta',
      updatedAt: '2026-12-12T17:40:00+08:00',
      turns: 3,
      lastUserInput: '🎉'.repeat(70),
    }),
    JSON.stringify({
      conversationId: 'c-3',
      workspace: 'Gamma',
      updatedAt: '2026-12-12T17:30:00+08:00',
      turns: 1,
      lastUserInput: '第三条会话',
    }),
    JSON.stringify({
      conversationId: 'c-4',
      workspace: 'Delta',
      updatedAt: '2026-12-12T17:20:00+08:00',
      turns: 2,
      lastUserInput: '第四条会话',
    }),
    JSON.stringify({
      conversationId: 'c-5',
      workspace: 'Epsilon',
      updatedAt: '2026-12-12T17:10:00+08:00',
      turns: 4,
      lastUserInput: '第五条会话',
    }),
    JSON.stringify({
      conversationId: 'c-6',
      workspace: 'Zeta',
      updatedAt: '2026-12-12T17:00:00+08:00',
      turns: 2,
      lastUserInput: '第六条会话',
    }),
    JSON.stringify({
      conversationId: 'c-7',
      workspace: 'Eta',
      updatedAt: '2026-12-12T16:50:00+08:00',
      turns: 1,
      lastUserInput: '第七条被截断上限排除',
    }),
  ];
  write(path.join(memDir, 'sessions.jsonl'), sessionsLines.join('\n') + '\n');

  const memoryLines = [
    'not-a-json',
    JSON.stringify({ id: 'm1', ts: '2026-12-12T12:00:00+08:00', workspace: 'Alpha', forgotten: false }),
    JSON.stringify({ id: 'm2', ts: '2026-12-12T12:00:00+08:00', workspace: 'Beta', forgotten: true }),
    JSON.stringify({ id: 'm3', ts: '2026-12-10T12:00:00+08:00', workspace: 'Gamma', forgotten: false }),
  ];
  write(path.join(memDir, 'memories', 'd-main.jsonl'), memoryLines.join('\n') + '\n');

  const recent = collectRecent24hSessions(env, nowMs);
  assert.equal(recent.length, 6);
  assert.deepEqual(recent.map((s) => s.conversationId), ['c-1', 'c-2', 'c-3', 'c-4', 'c-5', 'c-6']);

  // 验证凭据完全脱敏且 <USER_REQUEST> 被剥离
  const first = recent[0];
  assert.equal(first.hasRecentWorkspaceMemory, true);
  assert.equal(first.preview.includes('USER_REQUEST'), false);
  assert.equal(first.preview.includes('sk-proj-'), false);
  assert.equal(first.preview.includes('ghp_'), false);
  assert.equal(first.preview.includes('AIza'), false);
  assert.equal(first.preview.includes('topsecret999'), false);
  assert.equal(first.preview.includes('mysecrettok1234'), false);
  assert.equal(first.preview.includes('[已隐藏]'), true);

  // 验证 60 码点安全截断（不劈开 emoji 代理对）与 forgotten/超时不计入
  const second = recent[1];
  assert.equal(second.hasRecentWorkspaceMemory, false);
  assert.equal(Array.from(second.preview).length, 61);
  assert.equal(second.preview.endsWith('…'), true);
  assert.equal(recent[2].hasRecentWorkspaceMemory, false);

  // 验证 buildPanelStatus 非借机态返回 recentActiveSessions，借机锁态返回 []
  const statusNormal = buildPanelStatus({
    env,
    nowMs,
    psRunner: () => ({ ok: true, stdout: '[]', stderr: '' }),
    ghTokenReader: () => '',
    exeProbe: () => '',
  });
  assert.equal(statusNormal.recentActiveSessions.length, 6);

  write(getGuestLockPath(env), JSON.stringify({ status: 'active', hostName: 'guest' }));
  const statusGuest = buildPanelStatus({
    env,
    nowMs,
    psRunner: () => ({ ok: true, stdout: '[]', stderr: '' }),
    ghTokenReader: () => '',
    exeProbe: () => '',
  });
  assert.deepEqual(statusGuest.recentActiveSessions, []);
});

test('Slice 2B: 便携 Git 探测（cmd/bin 双路径）、packPocket 保留 runtime/git 与可选 gitDir 增量同步', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-s2b-git-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const env = {
    homeDir: path.join(root, 'home'),
    appData: path.join(root, 'roaming'),
    localAppData: path.join(root, 'local'),
    userName: 'tester',
    hostName: 'main-host',
    nodeExe: process.execPath,
  };
  fs.mkdirSync(env.homeDir, { recursive: true });
  const pocketDir = path.join(root, 'pocket');
  const passphrase = 's2b-git-passphrase';

  // 1. 不存在目录默认 hasRuntimeGit = false
  assert.equal(inspectPocketDir(pocketDir).hasRuntimeGit, false);

  // 2. 通过 runtimeSources.gitDir 同步便携 Git 并写入 pocket-meta.json
  const fakeMinGit = path.join(root, 'mingit-src');
  write(path.join(fakeMinGit, 'cmd', 'git.exe'), 'fake-git-binary-v1');
  write(path.join(fakeMinGit, 'etc', 'gitconfig'), '[core]\n');

  const manifest = normalizeManifest({
    capture: {
      configJson: false,
      mcpConfig: false,
      plugins: false,
      memoryData: false,
      clientPrefs: { enabled: false },
      extraDataDirs: [],
      rclone: { enabled: false },
      localization: { enabled: false },
      scheduledTask: { enabled: false },
    },
  });
  const res1 = packPocket({
    manifest,
    passphrase,
    destDir: pocketDir,
    includeRuntime: true,
    runtimeSources: { nodeExe: '', gitDir: fakeMinGit },
    env,
  });
  assert.equal(res1.runtimeCopied.some((r) => r.name === 'git' && r.updated === true), true);
  assert.equal(inspectPocketDir(pocketDir).hasRuntimeGit, true);
  assert.equal(JSON.parse(fs.readFileSync(path.join(pocketDir, 'vault', 'pocket-meta.json'), 'utf8')).hasRuntimeGit, true);

  // 3. 再次 packPocket 不传 gitDir：保留已有 runtime/git/ 绝不误删
  packPocket({
    manifest,
    passphrase,
    destDir: pocketDir,
    includeRuntime: true,
    runtimeSources: { nodeExe: '' },
    env,
  });
  assert.equal(fs.readFileSync(path.join(pocketDir, 'runtime', 'git', 'cmd', 'git.exe'), 'utf8'), 'fake-git-binary-v1');
  assert.equal(inspectPocketDir(pocketDir).hasRuntimeGit, true);

  // 4. 仅存在 runtime/git/bin/git.exe 时同样准确命中
  const pocketBin = path.join(root, 'pocket-bin');
  write(path.join(pocketBin, 'runtime', 'git', 'bin', 'git.exe'), 'fake-git-bin');
  assert.equal(inspectPocketDir(pocketBin).hasRuntimeGit, true);
});

test('Slice 2C: 合并保留 CRLF 字节前缀与坏行保护、借机面板不触宿主资产、边界日期与字符串 false 防误开、forget 重放', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-s2c-hardening-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));

  // 1. mergeL3JsonlContent 保留原 CRLF 字节前缀，且发现损坏基准行时不静默删除
  const crlfBase = '{"ts":"2026-12-12T10:00:00+08:00","text":"row1"}\r\n';
  const incoming = '{"ts":"2026-12-12T10:05:00+08:00","text":"row2"}\n';
  const mOk = mergeL3JsonlContent(crlfBase, incoming);
  assert.equal(mOk.hasDamagedBase, false);
  assert.equal(mOk.content.startsWith(crlfBase), true);
  assert.equal(mOk.addedCount, 1);

  const damagedBase = '{"text":"ok"}\n{"text":"broken\n';
  const mDamaged = mergeL3JsonlContent(damagedBase, incoming);
  assert.equal(mDamaged.hasDamagedBase, true);
  assert.equal(mDamaged.content, damagedBase);
  assert.equal(mDamaged.addedCount, 0);

  // 2. 非法字符串 "false" 不开启 includeWorks；非法未来日期 2099-99-99.jsonl 不被扫入
  const normalized = normalizeManifest({ capture: { recentL3: { journalDays: 3, includeWorks: 'false' } } });
  assert.equal(normalized.capture.recentL3.includeWorks, false);

  const env = {
    homeDir: path.join(root, 'home'),
    appData: path.join(root, 'roaming'),
    localAppData: path.join(root, 'local'),
    userName: 'tester',
    hostName: 'main-host',
    nodeExe: process.execPath,
  };
  const memDir = path.join(env.homeDir, '.agy-memory');
  write(path.join(memDir, 'journal', 'd-main', '2099-99-99.jsonl'), '{"text":"future-bad"}\n');
  write(path.join(memDir, 'journal', 'd-main', '2026-12-12.jsonl'), '{"text":"today-ok"}\n');
  const nowMs = new Date(2026, 11, 12, 18, 0, 0).getTime();
  const scan = scanRecentL3Shards(env, { journalDays: 3, includeWorks: false }, { nowMs });
  assert.deepEqual(scan.shards.map((s) => s.date), ['2026-12-12']);

  // 3. collectRecent24hSessions 正确重放 forget 事件并彻底脱敏含逗号密码无 ]]] 瑕疵
  write(
    path.join(memDir, 'sessions.jsonl'),
    JSON.stringify({
      conversationId: 'c-s2c',
      workspace: 'demo',
      updatedAt: '2026-12-12T17:00:00+08:00',
      turns: 2,
      lastUserInput: 'cli --password=ABC,FixtureTail42',
    }) + '\n'
  );
  write(
    path.join(memDir, 'memories', 'd-main.jsonl'),
    [
      JSON.stringify({ id: 'm-1', ts: '2026-12-12T12:00:00+08:00', workspace: 'demo', summary: 'x' }),
      JSON.stringify({ type: 'forget', targetId: 'm-1', ts: '2026-12-12T12:05:00+08:00' }),
    ].join('\n') + '\n'
  );
  const recent = collectRecent24hSessions(env, nowMs);
  assert.equal(recent.length, 1);
  assert.equal(recent[0].hasRecentWorkspaceMemory, false);
  assert.equal(recent[0].preview, 'cli --password=[已隐藏]');

  // 4. 借机态下 buildPanelStatus 不触发 ghTokenReader 且不读取宿主 app_storage.json
  const appStorage = path.join(env.appData, 'Antigravity', 'app_storage.json');
  write(appStorage, JSON.stringify({ runInBackground: 'true' }));
  write(getGuestLockPath(env), JSON.stringify({ status: 'active', hostName: 'guest' }));
  let ghCalled = 0;
  const stGuest = buildPanelStatus({
    env,
    nowMs,
    psRunner: () => ({ ok: true, stdout: '[]', stderr: '' }),
    ghTokenReader: () => {
      ghCalled += 1;
      return 'tok';
    },
    exeProbe: () => '',
  });
  assert.equal(stGuest.guestLock.locked, true);
  assert.equal(ghCalled, 0);
  assert.deepEqual(stGuest.recentActiveSessions, []);
});

test('Slice 3A: parseRcloneConfToEnv 纯内存解析、buildSanitizedRcloneEnv 清空宿主 RCLONE_* 与代理/脱敏', () => {
  const conf = [
    '\uFEFF# 注释行',
    '[other-remote]',
    'type = s3',
    'secret_access_key = OTHER_SECRET_SHOULD_NOT_LEAK',
    '',
    '[my-gdrive]',
    'type = drive',
    'client_id = cid-123',
    'client_secret = SUPER_SECRET_CLIENT_XYZ',
    'token = {"access_token":"ya29.TEST_ACCESS_TOKEN_AAA111","refresh_token":"1//TEST_REFRESH_TOKEN_BBB222","expiry":"2026-12-12T23:00:00+08:00"}',
    'root-folder-id = folder==abc',
  ].join('\r\n');

  const envMap = parseRcloneConfToEnv(conf, 'my-gdrive');
  assert.equal(envMap['RCLONE_CONFIG_MY-GDRIVE_TYPE'], 'drive');
  assert.equal(envMap['RCLONE_CONFIG_MY-GDRIVE_CLIENT_ID'], 'cid-123');
  assert.equal(envMap['RCLONE_CONFIG_MY-GDRIVE_CLIENT_SECRET'], 'SUPER_SECRET_CLIENT_XYZ');
  assert.equal(envMap['RCLONE_CONFIG_MY-GDRIVE_ROOT_FOLDER_ID'], 'folder==abc');
  assert.equal(envMap['RCLONE_CONFIG_MY-GDRIVE_TOKEN'].includes('ya29.TEST_ACCESS_TOKEN_AAA111'), true);
  assert.equal('RCLONE_CONFIG_OTHER-REMOTE_TYPE' in envMap, false);

  assert.throws(() => parseRcloneConfToEnv(conf, '../evil'), /非法/);
  assert.throws(() => parseRcloneConfToEnv(conf, 'gdrive:bad'), /非法/);
  assert.throws(() => parseRcloneConfToEnv(conf, 'missing'), /未在保险箱 rclone\.conf 中找到/);

  const sanitized = buildSanitizedRcloneEnv(
    {
      PATH: 'C:\\Windows\\System32',
      RCLONE_CONFIG: 'C:\\evil\\rclone.conf',
      RCLONE_CONFIG_PASS: 'host-pass',
      rclone_log_file: 'C:\\temp\\leak.log',
      RCLONE_CONFIG_MY_GDRIVE_TOKEN: 'host-hijack',
    },
    envMap,
    { HTTP_PROXY: 'http://127.0.0.1:7890', HTTPS_PROXY: 'http://127.0.0.1:7890' }
  );
  assert.equal(sanitized.PATH, 'C:\\Windows\\System32');
  assert.equal('RCLONE_CONFIG' in sanitized, false);
  assert.equal('RCLONE_CONFIG_PASS' in sanitized, false);
  assert.equal('rclone_log_file' in sanitized, false);
  assert.equal('RCLONE_CONFIG_MY_GDRIVE_TOKEN' in sanitized, false);
  assert.equal(sanitized['RCLONE_CONFIG_MY-GDRIVE_TYPE'], 'drive');
  assert.equal(sanitized.HTTPS_PROXY, 'http://127.0.0.1:7890');

  assert.deepEqual(
    parseWindowsSystemProxy('ProxyEnable    REG_DWORD    0x1\nProxyServer    REG_SZ    127.0.0.1:17890'),
    {
      HTTP_PROXY: 'http://127.0.0.1:17890',
      HTTPS_PROXY: 'http://127.0.0.1:17890',
      NO_PROXY: '127.0.0.1,localhost',
    }
  );
  assert.deepEqual(
    parseWindowsSystemProxy('ProxyEnable    REG_DWORD    0x0\nProxyServer    REG_SZ    127.0.0.1:17890'),
    {}
  );

  const redacted = redactSensitiveText(
    'rclone failed: Bearer SECRET_BEARER_999999 token=ya29.TEST_ACCESS_TOKEN_AAA111 pass=MyPass!9',
    ['MyPass!9', 'ya29.TEST_ACCESS_TOKEN_AAA111']
  );
  assert.equal(redacted.includes('SECRET_BEARER_999999'), false);
  assert.equal(redacted.includes('ya29.TEST_ACCESS_TOKEN_AAA111'), false);
  assert.equal(redacted.includes('MyPass!9'), false);
});

test('Slice 3A: 借机零落盘拉取全链路（活跃会话/清痕互斥/仅信 U 盘 rclone/摘要前缀核验/256MB 上限/脱敏/清痕抹除）', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-s3a-pull-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));

  const env = {
    homeDir: path.join(root, 'guest-home'),
    appData: path.join(root, 'guest-roaming'),
    localAppData: path.join(root, 'guest-local'),
    userName: 'guest-user',
    hostName: 'GUEST-PC',
    nodeExe: process.execPath,
    platform: process.platform,
  };
  fs.mkdirSync(env.homeDir, { recursive: true });

  const pocketDir = path.join(root, 'usb', 'AGY-Pocket');
  const passphrase = 'GuestPullStrongPass!3A';
  const rcloneAccessToken = 'ya29.GUEST_PULL_ACCESS_SECRET_987654';
  const rcloneRefreshToken = '1//GUEST_PULL_REFRESH_SECRET_123456';
  const rcloneClientSecret = 'GOCSPX-GUEST_CLIENT_SECRET_55555';
  const rcloneConfText = [
    '[gdrive]',
    'type = drive',
    'client_id = 12345.apps.googleusercontent.com',
    `client_secret = ${rcloneClientSecret}`,
    `token = {"access_token":"${rcloneAccessToken}","refresh_token":"${rcloneRefreshToken}"}`,
  ].join('\n');

  const manifest = normalizeManifest({
    capture: {
      extraDataDirs: [],
      rclone: { enabled: true, remote: 'gdrive:AGY-Memory-Backups' },
    },
  });
  const agyMemoryMcp = {
    mcpServers: {
      'agy-memory': {
        command: '{{NODE_EXE}}',
        args: ['{{USERPROFILE}}/.gemini/config/plugins/agy-memory/scripts/mcp-server.mjs'],
        env: { AGY_MEMORY_HOME: '{{USERPROFILE}}/.agy-memory' },
      },
    },
  };
  const recentShardContent =
    JSON.stringify({ convId: 'c-recent', stepIndex: 1, role: 'user', ts: '2026-12-11T10:00:00+08:00', text: '本地较新行1' }) +
    '\n' +
    JSON.stringify({ convId: 'c-recent', stepIndex: 2, role: 'assistant', ts: '2026-12-11T10:01:00+08:00', text: '本地较新行2' }) +
    '\n';
  write(
    path.join(pocketDir, 'vault', 'vault.enc.json'),
    JSON.stringify(
      encryptJson(
        {
          schemaVersion: 1,
          manifest,
          secrets: { githubToken: '', rcloneConf: rcloneConfText },
        },
        passphrase
      )
    )
  );
  write(
    path.join(pocketDir, 'vault', 'snapshot.agyp.enc'),
    encryptBuffer(
      packEntriesToBuffer([
        { relPath: 'plugins/agy-memory/mcp_config.json', data: Buffer.from(JSON.stringify(agyMemoryMcp), 'utf8') },
        { relPath: 'memory/preferences.md', data: Buffer.from('# prefs\n', 'utf8') },
        { relPath: 'recent-l3/journal/main-pc/2026-12-11.jsonl', data: Buffer.from(recentShardContent, 'utf8') },
      ]),
      passphrase
    )
  );

  // 1. 非借机态拒绝拉取
  const nonGuestRes = pullCloudL3ForGuestFromPanel({
    destDir: pocketDir,
    passphrase,
    dateFrom: '2026-12-01',
    dateTo: '2026-12-12',
    env,
  });
  assert.equal(nonGuestRes.ok, false);
  assert.equal(nonGuestRes.code, 'GUEST_MODE_REQUIRED');

  // 2. 真实借机降临激活会话
  descendPocket({
    pocketDir,
    passphrase,
    mode: 'guest',
    source: 'offline',
    skipScheduledTask: true,
    env,
  });

  // 3. U 盘缺少 runtime/rclone(.exe) 时拒绝回退宿主机 rclone
  const noRcloneRes = pullCloudL3ForGuestFromPanel({
    destDir: pocketDir,
    passphrase,
    dateFrom: '2026-12-01',
    dateTo: '2026-12-12',
    env,
  });
  assert.equal(noRcloneRes.ok, false);
  assert.equal(noRcloneRes.code, 'RCLONE_RUNTIME_MISSING');

  // 放置受信任的 U 盘 runtime/rclone(.exe)
  const rcloneExeName = env.platform === 'win32' ? 'rclone.exe' : 'rclone';
  const trustedRclonePath = path.join(pocketDir, 'runtime', rcloneExeName);
  write(trustedRclonePath, 'FAKE_PORTABLE_RCLONE_BIN');

  // 4. 校验显式口令门禁（即使宿主有 DPAPI 文件也绝不自动读取）
  write(getKeychainPath(env), JSON.stringify({ ciphertextBase64: 'FAKE_DPAPI' }));
  const noPassRes = pullCloudL3ForGuestFromPanel({
    destDir: pocketDir,
    passphrase: '',
    dateFrom: '2026-12-01',
    dateTo: '2026-12-12',
    env,
  });
  assert.equal(noPassRes.ok, false);
  assert.equal(noPassRes.code, 'PASSPHRASE_REQUIRED');

  // 5. 校验与清痕/降临互斥（持有 withGuestHostOperation 时拒绝并发拉取）
  withGuestHostOperation(env, () => {
    const busyRes = pullCloudL3ForGuestFromPanel({
      destDir: pocketDir,
      passphrase,
      dateFrom: '2026-12-01',
      dateTo: '2026-12-12',
      env,
    });
    assert.equal(busyRes.ok, false);
    assert.equal(busyRes.code, 'GUEST_OPERATION_BUSY');
  });

  // 6. 校验插错另一把 U 盘时拒绝拉取
  const wrongPocket = path.join(root, 'usb', 'OTHER-Pocket');
  fs.mkdirSync(wrongPocket, { recursive: true });
  const wrongPocketRes = pullCloudL3ForGuestFromPanel({
    destDir: wrongPocket,
    passphrase,
    dateFrom: '2026-12-01',
    dateTo: '2026-12-12',
    env,
  });
  assert.equal(wrongPocketRes.ok, false);
  assert.equal(wrongPocketRes.code, 'GUEST_POCKET_MISMATCH');

  // 7. 构造模拟云端数据，验证零落盘调用、过滤、摘要/前缀核验与保留更新本地分片
  const md5 = (str) => crypto.createHash('md5').update(Buffer.from(str, 'utf8')).digest('hex');
  const day09v1 = JSON.stringify({ convId: 'c-09', stepIndex: 1, role: 'user', text: '第9天第一行' }) + '\n';
  const day09v2 =
    day09v1 + JSON.stringify({ convId: 'c-09', stepIndex: 2, role: 'assistant', text: '第9天追加第二行' }) + '\n';
  const day10 = JSON.stringify({ convId: 'c-10', stepIndex: 1, role: 'user', text: '第10天原话' }) + '\n';
  const day11OlderOnCloud = JSON.stringify({ convId: 'c-recent', stepIndex: 1, role: 'user', text: '云端旧版' }) + '\n';
  const day01OutOfRange = JSON.stringify({ convId: 'c-01', stepIndex: 1, role: 'user', text: '超范围' }) + '\n';

  let remoteMap = {
    'gdrive:AGY-Memory-L3/journal': [
      { Path: 'main-pc/2026-12-01.jsonl', Size: Buffer.byteLength(day01OutOfRange), Hashes: { MD5: md5(day01OutOfRange) }, content: day01OutOfRange },
      { Path: 'main-pc/2026-12-09.jsonl', Size: Buffer.byteLength(day09v1), Hashes: { MD5: md5(day09v1) }, content: day09v1 },
      { Path: 'main-pc/2026-12-10.jsonl', Size: Buffer.byteLength(day10), Hashes: {}, content: day10 }, // 故意无 MD5
      { Path: 'main-pc/2026-12-11.jsonl', Size: Buffer.byteLength(day11OlderOnCloud), Hashes: { MD5: md5(day11OlderOnCloud) }, content: day11OlderOnCloud },
    ],
  };

  const calls = [];
  const mockExecRclone = (bin, args, childEnv) => {
    calls.push({ bin, args, childEnv });
    assert.equal(bin, trustedRclonePath);
    assert.equal(args[0], '--config');
    assert.equal(args[1], env.platform === 'win32' ? 'NUL' : '/dev/null');
    assert.equal('RCLONE_CONFIG' in childEnv, false);
    assert.equal('RCLONE_LOG_FILE' in childEnv, false);
    assert.equal(childEnv.RCLONE_CONFIG_GDRIVE_TYPE, 'drive');
    assert.equal(childEnv.RCLONE_CONFIG_GDRIVE_TOKEN.includes(rcloneAccessToken), true);

    const subcmd = args[2];
    if (subcmd === 'lsjson') {
      const target = args[3];
      const list = remoteMap[target];
      if (!list) return { status: 3, stdout: '', stderr: 'directory not found' };
      return {
        status: 0,
        stdout: JSON.stringify(list.map(({ content: _c, ...meta }) => meta)),
        stderr: '',
      };
    }
    if (subcmd === 'copyto') {
      const src = args[3];
      const dst = args[4];
      for (const [prefix, list] of Object.entries(remoteMap)) {
        for (const item of list) {
          if (`${prefix}/${item.Path}` === src) {
            write(dst, item.content);
            return { status: 0, stdout: '', stderr: '' };
          }
        }
      }
      return { status: 1, stdout: '', stderr: `not found: ${src}` };
    }
    return { status: 1, stdout: '', stderr: `unsupported ${subcmd}` };
  };

  const poisonedBaseEnv = {
    PATH: process.env.PATH,
    RCLONE_CONFIG: 'C:\\host-poison\\rclone.conf',
    RCLONE_LOG_FILE: 'C:\\host-poison\\dump.log',
    RCLONE_CONFIG_GDRIVE_TOKEN: 'POISON_TOKEN',
  };

  // 7a. 256MB 总量上限拦截（用小 maxTotalBytes 复现，验证 0 次 copyto）
  const overLimitRes = pullCloudL3ForGuestFromPanel({
    destDir: pocketDir,
    passphrase,
    dateFrom: '2026-12-09',
    dateTo: '2026-12-11',
    env,
    baseEnv: poisonedBaseEnv,
    maxTotalBytes: 10,
    execRclone: mockExecRclone,
  });
  assert.equal(overLimitRes.ok, false);
  assert.equal(overLimitRes.code, 'SIZE_LIMIT_EXCEEDED');
  assert.equal(calls.filter((c) => c.args[2] === 'copyto').length, 0);

  // 7b. 正常首次拉取（09 + 10 下载；01 超日期范围忽略；11 本地随行更新保留不覆盖）
  calls.length = 0;
  const pull1 = pullCloudL3ForGuestFromPanel({
    destDir: pocketDir,
    passphrase,
    books: ['journal'],
    dateFrom: '2026-12-09',
    dateTo: '2026-12-11',
    env,
    baseEnv: poisonedBaseEnv,
    execRclone: mockExecRclone,
  });
  assert.equal(pull1.ok, true);
  assert.equal(pull1.pulledCount, 2);
  assert.equal(pull1.keptNewerLocalCount, 1);
  assert.equal(pull1.cacheConfigured, true);
  const cacheRoot = path.join(env.homeDir, '.agy-memory', '.guest-l3-cache');
  assert.equal(fs.readFileSync(path.join(cacheRoot, 'journal', 'main-pc', '2026-12-09.jsonl'), 'utf8'), day09v1);
  assert.equal(fs.readFileSync(path.join(cacheRoot, 'journal', 'main-pc', '2026-12-10.jsonl'), 'utf8'), day10);
  assert.equal(fs.readFileSync(path.join(cacheRoot, 'journal', 'main-pc', '2026-12-11.jsonl'), 'utf8'), recentShardContent);
  assert.equal(fs.existsSync(path.join(cacheRoot, 'journal', 'main-pc', '2026-12-01.jsonl')), false);

  // 7c. 二次拉取：09 带 MD5 直接命中缓存零 copyto；10 无 MD5 不盲信尺寸，下载到 .tmp 核验一致后命中缓存并清理 .tmp
  calls.length = 0;
  const pull2 = pullCloudL3ForGuestFromPanel({
    destDir: pocketDir,
    passphrase,
    books: ['journal'],
    dateFrom: '2026-12-09',
    dateTo: '2026-12-11',
    env,
    baseEnv: poisonedBaseEnv,
    execRclone: mockExecRclone,
  });
  assert.equal(pull2.ok, true);
  assert.equal(pull2.pulledCount, 0);
  assert.equal(pull2.cachedCount, 2);
  assert.equal(pull2.keptNewerLocalCount, 1);
  const copytoTargets2 = calls.filter((c) => c.args[2] === 'copyto').map((c) => c.args[3]);
  assert.deepEqual(copytoTargets2, ['gdrive:AGY-Memory-L3/journal/main-pc/2026-12-10.jsonl']);
  assert.equal(
    fs.readdirSync(path.join(cacheRoot, 'journal', 'main-pc')).some((f) => f.endsWith('.tmp')),
    false
  );

  // 7d. 云端 09 合法追加增长 -> 前缀核验通过并原子更新；云端 10 同尺寸内容分叉 -> 拒绝盲跳也拒绝盲覆，保留原缓存
  const day10Forked = JSON.stringify({ convId: 'c-10', stepIndex: 1, role: 'user', text: '第10天篡改' }) + '\n';
  assert.equal(Buffer.byteLength(day10Forked), Buffer.byteLength(day10));
  remoteMap['gdrive:AGY-Memory-L3/journal'] = [
    { Path: 'main-pc/2026-12-09.jsonl', Size: Buffer.byteLength(day09v2), Hashes: { MD5: md5(day09v2) }, content: day09v2 },
    { Path: 'main-pc/2026-12-10.jsonl', Size: Buffer.byteLength(day10Forked), Hashes: { MD5: md5(day10Forked) }, content: day10Forked },
  ];
  const pull3 = pullCloudL3ForGuestFromPanel({
    destDir: pocketDir,
    passphrase,
    books: ['journal'],
    dateFrom: '2026-12-09',
    dateTo: '2026-12-10',
    env,
    baseEnv: poisonedBaseEnv,
    execRclone: mockExecRclone,
  });
  assert.equal(pull3.ok, false);
  assert.equal(pull3.partial, true);
  assert.equal(pull3.pulledCount, 1);
  assert.deepEqual(pull3.conflicts, ['journal/main-pc/2026-12-10.jsonl']);
  assert.equal(fs.readFileSync(path.join(cacheRoot, 'journal', 'main-pc', '2026-12-09.jsonl'), 'utf8'), day09v2);
  assert.equal(fs.readFileSync(path.join(cacheRoot, 'journal', 'main-pc', '2026-12-10.jsonl'), 'utf8'), day10);

  // 7e. 错误文本严格脱敏，绝不回显 token/secret/passphrase
  const errRes = pullCloudL3ForGuestFromPanel({
    destDir: pocketDir,
    passphrase,
    books: ['journal'],
    dateFrom: '2026-12-09',
    dateTo: '2026-12-10',
    env,
    execRclone: () => ({
      status: 1,
      stdout: '',
      stderr: `auth err ${rcloneAccessToken} ${rcloneRefreshToken} ${rcloneClientSecret} ${passphrase}`,
    }),
  });
  assert.equal(errRes.ok, false);
  assert.equal(errRes.code, 'RCLONE_LIST_FAILED');
  assert.equal(errRes.message.includes(rcloneAccessToken), false);
  assert.equal(errRes.message.includes(rcloneRefreshToken), false);
  assert.equal(errRes.message.includes(rcloneClientSecret), false);
  assert.equal(errRes.message.includes(passphrase), false);

  // 8. 借机清痕还原：.guest-l3-cache 拉取分片绝不打包进 guest-delta，且清痕后彻底抹除
  const cleaned = restoreHostAndClean({ pocketDir, passphrase, env });
  assert.equal(cleaned.ok, true);
  assert.equal(fs.existsSync(cacheRoot), false);
  if (cleaned.deltaSavedPath) {
    const delta = unpackBufferToEntries(decryptBuffer(fs.readFileSync(cleaned.deltaSavedPath), passphrase));
    assert.equal(delta.entries.some((e) => e.relPath.includes('.guest-l3-cache') || e.relPath.includes('2026-12-09')), false);
  }
});

test('Slice 3A: 借机态统一写入门禁与 mcp-server pocket_ui_guest_pull_l3 注册验收', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-s3a-gates-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));

  const env = {
    homeDir: path.join(root, 'home'),
    appData: path.join(root, 'roaming'),
    localAppData: path.join(root, 'local'),
    userName: 'u',
    hostName: 'GUEST-GATE',
    nodeExe: process.execPath,
    platform: process.platform,
  };
  const pocketDir = path.join(root, 'pocket');
  write(path.join(pocketDir, 'vault', 'merged', 'guest-delta-20261210-010000.agyp.enc'), 'OLD_ARCHIVE');
  write(getKeychainPath(env), JSON.stringify({ ciphertextBase64: 'HOST_SAVED_SECRET' }));
  write(getGuestLockPath(env), JSON.stringify({ status: 'active', hostName: 'GUEST-GATE', pocketDir }));

  // 1. 借机锁态下 manifest / cleanMerged / forgetPassphrase 全部拦截且不触碰原文件
  const saveRes = saveManifestFromPanel({ clientPrefsEnabled: false }, env);
  assert.equal(saveRes.ok, false);
  assert.equal(saveRes.code, 'GUEST_LOCKED');

  const cleanRes = cleanMergedDeltasFromPanel({ destDir: pocketDir, keep: 0, env });
  assert.equal(cleanRes.ok, false);
  assert.equal(cleanRes.code, 'GUEST_LOCKED');
  assert.equal(fs.existsSync(path.join(pocketDir, 'vault', 'merged', 'guest-delta-20261210-010000.agyp.enc')), true);

  const forgetRes = forgetPassphraseFromPanel({ env });
  assert.equal(forgetRes.ok, false);
  assert.equal(forgetRes.code, 'GUEST_LOCKED');
  assert.equal(fs.existsSync(getKeychainPath(env)), true);

  // 2. 借机锁态下 resolveEffectivePassphrase 不走 sessionPassphrase 也不读 DPAPI
  const effNone = resolveEffectivePassphrase({ sessionPassphrase: 'SHOULD_IGNORE' }, env);
  assert.equal(effNone.passphrase, '');
  assert.equal(effNone.source, 'none');
  const effExplicit = resolveEffectivePassphrase({ passphrase: 'EXPLICIT', sessionPassphrase: 'IGNORED' }, env);
  assert.equal(effExplicit.passphrase, 'EXPLICIT');
  assert.equal(effExplicit.source, 'input');

  // 3. mcp-server JSON-RPC 冒烟：验证仅面板可见工具注册与借机门禁生效
  const requests = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
    { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'pocket_ui_save_manifest', arguments: { clientPrefsEnabled: false } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'pocket_ui_clean_merged_deltas', arguments: { destDir: pocketDir, keep: 0 } } },
    {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'pocket_ui_guest_pull_l3',
        arguments: { destDir: pocketDir, passphrase: '', dateFrom: '2026-12-01', dateTo: '2026-12-12' },
      },
    },
  ]
    .map((x) => JSON.stringify(x))
    .join('\n') + '\n';

  const res = spawnSync(process.execPath, [path.join(POCKET_REPO_ROOT, 'scripts', 'mcp-server.mjs')], {
    input: requests,
    encoding: 'utf8',
    windowsHide: true,
    env: { ...process.env, USERPROFILE: env.homeDir, HOME: env.homeDir },
    timeout: 10000,
  });
  assert.equal(res.status, 0, `MCP stderr: ${res.stderr}`);
  const lines = String(res.stdout || '')
    .trim()
    .split(/\r?\n/)
    .map((l) => JSON.parse(l));
  assert.equal(lines.length, 5);

  const tools = lines[1].result.tools;
  const pullTool = tools.find((item) => item.name === 'pocket_ui_guest_pull_l3');
  assert.ok(pullTool, '应注册 pocket_ui_guest_pull_l3');
  assert.deepEqual(pullTool._meta?.ui?.visibility, ['app']);
  const publicTools = tools.filter((item) => !item._meta?.ui?.visibility).map((item) => item.name).sort();
  assert.deepEqual(publicTools, ['pocket_panel', 'pocket_status']);

  assert.equal(lines[2].result.structuredContent.code, 'GUEST_LOCKED');
  assert.equal(lines[3].result.structuredContent.code, 'GUEST_LOCKED');
  assert.equal(lines[4].result.structuredContent.code, 'PASSPHRASE_REQUIRED');
});
