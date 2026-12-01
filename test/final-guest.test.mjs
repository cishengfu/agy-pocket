import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { packEntriesToBuffer, unpackBufferToEntries } from '../lib/bundle.mjs';
import { decryptBuffer, encryptBuffer, encryptJson } from '../lib/crypto-vault.mjs';
import { getActiveSessionPath, getGuestLockPath, restoreHostAndClean, snapshotHostBeforeGuest } from '../lib/guest-guard.mjs';
import { descendPocket } from '../lib/rebirth.mjs';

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
  const expected = [ledger, ledger, ''];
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
