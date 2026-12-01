import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { packEntriesToBuffer } from '../lib/bundle.mjs';
import { encryptBuffer } from '../lib/crypto-vault.mjs';
import { commitVaultArtifacts } from '../lib/collector.mjs';
import { applyDeltaMerge, withMemoryLock } from '../lib/delta-merge.mjs';

function fixture(t) {
  const temp = path.resolve(os.tmpdir());
  const root = fs.mkdtempSync(path.join(temp, 'pocket-final-'));
  t.after(() => {
    assert.equal(path.dirname(root), temp);
    fs.rmSync(root, { recursive: true, force: true });
  });
  return root;
}

function oldTimestamp(file) {
  const time = new Date(Date.now() - 120000);
  fs.utimesSync(file, time, time);
}

test('记忆锁保留活跃及未知持有者，只恢复已退出的持有者', t => {
  const root = fixture(t);
  const lock = path.join(root, '.agy-memory.lock');
  withMemoryLock(root, () => {
    const [name] = fs.readdirSync(lock);
    assert.match(name, new RegExp('^owner-' + process.pid + '-[0-9a-f]{32}$'));
    oldTimestamp(lock);
    assert.throws(() => withMemoryLock(root, () => assert.fail('同时获得了锁'),
      { timeoutMs: 40, staleMs: 1 }), /写锁超时/);
    assert.ok(fs.existsSync(path.join(lock, name)));
  });
  fs.mkdirSync(lock);
  fs.writeFileSync(path.join(lock, '保留.txt'), '原始内容');
  oldTimestamp(lock);
  assert.throws(() => withMemoryLock(root, () => assert.fail(), { timeoutMs: 40, staleMs: 1 }), /写锁超时/);
  assert.equal(fs.readFileSync(path.join(lock, '保留.txt'), 'utf8'), '原始内容');
  fs.unlinkSync(path.join(lock, '保留.txt'));
  const pid = 77;
  fs.writeFileSync(path.join(lock, 'owner-' + pid + '-' + 'a'.repeat(32)), '');
  t.mock.method(process, 'kill', (asked, signal) => {
    assert.equal(asked, pid);
    assert.equal(signal, 0);
    throw Object.assign(new Error('隔离的已退出进程'), { code: 'ESRCH' });
  });
  assert.equal(withMemoryLock(root, () => 'recovered'), 'recovered');
  assert.equal(fs.existsSync(lock), false);
});

test('与相邻 agy-memory 的真实目录锁协议双向互斥', async t => {
  const store = await import('../../agy-memory/lib/store.mjs').catch(err => {
    if (err.code === 'ERR_MODULE_NOT_FOUND' && err.url === new URL('../../agy-memory/lib/store.mjs', import.meta.url).href) return null;
    throw err;
  });
  if (!store) return t.skip('单仓运行，未附带 agy-memory');
  const root = fixture(t);
  const lock = path.join(root, '.agy-memory.lock');
  const short = { timeoutMs: 40, staleMs: 1 };
  for (const [first, second] of [[withMemoryLock, store.withFileLock], [store.withFileLock, withMemoryLock]]) {
    first(root, () => {
      oldTimestamp(lock);
      assert.throws(() => second(root, () => assert.fail('同时获得了锁'), short), /写锁超时/);
    });
    assert.equal(fs.existsSync(lock), false);
  }
});

test('慢提交过程中始终保持成对提交权，兼容旧空锁并可重试写入故障', t => {
  const vaultDir = fixture(t);
  const lock = path.join(vaultDir, '.commit.lock');
  const options = { vaultDir, encryptedSnapshot: Buffer.from('快照'), vaultEnvelope: { rev: 1 },
    pocketMeta: {}, commitLockStaleMs: 1 };
  fs.mkdirSync(lock);
  oldTimestamp(lock);
  let checked = false;
  const result = commitVaultArtifacts({
    ...options,
    writeFileSync(file, data, fmt) {
      if (!checked) {
        oldTimestamp(lock);
        assert.throws(() => commitVaultArtifacts(options), { code: 'VAULT_BUSY' });
        checked = true;
      }
      fs.writeFileSync(file, data, fmt);
    },
  });
  assert.equal(result.metaUpdated, true);
  assert.equal(checked, true);
  assert.equal(fs.existsSync(lock), false);
  assert.throws(() => commitVaultArtifacts({ ...options, writeFileSync() { throw new Error('模拟写满'); } }), /模拟写满/);
  assert.equal(fs.readFileSync(path.join(vaultDir, 'snapshot.agyp.enc'), 'utf8'), '快照');
  assert.equal(JSON.parse(fs.readFileSync(path.join(vaultDir, 'vault.enc.json'))).rev, 1);
  assert.equal(commitVaultArtifacts(options).metaUpdated, true);
});

function makeDelta(root, device, rows, extra = []) {
  const env = { homeDir: path.join(root, 'home'), localAppData: path.join(root, 'local'),
    appData: path.join(root, 'roaming'), hostName: 'MAIN', userName: 'fixture' };
  const pocketDir = path.join(root, 'pocket');
  const vault = path.join(pocketDir, 'vault');
  const l3Dir = path.join(root, 'archive');
  const passphrase = '本地测试样本';
  const file = 'guest-delta-20261201-123000.agyp.enc';
  const relPath = 'memory/journal/' + device + '/2026-12-01.jsonl';
  const data = rows.map(row => JSON.stringify(row)).join('\n') + '\n';
  const bundle = packEntriesToBuffer([{ relPath, data }, ...extra]);
  fs.mkdirSync(vault, { recursive: true });
  fs.writeFileSync(path.join(vault, file), encryptBuffer(bundle, passphrase));
  return { pocketDir, env, passphrase, file, vault, l3Dir, target: path.join(l3Dir, relPath.slice(7)),
    manifest: { capture: { extraDataDirs: [{ id: 'agy-engineer', dirName: '.agy-engineer' }] } } };
}

test('日记归巢保留本地原字节、合法设备名和同一步不同原话，重复归巢只保留一份', t => {
  const root = fixture(t);
  const seed = { ts: '2026-12-01T12:00:00Z', role: 'user', convId: 'conversation', stepIndex: 4, text: '第一版' };
  const revised = { ...seed, text: '第二版' };
  const opts = makeDelta(root, 'desk..one', [seed, revised]);
  const old = Buffer.concat([Buffer.from([255, 10]), Buffer.from(JSON.stringify(seed))]);
  fs.mkdirSync(path.dirname(opts.target), { recursive: true });
  fs.writeFileSync(opts.target, old);
  const res = applyDeltaMerge(opts);
  assert.equal(res.summary.journalAdd, 1);
  const after = fs.readFileSync(opts.target);
  assert.ok(after.subarray(0, old.length).equals(old));
  assert.deepEqual(JSON.parse(after.subarray(old.length).toString('utf8').trim()), revised);
  fs.copyFileSync(path.join(opts.vault, 'merged', opts.file), path.join(opts.vault, opts.file));
  assert.equal(applyDeltaMerge(opts).summary.journalAdd, 0);
  assert.deepEqual(fs.readFileSync(opts.target), after);
});

test('附加数据同名异文保留密文，清理额度为零仍可取回；一致后可正常归档', t => {
  const root = fixture(t);
  const opts = makeDelta(root, 'desk', [], [
    { relPath: 'extra-data/agy-engineer/notes.json', data: '借机版' },
    { relPath: 'extra-data/agy-engineer/计划.txt', data: '新草稿' },
  ]);
  const local = path.join(opts.env.homeDir, '.agy-engineer');
  fs.mkdirSync(local, { recursive: true });
  fs.writeFileSync(path.join(local, 'notes.json'), '主机版');
  const res = applyDeltaMerge({ ...opts, keepMerged: 0 });
  assert.deepEqual(res.archivedFiles, []);
  assert.match(res.warnings.join('\n'), /待处理区/);
  assert.equal(res.summary.conflictsKeptLocal, 1);
  assert.equal(fs.readFileSync(path.join(local, 'notes.json'), 'utf8'), '主机版');
  assert.equal(fs.readFileSync(path.join(local, '计划.txt'), 'utf8'), '新草稿');
  assert.ok(fs.existsSync(path.join(opts.vault, opts.file)));
  fs.writeFileSync(path.join(local, 'notes.json'), '借机版');
  assert.deepEqual(applyDeltaMerge(opts).archivedFiles, [opts.file]);
});

test('未登记插件保留密文并告知原因，补登本机路径后可完成归巢', t => {
  const root = fixture(t);
  const opts = makeDelta(root, 'desk', [], [
    { relPath: 'extra-data/agy-writer/草稿.txt', data: '借机草稿' },
    { relPath: 'extra-data/agy-pulse/notes.txt', data: '本机清单没有启用此内置插件' },
    { relPath: 'extra-data/agy-engineer/计划.txt', data: '已登记的工作计划' },
  ]);
  const res = applyDeltaMerge({ ...opts, keepMerged: 0 });
  assert.deepEqual(res.archivedFiles, []);
  assert.ok(res.warnings.some(s => s.includes('待处理区') && s.includes('agy-writer') && s.includes('agy-pulse')));
  assert.equal(fs.existsSync(path.join(opts.env.homeDir, '.agy-writer')), false);
  assert.equal(fs.existsSync(path.join(opts.env.homeDir, '.agy-pulse')), false);
  assert.equal(fs.readFileSync(path.join(opts.env.homeDir, '.agy-engineer', '计划.txt'), 'utf8'), '已登记的工作计划');
  assert.equal(fs.existsSync(path.join(opts.vault, opts.file)), true);
  opts.manifest.capture.extraDataDirs.push(
    { id: 'agy-writer', dirName: '.writing-local' },
    { id: 'agy-pulse', dirName: '.pulse-local' },
  );
  assert.deepEqual(applyDeltaMerge(opts).archivedFiles, [opts.file]);
  assert.equal(fs.readFileSync(path.join(opts.env.homeDir, '.writing-local', '草稿.txt'), 'utf8'), '借机草稿');
  assert.equal(fs.readFileSync(path.join(opts.env.homeDir, '.pulse-local', 'notes.txt'), 'utf8'), '本机清单没有启用此内置插件');
});

test('日记根内的受管成员检查失败时保留待归巢密文与原记录', t => {
  const root = fixture(t);
  const opts = makeDelta(root, 'desk', [{ convId: 'c', stepIndex: 0, text: '原话' }]);
  const member = path.join(opts.l3Dir, 'journal');
  const orig = fs.lstatSync;
  t.mock.method(fs, 'lstatSync', (file, options) => {
    if (file === member) return { isSymbolicLink: () => true };
    return orig(file, options);
  });
  assert.throws(() => applyDeltaMerge(opts), /目录联接/);
  assert.equal(fs.existsSync(path.join(opts.vault, opts.file)), true);
  assert.equal(fs.existsSync(opts.target), false);
});

test('记忆锁 finally 解锁遇 EBUSY 时不误报已提交成功也不吞掉业务异常', t => {
  const root = fixture(t);
  const dirA = path.join(root, 'a');
  const dirB = path.join(root, 'b');
  const origRmdir = fs.rmdirSync;
  t.mock.method(fs, 'rmdirSync', (dir) => {
    if (path.basename(dir) === '.agy-memory.lock') throw Object.assign(new Error('模拟目录锁占用'), { code: 'EBUSY' });
    return origRmdir(dir);
  });
  assert.equal(withMemoryLock(dirA, () => '提交成功'), '提交成功');
  assert.throws(() => withMemoryLock(dirB, () => { throw new Error('业务原错'); }), /业务原错/);
});
