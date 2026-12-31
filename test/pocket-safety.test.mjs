import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { packEntriesToBuffer, unpackBufferToEntries } from '../lib/bundle.mjs';
import { packPocket } from '../lib/collector.mjs';
import { decryptBuffer, decryptBufferWithRawKey, encryptBuffer } from '../lib/crypto-vault.mjs';
import {
  applyDeltaMerge, extractUnitBaselinesFromEntries, planDeltaMerge, pruneMergedDeltas,
} from '../lib/delta-merge.mjs';
import {
  getActiveSessionPath, getGuestLockPath, promptCleanOptions, restoreHostAndClean,
} from '../lib/guest-guard.mjs';
import { normalizeManifest } from '../lib/manifest.mjs';
import { cleanMergedDeltasFromPanel, syncPocketFromPanel } from '../lib/panel-service.mjs';
import { descendPocket, discoverPluginExtraDataDirs } from '../lib/rebirth.mjs';
import { installPlugin } from '../scripts/install.mjs';

const cli = fileURLToPath(new URL('../scripts/cli.mjs', import.meta.url));
const install = fileURLToPath(new URL('../scripts/install.mjs', import.meta.url));
const passphrase = 'fixture=only';
const read = file => fs.readFileSync(file, 'utf8');
const json = file => JSON.parse(read(file));
function write(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, data);
}
function fixture(t, capture = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-safety-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const host = name => {
    const homeDir = path.join(root, name);
    fs.mkdirSync(homeDir);
    return { homeDir, localAppData: path.join(homeDir, 'local'), appData: path.join(homeDir, 'roaming'),
      nodeExe: process.execPath, nodeStandardCandidates: [], pathEnv: '' };
  };
  const main = host('main'), guest = host('guest');
  const pocketDir = path.join(root, 'pocket');
  const manifest = { capture: { extraDataDirs: [], rclone: { enabled: false }, clientPrefs: { enabled: false },
    scheduledTask: { enabled: false }, localization: { enabled: false }, ...capture } };
  const pack = { destDir: pocketDir, manifest, env: main, passphrase, includeRuntime: false };
  const visit = { pocketDir, env: guest, passphrase, source: 'offline', skipScheduledTask: true };
  return { root, main, guest, pocketDir, pack, visit };
}
function run(host, script, ...args) {
  const { homeDir, appData, localAppData } = host;
  const env = { HOME: homeDir, USERPROFILE: homeDir, APPDATA: appData, LOCALAPPDATA: localAppData,
    TMPDIR: homeDir, TMP: homeDir, TEMP: homeDir, AGY_PULSE_NO_STARTUP_POLL: '1' };
  if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  const result = spawnSync(process.execPath, [script, ...args], {
    cwd: homeDir, env, input: '', encoding: 'utf8', windowsHide: true, timeout: 20000,
  });
  assert.ifError(result.error);
  return result;
}
function unpack(file) {
  return unpackBufferToEntries(decryptBuffer(fs.readFileSync(file), passphrase)).entries;
}

test('R3-02/08 两入口关闭 stdin、备用包、错误口令和 --force 均保留借机现场，明示放弃才清痕', t => {
  const { root, guest, pocketDir, pack, visit } = fixture(t);
  packPocket(pack);
  const runner = path.join(pocketDir, 'engine', 'scripts', 'pocket-runner.mjs');
  const other = path.join(root, 'other');
  packPocket({ ...pack, destDir: other });
  const otherRunner = path.join(other, 'engine', 'scripts', 'pocket-runner.mjs');
  const hostFile = path.join(guest.homeDir, '.agy-memory', 'original.txt');
  write(hostFile, 'original');
  descendPocket({ ...visit, mode: 'guest' });
  const fresh = path.join(guest.homeDir, '.agy-memory', 'memories', 'new.jsonl');
  write(fresh, '{"id":"guest"}\n');
  const active = getActiveSessionPath(pocketDir);
  const files = [getGuestLockPath(guest), active, fresh, path.join(path.dirname(active), json(active).backupFile)];
  const before = files.map(file => fs.readFileSync(file));
  for (const args of [
    [cli, 'clean', '--pocket', pocketDir],
    [cli, 'clean', '--pocket', pocketDir, '--force'],
    [runner, 'clean', pocketDir],
    [runner, 'clean', pocketDir, '--discard-delta=false'],
    [otherRunner, 'clean', other, '--discard-delta'],
    [cli, 'clean', '--pocket', other, '--discard-delta'],
    [cli, 'clean', '--pocket', pocketDir, '--passphrase', 'wrong'],
  ]) {
    const res = run(guest, ...args);
    assert.equal(res.status, 1, res.stderr);
    if (args.includes(other)) assert.match(res.stderr, /请换回原随身包清痕/);
    else if (args.at(-1) !== 'wrong') assert.match(res.stderr, /--discard-delta/);
    assert.deepEqual(files.map(file => fs.readFileSync(file)), before);
    assert.equal(fs.existsSync(hostFile), false);
  }
  const discarded = run(guest, runner, 'clean', pocketDir, '--discard-delta');
  assert.equal(discarded.status, 0, discarded.stderr);
  assert.equal(read(hostFile), 'original');
  assert.ok(files.every(file => !fs.existsSync(file)));
  assert.ok(!fs.readdirSync(path.join(pocketDir, 'vault')).some(file => file.startsWith('guest-delta-')));
  assert.equal(run(guest, otherRunner, 'clean', other).status, 0);
  descendPocket({ ...visit, mode: 'guest' });
  write(fresh, '{"id":"confirmed"}\n');
  const confirmed = run(guest, cli, 'clean', '--pocket', pocketDir, '--discard-delta');
  assert.equal(confirmed.status, 0, confirmed.stderr);
  assert.equal(JSON.parse(confirmed.stdout).deltaSavedPath, '');
  assert.equal(read(hostFile), 'original');
  descendPocket({ ...visit, mode: 'guest' });
  write(fresh, '{"id":"saved"}\n');
  const saved = run(guest, cli, 'clean', '--pocket=' + pocketDir, '--passphrase=' + passphrase);
  assert.equal(saved.status, 0, saved.stderr);
  assert.equal(unpack(JSON.parse(saved.stdout).deltaSavedPath)
    .find(e => e.relPath === 'memory/memories/new.jsonl').data.toString(), '{"id":"saved"}\n');
  assert.equal(read(hostFile), 'original');
});

test('R3-02 交互放弃须再确认，空白或取消不放弃，提供口令时无需二次询问', async () => {
  const answer = (...inputs) => promptCleanOptions(async () => inputs.shift(), true);
  await assert.rejects(answer('', ''), /取消清痕/);
  await assert.rejects(answer('', 'NO'), /取消清痕/);
  assert.deepEqual(await answer('', 'YES'), { discardDelta: true });
  assert.deepEqual(await answer(passphrase), { passphrase });
  assert.deepEqual(await promptCleanOptions(() => assert.fail('非 TTY 不应读取输入'), false), {});
});

test('R3-03 清档按明确数量轮转，缺参、错项、重复和错误开关不写盘', t => {
  const { main, pocketDir } = fixture(t);
  const merged = path.join(pocketDir, 'vault', 'merged');
  const names = Array.from({ length: 12 }, (_, i) => 'guest-delta-20261201-' + String(i).padStart(6, '0') + '.agyp.enc');
  for (const file of names) write(path.join(merged, file), file);
  const call = (...args) => run(main, cli, 'clean-merged', '--pocket=' + pocketDir, ...args);
  for (const args of [[], ['--keep'], ['--keep='], ['--keep=-1'], ['--kepe=0'],
    ['--keep=0', '--dry-run'], ['--keep=10', '--keep=0'], ['--keep=0', 'stray']]) {
    assert.equal(call(...args).status, 1);
  }
  assert.throws(() => pruneMergedDeltas(pocketDir), /非负整数/);
  assert.throws(() => cleanMergedDeltasFromPanel({ destDir: pocketDir, env: main }), /非负整数/);
  assert.deepEqual(fs.readdirSync(merged).sort(), names);
  assert.equal(call('--keep=10').status, 0);
  assert.deepEqual(fs.readdirSync(merged).sort(), names.slice(-10));
  assert.equal(call('--keep', '2').status, 0);
  assert.deepEqual(fs.readdirSync(merged).sort(), names.slice(-2));
  assert.equal(call('--keep=0').status, 0);
  assert.deepEqual(fs.readdirSync(merged), []);
});

test('R3-04/09 CLI、面板和共享入口都在写前拒绝陌生目录与双端锁，旧包仍可更新', t => {
  const { main, pocketDir, pack } = fixture(t);
  const panel = () => syncPocketFromPanel({ ...pack, useGhToken: false, withRuntime: false,
    forceInGuestMode: true, driveInspector: () => ({ supported: true, isRemovable: true }) });
  function blocked(code, member) {
    const bytes = fs.readFileSync(member);
    assert.throws(() => packPocket(pack), { code });
    assert.equal(panel().code, code);
    assert.equal(run(main, cli, 'pack', '--dest', pocketDir, '--passphrase', passphrase, '--no-runtime').status, 1);
    assert.deepEqual(fs.readFileSync(member), bytes);
  }
  for (const rel of ['engine/lib/important.txt', 'host-backup/host-old.agyp']) {
    const file = path.join(pocketDir, rel);
    write(file, 'unrelated');
    blocked('UNOWNED_DEST', file);
    assert.deepEqual(fs.readdirSync(pocketDir), [rel.split('/')[0]]);
    fs.rmSync(pocketDir, { recursive: true });
  }
  fs.mkdirSync(pocketDir);
  packPocket(pack);
  const stale = path.join(pocketDir, 'engine', 'lib', 'retired.mjs');
  write(stale, 'old');
  const vaultFile = path.join(pocketDir, 'vault', 'vault.enc.json');
  const original = fs.readFileSync(vaultFile);
  for (const file of [getGuestLockPath(main), getActiveSessionPath(pocketDir)]) {
    write(file, '{}');
    blocked('GUEST_LOCKED', stale);
    assert.equal(read(file), '{}');
    assert.deepEqual(fs.readFileSync(vaultFile), original);
    fs.unlinkSync(file);
  }
  fs.unlinkSync(path.join(pocketDir, 'vault', 'pocket-meta.json'));
  packPocket(pack);
  assert.equal(fs.existsSync(stale), false);
});

for (const source of ['offline', 'online']) {
  test('R3-01 永久换机保全同名分片、墓碑、旧总账、专题和冲突稿，重复恢复不增加重复行 ' + source, t => {
    const { main, guest, pack, visit } = fixture(t);
    const local = path.join(guest.homeDir, '.agy-memory');
    const shard = 'memories/device.jsonl';
    const base = '{"id":"a","summary":"shared"}';
    const changed = '{"id":"a","summary":"different"}';
    const incoming = '{"id":"source"}';
    const target = '{"id":"target"}';
    const forget = '{"type":"forget","targetId":"a"}';
    const original = [base, target, changed, forget].join('\r\n');
    function populate(dir) {
      write(path.join(dir, shard), [base, incoming, base].join('\n'));
      write(path.join(dir, 'topics/both.md'), 'source');
      if (source === 'offline') write(path.join(dir, 'memories.jsonl'), '');
    }
    populate(path.join(main.homeDir, '.agy-memory'));
    write(path.join(local, shard), original);
    write(path.join(local, 'memories/unique.jsonl'), target);
    write(path.join(local, 'memories.jsonl'), target + '\n');
    write(path.join(local, 'topics/unique.md'), 'unique');
    write(path.join(local, 'topics/both.md'), 'target');
    write(path.join(local, 'topics/both.md.prev'), 'earlier');
    pack.manifest.repos = { memoryData: { repo: 'https://example.invalid/fixture.git' } };
    packPocket(pack);
    const restore = () => descendPocket({ ...visit, source, mode: 'permanent',
      gitRunner: args => { populate(args.at(-1)); return { ok: true }; } });
    const first = restore();
    assert.equal(first.memorySource, source === 'online' ? 'git-live' : 'offline-snapshot');
    assert.match(first.warnings.join('\n'), /device\.jsonl\.prev/);
    assert.match(first.warnings.join('\n'), /both\.md\.1\.prev/);
    function verify() {
      assert.deepEqual(read(path.join(local, shard)).trim().split(/\r?\n/), [base, incoming, target, changed, forget]);
      assert.equal(read(path.join(local, shard + '.prev')), original);
      assert.equal(read(path.join(local, 'memories/unique.jsonl')), target);
      assert.equal(read(path.join(local, 'memories.jsonl')), target + '\n');
      assert.equal(read(path.join(local, 'topics/unique.md')), 'unique');
      assert.equal(read(path.join(local, 'topics/both.md')), 'source');
      assert.equal(read(path.join(local, 'topics/both.md.prev')), 'earlier');
      assert.equal(read(path.join(local, 'topics/both.md.1.prev')), 'target');
    }
    verify();
    restore();
    verify();
  });
}

test('R3-05/06 新旧清单按 ID 或目录强排，宿主原备完整，访客回存与宿主恢复分离', t => {
  const extraDataDirs = [
    { id: 'porter-alias', dirName: '.agy-porter', exclude: ['custom.txt'] },
    { id: 'agy-pulse', dirName: '.custom-pulse' },
  ];
  const { main, guest, pocketDir, pack, visit } = fixture(t, { extraDataDirs });
  const excluded = {
    'porter-alias': ['secrets.json', 'staging/p', '.agy-porter.lock/owner', 'locks/x', 'LOGS/job',
      'auto-archive/item', 'pipeline.json', 'state.json', 'job.TMP', 'custom.txt'],
    'agy-pulse': ['SECRETS.json', '.write-locks/owner', 'notify-state.json', 'state.json', 'a.tmp'],
  };
  for (const { id, dirName } of extraDataDirs) {
    for (const name of [...excluded[id], 'config.json']) {
      write(path.join(main.homeDir, dirName, name), 'source');
      write(path.join(guest.homeDir, dirName, name), 'original');
    }
    fs.mkdirSync(path.join(guest.homeDir, dirName, 'empty'));
  }
  const expected = extraDataDirs.map(item => 'extra-data/' + item.id + '/config.json').sort();
  const extras = entries => entries.map(e => e.relPath).filter(rel => rel.startsWith('extra-data/')).sort();
  packPocket(pack);
  assert.deepEqual(extras(unpack(path.join(pocketDir, 'vault', 'snapshot.agyp.enc'))), expected);
  descendPocket(visit);
  const lock = json(getGuestLockPath(guest));
  const original = unpackBufferToEntries(decryptBufferWithRawKey(
    fs.readFileSync(path.join(pocketDir, 'host-backup', lock.backupFile)), Buffer.from(lock.hostBackupKeyBase64, 'base64')));
  for (const { id, dirName } of extraDataDirs) {
    assert.equal(read(path.join(guest.homeDir, dirName, 'config.json')), 'source');
    for (const name of excluded[id]) {
      const rel = 'extra-data/' + id + '/' + name;
      assert.equal(original.entries.find(e => e.relPath === rel).data.toString(), 'original');
      assert.equal(fs.existsSync(path.join(guest.homeDir, dirName, name)), false);
      write(path.join(guest.homeDir, dirName, name), 'visitor');
    }
    write(path.join(guest.homeDir, dirName, 'config.json'), 'visitor');
  }
  const delta = unpack(restoreHostAndClean(visit).deltaSavedPath);
  assert.deepEqual(extras(delta), expected);
  for (const { id, dirName } of extraDataDirs) {
    assert.equal(delta.find(e => e.relPath === 'extra-data/' + id + '/config.json').data.toString(), 'visitor');
    for (const name of [...excluded[id], 'config.json']) assert.equal(read(path.join(guest.homeDir, dirName, name)), 'original');
    assert.ok(fs.statSync(path.join(guest.homeDir, dirName, 'empty')).isDirectory());
  }
  descendPocket({ ...visit, mode: 'permanent' });
  for (const { id, dirName } of extraDataDirs) {
    for (const name of excluded[id]) assert.equal(read(path.join(guest.homeDir, dirName, name)), 'original');
  }
  const withEmpty = normalizeManifest({ capture: { extraDataDirs: [{ id: 'AGY-PORTER', dirName: '.custom', exclude: [] }] } });
  assert.ok(withEmpty.capture.extraDataDirs[0].exclude.includes('pipeline.json'));
});

test('R3-06 旧空清单遇默认哨兵和搬运工也隔离宿主，未声明的宿主资料不进随行包', t => {
  const { main, guest, pocketDir, pack, visit } = fixture(t);
  const plugins = path.join(main.homeDir, '.gemini', 'config', 'plugins');
  write(path.join(plugins, 'agy-ctx-guard', 'mcp_config.json'), '{"mcpServers":{"agy-ctx-guard":{"env":{}}}}');
  write(path.join(plugins, 'agy-porter', 'plugin.json'), '{"name":"agy-porter"}');
  const original = path.join(guest.homeDir, '.agy-ctx-guard', 'sessions', 'old.json');
  const pipeline = path.join(guest.homeDir, '.agy-porter', 'pipeline.json');
  write(original, 'original');
  write(pipeline, 'original');
  write(path.join(main.homeDir, '.agy-ctx-guard', 'config.json'), 'unselected');
  packPocket(pack);
  assert.ok(unpack(path.join(pocketDir, 'vault', 'snapshot.agyp.enc')).every(e => !e.relPath.startsWith('extra-data/')));
  descendPocket(visit);
  assert.ok(!fs.existsSync(original) && !fs.existsSync(pipeline));
  write(original, 'guest');
  write(pipeline, 'guest');
  write(path.join(guest.homeDir, '.agy-porter', 'logs', 'job'), 'guest');
  write(path.join(guest.homeDir, '.agy-porter', 'jobs.json'), 'guest');
  const delta = unpack(restoreHostAndClean(visit).deltaSavedPath);
  assert.ok(delta.every(e => !/pipeline\.json|\/logs\//.test(e.relPath)));
  assert.ok(delta.some(e => e.relPath === 'extra-data/agy-porter/jobs.json'));
  assert.equal(read(original), 'original');
  assert.equal(read(pipeline), 'original');
  assert.ok(!fs.existsSync(path.join(guest.homeDir, '.agy-porter', 'jobs.json')));
  const custom = discoverPluginExtraDataDirs([
    { relPath: 'plugins/agy-ctx-guard/plugin.json', data: Buffer.from('{}') },
    { relPath: 'plugins/agy-ctx-guard/mcp_config.json', data: Buffer.from(JSON.stringify({
      mcpServers: { guard: { env: { AGY_CTX_GUARD_HOME: '{{USERPROFILE}}/.agy-custom' } } },
    })) },
  ]);
  assert.deepEqual(custom.map(x => x.dirName), ['.agy-custom']);
});

test('R3-07 69 字节 PNG 经过主包、永久覆盖、借机回存和宿主还原后逐字节一致', t => {
  const { main, guest, pocketDir, pack, visit } = fixture(t, {
    extraDataDirs: [{ id: 'notes', dirName: '.notes' }], localization: { enabled: true, dirName: 'translations' },
  });
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC', 'base64');
  assert.equal(png.length, 69);
  const attachment = env => path.join(env.homeDir, '.notes', 'image.png');
  const localized = env => path.join(env.localAppData, 'translations', 'menu.png');
  write(attachment(main), png);
  write(localized(main), png);
  write(attachment(guest), 'old');
  packPocket(pack);
  const snapshot = unpack(path.join(pocketDir, 'vault', 'snapshot.agyp.enc'));
  assert.deepEqual(snapshot.find(e => e.relPath === 'extra-data/notes/image.png').data, png);
  descendPocket({ ...visit, mode: 'permanent' });
  assert.deepEqual(fs.readFileSync(localized(guest)), png);
  assert.deepEqual(fs.readFileSync(attachment(guest)), png);
  descendPocket(visit);
  assert.deepEqual(fs.readFileSync(attachment(guest)), png);
  const delta = unpack(restoreHostAndClean(visit).deltaSavedPath);
  assert.deepEqual(delta.find(e => e.relPath === 'extra-data/notes/image.png').data, png);
  assert.deepEqual(fs.readFileSync(attachment(guest)), png);
});

for (const baseline of [false, true]) {
  test('R3-12 同日正文扩展需页头一致，留零仅轮转干净包，解决冲突后可重试，基线=' + baseline, t => {
    const { pocketDir, main } = fixture(t);
    const page = (workspace, body) => '---\ntitle: topic\nworkspaces: [' + workspace + ']\nupdated: 2026-12-25\n---\n' + body;
    const local = path.join(main.homeDir, '.agy-memory', 'topics');
    write(path.join(local, 'conflict.md'), page('a,b', 'body'));
    write(path.join(local, 'safe.md'), page('a', 'body'));
    const conflict = path.join(pocketDir, 'vault', 'guest-delta-20261225-010000.agyp.enc');
    const safe = path.join(pocketDir, 'vault', 'guest-delta-20261225-020000.agyp.enc');
    const entry = (name, data) => ({ relPath: 'memory/topics/' + name + '.md', data });
    const departure = extractUnitBaselinesFromEntries(['conflict', 'safe'].map(name => entry(name, page('a', 'original'))));
    const meta = baseline ? { unitBaselines: departure } : {};
    const draft = page('a', 'body\nmore');
    const delta = name => encryptBuffer(packEntriesToBuffer([entry(name, draft)], meta), passphrase);
    const pending = delta('conflict');
    write(conflict, pending);
    write(safe, delta('safe'));
    const opts = { pocketDir, env: main, passphrase, keepMerged: 0 };
    assert.equal(planDeltaMerge(opts).summary.conflictsKeptLocal, 1);
    const res = applyDeltaMerge(opts);
    assert.deepEqual(res.archivedFiles, [path.basename(safe)]);
    assert.equal(res.prunedMerged.removedFiles.length, 1);
    assert.equal(read(path.join(local, 'safe.md')), draft);
    assert.equal(read(path.join(local, 'conflict.md')), page('a,b', 'body'));
    assert.deepEqual(fs.readFileSync(conflict), pending);
    assert.deepEqual(applyDeltaMerge(opts).archivedFiles, []);
    write(path.join(local, 'conflict.md'), draft);
    assert.deepEqual(applyDeltaMerge(opts).archivedFiles, [path.basename(conflict)]);
    assert.equal(planDeltaMerge(opts).empty, true);
  });
}

test('R3-10 第三方 MCP 仅在疑似内嵌时告警，不输出值、不停用，永久恢复信使提示重配', t => {
  const { main, guest, pack, visit } = fixture(t, { extraDataDirs: [{ id: 'agy-pulse', dirName: '.agy-pulse' }] });
  const global = host => path.join(host.homeDir, '.gemini', 'config', 'mcp_config.json');
  const server = { command: 'fictional', env: { SOME_TOKEN: '%FROM_ENV%', PORT: '1234' },
    headers: { Authorization: 'Bearer ${FROM_ENV}' } };
  const save = () => write(global(main), JSON.stringify({ mcpServers: { 'third-party': server } }));
  save();
  assert.ok(!packPocket(pack).warnings.some(x => x.includes('MCP')));
  const marker = 'SYNTHETIC_ONLY';
  server.headers = { Authorization: 'Bearer ' + marker };
  write(path.join(main.homeDir, '.agy-pulse', 'config.json'), '{}');
  write(path.join(main.homeDir, '.agy-pulse', 'secrets.json'), marker);
  save();
  const warnings = packPocket(pack).warnings.join('\n');
  assert.match(warnings, /第三方 MCP.*凭据/);
  assert.ok(!warnings.includes(marker));
  assert.ok(!descendPocket(visit).warnings.some(x => x.includes('直聊')));
  assert.deepEqual(json(global(guest)).mcpServers['third-party'], server);
  restoreHostAndClean(visit);
  const permanent = descendPocket({ ...visit, mode: 'permanent' });
  assert.deepEqual(json(global(guest)).mcpServers['third-party'], server);
  assert.match(permanent.warnings.join('\n'), /信使.*直聊.*重新配置/);
  assert.ok(!fs.existsSync(path.join(guest.homeDir, '.agy-pulse', 'secrets.json')));
});

test('X-01 仅合并自有配置，显式参数优先，沿用旧绑定，旧配置无效时写前中止', t => {
  const { main, root } = fixture(t);
  const targetDir = path.join(root, 'plugin');
  const dataDir = path.join(root, 'my-data');
  const file = path.join(targetDir, 'mcp_config.json');
  const version = path.join(targetDir, 'plugin.json');
  installPlugin({ targetDir, dataDir });
  const cfg = json(file);
  cfg.user = { language: 'zh' };
  cfg.mcpServers.custom = { command: 'fictional' };
  const own = cfg.mcpServers['agy-pocket'];
  own.command = 'old-node';
  own.env.CUSTOM = 'keep';
  own.tools.extra = { enabled: true };
  own.disabled = true;
  write(file, JSON.stringify(cfg));
  const upgrade = run(main, install, '--target', targetDir);
  assert.equal(upgrade.status, 0, upgrade.stderr);
  own.command = process.execPath;
  assert.deepEqual(json(file), cfg);
  const next = path.join(root, 'new-data');
  assert.equal(run(main, install, '--target', targetDir, '--data-dir', next).status, 0);
  own.env.AGY_POCKET_HOME = next;
  assert.deepEqual(json(file), cfg);
  write(version, '{"name":"agy-pocket","marker":"unchanged"}');
  own.env.AGY_POCKET_HOME = '../unsafe';
  for (const invalid of [JSON.stringify(cfg), '{', '{"mcpServers":[]}', 'null']) {
    write(file, invalid);
    assert.throws(() => installPlugin({ targetDir }), /AGY_POCKET_HOME|mcp_config/);
    assert.equal(read(file), invalid);
    assert.equal(json(version).marker, 'unchanged');
  }
});
