import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { packPocket } from '../lib/collector.mjs';
import { descendPocket } from '../lib/rebirth.mjs';
import { restoreHostAndClean } from '../lib/guest-guard.mjs';
import { applyDeltaMerge } from '../lib/delta-merge.mjs';
import { decryptBuffer } from '../lib/crypto-vault.mjs';
import { unpackBufferToEntries } from '../lib/bundle.mjs';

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
