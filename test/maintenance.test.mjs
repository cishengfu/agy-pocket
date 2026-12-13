import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { unpackBufferToEntries } from '../lib/bundle.mjs';
import {
  RECENT_L3_MAX_TOTAL_BYTES,
  packPocket,
  scanRecentL3Shards,
} from '../lib/collector.mjs';
import { decryptBuffer } from '../lib/crypto-vault.mjs';
import {
  FORCED_LOCALIZATION_EXCLUDES,
  FORCED_MEMORY_EXCLUDES,
  FORCED_PLUGIN_EXCLUDES,
  createDefaultManifest,
  normalizeManifest,
  normalizeRecentL3MaxTotalMB,
} from '../lib/manifest.mjs';
import { detectLocalChanges } from '../lib/panel-service.mjs';
import {
  atomicWriteJson,
  isSafeAbsoluteDirString,
  isSafeDeviceId,
  isValidCalendarDate,
  readJsonSafe,
} from '../lib/shared-utils.mjs';

function makeTempEnv(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'agyp-maint-'));
  t.after(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });
  const homeDir = path.join(root, 'home');
  const appData = path.join(root, 'AppData', 'Roaming');
  const localAppData = path.join(root, 'AppData', 'Local');
  const destDir = path.join(root, 'usb', 'AGY-Pocket');
  fs.mkdirSync(path.join(homeDir, '.gemini', 'config', 'plugins'), { recursive: true });
  fs.mkdirSync(path.join(homeDir, '.agy-memory'), { recursive: true });
  fs.mkdirSync(appData, { recursive: true });
  fs.mkdirSync(localAppData, { recursive: true });
  return {
    root,
    destDir,
    env: {
      homeDir,
      appData,
      localAppData,
      hostName: 'TEST-HOST',
      platform: 'win32',
    },
  };
}

test('P0/P1 安全边界与噪音收敛: 强排 .guest-mode.json 及高频插件/汉化/记忆噪音', (t) => {
  const { env, destDir } = makeTempEnv(t);
  assert.equal(FORCED_MEMORY_EXCLUDES.includes('.guest-mode.json'), true);
  assert.equal(FORCED_PLUGIN_EXCLUDES.includes('turn_baselines.json'), true);
  assert.equal(FORCED_PLUGIN_EXCLUDES.includes('prompt_quota_log.json'), true);
  assert.equal(FORCED_PLUGIN_EXCLUDES.includes('.relaunch-prompt-state.json'), true);
  assert.equal(FORCED_LOCALIZATION_EXCLUDES.includes('state.json'), true);
  assert.equal(FORCED_LOCALIZATION_EXCLUDES.includes('neko-hooks-cache'), true);

  // 构造旧版 manifest（刻意不包含新排除项，验证强排与噪音过滤兜底）
  const legacyManifest = normalizeManifest({
    capture: {
      configJson: false,
      mcpConfig: false,
      plugins: true,
      memoryData: true,
      clientPrefs: { enabled: false },
      extraDataDirs: [],
      rclone: { enabled: false },
      scheduledTask: { enabled: false },
      localization: { enabled: true, dirName: 'AntigravityChineseLocalization' },
    },
    excludes: {
      pluginFiles: ['.git'],
      memoryFiles: ['.git'],
      localizationDirs: ['backups'],
    },
  });

  const memDir = path.join(env.homeDir, '.agy-memory');
  fs.writeFileSync(path.join(memDir, 'memories.jsonl'), '{"id":"m1"}\n', 'utf8');
  fs.writeFileSync(path.join(memDir, '.guest-mode.json'), '{"guest":true}\n', 'utf8');
  fs.writeFileSync(path.join(memDir, 'maintenance.log'), 'ok\n', 'utf8');
  fs.mkdirSync(path.join(memDir, 'dream-snapshots'), { recursive: true });
  fs.writeFileSync(path.join(memDir, 'dream-snapshots', 'snap-1.json'), '{}', 'utf8');

  const pluginsDir = path.join(env.homeDir, '.gemini', 'config', 'plugins');
  fs.mkdirSync(path.join(pluginsDir, 'gemini-neko-cockpit'), { recursive: true });
  fs.writeFileSync(path.join(pluginsDir, 'gemini-neko-cockpit', 'plugin.json'), '{"name":"neko"}', 'utf8');
  fs.writeFileSync(path.join(pluginsDir, 'gemini-neko-cockpit', 'turn_baselines.json'), '{}', 'utf8');
  fs.writeFileSync(path.join(pluginsDir, 'gemini-neko-cockpit', 'prompt_quota_log.json'), '{}', 'utf8');

  fs.mkdirSync(path.join(pluginsDir, 'obsidian-prism'), { recursive: true });
  fs.writeFileSync(path.join(pluginsDir, 'obsidian-prism', 'plugin.json'), '{"name":"prism"}', 'utf8');
  fs.writeFileSync(path.join(pluginsDir, 'obsidian-prism', '.relaunch-prompt-state.json'), '{}', 'utf8');

  const locDir = path.join(env.localAppData, 'AntigravityChineseLocalization');
  fs.mkdirSync(path.join(locDir, 'neko-hooks-cache'), { recursive: true });
  fs.writeFileSync(path.join(locDir, 'patch.js'), '// ok\n', 'utf8');
  fs.writeFileSync(path.join(locDir, 'state.json'), '{"checked":1}', 'utf8');
  fs.writeFileSync(path.join(locDir, 'neko-hooks-cache', 'hook.json'), '{}', 'utf8');

  const passphrase = 'MaintTestPass#2026';
  packPocket({
    destDir,
    passphrase,
    manifest: legacyManifest,
    env,
    withRuntime: false,
  });

  // 解包校验：运行态噪音和 .guest-mode.json 均不得打入快照
  const encSnap = fs.readFileSync(path.join(destDir, 'vault', 'snapshot.agyp.enc'));
  const unpacked = unpackBufferToEntries(decryptBuffer(encSnap, passphrase));
  const rels = new Set(unpacked.entries.map((e) => e.relPath));

  assert.equal(rels.has('memory/memories.jsonl'), true);
  assert.equal(rels.has('memory/.guest-mode.json'), false, '.guest-mode.json 必须被强制排除');
  assert.equal(rels.has('plugins/gemini-neko-cockpit/plugin.json'), true);
  assert.equal(rels.has('plugins/gemini-neko-cockpit/turn_baselines.json'), false);
  assert.equal(rels.has('plugins/gemini-neko-cockpit/prompt_quota_log.json'), false);
  assert.equal(rels.has('plugins/obsidian-prism/.relaunch-prompt-state.json'), false);
  assert.equal(rels.has('localization/patch.js'), true);
  assert.equal(rels.has('localization/state.json'), false);
  assert.equal(rels.has('localization/neko-hooks-cache/hook.json'), false);

  // 刷新高频噪音文件的时间戳后，detectLocalChanges 不得产生任何假阳性脏提醒
  const baseSince = Date.now() - 10000;
  const futureDate = new Date(Date.now() + 60000);
  const oldDate = new Date(baseSince - 60000);
  for (const p of [
    path.join(memDir, 'memories.jsonl'),
    path.join(pluginsDir, 'gemini-neko-cockpit', 'plugin.json'),
    path.join(pluginsDir, 'obsidian-prism', 'plugin.json'),
    path.join(locDir, 'patch.js'),
  ]) {
    fs.utimesSync(p, oldDate, oldDate);
  }
  for (const noisy of [
    path.join(memDir, '.guest-mode.json'),
    path.join(memDir, 'maintenance.log'),
    path.join(memDir, 'dream-snapshots', 'snap-1.json'),
    path.join(pluginsDir, 'gemini-neko-cockpit', 'turn_baselines.json'),
    path.join(pluginsDir, 'gemini-neko-cockpit', 'prompt_quota_log.json'),
    path.join(pluginsDir, 'obsidian-prism', '.relaunch-prompt-state.json'),
    path.join(locDir, 'state.json'),
    path.join(locDir, 'neko-hooks-cache', 'hook.json'),
  ]) {
    fs.utimesSync(noisy, futureDate, futureDate);
  }

  const diff = detectLocalChanges(legacyManifest, baseSince, env, { pocketDir: destDir });
  assert.deepEqual(diff.changedCategories, [], '高频噪音与 .guest-mode.json 更新不得误报本机有新改动');
});

test('L3 随行护栏升级: 默认上限 256 MB、优先保完整 journal 再装 works，且支持 maxTotalMB 配置化', (t) => {
  assert.equal(RECENT_L3_MAX_TOTAL_BYTES, 256 * 1024 * 1024);
  assert.equal(normalizeRecentL3MaxTotalMB(undefined), undefined);
  assert.equal(normalizeRecentL3MaxTotalMB(8), undefined);
  assert.equal(normalizeRecentL3MaxTotalMB(1024), undefined);
  assert.equal(normalizeRecentL3MaxTotalMB(384), 384);
  assert.equal(normalizeRecentL3MaxTotalMB('512'), 512);

  const { env, destDir } = makeTempEnv(t);
  const memDir = path.join(env.homeDir, '.agy-memory');
  const nowMs = new Date(2026, 11, 13, 12, 0, 0).getTime(); // 2026-12-13

  const jDir = path.join(memDir, 'journal', 'MAIN-PC');
  const wDir = path.join(memDir, 'works', 'MAIN-PC');
  fs.mkdirSync(jDir, { recursive: true });
  fs.mkdirSync(wDir, { recursive: true });

  // 制造较旧日期的 journal 与最新日期的大体积 works
  fs.writeFileSync(path.join(jDir, '2026-12-08.jsonl'), 'j'.repeat(200), 'utf8');
  fs.writeFileSync(path.join(jDir, '2026-12-13.jsonl'), 'j'.repeat(200), 'utf8');
  fs.writeFileSync(path.join(wDir, '2026-12-13.jsonl'), 'w'.repeat(400), 'utf8');
  fs.writeFileSync(path.join(wDir, '2026-12-12.jsonl'), 'w'.repeat(400), 'utf8');

  // 1. scanRecentL3Shards 排序必须让全部 journal 排在 works 之前
  const scan = scanRecentL3Shards(env, { journalDays: 7, includeWorks: true }, { nowMs });
  assert.deepEqual(
    scan.shards.map((s) => `${s.book}:${s.date}`),
    ['journal:2026-12-13', 'journal:2026-12-08', 'works:2026-12-13', 'works:2026-12-12']
  );

  // 2. 触发总预算 850 字节时：必须完整保留 2 份 journal (400B) + 最新 1 份 works (400B)，跳过较旧 works
  const manifest = normalizeManifest({
    capture: {
      configJson: false,
      mcpConfig: false,
      plugins: false,
      memoryData: true,
      recentL3: { journalDays: 7, includeWorks: true, maxTotalMB: 512 },
      clientPrefs: { enabled: false },
      extraDataDirs: [],
      rclone: { enabled: false },
      scheduledTask: { enabled: false },
      localization: { enabled: false },
    },
  });
  assert.equal(manifest.capture.recentL3.maxTotalMB, 512);

  const passphrase = 'L3PriorityPass#2026';
  const packRes = packPocket({
    destDir,
    passphrase,
    manifest,
    env,
    withRuntime: false,
    _nowMs: nowMs,
    _recentL3MaxTotalBytes: 850,
  });
  assert.equal(packRes.recentL3Count, 3);

  const encSnap = fs.readFileSync(path.join(destDir, 'vault', 'snapshot.agyp.enc'));
  const unpacked = unpackBufferToEntries(decryptBuffer(encSnap, passphrase));
  const rels = new Set(unpacked.entries.map((e) => e.relPath));

  assert.equal(rels.has('recent-l3/journal/MAIN-PC/2026-12-13.jsonl'), true);
  assert.equal(rels.has('recent-l3/journal/MAIN-PC/2026-12-08.jsonl'), true, '较旧 journal 不得被 works 挤掉');
  assert.equal(rels.has('recent-l3/works/MAIN-PC/2026-12-13.jsonl'), true);
  assert.equal(rels.has('recent-l3/works/MAIN-PC/2026-12-12.jsonl'), false, '超出预算的较旧 works 应被安全跳过');
});

test('清单卫生与 shared-utils: 清理僵尸 repos 字段、对齐示例模板及公共工具单测', (t) => {
  const def = createDefaultManifest();
  assert.equal('publicPlugins' in def.repos, false, '默认清单不再生成僵尸 publicPlugins');
  assert.equal('personalPlugins' in def.repos, false, '默认清单不再生成僵尸 personalPlugins');

  // 旧清单透传向后兼容
  const legacy = normalizeManifest({
    repos: {
      memoryData: { repo: 'https://github.com/example/mem.git', branch: 'main' },
      personalPlugins: { repo: 'https://github.com/example/priv.git', branch: 'dev' },
      publicPlugins: [{ name: 'agy-memory', repo: 'https://github.com/example/agy-memory.git' }],
    },
  });
  assert.equal(legacy.repos.personalPlugins?.branch, 'dev');
  assert.equal(legacy.repos.publicPlugins?.length, 1);

  // manifest.example.json 与默认清单对齐
  const example = JSON.parse(
    fs.readFileSync(new URL('../manifest.example.json', import.meta.url), 'utf8')
  );
  assert.equal('publicPlugins' in example.repos, false);
  assert.equal('personalPlugins' in example.repos, false);
  assert.deepEqual(example.capture.recentL3, def.capture.recentL3);
  assert.deepEqual(example.capture.clientPrefs, def.capture.clientPrefs);
  assert.deepEqual(example.excludes, def.excludes);

  // shared-utils 校验
  assert.equal(isSafeDeviceId('MAIN-PC_01'), true);
  assert.equal(isSafeDeviceId('CON'), false);
  assert.equal(isSafeDeviceId('com1.txt'), false);
  assert.equal(isSafeDeviceId('../bad'), false);
  assert.equal(isSafeDeviceId('trail.'), false);

  assert.equal(isValidCalendarDate('2026-12-13'), true);
  assert.equal(isValidCalendarDate('2026-02-29'), false);
  assert.equal(isValidCalendarDate('2024-02-29'), true);

  assert.equal(isSafeAbsoluteDirString('C:\\Users\\demo\\.agy-memory'), true);
  assert.equal(isSafeAbsoluteDirString('\\\\?\\C:\\bad'), false);
  assert.equal(isSafeAbsoluteDirString('C:\\demo\\..\\escape'), false);
  assert.equal(isSafeAbsoluteDirString('relative/dir'), false);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agyp-shared-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const jsonFile = path.join(tmpDir, 'nested', 'data.json');
  atomicWriteJson(jsonFile, { hello: 'world', n: 42 });
  assert.deepEqual(readJsonSafe(jsonFile), { hello: 'world', n: 42 });
  assert.equal(readJsonSafe(path.join(tmpDir, 'missing.json')), null);
});
