import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { packEntriesToBuffer, unpackBufferToEntries } from '../lib/bundle.mjs';
import { packPocket } from '../lib/collector.mjs';
import { decryptBuffer, encryptBuffer } from '../lib/crypto-vault.mjs';
import {
  UNIT_BASELINES_SCHEMA_VERSION,
  applyDeltaMerge,
  extractUnitBaselinesFromEntries,
  extractUnitBaselinesFromMemoryDir,
  isValidUnitBaselines,
  planDeltaMerge,
  sha256Text,
} from '../lib/delta-merge.mjs';
import {
  getActiveSessionPath,
  getGuestLockPath,
  restoreHostAndClean,
} from '../lib/guest-guard.mjs';
import { normalizeManifest } from '../lib/manifest.mjs';
import { descendPocket } from '../lib/rebirth.mjs';

const PASSPHRASE = 'UnitBaselineTest!2026';

function write(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content);
}

function makeTempRoot(t, prefix = 'agyp-v050-baseline-') {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function makeHostEnv(root, name) {
  const homeDir = path.join(root, name);
  fs.mkdirSync(homeDir, { recursive: true });
  return {
    homeDir,
    appData: path.join(homeDir, 'roaming'),
    localAppData: path.join(homeDir, 'local'),
    userName: 'tester',
    hostName: name.toUpperCase(),
    nodeExe: process.execPath,
  };
}

function writeDelta(pocketDir, fileName, entries, meta = {}, passphrase = PASSPHRASE) {
  const vaultDir = path.join(pocketDir, 'vault');
  fs.mkdirSync(vaultDir, { recursive: true });
  const gz = packEntriesToBuffer(entries, meta);
  const enc = encryptBuffer(gz, passphrase);
  fs.writeFileSync(path.join(vaultDir, fileName), enc);
}

function makeProjectBlock(workspace, status, updatedAt) {
  const lines = [`## [${workspace}]`, `- **现状**：${status}`];
  if (updatedAt !== undefined) {
    lines.push(`- **更新时间**：${updatedAt}`);
  }
  return lines.join('\n');
}

function makeProjectsDoc(blocks) {
  return ['# 跨工作区项目地图', '', ...blocks].join('\n\n') + '\n';
}

function makePrefsDoc(lines) {
  return ['# 跨工作区协作偏好', '', ...lines].join('\n') + '\n';
}

function makeTopicDoc(title, updated, body) {
  const fm = updated !== undefined ? `---\ntitle: ${title}\nupdated: ${updated}\n---\n\n` : `---\ntitle: ${title}\n---\n\n`;
  return `${fm}${body}\n`;
}

test('extractUnitBaselinesFromEntries: 路径口径、换行/BOM归一化、空快照与软链/大文件/原型键防护', (t) => {
  // 1. 空输入返回 schemaVersion=1 与三个空 map
  const empty = extractUnitBaselinesFromEntries([]);
  assert.deepEqual(empty, {
    schemaVersion: UNIT_BASELINES_SCHEMA_VERSION,
    projects: {},
    preferences: {},
    topics: {},
  });
  assert.equal(isValidUnitBaselines(empty), true);

  const projLf = makeProjectsDoc([
    makeProjectBlock('ProjectAlpha', '基线状态A', '2026-12-10 10:00'),
    makeProjectBlock('__proto__', '特殊工作区名', '无效日期文本'),
  ]);
  const projCrlfBom = '\uFEFF' + projLf.replace(/\n/g, '\r\n');
  const prefLf = makePrefsDoc([
    '- 沟通语言 — 简体中文（更新：2026-12-10）',
    '- constructor — 构造偏好（更新：2026-12-10）',
  ]);
  const prefCrlfBom = '\uFEFF' + prefLf.replace(/\n/g, '\r\n');
  const topicLf = makeTopicDoc('ArchGuide', '2026-12-10', '架构正文');
  const topicCrlfBom = '\uFEFF' + topicLf.replace(/\n/g, '\r\n');

  // 2. 带 memory/ 前缀与不带前缀、LF 与 BOM+CRLF 均提取完全相同的 SHA-256
  const bWithPrefix = extractUnitBaselinesFromEntries([
    { relPath: 'memory/projects.md', data: Buffer.from(projLf, 'utf8') },
    { relPath: 'memory/preferences.md', data: Buffer.from(prefLf, 'utf8') },
    { relPath: 'memory/topics/ArchGuide.md', data: Buffer.from(topicLf, 'utf8') },
    // 非 memory 目录同名文件不得混入
    { relPath: 'plugins/agy-memory/projects.md', data: Buffer.from(makeProjectsDoc([makeProjectBlock('Leak', 'x', '2026-12-12 00:00')]), 'utf8') },
    // 软链标记与路径穿越必须跳过
    { relPath: 'memory/topics/SymTopic.md', data: Buffer.from(topicLf, 'utf8'), isSymbolicLink: true },
    { relPath: '../escape/projects.md', data: Buffer.from(projLf, 'utf8') },
    // 超 16MB 大文件跳过
    { relPath: 'memory/topics/Huge.md', data: Buffer.alloc(16 * 1024 * 1024 + 16, 65) },
  ]);

  const bWithoutPrefix = extractUnitBaselinesFromEntries([
    { relPath: 'projects.md', data: projCrlfBom },
    { relPath: 'preferences.md', data: prefCrlfBom },
    { relPath: 'topics/ArchGuide.md', data: topicCrlfBom },
  ]);

  assert.deepEqual(bWithPrefix, bWithoutPrefix);
  assert.equal(bWithPrefix.schemaVersion, 1);
  assert.equal(Object.prototype.hasOwnProperty.call(bWithPrefix.projects, 'projectalpha'), true);
  assert.equal(Object.prototype.hasOwnProperty.call(bWithPrefix.projects, '__proto__'), true);
  assert.equal(Object.prototype.hasOwnProperty.call(bWithPrefix.projects, 'leak'), false);
  assert.equal(bWithPrefix.projects['__proto__'].updatedMs, 0);
  assert.equal(Number.isFinite(bWithPrefix.projects.projectalpha.updatedMs), true);
  assert.equal(Object.prototype.hasOwnProperty.call(bWithPrefix.preferences, '沟通语言'), true);
  assert.equal(Object.prototype.hasOwnProperty.call(bWithPrefix.preferences, 'constructor'), true);
  assert.equal(Object.prototype.hasOwnProperty.call(bWithPrefix.topics, 'archguide.md'), true);
  assert.equal(Object.prototype.hasOwnProperty.call(bWithPrefix.topics, 'symtopic.md'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(bWithPrefix.topics, 'huge.md'), false);
  assert.equal(
    bWithPrefix.topics['archguide.md'].sha256,
    sha256Text(topicLf)
  );
  // 验证 JSON 往返稳定、零明文原文泄露
  const serialized = JSON.stringify(bWithPrefix);
  assert.equal(serialized.includes('基线状态A'), false);
  assert.equal(serialized.includes('架构正文'), false);
  assert.equal(serialized.includes('NaN'), false);

  // 3. extractUnitBaselinesFromMemoryDir 跳过真实软链
  const root = makeTempRoot(t, 'agyp-dir-base-');
  const memDir = path.join(root, 'mem');
  const outsideDir = path.join(root, 'outside');
  write(path.join(memDir, 'projects.md'), projLf);
  write(path.join(memDir, 'topics', 'Real.md'), topicLf);
  write(path.join(outsideDir, 'Secret.md'), makeTopicDoc('Secret', '2026-12-10', '外部软链正文'));
  fs.symlinkSync(outsideDir, path.join(memDir, 'topics-link'), 'junction');
  try {
    fs.symlinkSync(path.join(outsideDir, 'Secret.md'), path.join(memDir, 'topics', 'Linked.md'), 'file');
  } catch {
    // 无符号链接文件权限的 Windows 环境下退化为仅检验普通文件
  }
  const fromDir = extractUnitBaselinesFromMemoryDir(memDir);
  assert.equal(Object.prototype.hasOwnProperty.call(fromDir.projects, 'projectalpha'), true);
  assert.equal(Object.prototype.hasOwnProperty.call(fromDir.topics, 'real.md'), true);
  assert.equal(Object.prototype.hasOwnProperty.call(fromDir.topics, 'linked.md'), false);
});

test('三方判别 - 项目段落：主力机改A(更旧/同秒) + 借机改B(同秒) -> A与B双双保留、0冲突', (t) => {
  const root = makeTempRoot(t);
  const mainEnv = makeHostEnv(root, 'main');
  const pocketDir = path.join(root, 'pocket');
  const memDir = path.join(mainEnv.homeDir, '.agy-memory');

  // 出发基线：A 与 B 均为 2026-12-10 10:00
  const baseProjects = makeProjectsDoc([
    makeProjectBlock('ProjectA', '出发时A内容', '2026-12-10 10:00'),
    makeProjectBlock('ProjectB', '出发时B内容', '2026-12-10 10:00'),
  ]);
  const unitBaselines = extractUnitBaselinesFromEntries([
    { relPath: 'memory/projects.md', data: baseProjects },
  ]);

  // 主力机改 A（刻意把时间戳改得比出发时更旧，模拟时钟回拨或手写旧日期），B 保持原样
  write(
    path.join(memDir, 'projects.md'),
    makeProjectsDoc([
      makeProjectBlock('ProjectA', '主力机更新后的A内容', '2026-12-01 08:00'),
      makeProjectBlock('ProjectB', '出发时B内容', '2026-12-10 10:00'),
    ])
  );

  // 借机未改 A（仍是 2026-12-10 10:00），改了 B 但刻意保持同秒时间戳 2026-12-10 10:00
  const guestProjects = makeProjectsDoc([
    makeProjectBlock('ProjectA', '出发时A内容', '2026-12-10 10:00'),
    makeProjectBlock('ProjectB', '借机同秒更新后的B内容', '2026-12-10 10:00'),
  ]);
  writeDelta(
    pocketDir,
    'guest-delta-20261210-100500.agyp.enc',
    [{ relPath: 'memory/projects.md', data: guestProjects }],
    { capturedAt: '2026-12-10T10:05:00Z', fromGuestHost: 'GUEST', unitBaselines }
  );

  const plan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(plan.ok, true);
  assert.equal(plan.deltas[0].hasUnitBaselines, true);
  assert.equal(plan.summary.conflictsKeptLocal, 0);
  assert.equal(plan.summary.projectsUpdate, 1);
  assert.equal(plan.summary.projectsAdd, 0);

  const res = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(res.ok, true);
  assert.equal(res.summary.conflictsKeptLocal, 0);

  const merged = fs.readFileSync(path.join(memDir, 'projects.md'), 'utf8');
  assert.equal(merged.includes('主力机更新后的A内容'), true);
  assert.equal(merged.includes('借机同秒更新后的B内容'), true);
  assert.equal(merged.includes('出发时A内容'), false);
  assert.equal(merged.includes('出发时B内容'), false);
  assert.equal(fs.existsSync(path.join(memDir, 'projects.md.pre-merge.bak')), true);
});

test('三方判别 - 偏好键：主力机改K1(同日) + 借机改K2(同日) -> 双双保留、0冲突', (t) => {
  const root = makeTempRoot(t);
  const mainEnv = makeHostEnv(root, 'main');
  const pocketDir = path.join(root, 'pocket');
  const memDir = path.join(mainEnv.homeDir, '.agy-memory');

  const basePrefs = makePrefsDoc([
    '- 沟通风格 — 简短直接（更新：2026-12-10）',
    '- 测试命令 — 使用 node test（更新：2026-12-10）',
  ]);
  const unitBaselines = extractUnitBaselinesFromEntries([
    { relPath: 'memory/preferences.md', data: basePrefs },
  ]);

  // 主力机改 K1（刻意用更旧日期），K2 不动
  write(
    path.join(memDir, 'preferences.md'),
    makePrefsDoc([
      '- 沟通风格 — 主力机新版自然口吻（更新：2026-12-08）',
      '- 测试命令 — 使用 node test（更新：2026-12-10）',
    ])
  );

  // 借机 K1 不动，改 K2 且刻意同日
  const guestPrefs = makePrefsDoc([
    '- 沟通风格 — 简短直接（更新：2026-12-10）',
    '- 测试命令 — 借机新版 node --test（更新：2026-12-10）',
  ]);
  writeDelta(
    pocketDir,
    'guest-delta-20261210-101000.agyp.enc',
    [{ relPath: 'memory/preferences.md', data: guestPrefs }],
    { capturedAt: '2026-12-10T10:10:00Z', fromGuestHost: 'GUEST', unitBaselines }
  );

  const plan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(plan.summary.conflictsKeptLocal, 0);
  assert.equal(plan.summary.preferencesUpdate, 1);

  const res = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(res.summary.conflictsKeptLocal, 0);

  const merged = fs.readFileSync(path.join(memDir, 'preferences.md'), 'utf8');
  assert.equal(merged.includes('主力机新版自然口吻'), true);
  assert.equal(merged.includes('借机新版 node --test'), true);
  assert.equal(merged.includes('简短直接'), false);
  assert.equal(merged.includes('使用 node test'), false);
});

test('三方判别 - 主题页：主力机改T1(更旧) + 借机改T2(同日) -> 双双保留、0冲突且保留existed备份', (t) => {
  const root = makeTempRoot(t);
  const mainEnv = makeHostEnv(root, 'main');
  const pocketDir = path.join(root, 'pocket');
  const memDir = path.join(mainEnv.homeDir, '.agy-memory');

  const baseT1 = makeTopicDoc('TopicOne', '2026-12-10', 'T1 出发基线正文');
  const baseT2 = makeTopicDoc('TopicTwo', '2026-12-10', 'T2 出发基线正文');
  const unitBaselines = extractUnitBaselinesFromEntries([
    { relPath: 'memory/topics/TopicOne.md', data: baseT1 },
    { relPath: 'memory/topics/TopicTwo.md', data: baseT2 },
  ]);

  // 主力机改 T1（日期更旧），T2 不动
  write(path.join(memDir, 'topics', 'TopicOne.md'), makeTopicDoc('TopicOne', '2026-12-05', '主力机重写后的T1'));
  write(path.join(memDir, 'topics', 'TopicTwo.md'), baseT2);

  // 借机 T1 不动，T2 改写（同日、非超集）
  writeDelta(
    pocketDir,
    'guest-delta-20261210-101500.agyp.enc',
    [
      { relPath: 'memory/topics/TopicOne.md', data: baseT1 },
      { relPath: 'memory/topics/TopicTwo.md', data: makeTopicDoc('TopicTwo', '2026-12-10', '借机同日重写后的T2') },
    ],
    { capturedAt: '2026-12-10T10:15:00Z', fromGuestHost: 'GUEST', unitBaselines }
  );

  const plan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(plan.summary.conflictsKeptLocal, 0);
  assert.equal(plan.summary.topicsUpdate, 1);
  assert.equal(plan.summary.topicsAdd, 0);

  const res = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(res.summary.conflictsKeptLocal, 0);

  assert.equal(fs.readFileSync(path.join(memDir, 'topics', 'TopicOne.md'), 'utf8').includes('主力机重写后的T1'), true);
  assert.equal(fs.readFileSync(path.join(memDir, 'topics', 'TopicTwo.md'), 'utf8').includes('借机同日重写后的T2'), true);
  assert.equal(fs.existsSync(path.join(memDir, 'topics', 'TopicTwo.md.pre-merge.bak')), true);
  assert.equal(fs.existsSync(path.join(memDir, 'topics', 'TopicOne.md.pre-merge.bak')), false);
});

test('三方判别 - 出发时不存在的新增单位：借机新增项目C / 偏好K3 / 主题T3 -> 直接合并0冲突且重复归巢幂等', (t) => {
  const root = makeTempRoot(t);
  const mainEnv = makeHostEnv(root, 'main');
  const pocketDir = path.join(root, 'pocket');
  const memDir = path.join(mainEnv.homeDir, '.agy-memory');

  // 出发时完全为空基线（schemaVersion: 1，三 map 均空）
  const emptyBaselines = extractUnitBaselinesFromEntries([]);

  const deltaEntries = [
    { relPath: 'memory/projects.md', data: makeProjectsDoc([makeProjectBlock('ProjectC', '借机全新项目C', '2026-12-10 11:00')]) },
    { relPath: 'memory/preferences.md', data: makePrefsDoc(['- 新增偏好k3 — 借机新增内容（更新：2026-12-10）']) },
    { relPath: 'memory/topics/TopicThree.md', data: makeTopicDoc('TopicThree', '2026-12-10', '借机新增主题T3正文') },
  ];
  const deltaName = 'guest-delta-20261210-110000.agyp.enc';
  writeDelta(pocketDir, deltaName, deltaEntries, {
    capturedAt: '2026-12-10T11:00:00Z',
    fromGuestHost: 'GUEST',
    unitBaselines: emptyBaselines,
  });

  const res = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(res.summary.conflictsKeptLocal, 0);
  assert.equal(res.summary.projectsAdd, 1);
  assert.equal(res.summary.preferencesAdd, 1);
  assert.equal(res.summary.topicsAdd, 1);
  assert.equal(fs.readFileSync(path.join(memDir, 'projects.md'), 'utf8').includes('借机全新项目C'), true);
  assert.equal(fs.readFileSync(path.join(memDir, 'preferences.md'), 'utf8').includes('借机新增内容'), true);
  assert.equal(fs.readFileSync(path.join(memDir, 'topics', 'TopicThree.md'), 'utf8').includes('借机新增主题T3正文'), true);

  // 把同一增量包放回待处理区重放：三方判别识别 guestHash === currentHash -> 0 改动 0 冲突
  fs.copyFileSync(
    path.join(pocketDir, 'vault', 'merged', deltaName),
    path.join(pocketDir, 'vault', deltaName)
  );
  const replay = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(replay.summary.totalAdd, 0);
  assert.equal(replay.summary.totalUpdate, 0);
  assert.equal(replay.summary.conflictsKeptLocal, 0);
});

test('三方判别 - 双端并发改同一单位：同时间戳保守保留主力机并标冲突，等价修改0冲突', (t) => {
  const root = makeTempRoot(t);
  const mainEnv = makeHostEnv(root, 'main');
  const pocketDir = path.join(root, 'pocket');
  const memDir = path.join(mainEnv.homeDir, '.agy-memory');

  const baseProjects = makeProjectsDoc([
    makeProjectBlock('ProjectA', '出发A', '2026-12-10 09:00'),
    makeProjectBlock('ProjectSame', '出发Same', '2026-12-10 09:00'),
  ]);
  const basePrefs = makePrefsDoc(['- 偏好k1 — 出发K1（更新：2026-12-10）']);
  const baseTopic = makeTopicDoc('TopicConflict', '2026-12-10', '出发主题正文');
  const unitBaselines = extractUnitBaselinesFromEntries([
    { relPath: 'memory/projects.md', data: baseProjects },
    { relPath: 'memory/preferences.md', data: basePrefs },
    { relPath: 'memory/topics/TopicConflict.md', data: baseTopic },
  ]);

  // 主力机并发修改 A、Same、K1、TopicConflict
  write(
    path.join(memDir, 'projects.md'),
    makeProjectsDoc([
      makeProjectBlock('ProjectA', '主力机并发改A', '2026-12-10 12:00'),
      makeProjectBlock('ProjectSame', '双端改成一模一样', '2026-12-10 12:00'),
    ])
  );
  write(path.join(memDir, 'preferences.md'), makePrefsDoc(['- 偏好k1 — 主力机并发改K1（更新：2026-12-10）']));
  write(path.join(memDir, 'topics', 'TopicConflict.md'), makeTopicDoc('TopicConflict', '2026-12-10', '主力机并发改主题'));

  // 借机同样在 12:00 并发修改 A、K1、TopicConflict（内容不同），并把 Same 改成与主力机一致
  writeDelta(
    pocketDir,
    'guest-delta-20261210-120500.agyp.enc',
    [
      {
        relPath: 'memory/projects.md',
        data: makeProjectsDoc([
          makeProjectBlock('ProjectA', '借机并发改A', '2026-12-10 12:00'),
          makeProjectBlock('ProjectSame', '双端改成一模一样', '2026-12-10 12:00'),
        ]),
      },
      {
        relPath: 'memory/preferences.md',
        data: makePrefsDoc(['- 偏好k1 — 借机并发改K1（更新：2026-12-10）']),
      },
      {
        relPath: 'memory/topics/TopicConflict.md',
        data: makeTopicDoc('TopicConflict', '2026-12-10', '借机并发改主题'),
      },
    ],
    { capturedAt: '2026-12-10T12:05:00Z', fromGuestHost: 'GUEST', unitBaselines }
  );

  const plan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(plan.summary.conflictsKeptLocal, 3);
  assert.equal(plan.summary.projectsUpdate, 0);
  assert.equal(plan.summary.preferencesUpdate, 0);
  assert.equal(plan.summary.topicsUpdate, 0);

  const conflictItems = plan.previewItems.filter((item) => item.conflictKeptLocal === true);
  assert.equal(conflictItems.length, 3);
  for (const item of conflictItems) {
    assert.equal(item.detail.includes('双端并发修改同一单位'), true, `缺少并发说明：${JSON.stringify(item)}`);
  }

  const res = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(res.summary.conflictsKeptLocal, 3);
  assert.equal(fs.readFileSync(path.join(memDir, 'projects.md'), 'utf8').includes('主力机并发改A'), true);
  assert.equal(fs.readFileSync(path.join(memDir, 'preferences.md'), 'utf8').includes('主力机并发改K1'), true);
  assert.equal(fs.readFileSync(path.join(memDir, 'topics', 'TopicConflict.md'), 'utf8').includes('主力机并发改主题'), true);
});

test('三方判别 - 双增量包连续归巢：包1与包2先后修改同一项目B/偏好/主题，不误判为主力机并发冲突', (t) => {
  const root = makeTempRoot(t);
  const mainEnv = makeHostEnv(root, 'main');
  const pocketDir = path.join(root, 'pocket');
  const memDir = path.join(mainEnv.homeDir, '.agy-memory');

  const baseProjects = makeProjectsDoc([
    makeProjectBlock('ProjectB', '出发基线B', '2026-12-10 09:00'),
    makeProjectBlock('ProjectD', '出发基线D', '2026-12-10 09:00'),
  ]);
  const basePrefs = makePrefsDoc(['- 偏好k2 — 出发K2（更新：2026-12-10）']);
  const baseTopic = makeTopicDoc('TopicChain', '2026-12-10', '出发主题正文');
  const unitBaselines = extractUnitBaselinesFromEntries([
    { relPath: 'memory/projects.md', data: baseProjects },
    { relPath: 'memory/preferences.md', data: basePrefs },
    { relPath: 'memory/topics/TopicChain.md', data: baseTopic },
  ]);

  // 主力机保持出发状态未动
  write(path.join(memDir, 'projects.md'), baseProjects);
  write(path.join(memDir, 'preferences.md'), basePrefs);
  write(path.join(memDir, 'topics', 'TopicChain.md'), baseTopic);

  // 包 1：修改 B（10:00）、D（10:00）、偏好 K2（同日）、主题 TopicChain（同日）
  writeDelta(
    pocketDir,
    'guest-delta-20261210-100000.agyp.enc',
    [
      {
        relPath: 'memory/projects.md',
        data: makeProjectsDoc([
          makeProjectBlock('ProjectB', '包1改动B', '2026-12-10 10:00'),
          makeProjectBlock('ProjectD', '包1改动D', '2026-12-10 10:00'),
        ]),
      },
      {
        relPath: 'memory/preferences.md',
        data: makePrefsDoc(['- 偏好k2 — 包1改动K2（更新：2026-12-10）']),
      },
      {
        relPath: 'memory/topics/TopicChain.md',
        data: makeTopicDoc('TopicChain', '2026-12-10', '包1主题正文'),
      },
    ],
    { capturedAt: '2026-12-10T10:00:00Z', fromGuestHost: 'GUEST-1', unitBaselines }
  );

  // 包 2：基于同一出发基线，再次修改 B（11:00）、偏好 K2（同日）、主题 TopicChain（同日），但未改 D（仍是出发基线 D）
  writeDelta(
    pocketDir,
    'guest-delta-20261210-110000.agyp.enc',
    [
      {
        relPath: 'memory/projects.md',
        data: makeProjectsDoc([
          makeProjectBlock('ProjectB', '包2最新改动B', '2026-12-10 11:00'),
          makeProjectBlock('ProjectD', '出发基线D', '2026-12-10 09:00'),
        ]),
      },
      {
        relPath: 'memory/preferences.md',
        data: makePrefsDoc(['- 偏好k2 — 包2最新改动K2（更新：2026-12-10）']),
      },
      {
        relPath: 'memory/topics/TopicChain.md',
        data: makeTopicDoc('TopicChain', '2026-12-10', '包2最新主题正文'),
      },
    ],
    { capturedAt: '2026-12-10T11:00:00Z', fromGuestHost: 'GUEST-2', unitBaselines }
  );

  // 包 3：基于同一出发基线，改动 B 但时间戳比包 2 旧（09:30），应保留包 2 且不计主力机冲突
  writeDelta(
    pocketDir,
    'guest-delta-20261210-120000.agyp.enc',
    [
      {
        relPath: 'memory/projects.md',
        data: makeProjectsDoc([
          makeProjectBlock('ProjectB', '包3更旧编辑B不应回退包2', '2026-12-10 09:30'),
          makeProjectBlock('ProjectD', '出发基线D', '2026-12-10 09:00'),
        ]),
      },
    ],
    { capturedAt: '2026-12-10T12:00:00Z', fromGuestHost: 'GUEST-3', unitBaselines }
  );

  const plan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(plan.summary.deltaCount, 3);
  assert.equal(plan.summary.conflictsKeptLocal, 0);
  assert.equal(plan.summary.projectsUpdate, 2);
  assert.equal(plan.summary.preferencesUpdate, 1);
  assert.equal(plan.summary.topicsUpdate, 1);

  const res = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(res.summary.conflictsKeptLocal, 0);

  const mergedProjects = fs.readFileSync(path.join(memDir, 'projects.md'), 'utf8');
  assert.equal(mergedProjects.includes('包2最新改动B'), true);
  assert.equal(mergedProjects.includes('包1改动D'), true);
  assert.equal(mergedProjects.includes('包3更旧编辑B'), false);
  assert.equal(fs.readFileSync(path.join(memDir, 'preferences.md'), 'utf8').includes('包2最新改动K2'), true);
  assert.equal(fs.readFileSync(path.join(memDir, 'topics', 'TopicChain.md'), 'utf8').includes('包2最新主题正文'), true);
});

test('向后兼容：无 meta.unitBaselines 或未知 schemaVersion 的旧版增量包完全沿用保守二方逻辑', (t) => {
  const root = makeTempRoot(t);
  const mainEnv = makeHostEnv(root, 'main');
  const pocketDir = path.join(root, 'pocket');
  const memDir = path.join(mainEnv.homeDir, '.agy-memory');

  write(
    path.join(memDir, 'projects.md'),
    makeProjectsDoc([makeProjectBlock('ProjectA', '主力机版本', '2026-12-10 10:00')])
  );
  write(
    path.join(memDir, 'topics', 'OldTopic.md'),
    makeTopicDoc('OldTopic', '2026-12-10', '主力机主题旧版')
  );

  // 包 1：无 unitBaselines
  writeDelta(
    pocketDir,
    'guest-delta-20261210-100000.agyp.enc',
    [
      {
        relPath: 'memory/projects.md',
        data: makeProjectsDoc([makeProjectBlock('ProjectA', '旧包同秒版本', '2026-12-10 10:00')]),
      },
    ],
    { capturedAt: '2026-12-10T10:00:00Z', fromGuestHost: 'OLD-GUEST' }
  );

  // 包 2：schemaVersion !== 1 应同样回退二方逻辑
  writeDelta(
    pocketDir,
    'guest-delta-20261210-100500.agyp.enc',
    [
      {
        relPath: 'memory/topics/OldTopic.md',
        data: makeTopicDoc('OldTopic', '2026-12-10', '未来版本schema同日主题'),
      },
    ],
    {
      capturedAt: '2026-12-10T10:05:00Z',
      fromGuestHost: 'FUTURE-GUEST',
      unitBaselines: { schemaVersion: 99, projects: {}, preferences: {}, topics: {} },
    }
  );

  const plan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(plan.deltas[0].hasUnitBaselines, false);
  assert.equal(plan.deltas[1].hasUnitBaselines, false);
  // 旧二方逻辑：同时间戳保留主力机并计冲突
  assert.equal(plan.summary.conflictsKeptLocal, 2);
  assert.equal(plan.summary.projectsUpdate, 0);
  assert.equal(plan.summary.topicsUpdate, 0);
  assert.equal(
    plan.previewItems.some((p) => p.kind === 'project' && p.detail === '主力机版本时间不早于借机包'),
    true
  );
  assert.equal(
    plan.previewItems.some((p) => p.kind === 'topic' && p.detail === '同日内容存在差异，保守保留主力机版本'),
    true
  );
});

test('端到端闭环：packPocket -> descendPocket(guest) -> 主力改A/借机改B -> restoreHostAndClean -> 归巢0冲突且宿主机/U盘零基线残留', (t) => {
  const root = makeTempRoot(t, 'agyp-v050-e2e-');
  const mainEnv = makeHostEnv(root, 'main-pc');
  const guestEnv = makeHostEnv(root, 'friend-pc');
  const pocketDir = path.join(root, 'usb-pocket');

  // 1. 准备主力机初始记忆
  const mainMem = path.join(mainEnv.homeDir, '.agy-memory');
  write(
    path.join(mainMem, 'projects.md'),
    makeProjectsDoc([
      makeProjectBlock('ProjectA', '初始A状态', '2026-12-10 10:00'),
      makeProjectBlock('ProjectB', '初始B状态', '2026-12-10 10:00'),
    ])
  );
  write(
    path.join(mainMem, 'preferences.md'),
    makePrefsDoc([
      '- 偏好k1 — 初始K1（更新：2026-12-10）',
      '- 偏好k2 — 初始K2（更新：2026-12-10）',
    ])
  );
  write(path.join(mainMem, 'topics', 'TopicA.md'), makeTopicDoc('TopicA', '2026-12-10', '初始TopicA正文'));
  write(path.join(mainMem, 'topics', 'TopicB.md'), makeTopicDoc('TopicB', '2026-12-10', '初始TopicB正文'));

  // 朋友电脑原本的宿主记忆，用于验证清痕后 100% 复原且零残留
  const guestMem = path.join(guestEnv.homeDir, '.agy-memory');
  write(path.join(guestMem, 'projects.md'), '# 朋友原有项目地图\n\n## [FriendProj]\n- **现状**：朋友原件\n');

  const manifest = normalizeManifest({
    capture: {
      configJson: false,
      mcpConfig: false,
      plugins: false,
      memoryData: true,
      recentL3: { journalDays: 0, includeWorks: false },
      clientPrefs: { enabled: false },
      extraDataDirs: [],
      rclone: { enabled: false },
      localization: { enabled: false },
      scheduledTask: { enabled: false },
    },
  });

  // 2. 主力机打包到 U 盘
  const packRes = packPocket({ manifest, passphrase: PASSPHRASE, destDir: pocketDir, env: mainEnv });
  assert.equal(packRes.ok, true);

  // 3. 朋友电脑临时借机降临
  const descRes = descendPocket({
    pocketDir,
    passphrase: PASSPHRASE,
    mode: 'guest',
    source: 'offline',
    skipScheduledTask: true,
    env: guestEnv,
  });
  assert.equal(descRes.ok, true);

  // 验证：宿主机无任何基线文件；U 盘 active-session.json 以密文保存基线、零明文工作区/偏好泄露
  const activeSessionPath = getActiveSessionPath(pocketDir);
  assert.equal(fs.existsSync(activeSessionPath), true);
  const rawSessionText = fs.readFileSync(activeSessionPath, 'utf8');
  const sessionObj = JSON.parse(rawSessionText);
  assert.ok(sessionObj.wrappedUnitBaselines, '应以密文保存出发基线');
  assert.equal(sessionObj.unitBaselines, undefined);
  assert.equal(rawSessionText.includes('projecta'), false);
  assert.equal(rawSessionText.includes('偏好k1'), false);
  assert.equal(rawSessionText.includes('初始A状态'), false);
  assert.equal(
    fs.readdirSync(guestEnv.homeDir).some((n) => n.toLowerCase().includes('baseline')),
    false
  );
  assert.equal(
    fs.readdirSync(guestMem).some((n) => n.toLowerCase().includes('baseline')),
    false
  );

  // 4. 借机期间双端并行修改不同单位：
  // 主力机改 A（刻意更旧时间戳）、偏好 K1（更旧日期）、主题 TopicA（更旧日期）
  write(
    path.join(mainMem, 'projects.md'),
    makeProjectsDoc([
      makeProjectBlock('ProjectA', '主力机并行更新A', '2026-12-01 09:00'),
      makeProjectBlock('ProjectB', '初始B状态', '2026-12-10 10:00'),
    ])
  );
  write(
    path.join(mainMem, 'preferences.md'),
    makePrefsDoc([
      '- 偏好k1 — 主力机并行更新K1（更新：2026-12-02）',
      '- 偏好k2 — 初始K2（更新：2026-12-10）',
    ])
  );
  write(path.join(mainMem, 'topics', 'TopicA.md'), makeTopicDoc('TopicA', '2026-12-02', '主力机并行更新TopicA'));

  // 借机改 B（同秒）、偏好 K2（同日）、主题 TopicB（同日），并新增 ProjectC / K3 / TopicC
  write(
    path.join(guestMem, 'projects.md'),
    makeProjectsDoc([
      makeProjectBlock('ProjectA', '初始A状态', '2026-12-10 10:00'),
      makeProjectBlock('ProjectB', '借机同秒更新B', '2026-12-10 10:00'),
      makeProjectBlock('ProjectC', '借机新增C', '2026-12-10 10:00'),
    ])
  );
  write(
    path.join(guestMem, 'preferences.md'),
    makePrefsDoc([
      '- 偏好k1 — 初始K1（更新：2026-12-10）',
      '- 偏好k2 — 借机同日更新K2（更新：2026-12-10）',
      '- 偏好k3 — 借机新增K3（更新：2026-12-10）',
    ])
  );
  write(path.join(guestMem, 'topics', 'TopicB.md'), makeTopicDoc('TopicB', '2026-12-10', '借机同日更新TopicB'));
  write(path.join(guestMem, 'topics', 'TopicC.md'), makeTopicDoc('TopicC', '2026-12-10', '借机新增TopicC'));

  // 5. 借机结束一键清痕还原
  const cleanRes = restoreHostAndClean({ pocketDir, passphrase: PASSPHRASE, env: guestEnv });
  assert.equal(cleanRes.ok, true);
  assert.ok(cleanRes.deltaSavedPath);

  // 验证清痕后：宿主机 100% 恢复原件且零残留；U 盘 active-session.json 已删除且无基线残留
  assert.equal(fs.existsSync(activeSessionPath), false);
  assert.equal(fs.existsSync(getGuestLockPath(guestEnv)), false);
  assert.equal(
    fs.readFileSync(path.join(guestMem, 'projects.md'), 'utf8').includes('朋友原件'),
    true
  );
  assert.equal(fs.existsSync(path.join(guestMem, 'topics', 'TopicC.md')), false);
  assert.equal(
    fs.readdirSync(path.join(pocketDir, 'host-backup')).filter((n) => n !== '.gitkeep').length,
    0
  );

  // 校验生成的增量包已携带合法 meta.unitBaselines
  const deltaUnpacked = unpackBufferToEntries(
    decryptBuffer(fs.readFileSync(cleanRes.deltaSavedPath), PASSPHRASE)
  );
  assert.equal(isValidUnitBaselines(deltaUnpacked.meta?.unitBaselines), true);
  assert.equal(
    Object.prototype.hasOwnProperty.call(deltaUnpacked.meta.unitBaselines.projects, 'projecta'),
    true
  );

  // 6. 回到主力机归巢预演 + 落盘
  const plan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(plan.ok, true);
  assert.equal(plan.summary.conflictsKeptLocal, 0);
  assert.equal(plan.summary.projectsAdd, 1);
  assert.equal(plan.summary.projectsUpdate, 1);
  assert.equal(plan.summary.preferencesAdd, 1);
  assert.equal(plan.summary.preferencesUpdate, 1);
  assert.equal(plan.summary.topicsAdd, 1);
  assert.equal(plan.summary.topicsUpdate, 1);

  const mergeRes = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(mergeRes.ok, true);
  assert.equal(mergeRes.summary.conflictsKeptLocal, 0);

  // 验证 A(主力) + B(借机) + C(新增) 全部保留
  const finalProjects = fs.readFileSync(path.join(mainMem, 'projects.md'), 'utf8');
  assert.equal(finalProjects.includes('主力机并行更新A'), true);
  assert.equal(finalProjects.includes('借机同秒更新B'), true);
  assert.equal(finalProjects.includes('借机新增C'), true);

  const finalPrefs = fs.readFileSync(path.join(mainMem, 'preferences.md'), 'utf8');
  assert.equal(finalPrefs.includes('主力机并行更新K1'), true);
  assert.equal(finalPrefs.includes('借机同日更新K2'), true);
  assert.equal(finalPrefs.includes('借机新增K3'), true);

  assert.equal(fs.readFileSync(path.join(mainMem, 'topics', 'TopicA.md'), 'utf8').includes('主力机并行更新TopicA'), true);
  assert.equal(fs.readFileSync(path.join(mainMem, 'topics', 'TopicB.md'), 'utf8').includes('借机同日更新TopicB'), true);
  assert.equal(fs.readFileSync(path.join(mainMem, 'topics', 'TopicC.md'), 'utf8').includes('借机新增TopicC'), true);
});

test('端到端边界：老版本无基线 active-session 清痕不伪造基线；在线 git-live 借机以实时克隆目录作出发基线', (t) => {
  const root = makeTempRoot(t, 'agyp-v050-edge-');
  const mainEnv = makeHostEnv(root, 'main-edge');
  const guestEnv = makeHostEnv(root, 'guest-edge');
  const pocketDir = path.join(root, 'pocket-edge');

  const mainMem = path.join(mainEnv.homeDir, '.agy-memory');
  write(
    path.join(mainMem, 'projects.md'),
    makeProjectsDoc([makeProjectBlock('ProjectA', 'U盘旧快照A', '2026-12-09 10:00')])
  );

  const manifest = normalizeManifest({
    repos: { memoryData: { repo: 'https://example.invalid/memory.git', branch: 'main' } },
    capture: {
      configJson: false,
      mcpConfig: false,
      plugins: false,
      memoryData: true,
      recentL3: { journalDays: 0, includeWorks: false },
      clientPrefs: { enabled: false },
      extraDataDirs: [],
      rclone: { enabled: false },
      localization: { enabled: false },
      scheduledTask: { enabled: false },
    },
  });
  packPocket({ manifest, passphrase: PASSPHRASE, destDir: pocketDir, env: mainEnv });

  // 1. 在线 git-live 降临：Git 上的 A 比 U 盘快照更新（10:00），B 也是 10:00
  const descOnline = descendPocket({
    pocketDir,
    passphrase: PASSPHRASE,
    mode: 'guest',
    source: 'online',
    skipScheduledTask: true,
    env: guestEnv,
    gitRunner: (args) => {
      const targetDir = args.at(-1);
      write(
        path.join(targetDir, 'projects.md'),
        makeProjectsDoc([
          makeProjectBlock('ProjectA', 'Git最新基线A', '2026-12-10 10:00'),
          makeProjectBlock('ProjectB', 'Git最新基线B', '2026-12-10 10:00'),
        ])
      );
      return { ok: true, stdout: '', stderr: '' };
    },
  });
  assert.equal(descOnline.memorySource, 'git-live');

  // 主力机继续改 A（刻意更旧时间），借机未改 A（保持 Git最新基线A）仅改 B（同秒）
  write(
    path.join(mainMem, 'projects.md'),
    makeProjectsDoc([
      makeProjectBlock('ProjectA', '主力机再次更新A', '2026-12-01 08:00'),
      makeProjectBlock('ProjectB', 'Git最新基线B', '2026-12-10 10:00'),
    ])
  );
  const guestMem = path.join(guestEnv.homeDir, '.agy-memory');
  write(
    path.join(guestMem, 'projects.md'),
    makeProjectsDoc([
      makeProjectBlock('ProjectA', 'Git最新基线A', '2026-12-10 10:00'),
      makeProjectBlock('ProjectB', '借机在Git基线上改B', '2026-12-10 10:00'),
    ])
  );

  const cleanOnline = restoreHostAndClean({ pocketDir, passphrase: PASSPHRASE, env: guestEnv });
  assert.equal(cleanOnline.ok, true);
  const mergeOnline = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(mergeOnline.summary.conflictsKeptLocal, 0);
  const afterOnline = fs.readFileSync(path.join(mainMem, 'projects.md'), 'utf8');
  assert.equal(afterOnline.includes('主力机再次更新A'), true);
  assert.equal(afterOnline.includes('借机在Git基线上改B'), true);

  // 2. 模拟老版本降临的 active-session.json（无 wrappedUnitBaselines / unitBaselines）
  descendPocket({
    pocketDir,
    passphrase: PASSPHRASE,
    mode: 'guest',
    source: 'offline',
    skipScheduledTask: true,
    env: guestEnv,
  });
  const activePath = getActiveSessionPath(pocketDir);
  const legacySession = JSON.parse(fs.readFileSync(activePath, 'utf8'));
  delete legacySession.wrappedUnitBaselines;
  delete legacySession.unitBaselines;
  fs.writeFileSync(activePath, JSON.stringify(legacySession, null, 2) + '\n', 'utf8');

  write(
    path.join(guestMem, 'projects.md'),
    makeProjectsDoc([makeProjectBlock('ProjectA', '老会话借机改A', '2026-12-01 08:00')])
  );
  const cleanLegacy = restoreHostAndClean({ pocketDir, passphrase: PASSPHRASE, env: guestEnv });
  assert.equal(cleanLegacy.ok, true);
  const legacyDelta = unpackBufferToEntries(
    decryptBuffer(fs.readFileSync(cleanLegacy.deltaSavedPath), PASSPHRASE)
  );
  assert.equal(legacyDelta.meta.unitBaselines, undefined);
  const legacyPlan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(legacyPlan.deltas[0].hasUnitBaselines, false);
});
