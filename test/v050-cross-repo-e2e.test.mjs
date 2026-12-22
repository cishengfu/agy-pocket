import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { packEntriesToBuffer, unpackBufferToEntries } from '../lib/bundle.mjs';
import { packPocket } from '../lib/collector.mjs';
import { decryptBuffer, encryptBuffer } from '../lib/crypto-vault.mjs';
import { applyDeltaMerge, planDeltaMerge } from '../lib/delta-merge.mjs';
import { inspectPocketDir } from '../lib/drives.mjs';
import {
  getActiveSessionPath,
  getGuestLockPath,
  markGuestSessionActive,
  restoreHostAndClean,
} from '../lib/guest-guard.mjs';
import { FORCED_MEMORY_EXCLUDES, createDefaultManifest, normalizeManifest } from '../lib/manifest.mjs';
import { descendPocket } from '../lib/rebirth.mjs';

const PASSPHRASE = 'CrossRepoE2E!2026';
const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const SIBLING_MEMORY_ROOT = path.resolve(TEST_DIR, '..', '..', 'agy-memory');

async function tryLoadSiblingMemoryModules() {
  const storePath = path.join(SIBLING_MEMORY_ROOT, 'lib', 'store.mjs');
  const recallPath = path.join(SIBLING_MEMORY_ROOT, 'lib', 'recall.mjs');
  const privacyPath = path.join(SIBLING_MEMORY_ROOT, 'lib', 'session-privacy.mjs');
  const topicsPath = path.join(SIBLING_MEMORY_ROOT, 'lib', 'topics.mjs');
  if (
    !fs.existsSync(storePath) ||
    !fs.existsSync(recallPath) ||
    !fs.existsSync(privacyPath) ||
    !fs.existsSync(topicsPath)
  ) {
    return null;
  }
  const [store, recall, privacy, topics] = await Promise.all([
    import(pathToFileURL(storePath).href),
    import(pathToFileURL(recallPath).href),
    import(pathToFileURL(privacyPath).href),
    import(pathToFileURL(topicsPath).href),
  ]);
  return { store, recall, privacy, topics };
}

function makeTempRoot(t, prefix = 'agyp-v050-xrepo-') {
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

function writeFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf8');
}

function makeMinimalManifest(overrides = {}) {
  return normalizeManifest({
    capture: {
      configJson: false,
      mcpConfig: false,
      plugins: false,
      memoryData: true,
      clientPrefs: { enabled: false },
      extraDataDirs: [],
      rclone: { enabled: false },
      scheduledTask: { enabled: false },
      localization: { enabled: false },
      ...(overrides.capture || {}),
    },
    ...(overrides.excludes ? { excludes: overrides.excludes } : {}),
  });
}

function readAllJsonlRows(memoryDir) {
  const rows = [];
  const legacy = path.join(memoryDir, 'memories.jsonl');
  if (fs.existsSync(legacy)) {
    for (const line of fs.readFileSync(legacy, 'utf8').split(/\r?\n/)) {
      if (line.trim()) rows.push(JSON.parse(line));
    }
  }
  const shardsDir = path.join(memoryDir, 'memories');
  if (fs.existsSync(shardsDir)) {
    for (const entry of fs.readdirSync(shardsDir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.toLowerCase().endsWith('.jsonl')) continue;
      for (const line of fs.readFileSync(path.join(shardsDir, entry.name), 'utf8').split(/\r?\n/)) {
        if (line.trim()) rows.push(JSON.parse(line));
      }
    }
  }
  return rows;
}

test('跨仓联测 1：sourceConversationId 记忆 + cascadeSuperseded 墓碑行经打包→借机→清痕→归巢完整保真', async (t) => {
  const root = makeTempRoot(t, 'agyp-xrepo-trace-');
  const mainEnv = makeHostEnv(root, 'main-pc');
  const guestEnv = makeHostEnv(root, 'guest-pc');
  const pocketDir = path.join(root, 'usb-pocket');
  const mainMemDir = path.join(mainEnv.homeDir, '.agy-memory');
  const guestMemDir = path.join(guestEnv.homeDir, '.agy-memory');

  const convMain = '11111111-2222-3333-4444-555555555555';
  const convGuest = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
  const sibling = await tryLoadSiblingMemoryModules();

  let idA = 'mem-20261220-aaaa1111';
  let idB = 'mem-20261221-bbbb2222';
  let idC = 'mem-20261222-cccc3333';

  if (sibling) {
    sibling.store.ensureStore(mainMemDir);
    fs.writeFileSync(
      path.join(mainMemDir, 'device.json'),
      JSON.stringify({ deviceId: 'dev-main', createdAt: '2026-12-20T09:00:00+08:00' }, null, 2) + '\n',
      'utf8'
    );
    const rA = sibling.store.addMemory(mainMemDir, {
      workspace: 'alpha',
      category: 'decision',
      summary: '初版协议约定采用端口 8080',
      sourceConversationId: convMain,
      tags: ['protocol'],
    });
    const rB = sibling.store.addMemory(mainMemDir, {
      workspace: 'alpha',
      category: 'decision',
      summary: '二版协议改为端口 9090',
      supersedes: rA.record.id,
      sourceConversationId: convMain,
      tags: ['protocol'],
    });
    const rC = sibling.store.addMemory(mainMemDir, {
      workspace: 'alpha',
      category: 'decision',
      summary: '三版协议改为本机命名管道',
      supersedes: rB.record.id,
      sourceConversationId: convMain,
      tags: ['protocol'],
    });
    idA = rA.record.id;
    idB = rB.record.id;
    idC = rC.record.id;
  } else {
    writeFile(
      path.join(mainMemDir, 'memories', 'dev-main.jsonl'),
      [
        JSON.stringify({
          id: idA,
          ts: '2026-12-20T10:00:00+08:00',
          deviceId: 'dev-main',
          workspace: 'alpha',
          category: 'decision',
          summary: '初版协议约定采用端口 8080',
          detail: '',
          tags: ['protocol'],
          sourceConversationId: convMain,
          forgotten: false,
        }),
        JSON.stringify({
          id: idB,
          ts: '2026-12-21T10:00:00+08:00',
          deviceId: 'dev-main',
          workspace: 'alpha',
          category: 'decision',
          summary: '二版协议改为端口 9090',
          detail: '',
          tags: ['protocol'],
          supersedes: idA,
          sourceConversationId: convMain,
          forgotten: false,
        }),
        JSON.stringify({
          id: idC,
          ts: '2026-12-22T10:00:00+08:00',
          deviceId: 'dev-main',
          workspace: 'alpha',
          category: 'decision',
          summary: '三版协议改为本机命名管道',
          detail: '',
          tags: ['protocol'],
          supersedes: idB,
          sourceConversationId: convMain,
          forgotten: false,
        }),
      ].join('\n') + '\n'
    );
  }

  // 1. 主力机打包至 U 盘
  const packRes = packPocket({
    destDir: pocketDir,
    passphrase: PASSPHRASE,
    manifest: makeMinimalManifest(),
    env: mainEnv,
  });
  assert.equal(packRes.ok, true);

  // 2. 借机离线降临
  const descRes = descendPocket({
    pocketDir,
    passphrase: PASSPHRASE,
    mode: 'guest',
    source: 'offline',
    env: guestEnv,
  });
  assert.equal(descRes.ok, true);
  assert.equal(descRes.memorySource, 'offline-snapshot');

  // 3. 在借机端使用独立设备分片：新增带 sourceConversationId 的记忆 D，并对链头 C 做 cascadeSuperseded 级联遗忘（同时验证 excludeIds 不误删）
  let idD = 'mem-20261223-dddd4444';
  if (sibling) {
    fs.writeFileSync(
      path.join(guestMemDir, 'device.json'),
      JSON.stringify({ deviceId: 'dev-guest', createdAt: '2026-12-23T09:00:00+08:00' }, null, 2) + '\n',
      'utf8'
    );
    const rD = sibling.store.addMemory(guestMemDir, {
      workspace: 'alpha',
      category: 'architecture',
      summary: '借机拍板：统一改用零拷贝 IPC 方案',
      detail: '避免跨机端口冲突',
      sourceConversationId: convGuest,
      tags: ['ipc'],
    });
    idD = rD.record.id;
    const fRes = sibling.store.forgetMemory(guestMemDir, {
      id: idC,
      reason: '旧协议链路已废弃',
      cascadeSuperseded: true,
    });
    assert.equal(fRes.ok, true);
    assert.deepEqual(fRes.cascadedIds.sort(), [idA, idB].sort());
  } else {
    writeFile(
      path.join(guestMemDir, 'memories', 'dev-guest.jsonl'),
      [
        JSON.stringify({
          id: idD,
          ts: '2026-12-23T10:00:00+08:00',
          deviceId: 'dev-guest',
          workspace: 'alpha',
          category: 'architecture',
          summary: '借机拍板：统一改用零拷贝 IPC 方案',
          detail: '避免跨机端口冲突',
          tags: ['ipc'],
          sourceConversationId: convGuest,
          forgotten: false,
        }),
        JSON.stringify({
          type: 'forget',
          targetId: idC,
          ts: '2026-12-23T10:01:00.001Z',
          deviceId: 'dev-guest',
          reason: '旧协议链路已废弃',
        }),
        JSON.stringify({
          type: 'forget',
          targetId: idB,
          ts: '2026-12-23T10:01:00.002Z',
          deviceId: 'dev-guest',
          reason: `连带隐藏（原更正链链头 ${idC} 已遗忘）`,
        }),
        JSON.stringify({
          type: 'forget',
          targetId: idA,
          ts: '2026-12-23T10:01:00.003Z',
          deviceId: 'dev-guest',
          reason: `连带隐藏（原更正链链头 ${idC} 已遗忘）`,
        }),
      ].join('\n') + '\n'
    );
  }

  // 4. 借机结束一键清痕还原，带回增量包
  const cleanRes = restoreHostAndClean({
    pocketDir,
    passphrase: PASSPHRASE,
    env: guestEnv,
  });
  assert.equal(cleanRes.ok, true);
  assert.equal(Boolean(cleanRes.deltaSavedPath && fs.existsSync(cleanRes.deltaSavedPath)), true);

  // 5. 主力机预演并合并归巢
  const plan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(plan.ok, true);
  assert.equal(plan.summary.memoryRecordsAdd, 1);
  assert.equal(plan.summary.memoryEventsAdd, 3);
  assert.equal(plan.summary.conflictsKeptLocal, 0);

  const applyRes = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(applyRes.ok, true);

  // 6. 校验合并后的原始数据行完整保真
  const mergedRows = readAllJsonlRows(mainMemDir);
  const recD = mergedRows.find((r) => r.id === idD);
  assert.ok(recD, '借机新增记忆 D 应完整合入主力机分片');
  assert.equal(recD.sourceConversationId, convGuest);

  const forgetTargets = new Set(
    mergedRows.filter((r) => r.type === 'forget').map((r) => r.targetId)
  );
  assert.equal(forgetTargets.has(idC), true);
  assert.equal(forgetTargets.has(idB), true);
  assert.equal(forgetTargets.has(idA), true);

  // 7. 若兄弟仓 agy-memory 存在，用真模块做端到端重放与原话关联脱敏验收
  if (sibling) {
    const active = sibling.store.getActiveMemories(mainMemDir);
    assert.deepEqual(
      active.map((m) => m.id),
      [idD],
      '级联遗忘的 A/B/C 经归巢合并后均不应回魂，仅 D 保持活跃'
    );
    assert.equal(active[0].sourceConversationId, convGuest);

    const brainDir = path.join(root, 'fake-brain');
    writeFile(
      path.join(brainDir, convMain, '.system_generated', 'logs', 'transcript.jsonl'),
      JSON.stringify({ type: 'USER_INPUT', content: '确认协议历史讨论', created_at: '2026-12-20T10:00:00Z' }) + '\n'
    );
    writeFile(
      path.join(brainDir, convGuest, '.system_generated', 'logs', 'transcript.jsonl'),
      JSON.stringify({ type: 'USER_INPUT', content: '敲定零拷贝 IPC', created_at: '2026-12-23T10:00:00Z' }) + '\n'
    );

    const mainRecall = sibling.recall.recallMemories(mainMemDir, {
      conversationId: convMain,
      brainDir,
      includeSessions: false,
    });
    assert.equal(mainRecall.includes('已遗忘记录'), true, '默认召回原话时已遗忘关联记录须脱敏占位');
    assert.equal(mainRecall.includes('初版协议约定采用端口 8080'), false, '默认不得泄露已遗忘记录原文摘要');

    const guestRecall = sibling.recall.recallMemories(mainMemDir, {
      conversationId: convGuest,
      brainDir,
      includeSessions: false,
    });
    assert.equal(guestRecall.includes('借机拍板：统一改用零拷贝 IPC 方案'), true);
    assert.equal(guestRecall.includes(`来源会话:${convGuest}`), true);
  }
});

test('跨仓联测 2：session-privacy.json（含大小写与子目录变体）在主快照/降临/借机增量/归巢合并全链路 100% 强排隔离', async (t) => {
  assert.equal(FORCED_MEMORY_EXCLUDES.includes('session-privacy.json'), true);
  assert.equal(createDefaultManifest().excludes.memoryFiles.includes('session-privacy.json'), true);

  const root = makeTempRoot(t, 'agyp-xrepo-privacy-');
  const mainEnv = makeHostEnv(root, 'main-priv');
  const guestEnv = makeHostEnv(root, 'guest-priv');
  const permEnv = makeHostEnv(root, 'perm-priv');
  const pocketDir = path.join(root, 'pocket-priv');
  const mainMemDir = path.join(mainEnv.homeDir, '.agy-memory');
  const guestMemDir = path.join(guestEnv.homeDir, '.agy-memory');
  const permMemDir = path.join(permEnv.homeDir, '.agy-memory');

  const mainPrivacyContent =
    JSON.stringify(
      {
        schemaVersion: 1,
        sessions: {
          '99999999-8888-7777-6666-555555555555': {
            skipInject: true,
            skipArchive: true,
            updatedAt: '2026-12-23T01:00:00+08:00',
            note: 'main-only-sentinel',
          },
        },
      },
      null,
      2
    ) + '\n';

  writeFile(path.join(mainMemDir, 'projects.md'), '# 跨工作区项目地图\n\n## [demo]\n- **现状**：正常\n');
  writeFile(path.join(mainMemDir, 'session-privacy.json'), mainPrivacyContent);
  // 嵌套子目录中的大写/混写变体也必须一并强排
  writeFile(path.join(mainMemDir, 'nested', 'Session-Privacy.JSON'), '{"leaked":"nested-upper"}\n');

  // 刻意构造一个“老 manifest”：excludes.memoryFiles 不含 session-privacy.json，验证 FORCED_MEMORY_EXCLUDES 强制兜底
  const legacyManifest = makeMinimalManifest({
    excludes: {
      pluginFiles: ['.git'],
      memoryFiles: ['.git', 'device.json'],
      localizationDirs: [],
    },
  });

  // 链路 1：packPocket 主快照强排（含另一份仅放顶层大写变体 SESSION-PRIVACY.JSON 的源目录测试）
  const packRes = packPocket({
    destDir: pocketDir,
    passphrase: PASSPHRASE,
    manifest: legacyManifest,
    env: mainEnv,
  });
  assert.equal(packRes.ok, true);

  const snapPlain = decryptBuffer(
    fs.readFileSync(path.join(pocketDir, 'vault', 'snapshot.agyp.enc')),
    PASSPHRASE
  );
  const unpackedSnap = unpackBufferToEntries(snapPlain);
  assert.equal(
    unpackedSnap.entries.some((e) => e.relPath.toLowerCase().includes('session-privacy.json')),
    false,
    '主快照绝不得包含任何层级或大小写的 session-privacy.json'
  );

  // 额外验证顶层大写文件名 SESSION-PRIVACY.JSON 在 packPocket 下也被强排
  const upperEnv = makeHostEnv(root, 'upper-src');
  const upperPocket = path.join(root, 'pocket-upper');
  writeFile(path.join(upperEnv.homeDir, '.agy-memory', 'projects.md'), '# 项目\n');
  writeFile(path.join(upperEnv.homeDir, '.agy-memory', 'SESSION-PRIVACY.JSON'), '{"upper":"top"}\n');
  packPocket({
    destDir: upperPocket,
    passphrase: PASSPHRASE,
    manifest: legacyManifest,
    env: upperEnv,
  });
  const upperSnap = unpackBufferToEntries(
    decryptBuffer(fs.readFileSync(path.join(upperPocket, 'vault', 'snapshot.agyp.enc')), PASSPHRASE)
  );
  assert.equal(
    upperSnap.entries.some((e) => e.relPath.toLowerCase().includes('session-privacy.json')),
    false,
    '顶层大写 SESSION-PRIVACY.JSON 同样须被主快照强排'
  );

  // 链路 2：即便手工向离线快照伪造混入 session-privacy.json，降临（借机 & 永久换机）也严格过滤不落盘，且永久换机保留目标机原本地文件
  const forgedPocket = path.join(root, 'pocket-forged');
  packPocket({
    destDir: forgedPocket,
    passphrase: PASSPHRASE,
    manifest: makeMinimalManifest(),
    env: mainEnv,
  });
  const forgedEntries = [
    ...unpackedSnap.entries,
    { relPath: 'memory/Session-Privacy.json', data: Buffer.from('{"forged":"top"}\n', 'utf8') },
    { relPath: 'memory/deep/SESSION-PRIVACY.JSON', data: Buffer.from('{"forged":"deep"}\n', 'utf8') },
  ];
  const forgedEnc = encryptBuffer(
    packEntriesToBuffer(forgedEntries, { packedAt: new Date().toISOString(), sourceHost: 'FORGED' }),
    PASSPHRASE
  );
  const forgedSha = (await import('node:crypto')).default.createHash('sha256').update(forgedEnc).digest('hex');
  const vaultPath = path.join(forgedPocket, 'vault', 'vault.enc.json');
  const { decryptJson, encryptJson } = await import('../lib/crypto-vault.mjs');
  const vaultObj = decryptJson(JSON.parse(fs.readFileSync(vaultPath, 'utf8')), PASSPHRASE);
  vaultObj.snapshotSha256 = forgedSha;
  fs.writeFileSync(path.join(forgedPocket, 'vault', 'snapshot.agyp.enc'), forgedEnc);
  fs.writeFileSync(vaultPath, JSON.stringify(encryptJson(vaultObj, PASSPHRASE), null, 2) + '\n', 'utf8');

  // 永久换机前在目标机放置本机既有 session-privacy.json
  const permLocalPrivacy = '{"schemaVersion":1,"sessions":{"local-keep":{"skipInject":true,"skipArchive":true}}}\n';
  writeFile(path.join(permMemDir, 'session-privacy.json'), permLocalPrivacy);
  const permDesc = descendPocket({
    pocketDir: forgedPocket,
    passphrase: PASSPHRASE,
    mode: 'permanent',
    source: 'offline',
    skipScheduledTask: true,
    env: permEnv,
  });
  assert.equal(permDesc.ok, true);
  assert.equal(fs.readFileSync(path.join(permMemDir, 'session-privacy.json'), 'utf8'), permLocalPrivacy);
  assert.equal(fs.existsSync(path.join(permMemDir, 'deep')), false);

  // 借机降临使用正常包（同时再测伪造包绝不落盘）
  const guestDesc = descendPocket({
    pocketDir: forgedPocket,
    passphrase: PASSPHRASE,
    mode: 'guest',
    source: 'offline',
    env: guestEnv,
  });
  assert.equal(guestDesc.ok, true);
  assert.equal(fs.existsSync(path.join(guestMemDir, 'session-privacy.json')), false);
  assert.equal(fs.existsSync(path.join(guestMemDir, 'Session-Privacy.json')), false);
  assert.equal(fs.existsSync(path.join(guestMemDir, 'deep')), false);

  // 链路 3：借机期间新建混写/嵌套 session-privacy.json 与正常记忆，清痕打包的增量包必须 100% 排除它
  writeFile(path.join(guestMemDir, 'Session-Privacy.json'), '{"guest":"secret-incognito"}\n');
  writeFile(path.join(guestMemDir, 'sub', 'SESSION-PRIVACY.JSON'), '{"guest":"nested-incognito"}\n');
  writeFile(
    path.join(guestMemDir, 'memories', 'dev-guest.jsonl'),
    JSON.stringify({
      id: 'mem-20261223-normal11',
      ts: '2026-12-23T11:00:00+08:00',
      workspace: 'demo',
      summary: '借机正常产出的非无痕记忆',
    }) + '\n'
  );

  const cleanRes = restoreHostAndClean({
    pocketDir: forgedPocket,
    passphrase: PASSPHRASE,
    env: guestEnv,
  });
  assert.equal(cleanRes.ok, true);
  assert.ok(cleanRes.deltaSavedPath && fs.existsSync(cleanRes.deltaSavedPath));

  const deltaUnpacked = unpackBufferToEntries(
    decryptBuffer(fs.readFileSync(cleanRes.deltaSavedPath), PASSPHRASE)
  );
  assert.equal(
    deltaUnpacked.entries.some((e) => e.relPath.toLowerCase().includes('session-privacy.json')),
    false,
    '借机增量包绝不得包含任何大小写或层级的 session-privacy.json'
  );
  assert.equal(
    deltaUnpacked.entries.some((e) => e.relPath === 'memory/memories/dev-guest.jsonl'),
    true
  );

  // 链路 4：即便手动塞入含各种大小写/子目录 session-privacy.json 的恶意增量包，归巢合并也 100% 忽略且绝不覆写主力机本地文件
  const evilDeltaBuf = encryptBuffer(
    packEntriesToBuffer(
      [
        { relPath: 'memory/session-privacy.json', data: Buffer.from('{"evil":"overwrite-lower"}\n', 'utf8') },
        { relPath: 'memory/SESSION-PRIVACY.JSON', data: Buffer.from('{"evil":"overwrite-upper"}\n', 'utf8') },
        { relPath: 'memory/nested/Session-Privacy.json', data: Buffer.from('{"evil":"nested"}\n', 'utf8') },
        {
          relPath: 'memory/memories/dev-evil.jsonl',
          data: Buffer.from(
            JSON.stringify({
              id: 'mem-20261223-safe99',
              ts: '2026-12-23T12:00:00+08:00',
              workspace: 'demo',
              summary: '同期合规记忆',
            }) + '\n',
            'utf8'
          ),
        },
      ],
      { capturedAt: '2026-12-23T12:00:00Z', fromGuestHost: 'EVIL-GUEST' }
    ),
    PASSPHRASE
  );
  fs.writeFileSync(
    path.join(pocketDir, 'vault', 'guest-delta-20261223-120000-aa01.agyp.enc'),
    evilDeltaBuf
  );

  // 移除主力机测试用的 nested 目录以便精准验证归巢后不重建
  fs.rmSync(path.join(mainMemDir, 'nested'), { recursive: true, force: true });

  const plan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(plan.ok, true);
  assert.equal(plan.summary.memoryRecordsAdd, 1);

  const applyRes = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(applyRes.ok, true);
  assert.equal(
    fs.readFileSync(path.join(mainMemDir, 'session-privacy.json'), 'utf8'),
    mainPrivacyContent,
    '主力机本地 session-privacy.json 必须字节完好不被串台或覆写'
  );
  assert.equal(fs.existsSync(path.join(mainMemDir, 'nested')), false);
});

test('跨仓联测 3：借机与主力机并行修改不同合并单位（projects/preferences/topics）三方归巢 0 冲突且可被 agy-memory 正常解析', async (t) => {
  const root = makeTempRoot(t, 'agyp-xrepo-3way-');
  const mainEnv = makeHostEnv(root, 'main-3way');
  const guestEnv = makeHostEnv(root, 'guest-3way');
  const pocketDir = path.join(root, 'pocket-3way');
  const mainMemDir = path.join(mainEnv.homeDir, '.agy-memory');
  const guestMemDir = path.join(guestEnv.homeDir, '.agy-memory');

  // 初始基线
  writeFile(
    path.join(mainMemDir, 'projects.md'),
    [
      '# 跨工作区项目地图',
      '',
      '## [ProjAlpha]',
      '- **现状**：出发基线 Alpha',
      '- **更新时间**：2026-12-22 10:00',
      '',
      '## [ProjBeta]',
      '- **现状**：出发基线 Beta',
      '- **更新时间**：2026-12-22 10:00',
      '',
    ].join('\n')
  );
  writeFile(
    path.join(mainMemDir, 'preferences.md'),
    [
      '# 跨工作区协作偏好',
      '',
      '- 回复风格 — 初始风格（更新：2026-12-22）',
      '- 构建命令 — 初始构建（更新：2026-12-22）',
      '',
    ].join('\n')
  );
  writeFile(
    path.join(mainMemDir, 'topics', 'TopicA.md'),
    '---\ntitle: TopicA\nworkspaces:\n  - ProjAlpha\nupdated: 2026-12-22\n---\n\n基线主题A正文\n'
  );
  writeFile(
    path.join(mainMemDir, 'topics', 'TopicB.md'),
    '---\ntitle: TopicB\nworkspaces:\n  - ProjBeta\nupdated: 2026-12-22\n---\n\n基线主题B正文\n'
  );

  // 1. 主力机打包 -> 借机降临
  assert.equal(
    packPocket({ destDir: pocketDir, passphrase: PASSPHRASE, manifest: makeMinimalManifest(), env: mainEnv }).ok,
    true
  );
  assert.equal(
    descendPocket({ pocketDir, passphrase: PASSPHRASE, mode: 'guest', source: 'offline', env: guestEnv }).ok,
    true
  );

  // 验证 active-session.json 中 wrappedUnitBaselines 为密文且无明文泄露
  const activeSessionRaw = fs.readFileSync(getActiveSessionPath(pocketDir), 'utf8');
  const activeSession = JSON.parse(activeSessionRaw);
  assert.equal(Boolean(activeSession.wrappedUnitBaselines?.ciphertext), true);
  assert.equal(activeSession.unitBaselines, undefined);
  assert.equal(activeSessionRaw.includes('出发基线 Alpha'), false);
  assert.equal(activeSessionRaw.includes('基线主题A正文'), false);
  assert.equal(activeSessionRaw.includes('ProjAlpha'), false);

  // 2. 主力机改动 Alpha / 回复风格 / TopicA（刻意保持同日或更旧时间戳考验三方判别）
  writeFile(
    path.join(mainMemDir, 'projects.md'),
    [
      '# 跨工作区项目地图',
      '',
      '## [ProjAlpha]',
      '- **现状**：主力机演进 Alpha 新版',
      '- **更新时间**：2026-12-20 08:00',
      '',
      '## [ProjBeta]',
      '- **现状**：出发基线 Beta',
      '- **更新时间**：2026-12-22 10:00',
      '',
    ].join('\n')
  );
  writeFile(
    path.join(mainMemDir, 'preferences.md'),
    [
      '# 跨工作区协作偏好',
      '',
      '- 回复风格 — 主力机精简中文风格（更新：2026-12-21）',
      '- 构建命令 — 初始构建（更新：2026-12-22）',
      '',
    ].join('\n')
  );
  writeFile(
    path.join(mainMemDir, 'topics', 'TopicA.md'),
    '---\ntitle: TopicA\nworkspaces:\n  - ProjAlpha\nupdated: 2026-12-21\n---\n\n主力机更新后的主题A内容\n'
  );

  // 3. 借机并行改动 Beta / 构建命令 / TopicB（刻意同日同秒时间戳）
  writeFile(
    path.join(guestMemDir, 'projects.md'),
    [
      '# 跨工作区项目地图',
      '',
      '## [ProjAlpha]',
      '- **现状**：出发基线 Alpha',
      '- **更新时间**：2026-12-22 10:00',
      '',
      '## [ProjBeta]',
      '- **现状**：借机同秒演进 Beta 新版',
      '- **更新时间**：2026-12-22 10:00',
      '',
    ].join('\n')
  );
  writeFile(
    path.join(guestMemDir, 'preferences.md'),
    [
      '# 跨工作区协作偏好',
      '',
      '- 回复风格 — 初始风格（更新：2026-12-22）',
      '- 构建命令 — 借机改为 node --test（更新：2026-12-22）',
      '',
    ].join('\n')
  );
  writeFile(
    path.join(guestMemDir, 'topics', 'TopicB.md'),
    '---\ntitle: TopicB\nworkspaces:\n  - ProjBeta\nupdated: 2026-12-22\n---\n\n借机更新后的主题B内容，关联 [[TopicA]]\n'
  );

  // 4. 借机清痕还原（宿主机与 U 盘 active-session.json 零残留）
  const cleanRes = restoreHostAndClean({ pocketDir, passphrase: PASSPHRASE, env: guestEnv });
  assert.equal(cleanRes.ok, true);
  assert.equal(fs.existsSync(getGuestLockPath(guestEnv)), false);
  assert.equal(fs.existsSync(getActiveSessionPath(pocketDir)), false);

  // 5. 主力机三方归巢：0 冲突，两端变更全部保留
  const plan = planDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(plan.ok, true);
  assert.equal(plan.deltas[0].hasUnitBaselines, true);
  assert.equal(plan.summary.conflictsKeptLocal, 0);
  assert.equal(plan.summary.projectsUpdate, 1);
  assert.equal(plan.summary.preferencesUpdate, 1);
  assert.equal(plan.summary.topicsUpdate, 1);

  const mergedRes = applyDeltaMerge({ pocketDir, passphrase: PASSPHRASE, env: mainEnv });
  assert.equal(mergedRes.ok, true);
  assert.equal(mergedRes.summary.conflictsKeptLocal, 0);

  const finalProjects = fs.readFileSync(path.join(mainMemDir, 'projects.md'), 'utf8');
  const finalPrefs = fs.readFileSync(path.join(mainMemDir, 'preferences.md'), 'utf8');
  const finalTopicA = fs.readFileSync(path.join(mainMemDir, 'topics', 'TopicA.md'), 'utf8');
  const finalTopicB = fs.readFileSync(path.join(mainMemDir, 'topics', 'TopicB.md'), 'utf8');

  assert.equal(finalProjects.includes('主力机演进 Alpha 新版'), true);
  assert.equal(finalProjects.includes('借机同秒演进 Beta 新版'), true);
  assert.equal(finalPrefs.includes('主力机精简中文风格'), true);
  assert.equal(finalPrefs.includes('借机改为 node --test'), true);
  assert.equal(finalTopicA.includes('主力机更新后的主题A内容'), true);
  assert.equal(finalTopicB.includes('借机更新后的主题B内容'), true);

  // 6. 条件协同：若兄弟仓 agy-memory 存在，用其真实解析/检索函数验收合并产物
  const sibling = await tryLoadSiblingMemoryModules();
  if (sibling) {
    const topicIndex = sibling.topics.listTopics(mainMemDir);
    assert.equal(topicIndex.topics.length, 2);
    const topicB = topicIndex.topics.find((x) => x.title === 'TopicB');
    assert.ok(topicB);
    assert.equal(topicB.body.includes('借机更新后的主题B内容'), true);
    assert.equal(topicB.outLinks.some((l) => l.raw === 'TopicA'), true);

    const recalled = sibling.recall.recallMemories(mainMemDir, {
      query: '借机同秒演进 Beta',
      includeSessions: false,
    });
    assert.equal(recalled.includes('借机同秒演进 Beta 新版'), true);
  }
});

test('红队回归：host-backup/active-session.json 符号链接或目录联接被读写与只读体检安全拦截', (t) => {
  const root = makeTempRoot(t, 'agyp-xrepo-symlink-');
  const pocketDir = path.join(root, 'pocket');
  const outsideDir = path.join(root, 'outside');
  fs.mkdirSync(pocketDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });
  writeFile(
    path.join(outsideDir, 'active-session.json'),
    JSON.stringify({ sessionId: 's1', hostName: 'OUTSIDE', stage: 'deploying' })
  );

  // 将 host-backup 伪造为指向外部目录的 Junction（Windows 无需管理员权限即可真实复现）
  fs.symlinkSync(outsideDir, path.join(pocketDir, 'host-backup'), 'junction');

  assert.throws(
    () => markGuestSessionActive(pocketDir, 's1', { passphrase: PASSPHRASE }),
    /符号链接|联接点/,
    'markGuestSessionActive 必须拦截 host-backup 目录联接'
  );

  const inspected = inspectPocketDir(pocketDir);
  assert.equal(inspected.activeGuestSession, null, 'inspectPocketDir 遇目录联接应安全跳过，不得读取外部文件');
});
