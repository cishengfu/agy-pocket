import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

function createUiHarness(toolHandler) {
  const listeners = {};
  const view = {
    innerHTML: '',
    addEventListener(name, fn) {
      listeners[name] = fn;
    },
  };
  const toastBox = { className: '', textContent: '' };
  let manifestFormMock = null;
  let worksChkMock = null;
  let worksRowMock = null;
  const timers = [];
  let timerId = 0;

  const document = {
    activeElement: null,
    getElementById(id) {
      if (id === 'root') return view;
      if (id === 'toast-box') return toastBox;
      if (id === 'manifest-form') return manifestFormMock;
      if (id === 'chk-recent-l3-works') return worksChkMock;
      if (id === 'row-recent-l3-works') return worksRowMock;
      return null;
    },
    addEventListener() {},
  };

  class MockApp {
    async connect() {}
    getHostContext() {
      return {};
    }
    async callServerTool(req) {
      return toolHandler(req);
    }
  }

  const source = fs
    .readFileSync(new URL('../ui/src/app.js', import.meta.url), 'utf8')
    .replace(/^import\s*\{[^}]*\}\s*from '@modelcontextprotocol\/ext-apps';/, '');

  const api = vm.runInNewContext(
    source +
      '\n;({ app, state, render, isUserBusyOrEditing, runGuestPullL3, saveManifestToggles, silentRefreshStatus })',
    {
      App: MockApp,
      applyDocumentTheme() {},
      applyHostStyleVariables() {},
      document,
      setTimeout(fn, delay) {
        const id = ++timerId;
        timers.push({ id, fn, delay, cleared: false });
        return id;
      },
      clearTimeout(id) {
        const found = timers.find((t) => t.id === id);
        if (found) found.cleared = true;
      },
    }
  );

  return {
    api,
    view,
    toastBox,
    listeners,
    timers,
    setManifestForm(form) {
      manifestFormMock = form;
    },
    setWorksControls(chk, row) {
      worksChkMock = chk;
      worksRowMock = row;
    },
  };
}

test('Slice 3B UI: 同步页渲染 node/rclone/git 运行时徽章、静默补拉近 24h 活跃会话并隐藏借机拉取卡', async () => {
  const calls = [];
  const baseStatus = {
    selectedDestDir: 'I:\\AGY-Pocket',
    statusLevel: 'fresh',
    statusMessage: '健康',
    guestLock: { locked: false },
    drives: [
      {
        deviceId: 'I:',
        volumeName: 'AGY',
        isRemovable: true,
        sizeBytes: 32 * 1024 ** 3,
        freeBytes: 20 * 1024 ** 3,
        pocketDir: 'I:\\AGY-Pocket',
        hasPocket: true,
      },
    ],
    selectedPocket: {
      exists: true,
      hasVault: true,
      hasSnapshot: true,
      hasRuntimeNode: true,
      hasRuntimeRclone: true,
      hasRuntimeGit: true,
      snapshotBytes: 1024 * 512,
      lastPackedAt: new Date().toISOString(),
      meta: { entryCount: 42 },
      localChanges: { changedCategories: [] },
      guestDeltas: [],
      mergedDeltas: [],
    },
    manifest: {
      capture: {
        configJson: true,
        mcpConfig: true,
        plugins: true,
        memoryData: true,
        clientPrefs: { enabled: true },
        recentL3: { journalDays: 3, includeWorks: false },
        rclone: { enabled: true },
        localization: { enabled: false },
        scheduledTask: { enabled: true, time: '22:00' },
        extraDataDirs: [],
      },
    },
    localAssets: { clientPrefs: true, plugins: ['agy-pocket'] },
    recentActiveSessions: [],
    uiState: { withRuntime: true, useGhToken: true },
  };

  const harness = createUiHarness(async ({ name, arguments: args }) => {
    calls.push({ name, args });
    assert.equal(name, 'pocket_ui_status');
    return {
      structuredContent: {
        ...baseStatus,
        selectedPocket: { ...baseStatus.selectedPocket, hasRuntimeGit: false },
        recentActiveSessions: [
          {
            conversationId: 'conv-1',
            workspace: 'Gemini的插件',
            updatedAt: new Date().toISOString(),
            turns: 5,
            preview: '完成 <script>alert(1)</script> 侧边栏升级',
            hasRecentWorkspaceMemory: false,
          },
          {
            conversationId: 'conv-2',
            workspace: '音乐存放',
            updatedAt: new Date().toISOString(),
            turns: 2,
            preview: '整理曲目配方',
            hasRecentWorkspaceMemory: true,
          },
        ],
      },
    };
  });

  await new Promise((r) => setImmediate(r));
  harness.api.app.ontoolresult({
    structuredContent: { initialTab: 'sync', initialStatus: baseStatus },
  });

  // 初始状态渲染 3 个运行时徽章，非借机态不渲染借机拉取卡
  assert.match(harness.view.innerHTML, /node ✓/);
  assert.match(harness.view.innerHTML, /rclone ✓/);
  assert.match(harness.view.innerHTML, /git ✓/);
  assert.doesNotMatch(harness.view.innerHTML, /按日期临时拉取云端 L3 原话/);

  // 收到空 recentActiveSessions 的公开 initialStatus 后应安排 120ms 静默补拉（非 force）
  const privateTimer = harness.timers.find((t) => !t.cleared && t.delay === 120);
  assert.ok(privateTimer, '应调度仅应用可见的 pocket_ui_status 静默补拉');
  await privateTimer.fn();

  assert.equal(calls.length, 1);
  assert.equal(calls[0].args.force, undefined);
  assert.match(harness.view.innerHTML, /git ✗/);
  assert.match(harness.view.innerHTML, /近 24h 活跃会话提醒/);
  assert.match(harness.view.innerHTML, /1 条所在工作区近 24h 无新记忆/);
  assert.match(harness.view.innerHTML, /近 24h 无新记忆/);
  assert.match(harness.view.innerHTML, /近 24h 有记忆/);
  // XSS 防护：预览中的 <script> 必须转义
  assert.doesNotMatch(harness.view.innerHTML, /<script>alert\(1\)<\/script>/);
  assert.match(harness.view.innerHTML, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
});

test('Slice 3B UI: 借机态渲染云端 L3 临时拉取卡片、诚实区分内存凭据与本地缓存，并在成功后清空口令', async () => {
  const calls = [];
  const guestStatus = {
    selectedDestDir: 'I:\\AGY-Pocket',
    statusLevel: 'guest_locked',
    statusMessage: '借机锁定态',
    guestLock: { locked: true, pocketDir: 'I:\\AGY-Pocket', hostName: 'FRIEND-PC' },
    drives: [],
    selectedPocket: {
      exists: true,
      hasVault: true,
      hasSnapshot: true,
      hasRuntimeNode: true,
      hasRuntimeRclone: true,
      hasRuntimeGit: false,
      localChanges: { changedCategories: [] },
      guestDeltas: [],
      mergedDeltas: [],
    },
    manifest: { capture: {} },
    localAssets: {},
    recentActiveSessions: [],
    uiState: { withRuntime: true, useGhToken: true },
  };

  const harness = createUiHarness(async ({ name, arguments: args }) => {
    calls.push({ name, args });
    if (args.dateFrom === '2026-01-01') {
      return {
        structuredContent: {
          ok: false,
          code: 'SIZE_LIMIT_EXCEEDED',
          message: '超过单次安全上限 256.00 MB',
          plannedDownloadBytes: 300 * 1024 * 1024,
          maxTotalBytes: 256 * 1024 * 1024,
          matchedCount: 12,
        },
      };
    }
    return {
      structuredContent: {
        ok: true,
        partial: false,
        dateFrom: args.dateFrom,
        dateTo: args.dateTo,
        cacheRoot: 'C:\\Users\\friend\\.agy-memory\\.guest-l3-cache',
        matchedCount: 3,
        pulledCount: 2,
        cachedCount: 1,
        keptNewerLocalCount: 0,
        pulledBytes: 4096,
        pulledShards: [
          { book: 'journal', deviceId: 'MAIN-PC', date: '2026-12-10', relative: 'MAIN-PC/2026-12-10.jsonl', bytes: 2048 },
        ],
        conflicts: [],
        failedShards: [],
        warnings: [],
      },
    };
  });

  await new Promise((r) => setImmediate(r));
  harness.api.app.ontoolresult({
    structuredContent: { initialTab: 'sync', initialStatus: guestStatus },
  });

  // 借机态不应调度私密活跃会话补拉
  assert.equal(
    harness.timers.some((t) => !t.cleared && t.delay === 120),
    false
  );

  // 诚实区分内存凭据与本地临时缓存
  assert.match(harness.view.innerHTML, /按日期临时拉取云端 L3 原话/);
  assert.match(harness.view.innerHTML, /凭据仅驻内存/);
  assert.match(harness.view.innerHTML, /--config NUL/);
  assert.match(harness.view.innerHTML, /数据写入本地临时缓存/);
  assert.match(harness.view.innerHTML, /\.guest-l3-cache/);
  assert.match(harness.view.innerHTML, /清痕脚本时自动彻底清除/);
  assert.doesNotMatch(harness.view.innerHTML, /近 24h 活跃会话提醒/);

  // 1. 缺口令与非法日期拦截（不调用后端）
  await harness.api.runGuestPullL3();
  assert.equal(calls.length, 0);

  harness.listeners.input({ target: { id: 'guest-l3-pass-input', value: 'SecretPass#2026' } });
  assert.equal(harness.api.isUserBusyOrEditing(), true, '输入借机口令期间应阻止焦点静默刷新');

  harness.listeners.input({ target: { id: 'guest-l3-date-from', value: '2026-12-12' } });
  harness.listeners.input({ target: { id: 'guest-l3-date-to', value: '2026-12-10' } });
  await harness.api.runGuestPullL3();
  assert.equal(calls.length, 0);

  // 2. 正常拉取（勾选 journal + works + deviceId），成功后立即清空口令并展示结果
  harness.listeners.input({ target: { id: 'guest-l3-date-from', value: '2026-12-08' } });
  harness.listeners.input({ target: { id: 'guest-l3-date-to', value: '2026-12-12' } });
  harness.listeners.change({ target: { id: 'chk-guest-l3-works', checked: true } });
  harness.listeners.input({ target: { id: 'guest-l3-device-id', value: 'MAIN-PC' } });
  await harness.api.runGuestPullL3();

  assert.equal(calls.length, 1);
  assert.equal(calls[0].name, 'pocket_ui_guest_pull_l3');
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0].args)), {
    destDir: 'I:\\AGY-Pocket',
    passphrase: 'SecretPass#2026',
    books: ['journal', 'works'],
    dateFrom: '2026-12-08',
    dateTo: '2026-12-12',
    deviceId: 'MAIN-PC',
  });
  assert.equal(harness.api.state.guestL3Passphrase, '', '拉取成功后必须清空前端口令状态');
  assert.match(harness.view.innerHTML, /已拉取 2 份云端 L3 分片/);
  assert.match(harness.view.innerHTML, /MAIN-PC\/2026-12-10\.jsonl/);

  // 3. 超限失败展示
  harness.listeners.input({ target: { id: 'guest-l3-pass-input', value: 'SecretPass#2026' } });
  harness.listeners.input({ target: { id: 'guest-l3-date-from', value: '2026-01-01' } });
  await harness.api.runGuestPullL3();
  assert.match(harness.view.innerHTML, /超过单次安全上限/);
  assert.match(harness.view.innerHTML, /300\.0 MB/);

  // 4. U 盘缺少便携 rclone.exe 时展示警告并禁用按钮
  harness.api.state.status = {
    ...guestStatus,
    selectedPocket: { ...guestStatus.selectedPocket, hasRuntimeRclone: false },
  };
  harness.api.render();
  assert.match(harness.view.innerHTML, /缺少便携 .*runtime\/rclone\.exe/);
  assert.match(harness.view.innerHTML, /data-action="guest-pull-l3"[^>]*disabled/);
});

test('Slice 3B UI: 清单页渲染与保存 clientPrefsEnabled / recentL3JournalDays / recentL3IncludeWorks', async () => {
  const savedPayloads = [];
  const mainStatus = {
    selectedDestDir: 'I:\\AGY-Pocket',
    statusLevel: 'fresh',
    statusMessage: '健康',
    guestLock: { locked: false },
    drives: [],
    selectedPocket: null,
    manifestExists: true,
    manifest: {
      capture: {
        configJson: true,
        mcpConfig: true,
        plugins: true,
        memoryData: true,
        clientPrefs: { enabled: true },
        recentL3: { journalDays: 3, includeWorks: true },
        rclone: { enabled: true },
        localization: { enabled: false },
        scheduledTask: { enabled: true, time: '22:00' },
        extraDataDirs: [],
      },
    },
    localAssets: { clientPrefs: true, plugins: ['agy-pocket'], rcloneConf: true },
    recentActiveSessions: [],
    uiState: { withRuntime: true, useGhToken: true },
  };

  const harness = createUiHarness(async ({ name, arguments: args }) => {
    assert.equal(name, 'pocket_ui_save_manifest');
    savedPayloads.push(args);
    return {
      structuredContent: {
        ok: true,
        status: {
          ...mainStatus,
          manifest: {
            ...mainStatus.manifest,
            capture: {
              ...mainStatus.manifest.capture,
              clientPrefs: { enabled: args.clientPrefsEnabled },
              recentL3: {
                journalDays: args.recentL3JournalDays,
                includeWorks: args.recentL3IncludeWorks,
              },
            },
          },
        },
      },
    };
  });

  await new Promise((r) => setImmediate(r));
  harness.api.app.ontoolresult({
    structuredContent: { initialTab: 'manifest', initialStatus: mainStatus },
  });

  assert.match(harness.view.innerHTML, /name="clientPrefsEnabled"[^>]*checked/);
  assert.match(harness.view.innerHTML, /name="recentL3JournalDays"/);
  assert.match(harness.view.innerHTML, /<option value="3" selected>/);
  assert.match(harness.view.innerHTML, /name="recentL3IncludeWorks"[^>]*checked/);

  // 切换下拉框为 0 时，联动禁用并取消勾选 works
  const worksChk = { disabled: false, checked: true };
  let rowDisabled = false;
  const worksRow = {
    classList: {
      toggle(cls, flag) {
        if (cls === 'check-row-disabled') rowDisabled = flag;
      },
    },
  };
  harness.setWorksControls(worksChk, worksRow);
  harness.listeners.change({ target: { id: 'sel-recent-l3-days', value: '0' } });
  assert.equal(worksChk.disabled, true);
  assert.equal(worksChk.checked, false);
  assert.equal(rowDisabled, true);

  // 保存 1：关闭 clientPrefs，开启 7 天 L3 + works
  const fields1 = {
    configJson: { checked: true },
    mcpConfig: { checked: true },
    plugins: { checked: true },
    memoryData: { checked: true },
    clientPrefsEnabled: { checked: false },
    recentL3JournalDays: { value: '7' },
    recentL3IncludeWorks: { checked: true },
    rcloneEnabled: { checked: true },
    localizationEnabled: { checked: false },
    scheduledTaskEnabled: { checked: true },
  };
  harness.setManifestForm({
    querySelector(sel) {
      const m = sel.match(/\[name="([^"]+)"\]/);
      return m ? fields1[m[1]] || null : null;
    },
  });
  await harness.api.saveManifestToggles();
  assert.equal(savedPayloads.length, 1);
  assert.equal(savedPayloads[0].clientPrefsEnabled, false);
  assert.equal(savedPayloads[0].recentL3JournalDays, 7);
  assert.equal(savedPayloads[0].recentL3IncludeWorks, true);

  // 保存 2：当 recentL3JournalDays 为 0 时，即使表单中 works 仍为 true 也必须强制提交 false
  fields1.recentL3JournalDays = { value: '0' };
  fields1.recentL3IncludeWorks = { checked: true };
  await harness.api.saveManifestToggles();
  assert.equal(savedPayloads.length, 2);
  assert.equal(savedPayloads[1].recentL3JournalDays, 0);
  assert.equal(savedPayloads[1].recentL3IncludeWorks, false);

  // 保存 3：借机锁定态下应拦截保存且不发请求
  harness.api.state.status = { ...mainStatus, guestLock: { locked: true } };
  harness.api.render();
  assert.match(harness.view.innerHTML, /借机锁定态不可修改清单/);
  await harness.api.saveManifestToggles();
  assert.equal(savedPayloads.length, 2);
});

test('Slice 3B UI 构建产物: ui/pocket.html 自包含构建完整且无残留模板占位符', () => {
  const htmlPath = new URL('../ui/pocket.html', import.meta.url);
  assert.equal(fs.existsSync(htmlPath), true, 'ui/pocket.html 必须已通过 npm run build:ui 构建');
  const html = fs.readFileSync(htmlPath, 'utf8');
  const bytes = Buffer.byteLength(html, 'utf8');
  assert.equal(bytes > 1024 && bytes < 1024 * 1024, true, `ui/pocket.html 体积异常：${bytes}`);
  assert.equal(html.includes('/*__CSS__*/'), false);
  assert.equal(html.includes('/*__JS__*/'), false);
  assert.equal(html.includes('pocket_ui_guest_pull_l3'), true);
  assert.equal(html.includes('recentL3JournalDays'), true);
  assert.equal(html.includes('clientPrefsEnabled'), true);
  assert.equal(html.includes('hasRuntimeGit'), true);
  assert.equal(html.includes('recentActiveSessions'), true);
});
