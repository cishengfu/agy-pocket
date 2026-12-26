import {
  App,
  applyDocumentTheme,
  applyHostFonts,
  applyHostStyleVariables,
} from './mcp-app-bridge.js';

const TABS = [
  { id: 'sync', label: 'U 盘同步' },
  { id: 'manifest', label: '资产清单' },
  { id: 'verify', label: '验包与增量' },
];

const STATUS_BADGE = {
  no_usb: { cls: 'badge-warn', text: '未检测到 U 盘' },
  not_initialized: { cls: 'badge-accent', text: '待首次打包' },
  fresh: { cls: 'badge-ok', text: '已是最新' },
  changes_pending: { cls: 'badge-warn', text: '本机有新改动' },
  stale: { cls: 'badge-warn', text: '建议刷新备份' },
  guest_locked: { cls: 'badge-danger', text: '借机锁定态' },
};

function formatLocalDate(date) {
  const d = date instanceof Date ? date : new Date(date);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function getDefaultGuestL3Range(days = 7, nowMs = Date.now()) {
  const end = new Date(nowMs);
  const n = Math.max(1, Math.floor(Number(days) || 7));
  const start = new Date(end.getFullYear(), end.getMonth(), end.getDate() - (n - 1));
  return {
    dateFrom: formatLocalDate(start),
    dateTo: formatLocalDate(end),
  };
}

function normalizeRecentL3DaysClient(raw) {
  const n = Number(raw);
  return n === 3 || n === 7 ? n : 0;
}

const initialGuestRange = getDefaultGuestL3Range(7);

const state = {
  activeTab: 'sync',
  status: null,
  selectedDestDir: '',
  customDestInput: '',
  showCustomDest: false,
  passphraseInput: '',
  showPassphraseText: false,
  forceManualPassphrase: false,
  rememberPassphrase: true,
  withRuntime: true,
  useGhToken: true,
  passphraseMismatch: false,
  vaultCorruptedMessage: '',
  fixedDriveConfirmMessage: '',
  systemDriveBlockedMessage: '',
  permissionError: null,
  syncResult: null,
  verifyResult: null,
  verifyPassphraseInput: '',
  deltaPreview: null,
  deltaMergeResult: null,
  previewingDeltas: false,
  mergingDeltas: false,
  cleaningMerged: false,
  autoGitPushOnMerge: true,
  guestL3Passphrase: '',
  showGuestL3Passphrase: false,
  guestL3DateFrom: initialGuestRange.dateFrom,
  guestL3DateTo: initialGuestRange.dateTo,
  guestL3IncludeJournal: true,
  guestL3IncludeWorks: false,
  guestL3DeviceId: '',
  guestL3Pulling: false,
  guestL3Result: null,
  guestL3Seq: 0,
  loading: true,
  syncing: false,
  verifying: false,
  savingManifest: false,
  ejecting: false,
  error: '',
  toast: '',
  toastTimer: null,
  hydrated: false,
  fallbackTimer: null,
  focusRefreshTimer: null,
  privateRefreshTimer: null,
  silentRefreshing: false,
  statusSeq: 0,
  syncSeq: 0,
  verifySeq: 0,
  previewSeq: 0,
};

const app = new App({ name: 'agy-pocket-panel', version: '0.5.2' }, {});

function escapeHtml(raw) {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n <= 0) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatTimeAgo(iso) {
  if (!iso) return '从未打包';
  const ms = Date.parse(iso);
  if (!ms) return String(iso).slice(0, 16);
  const diffMin = Math.max(0, Math.floor((Date.now() - ms) / 60000));
  if (diffMin < 1) return '刚刚';
  if (diffMin < 60) return `${diffMin} 分钟前`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} 小时前`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay} 天前`;
}

function extractPayload(res) {
  if (!res) return null;
  if (res.structuredContent && typeof res.structuredContent === 'object') {
    return res.structuredContent;
  }
  const text = res.content?.[0]?.text;
  if (typeof text === 'string' && text.trim().startsWith('{')) {
    try {
      return JSON.parse(text);
    } catch {
      return null;
    }
  }
  return null;
}

function showToast(msg) {
  state.toast = msg;
  if (state.toastTimer) clearTimeout(state.toastTimer);
  renderToast();
  state.toastTimer = setTimeout(() => {
    state.toast = '';
    renderToast();
  }, 2800);
}

function renderToast() {
  const el = document.getElementById('toast-box');
  if (!el) return;
  if (!state.toast) {
    el.className = 'toast hidden';
    el.textContent = '';
  } else {
    el.className = 'toast';
    el.textContent = state.toast;
  }
}

function applyHostCtx(ctx) {
  if (!ctx) return;
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
  if (ctx.styles?.css?.fonts) applyHostFonts(ctx.styles.css.fonts);
}

async function callAppTool(name, args = {}) {
  const res = await app.callServerTool({ name, arguments: args });
  if (res?.isError) {
    throw new Error(res.content?.[0]?.text || `工具 ${name} 调用失败`);
  }
  return extractPayload(res);
}

function switchSelectedDestDir(nextDir) {
  state.selectedDestDir = nextDir || '';
  state.syncResult = null;
  state.verifyResult = null;
  state.deltaPreview = null;
  state.deltaMergeResult = null;
  state.guestL3Result = null;
  state.passphraseMismatch = false;
  state.vaultCorruptedMessage = '';
  state.fixedDriveConfirmMessage = '';
  state.systemDriveBlockedMessage = '';
  state.permissionError = null;
  state.syncSeq += 1;
  state.verifySeq += 1;
  state.previewSeq += 1;
  state.guestL3Seq += 1;
  state.syncing = false;
  state.verifying = false;
  state.previewingDeltas = false;
  state.guestL3Pulling = false;
}

function applyStatus(status) {
  if (!status || typeof status !== 'object') return;
  const prevDir = state.selectedDestDir;
  const nextDir = status.selectedDestDir || '';
  if (prevDir && nextDir && prevDir.toLowerCase() !== nextDir.toLowerCase()) {
    switchSelectedDestDir(nextDir);
  } else {
    state.selectedDestDir = nextDir;
  }
  // 只有未编辑的同步选项才跟随宿主设置。复选框失焦后，本次选择仍须保留到同步。
  const previousOptions = state.status?.uiState;
  if (!state.status || state.withRuntime === (previousOptions?.withRuntime !== false)) {
    state.withRuntime = status.uiState?.withRuntime !== false;
  }
  if (!state.status || state.useGhToken === (previousOptions?.useGhToken !== false)) {
    state.useGhToken = status.uiState?.useGhToken !== false;
  }
  state.status = status;
  state.loading = false;
  state.error = '';
  if (status.selectedDestDir && !state.customDestInput) {
    state.customDestInput = status.selectedDestDir;
  }
}

async function refreshStatus(destDirOverride, force = false) {
  const seq = ++state.statusSeq;
  state.loading = true;
  state.error = '';
  render();
  try {
    const target = destDirOverride !== undefined ? destDirOverride : state.selectedDestDir;
    const args = {
      ...(target ? { destDir: target } : {}),
      ...(force ? { force: true } : {}),
    };
    const status = await callAppTool('pocket_ui_status', args);
    if (seq !== state.statusSeq) return;
    applyStatus(status);
  } catch (err) {
    if (seq !== state.statusSeq) return;
    state.error = err?.message || '扫描 U 盘状态失败';
  } finally {
    if (seq === state.statusSeq) {
      state.loading = false;
      render();
    }
  }
}

function isUserBusyOrEditing() {
  if (
    state.loading ||
    state.syncing ||
    state.verifying ||
    state.savingManifest ||
    state.ejecting ||
    state.previewingDeltas ||
    state.mergingDeltas ||
    state.cleaningMerged ||
    state.guestL3Pulling
  ) {
    return true;
  }
  if (state.activeTab === 'manifest') return true;
  if (
    state.passphraseInput ||
    state.verifyPassphraseInput ||
    state.guestL3Passphrase ||
    state.showCustomDest ||
    state.passphraseMismatch ||
    state.vaultCorruptedMessage
  ) {
    return true;
  }
  const tag = typeof document !== 'undefined' ? document.activeElement?.tagName : '';
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
}

async function silentRefreshStatus(force = true) {
  if (!state.status || state.silentRefreshing || isUserBusyOrEditing()) return;
  const seq = ++state.statusSeq;
  state.silentRefreshing = true;
  try {
    const args = {
      ...(state.selectedDestDir ? { destDir: state.selectedDestDir } : {}),
      ...(force ? { force: true } : {}),
    };
    const status = await callAppTool('pocket_ui_status', args);
    if (seq !== state.statusSeq || isUserBusyOrEditing()) return;
    applyStatus(status);
    render();
  } catch {
    // 后台切回静默刷新失败不打扰用户
  } finally {
    state.silentRefreshing = false;
  }
}

function stopFocusRefresh() {
  if (state.focusRefreshTimer !== null && typeof clearTimeout === 'function') {
    clearTimeout(state.focusRefreshTimer);
    state.focusRefreshTimer = null;
  }
}

function stopPrivateRefresh() {
  if (state.privateRefreshTimer !== null && typeof clearTimeout === 'function') {
    clearTimeout(state.privateRefreshTimer);
    state.privateRefreshTimer = null;
  }
}

function schedulePrivateStatusHydrate() {
  stopPrivateRefresh();
  if (typeof setTimeout !== 'function') return;
  // 公开 pocket_panel 故意不回传跨工作区 recentActiveSessions，由仅应用可见的 pocket_ui_status 静默补拉（命中 5s 短缓存）
  state.privateRefreshTimer = setTimeout(() => {
    state.privateRefreshTimer = null;
    return silentRefreshStatus(false);
  }, 120);
}

function scheduleFocusRefresh() {
  stopFocusRefresh();
  if (typeof setTimeout !== 'function') {
    silentRefreshStatus();
    return;
  }
  state.focusRefreshTimer = setTimeout(() => {
    state.focusRefreshTimer = null;
    silentRefreshStatus();
  }, 300);
}

async function runSync(allowPassphraseChange = false, allowFixedDrive = false) {
  const targetDir = state.selectedDestDir;
  if (!targetDir) {
    showToast('请先插入 U 盘或指定目标目录');
    return;
  }
  const seq = ++state.syncSeq;
  state.syncing = true;
  state.passphraseMismatch = false;
  state.vaultCorruptedMessage = '';
  state.fixedDriveConfirmMessage = '';
  state.systemDriveBlockedMessage = '';
  state.permissionError = null;
  state.syncResult = null;
  render();

  try {
    const useSaved =
      !state.forceManualPassphrase &&
      (state.status?.hasSavedPassphrase || state.status?.hasSessionPassphrase);

    const payload = await callAppTool('pocket_ui_sync', {
      destDir: targetDir,
      ...(useSaved ? {} : { passphrase: state.passphraseInput }),
      rememberPassphrase: state.rememberPassphrase,
      withRuntime: state.withRuntime,
      useGhToken: state.useGhToken,
      allowPassphraseChange,
      allowFixedDrive,
    });

    if (seq !== state.syncSeq || state.selectedDestDir !== targetDir) return;

    if (payload && payload.ok === false) {
      if (payload.code === 'PASSPHRASE_MISMATCH') {
        state.passphraseMismatch = true;
        showToast('主口令与 U 盘已有保险箱不一致');
      } else if (payload.code === 'VAULT_CORRUPTED') {
        state.vaultCorruptedMessage = payload.message || 'U 盘现有保险箱损坏或无法验证';
        showToast('旧保险箱损坏或无法验证，已暂停覆盖');
      } else if (payload.code === 'FIXED_DRIVE_CONFIRM_REQUIRED') {
        state.fixedDriveConfirmMessage =
          payload.message || '目标位于本地固定磁盘，请确认后再继续写入。';
        showToast('目标为固定磁盘，已暂停等待二次确认');
      } else if (payload.code === 'SYSTEM_DRIVE_BLOCKED') {
        state.systemDriveBlockedMessage =
          payload.message || '安全拦截：禁止将随身 U 盘加密包写入系统盘。';
        showToast('已拦截写入系统盘');
      } else if (payload.code === 'PASSPHRASE_REQUIRED') {
        state.forceManualPassphrase = true;
        showToast('请先输入主口令');
      } else if (payload.code === 'PERMISSION_DENIED') {
        state.permissionError = payload;
        showToast('U 盘目录权限不足，请先执行一次管理员授权命令');
      } else {
        showToast(payload.message || '同步未完成');
      }
      return;
    }

    state.syncResult = payload;
    state.passphraseInput = '';
    state.forceManualPassphrase = false;
    if (payload?.status) {
      applyStatus(payload.status);
    } else {
      await refreshStatus(targetDir);
    }
    showToast('U 盘加密备份已同步完成');
  } catch (err) {
    if (seq !== state.syncSeq || state.selectedDestDir !== targetDir) return;
    showToast(err?.message || '更新 U 盘失败');
  } finally {
    if (seq === state.syncSeq) {
      state.syncing = false;
      render();
    }
  }
}

async function runVerify() {
  const targetDir = state.selectedDestDir;
  if (!targetDir) {
    showToast('请先选中一个随身包目录');
    return;
  }
  const seq = ++state.verifySeq;
  state.verifying = true;
  state.verifyResult = null;
  render();
  try {
    const res = await callAppTool('pocket_ui_verify', {
      destDir: targetDir,
      ...(state.verifyPassphraseInput ? { passphrase: state.verifyPassphraseInput } : {}),
    });
    if (seq !== state.verifySeq || state.selectedDestDir !== targetDir) return;
    state.verifyResult = res;
    if (res?.failedDeltaCount > 0) {
      showToast(`主快照通过，但有 ${res.failedDeltaCount} 份增量解密失败`);
    } else {
      showToast('验包通过，全部文件校验正常');
    }
  } catch (err) {
    if (seq !== state.verifySeq || state.selectedDestDir !== targetDir) return;
    state.verifyResult = { ok: false, error: err?.message || '验包失败' };
    showToast(err?.message || '验包失败');
  } finally {
    if (seq === state.verifySeq) {
      state.verifying = false;
      render();
    }
  }
}

async function runDeltaPreview() {
  const targetDir = state.selectedDestDir;
  if (!targetDir) {
    showToast('请先选中一个随身包目录');
    return;
  }
  const seq = ++state.previewSeq;
  state.previewingDeltas = true;
  state.deltaMergeResult = null;
  render();
  try {
    const res = await callAppTool('pocket_ui_preview_deltas', {
      destDir: targetDir,
      ...(state.verifyPassphraseInput ? { passphrase: state.verifyPassphraseInput } : {}),
    });
    if (seq !== state.previewSeq || state.selectedDestDir !== targetDir) return;
    if (res && res.ok === false) {
      if (res.code === 'PASSPHRASE_REQUIRED') {
        showToast('请先在上方输入框填入主口令');
      } else {
        showToast(res.message || '差异预览失败');
      }
      state.deltaPreview = res;
      return;
    }
    state.deltaPreview = res;
    if (res?.empty) {
      showToast('当前没有待合并的增量包');
    } else {
      const s = res?.summary || {};
      showToast(`预览完成：新增 ${s.totalAdd || 0}、更新 ${s.totalUpdate || 0}、跳过 ${s.totalSkip || 0}`);
    }
  } catch (err) {
    if (seq !== state.previewSeq || state.selectedDestDir !== targetDir) return;
    state.deltaPreview = { ok: false, message: err?.message || '差异预览失败' };
    showToast(err?.message || '差异预览失败');
  } finally {
    if (seq === state.previewSeq) {
      state.previewingDeltas = false;
      render();
    }
  }
}

async function runDeltaMerge() {
  if (!state.selectedDestDir) {
    showToast('请先选中一个随身包目录');
    return;
  }
  state.mergingDeltas = true;
  state.deltaMergeResult = null;
  render();
  try {
    const res = await callAppTool('pocket_ui_merge_deltas', {
      destDir: state.selectedDestDir,
      ...(state.verifyPassphraseInput ? { passphrase: state.verifyPassphraseInput } : {}),
      gitPush: state.autoGitPushOnMerge,
      keepMerged: 10,
    });
    if (res && res.ok === false) {
      state.deltaMergeResult = res;
      showToast(res.message || '合并归巢未完成');
      return;
    }
    state.deltaMergeResult = res;
    state.deltaPreview = null;
    if (res?.status) {
      applyStatus(res.status);
    } else {
      await refreshStatus(state.selectedDestDir);
    }
    const s = res?.summary || {};
    showToast(`已合龙归巢：新增 ${s.totalAdd || 0}、更新 ${s.totalUpdate || 0}、归档 ${(res?.archivedFiles || []).length} 份`);
  } catch (err) {
    state.deltaMergeResult = { ok: false, message: err?.message || '合并归巢失败' };
    showToast(err?.message || '合并归巢失败');
  } finally {
    state.mergingDeltas = false;
    render();
  }
}

async function runCleanMergedDeltas() {
  if (!state.selectedDestDir) return;
  state.cleaningMerged = true;
  render();
  try {
    const res = await callAppTool('pocket_ui_clean_merged_deltas', {
      destDir: state.selectedDestDir,
      keep: 0,
    });
    if (res?.status) {
      applyStatus(res.status);
    } else {
      await refreshStatus(state.selectedDestDir);
    }
    showToast(`已清空 ${(res?.removedFiles || []).length} 份历史归档（释放 ${formatBytes(res?.removedBytes || 0)}）`);
  } catch (err) {
    showToast(err?.message || '清理历史归档失败');
  } finally {
    state.cleaningMerged = false;
    render();
  }
}

async function forgetSavedPassphrase() {
  try {
    const res = await callAppTool('pocket_ui_forget_passphrase', {});
    state.forceManualPassphrase = true;
    state.passphraseInput = '';
    if (res?.status) applyStatus(res.status);
    showToast('已清除本机记住的主口令');
    render();
  } catch (err) {
    showToast(err?.message || '清除失败');
  }
}

async function runGuestPullL3() {
  if (!state.status?.guestLock?.locked) {
    showToast('仅临时借机锁定态下支持按日期临时拉取云端 L3 原话');
    return;
  }
  const passphrase = String(state.guestL3Passphrase || '');
  if (!passphrase) {
    showToast('请输入本次拉取所需的 U 盘主口令（借机态不记忆口令）');
    return;
  }
  const books = [];
  if (state.guestL3IncludeJournal) books.push('journal');
  if (state.guestL3IncludeWorks) books.push('works');
  if (books.length === 0) {
    showToast('请至少勾选一个 L3 账册（journal 或 works）');
    return;
  }
  const dateFrom = String(state.guestL3DateFrom || '').trim();
  const dateTo = String(state.guestL3DateTo || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateFrom) || !/^\d{4}-\d{2}-\d{2}$/.test(dateTo)) {
    showToast('请选择合法的起止日期（YYYY-MM-DD）');
    return;
  }
  if (dateFrom > dateTo) {
    showToast('开始日期不能晚于结束日期');
    return;
  }

  const targetDir = state.selectedDestDir || state.status?.guestLock?.pocketDir || '';
  const deviceId = String(state.guestL3DeviceId || '').trim();
  const seq = ++state.guestL3Seq;
  state.guestL3Pulling = true;
  state.guestL3Result = null;
  render();

  try {
    const res = await callAppTool('pocket_ui_guest_pull_l3', {
      ...(targetDir ? { destDir: targetDir } : {}),
      passphrase,
      books,
      dateFrom,
      dateTo,
      ...(deviceId ? { deviceId } : {}),
    });
    if (seq !== state.guestL3Seq) return;
    state.guestL3Result = res;
    if (res?.ok || res?.partial || res?.code === 'PASSPHRASE_INVALID') {
      state.guestL3Passphrase = '';
    }
    if (res && res.ok === false && !res.partial) {
      showToast(res.message || '云端 L3 拉取未完成');
    } else if (res?.partial) {
      showToast(`已拉取 ${res.pulledCount || 0} 份分片，但有部分分片冲突或失败`);
    } else if ((res?.pulledCount || 0) > 0) {
      showToast(`已拉取 ${res.pulledCount} 份云端 L3 分片至本地借机临时缓存`);
    } else if ((res?.cachedCount || 0) > 0 || (res?.keptNewerLocalCount || 0) > 0) {
      showToast('所选时段 L3 分片已在本地借机缓存就绪');
    } else {
      showToast(`云端在 ${dateFrom} ~ ${dateTo} 未发现匹配的 L3 分片`);
    }
  } catch (err) {
    if (seq !== state.guestL3Seq) return;
    state.guestL3Result = { ok: false, message: err?.message || '云端 L3 拉取失败' };
    showToast(err?.message || '云端 L3 拉取失败');
  } finally {
    if (seq === state.guestL3Seq) {
      state.guestL3Pulling = false;
      render();
    }
  }
}

async function saveManifestToggles() {
  const form = document.getElementById('manifest-form');
  if (!form) return;
  if (state.status?.guestLock?.locked) {
    showToast('借机锁定态禁止修改宿主机资产清单');
    return;
  }
  const getChecked = (name) => Boolean(form.querySelector(`[name="${name}"]`)?.checked);
  const daysEl = form.querySelector('[name="recentL3JournalDays"]');
  const recentL3JournalDays = normalizeRecentL3DaysClient(daysEl?.value);
  const payload = {
    configJson: getChecked('configJson'),
    mcpConfig: getChecked('mcpConfig'),
    plugins: getChecked('plugins'),
    memoryData: getChecked('memoryData'),
    clientPrefsEnabled: getChecked('clientPrefsEnabled'),
    recentL3JournalDays,
    recentL3IncludeWorks: recentL3JournalDays > 0 && getChecked('recentL3IncludeWorks'),
    rcloneEnabled: getChecked('rcloneEnabled'),
    localizationEnabled: getChecked('localizationEnabled'),
    scheduledTaskEnabled: getChecked('scheduledTaskEnabled'),
  };
  state.savingManifest = true;
  render();
  try {
    const res = await callAppTool('pocket_ui_save_manifest', payload);
    if (res && res.ok === false) {
      showToast(res.message || '保存清单失败');
      return;
    }
    if (res?.status) applyStatus(res.status);
    showToast('资产清单已保存');
  } catch (err) {
    showToast(err?.message || '保存清单失败');
  } finally {
    state.savingManifest = false;
    render();
  }
}

async function openPocketFolder() {
  if (!state.selectedDestDir) return;
  try {
    await callAppTool('pocket_ui_open_dir', { dirPath: state.selectedDestDir });
    showToast('已打开 U 盘目录');
  } catch (err) {
    showToast(err?.message || '打开目录失败');
  }
}

async function ejectCurrentDrive() {
  const drive = state.status?.selectedPocket?.drive;
  if (!drive?.isRemovable) return;
  state.ejecting = true;
  render();
  try {
    const res = await callAppTool('pocket_ui_eject_drive', { deviceId: drive.deviceId });
    if (res?.status) {
      applyStatus(res.status);
      if (res.ejected) {
        state.selectedDestDir = res.status.selectedDestDir || '';
        state.syncResult = null;
        state.verifyResult = null;
      }
    }
    showToast(res?.message || `已尝试弹出 ${drive.deviceId}`);
  } catch (err) {
    showToast(err?.message || '弹出失败');
  } finally {
    state.ejecting = false;
    render();
  }
}

async function copyTextSafe(text) {
  const str = String(text || '');
  if (!str) return;
  try {
    if (navigator?.clipboard?.writeText) {
      await navigator.clipboard.writeText(str);
      showToast('已复制管理员修复命令');
      return;
    }
  } catch {
    // 降级使用 textarea 复制
  }
  const ta = document.createElement('textarea');
  ta.value = str;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand('copy');
    showToast('已复制管理员修复命令');
  } catch {
    showToast('自动复制失败，请手动选中命令复制');
  } finally {
    document.body.removeChild(ta);
  }
}

function renderBanners(st) {
  const banners = [];
  if (st.guestLock?.locked) {
    banners.push(`
      <div class="banner banner-danger">
        <div><strong>⚠️ 借机保护锁定中</strong>：当前电脑处于临时借机态，已拦截向 U 盘写入，避免把借机环境覆盖主包。</div>
      </div>
    `);
  }
  const fixCmd = state.permissionError?.fixCommand || st.selectedPocket?.permissionFixCommand;
  if (fixCmd) {
    const blockedPath = st.selectedPocket?.writeCheck?.blockedPath;
    banners.push(`
      <div class="banner banner-danger" style="flex-direction:column;align-items:stretch;">
        <div><strong>🔒 检测到 U 盘目录普通权限只读（NTFS ACL 限制）</strong>：该目录先前由管理员权限创建，导致当前客户端普通权限无法覆盖更新${blockedPath ? `（受阻路径：<span class="mono">${escapeHtml(blockedPath)}</span>）` : ''}。请以「管理员 PowerShell」执行一次下方命令永久放开读写（到他人电脑借机也会更顺畅）：</div>
        <div class="input-row" style="margin-top:4px;">
          <input class="input mono" readonly value="${escapeHtml(fixCmd)}" />
          <button class="btn btn-sm" data-action="copy-fix-cmd" data-cmd="${escapeHtml(fixCmd)}">复制修复命令</button>
        </div>
      </div>
    `);
  }
  const deltas = st.selectedPocket?.guestDeltas || [];
  if (deltas.length > 0) {
    banners.push(`
      <div class="banner banner-info">
        <div><strong>📦 发现 ${deltas.length} 份借机带回增量包</strong>（最新：${escapeHtml(deltas[0].fileName)}，${formatBytes(deltas[0].bytes)}）</div>
        <button class="btn btn-sm" data-action="goto-verify">预览并一键合并</button>
      </div>
    `);
  }
  return banners.join('');
}

function renderRecentSessionsCard(st) {
  if (st.guestLock?.locked) return '';
  const sessions = Array.isArray(st.recentActiveSessions) ? st.recentActiveSessions : [];
  if (sessions.length === 0) return '';

  const unrecordedCount = sessions.filter((s) => !s.hasRecentWorkspaceMemory).length;
  const badgeHtml =
    unrecordedCount > 0
      ? `<span class="badge badge-warn">${unrecordedCount} 条所在工作区近 24h 无新记忆</span>`
      : `<span class="badge badge-ok">共 ${sessions.length} 条 · 所在工作区均有近期记忆</span>`;

  return `
    <div class="card">
      <div class="card-head">
        <h3 class="card-title">近 24h 活跃会话提醒</h3>
        ${badgeHtml}
      </div>
      <div class="muted-text">临出门前一眼核对：若下方标黄会话中有尚未沉淀的决定或踩坑，可先让哈基秘书记入长期记忆再更新 U 盘。</div>
      <div class="session-list">
        ${sessions
          .map((s) => {
            const recorded = Boolean(s.hasRecentWorkspaceMemory);
            return `
              <div class="session-item ${recorded ? '' : 'session-item-warn'}">
                <div class="session-head">
                  <div class="session-meta">
                    <span class="badge badge-accent">${escapeHtml(s.workspace || 'global')}</span>
                    <span class="muted-text">${Number(s.turns) || 1} 轮 · ${escapeHtml(formatTimeAgo(s.updatedAt))}</span>
                  </div>
                  <span class="badge ${recorded ? 'badge-ok' : 'badge-warn'}">${recorded ? '近 24h 有记忆' : '近 24h 无新记忆'}</span>
                </div>
                <div class="session-preview">${escapeHtml(s.preview || '（无文本预览）')}</div>
              </div>
            `;
          })
          .join('')}
      </div>
      <div class="action-bar" style="margin-top:8px;">
        <button class="btn btn-sm" data-action="goto-manifest">${normalizeRecentL3DaysClient(st.manifest?.capture?.recentL3?.journalDays) > 0 ? '调整近期 L3 原话随行设置' : '去资产清单开启近期 L3 随行'}</button>
      </div>
    </div>
  `;
}

function renderGuestL3PullCard(st) {
  if (!st.guestLock?.locked) return '';
  const pocket = st.selectedPocket;
  const targetDir = state.selectedDestDir || st.guestLock?.pocketDir || '';
  const missingRclone = Boolean(pocket && pocket.exists && pocket.hasRuntimeRclone === false);
  const res = state.guestL3Result;

  const resultHtml = (() => {
    if (!res) return '';
    if (res.ok === false && !res.partial) {
      const sizeHint =
        res.code === 'SIZE_LIMIT_EXCEEDED' && res.plannedDownloadBytes
          ? `<div class="muted-text" style="margin-top:4px;color:inherit;">计划拉取 ${formatBytes(res.plannedDownloadBytes)}（安全上限 ${formatBytes(res.maxTotalBytes || 256 * 1024 * 1024)}，匹配 ${res.matchedCount || 0} 份分片）。请缩小日期范围或取消勾选 works 后重试。</div>`
          : '';
      return `
        <div class="banner banner-danger" style="margin-top:10px;flex-direction:column;align-items:stretch;">
          <div>❌ 拉取未完成：${escapeHtml(res.message || '未知错误')}</div>
          ${sizeHint}
        </div>
      `;
    }
    const bannerCls = res.partial ? 'banner-warn' : 'banner-ok';
    const titleText = res.partial
      ? `⚠️ 部分拉取完成：新拉取 ${res.pulledCount || 0} 份，但有 ${(res.failedShards || []).length} 份失败、${(res.conflicts || []).length} 份冲突`
      : (res.pulledCount || 0) > 0
        ? `✅ 已拉取 ${res.pulledCount} 份云端 L3 分片（${formatBytes(res.pulledBytes || 0)}），现可直接使用哈基秘书检索`
        : (res.cachedCount || 0) > 0 || (res.keptNewerLocalCount || 0) > 0
          ? `✅ 所选时段分片已在本地借机缓存就绪（命中缓存 ${res.cachedCount || 0} 份${res.keptNewerLocalCount ? `，保留更新本地随行 ${res.keptNewerLocalCount} 份` : ''}）`
          : `ℹ️ 云端在 ${escapeHtml(res.dateFrom || state.guestL3DateFrom)} ~ ${escapeHtml(res.dateTo || state.guestL3DateTo)} 未发现匹配的 L3 分片`;

    const pulledShards = Array.isArray(res.pulledShards) ? res.pulledShards : [];
    const warnings = Array.isArray(res.warnings) ? res.warnings : [];

    return `
      <div class="banner ${bannerCls}" style="margin-top:10px;flex-direction:column;align-items:stretch;">
        <div><strong>${titleText}</strong></div>
        <div class="kv-grid" style="margin-top:6px;">
          <div class="kv-box"><div class="kv-label">本次新拉取</div><div class="kv-val">${res.pulledCount || 0} 份 · ${formatBytes(res.pulledBytes || 0)}</div></div>
          <div class="kv-box"><div class="kv-label">命中本地缓存</div><div class="kv-val">${res.cachedCount || 0} 份</div></div>
          <div class="kv-box"><div class="kv-label">保留本地更新</div><div class="kv-val">${res.keptNewerLocalCount || 0} 份</div></div>
          <div class="kv-box"><div class="kv-label">云端匹配总数</div><div class="kv-val">${res.matchedCount || 0} 份</div></div>
        </div>
        ${
          res.cacheRoot
            ? `<div class="muted-text" style="margin-top:6px;color:inherit;">本地临时缓存位置：<span class="mono">${escapeHtml(res.cacheRoot)}</span>（借机结束执行清痕脚本时自动彻底清除）</div>`
            : ''
        }
        ${
          pulledShards.length > 0
            ? `<div class="delta-list" style="margin-top:6px;">
                ${pulledShards
                  .map(
                    (s) => `
                      <div class="delta-item">
                        <span class="badge badge-ok">${escapeHtml(s.book)}</span>
                        <div class="delta-item-body">
                          <span class="mono">${escapeHtml(s.relative)}</span>
                          <span class="muted-text"> · ${formatBytes(s.bytes)}</span>
                        </div>
                      </div>
                    `
                  )
                  .join('')}
              </div>`
            : ''
        }
        ${
          warnings.length > 0
            ? `<div style="margin-top:6px;color:var(--warn);font-size:12px;">⚠️ ${escapeHtml(warnings.join('；'))}</div>`
            : ''
        }
      </div>
    `;
  })();

  return `
    <div class="card">
      <div class="card-head">
        <h3 class="card-title">按日期临时拉取云端 L3 原话</h3>
        <span class="badge badge-accent">借机专属 · 凭据零落盘</span>
      </div>
      <div class="banner banner-info honest-notice">
        <div><strong>安全边界说明（诚实区分内存凭据与本地临时缓存）：</strong></div>
        <ul>
          <li><strong>凭据仅驻内存</strong>：U 盘主口令与云端 <code>rclone.conf</code> 仅在本次内存解密，经 U 盘自带 <code>runtime/rclone.exe --config NUL</code> 注入，绝不落盘、绝不记忆口令。</li>
          <li><strong>数据写入本地临时缓存</strong>：拉取的 L3 原话分片会暂存到本机 <span class="mono">~/.agy-memory/.guest-l3-cache/</span> 供哈基秘书检索，<strong>借机结束执行清痕脚本时自动彻底清除</strong>。</li>
        </ul>
      </div>
      ${
        missingRclone
          ? `<div class="banner banner-warn"><div>⚠️ 当前 U 盘缺少便携 <span class="mono">runtime/rclone.exe</span>，借机安全策略禁止调用宿主机 rclone。请回主力机勾选「携带便携运行时」刷新 U 盘后再使用。</div></div>`
          : ''
      }
      <div class="field-group" style="margin-bottom:8px;">
        <label class="field-label" for="guest-l3-pass-input">U 盘主口令（每次显式输入，绝不缓存）</label>
        <div class="input-row">
          <input id="guest-l3-pass-input" class="input" type="${state.showGuestL3Passphrase ? 'text' : 'password'}" placeholder="输入本次解密云端凭据的 U 盘主口令" value="${escapeHtml(state.guestL3Passphrase)}" />
          <button class="btn btn-sm" data-action="toggle-guest-l3-pass-vis">${state.showGuestL3Passphrase ? '隐藏' : '显示'}</button>
        </div>
      </div>
      <div class="form-grid-2">
        <div class="field-group">
          <label class="field-label" for="guest-l3-date-from">开始日期</label>
          <input id="guest-l3-date-from" class="input mono" type="date" value="${escapeHtml(state.guestL3DateFrom)}" />
        </div>
        <div class="field-group">
          <label class="field-label" for="guest-l3-date-to">结束日期</label>
          <input id="guest-l3-date-to" class="input mono" type="date" value="${escapeHtml(state.guestL3DateTo)}" />
        </div>
      </div>
      <div class="quick-range-bar">
        <span class="muted-text">快捷范围：</span>
        <button class="btn btn-sm" data-action="guest-l3-range" data-days="3">最近 3 天</button>
        <button class="btn btn-sm" data-action="guest-l3-range" data-days="7">最近 7 天</button>
        <button class="btn btn-sm" data-action="guest-l3-range" data-days="14">最近 14 天</button>
        <button class="btn btn-sm" data-action="guest-l3-range" data-days="30">最近 30 天</button>
      </div>
      <div class="sub-control-box">
        <div class="field-label" style="margin-bottom:2px;">拉取账册（单次安全上限 256 MB）</div>
        <label class="check-row"><input id="chk-guest-l3-journal" type="checkbox" ${state.guestL3IncludeJournal ? 'checked' : ''} /><span>对话原话日记（journal，推荐默认开启）</span></label>
        <label class="check-row"><input id="chk-guest-l3-works" type="checkbox" ${state.guestL3IncludeWorks ? 'checked' : ''} /><span>工具执行记录（works，体积较大，按需勾选）</span></label>
      </div>
      <div class="field-group" style="margin-bottom:10px;">
        <label class="field-label" for="guest-l3-device-id">指定设备过滤（可选，留空拉取全部设备）</label>
        <input id="guest-l3-device-id" class="input mono" placeholder="例如 DESKTOP-MAIN（留空表示全部设备）" value="${escapeHtml(state.guestL3DeviceId)}" />
      </div>
      ${
        targetDir
          ? `<div class="muted-text" style="margin-bottom:8px;">目标随身包：<span class="mono">${escapeHtml(targetDir)}</span></div>`
          : ''
      }
      <button class="btn btn-primary btn-lg" data-action="guest-pull-l3" ${state.guestL3Pulling || missingRclone ? 'disabled' : ''}>
        ${state.guestL3Pulling ? '正在通过内存凭据拉取云端 L3 分片...' : '按日期临时拉取云端 L3 原话'}
      </button>
      ${resultHtml}
    </div>
  `;
}

function renderSyncTab(st) {
  const drives = st.drives || [];
  const pocket = st.selectedPocket;
  const hasDrives = drives.length > 0;
  const canUseSavedPass =
    !state.forceManualPassphrase && (st.hasSavedPassphrase || st.hasSessionPassphrase);

  const customDirBlock = `
    <div style="margin-top:8px;">
      <button class="btn btn-sm" data-action="toggle-custom">${state.showCustomDest ? '收起自定义路径' : '手动指定目录（兼容移动固态盘）'}</button>
      ${
        state.showCustomDest
          ? `<div class="input-row" style="margin-top:8px;">
              <input id="custom-dest-input" class="input mono" placeholder="例如 E:\\AGY-Pocket" value="${escapeHtml(state.customDestInput || state.selectedDestDir)}" />
              <button class="btn btn-sm" data-action="apply-custom-dest">切换目录</button>
            </div>`
          : ''
      }
    </div>
  `;

  if (!hasDrives && !state.selectedDestDir) {
    return `
      <div class="empty-box">
        <div style="font-size:24px;margin-bottom:6px;">🔌</div>
        <div style="font-size:14px;font-weight:600;color:var(--fg-1);margin-bottom:4px;">还没有检测到插入 U 盘</div>
        <div class="muted-text" style="margin-bottom:12px;">请将随身哈基米 U 盘插到电脑上，然后点击下方按钮重新扫描。</div>
        <button class="btn btn-primary" data-action="refresh">重新扫描 U 盘</button>
        ${customDirBlock}
      </div>
      ${renderGuestL3PullCard(st)}
      ${renderRecentSessionsCard(st)}
    `;
  }

  const driveCardsHtml = hasDrives
    ? `<div class="drive-grid">
        ${drives
          .map((d) => {
            const active =
              state.selectedDestDir &&
              d.pocketDir.toLowerCase() === state.selectedDestDir.toLowerCase();
            const usedPct =
              d.sizeBytes > 0
                ? Math.min(100, Math.round(((d.sizeBytes - d.freeBytes) / d.sizeBytes) * 100))
                : 0;
            return `
              <button class="drive-card ${active ? 'active' : ''}" data-action="select-drive" data-dir="${escapeHtml(d.pocketDir)}">
                <div class="card-head" style="margin-bottom:4px;">
                  <strong>${escapeHtml(d.deviceId)} ${escapeHtml(d.volumeName)}</strong>
                  <span class="badge ${d.hasPocket ? 'badge-ok' : 'badge-accent'}">${d.hasPocket ? '已有随身包' : d.isRemovable ? '可移动 U 盘' : '移动/本地盘'}</span>
                </div>
                <div class="muted-text">可用 ${formatBytes(d.freeBytes)} / 共 ${formatBytes(d.sizeBytes)}</div>
                <div class="progress-track"><div class="progress-fill" style="width:${usedPct}%"></div></div>
                <div class="mono muted-text">${escapeHtml(d.pocketDir)}</div>
              </button>
            `;
          })
          .join('')}
      </div>`
    : `<div class="banner banner-warn"><div>未检测到可移动 U 盘，当前正在使用手动目录：<span class="mono">${escapeHtml(state.selectedDestDir)}</span></div></div>`;

  const changedList = pocket?.localChanges?.changedCategories || [];
  const healthCard = pocket
    ? `<div class="card">
        <div class="card-head">
          <h3 class="card-title">U 盘体检与差异对比</h3>
          <span class="badge ${(STATUS_BADGE[st.statusLevel] || STATUS_BADGE.fresh).cls}">${escapeHtml((STATUS_BADGE[st.statusLevel] || STATUS_BADGE.fresh).text)}</span>
        </div>
        <div class="muted-text">${escapeHtml(st.statusMessage)}</div>
        <div class="kv-grid">
          <div class="kv-box">
            <div class="kv-label">上次同步</div>
            <div class="kv-val">${pocket.lastPackedAt ? escapeHtml(formatTimeAgo(pocket.lastPackedAt)) : '尚未打包'}</div>
          </div>
          <div class="kv-box">
            <div class="kv-label">加密快照体积</div>
            <div class="kv-val">${pocket.hasSnapshot ? formatBytes(pocket.snapshotBytes) : '—'}</div>
          </div>
          <div class="kv-box">
            <div class="kv-label">打包条目数</div>
            <div class="kv-val">${pocket.meta?.entryCount ? `${pocket.meta.entryCount} 项` : pocket.hasSnapshot ? '已有旧包' : '—'}</div>
          </div>
          <div class="kv-box">
            <div class="kv-label">便携运行时</div>
            <div class="runtime-badge-list">
              <span class="badge ${pocket.hasRuntimeNode ? 'badge-ok' : 'badge-muted'}" title="便携 Node.js 运行时 (runtime/node.exe)">node ${pocket.hasRuntimeNode ? '✓' : '✗'}</span>
              <span class="badge ${pocket.hasRuntimeRclone ? 'badge-ok' : 'badge-muted'}" title="便携 rclone 云同步工具 (runtime/rclone.exe)">rclone ${pocket.hasRuntimeRclone ? '✓' : '✗'}</span>
              <span class="badge ${pocket.hasRuntimeGit ? 'badge-ok' : 'badge-muted'}" title="可选便携 MinGit，放置于 U 盘 runtime/git 即可离线使用">git ${pocket.hasRuntimeGit ? '✓' : '✗'}</span>
            </div>
          </div>
        </div>
        ${
          changedList.length > 0
            ? `<div style="margin-top:9px;">
                <div class="muted-text" style="margin-bottom:4px;">上次打包后本机有变动的资产：</div>
                <div class="change-group-list">
                  ${changedList
                    .map((c) => {
                      const files = Array.isArray(c.changedFiles) ? c.changedFiles : [];
                      const total = Number(c.changedCount || files.length || 0);
                      const overflow = total > files.length ? total - files.length : 0;
                      const filesHtml =
                        files.length > 0
                          ? `<ul class="change-file-list">${files
                              .map(
                                (f) =>
                                  `<li class="change-file-row"><span class="mono">${escapeHtml(f.path)}</span><span class="muted-text">${escapeHtml(formatTimeAgo(f.mtime))}</span></li>`
                              )
                              .join('')}${
                              overflow > 0
                                ? `<li class="change-file-more muted-text">另有 ${overflow} 个文件有改动</li>`
                                : ''
                            }</ul>`
                          : '';
                      return `<div class="change-group">
                        <div class="change-group-head">
                          <span class="badge badge-warn">${escapeHtml(c.label)}</span>
                          ${total > 0 ? `<span class="muted-text">${total} 个文件改动</span>` : ''}
                        </div>
                        ${filesHtml}
                      </div>`;
                    })
                    .join('')}
                </div>
              </div>`
            : ''
        }
      </div>`
    : '';

  const passphraseSection = canUseSavedPass
    ? `<div class="banner banner-ok" style="margin-bottom:8px;">
        <div>🔒 ${st.hasSavedPassphrase ? '已使用本机 Windows DPAPI 安全记住主口令' : '当前会话已记住主口令'}，可直接点击一键更新</div>
        <div style="display:flex;gap:6px;">
          <button class="btn btn-sm" data-action="manual-pass">临时重输</button>
          ${st.hasSavedPassphrase ? '<button class="btn btn-sm btn-danger" data-action="forget-pass">清除记住</button>' : ''}
        </div>
      </div>`
    : `<div style="margin-bottom:8px;">
        <div class="input-row">
          <input id="passphrase-input" class="input" type="${state.showPassphraseText ? 'text' : 'password'}" placeholder="输入用于加密 U 盘保险箱的主口令" value="${escapeHtml(state.passphraseInput)}" />
          <button class="btn btn-sm" data-action="toggle-pass-vis">${state.showPassphraseText ? '隐藏' : '显示'}</button>
        </div>
        ${
          st.dpapiSupported
            ? `<label class="check-row"><input id="chk-remember-pass" type="checkbox" ${state.rememberPassphrase ? 'checked' : ''} /><span>本机 Windows DPAPI 安全记住主口令（仅当前电脑本账户可解，绝不存明文）</span></label>`
            : ''
        }
      </div>`;

  const driveGuardAlert = state.systemDriveBlockedMessage
    ? `<div class="banner banner-danger" style="margin-top:8px;">
        <div><strong>⛔ 已阻止写入系统盘</strong>：${escapeHtml(state.systemDriveBlockedMessage)}</div>
      </div>`
    : state.fixedDriveConfirmMessage
      ? `<div class="banner banner-warn" style="margin-top:8px;">
          <div><strong>⚠️ 检测到固定磁盘</strong>：${escapeHtml(state.fixedDriveConfirmMessage)}</div>
          <button class="btn btn-sm btn-danger" data-action="force-sync-fixed-drive">确认写入该固定盘/移动固态盘</button>
        </div>`
      : '';

  const mismatchAlert = state.passphraseMismatch
    ? `<div class="banner banner-warn" style="margin-top:8px;">
        <div><strong>⚠️ 主口令与 U 盘旧保险箱不匹配</strong>：请先核对是否输错；如果确定要换新口令，可点右侧强制重加密覆盖。</div>
        <button class="btn btn-sm btn-danger" data-action="force-sync-new-pass">确认使用新口令覆盖</button>
      </div>`
    : state.vaultCorruptedMessage
      ? `<div class="banner banner-danger" style="margin-top:8px;">
          <div><strong>⚠️ U 盘旧保险箱异常</strong>：${escapeHtml(state.vaultCorruptedMessage)}</div>
          <button class="btn btn-sm btn-danger" data-action="force-sync-new-pass">确认使用新口令覆盖</button>
        </div>`
      : '';

  const syncSuccessCard = state.syncResult?.ok
    ? `<div class="banner banner-ok" style="margin-top:10px;">
        <div>
          <strong>✅ 已成功更新 U 盘</strong>：共打包 ${state.syncResult.entryCount} 个条目（${formatBytes(state.syncResult.snapshotBytes)}）
          ${(state.syncResult.warnings || []).length > 0 ? `<div style="margin-top:3px;">提示：${escapeHtml(state.syncResult.warnings.join('；'))}</div>` : ''}
        </div>
      </div>`
    : '';

  const isFirstPack = !pocket?.hasVault || !pocket?.hasSnapshot;
  const canEject = Boolean(pocket?.drive?.isRemovable);

  return `
    <div class="card">
      <div class="card-head">
        <h3 class="card-title">目标 U 盘 / 随身目录</h3>
        <span class="muted-text">共 ${drives.length} 个可用盘</span>
      </div>
      ${driveCardsHtml}
      ${customDirBlock}
    </div>
    ${renderGuestL3PullCard(st)}
    ${healthCard}
    ${renderRecentSessionsCard(st)}
    <div class="card">
      <div class="card-head">
        <h3 class="card-title">${isFirstPack ? '首次打包到 U 盘' : '一键同步更新 U 盘'}</h3>
        <span class="mono muted-text">${escapeHtml(state.selectedDestDir)}</span>
      </div>
      ${passphraseSection}
      <label class="check-row"><input id="chk-with-runtime" type="checkbox" ${state.withRuntime ? 'checked' : ''} /><span>携带便携运行时（node.exe${st.rcloneExeFound ? ' + rclone.exe' : ''}，保留已有便携 git，同版本自动跳过）</span></label>
      <label class="check-row"><input id="chk-use-gh" type="checkbox" ${state.useGhToken ? 'checked' : ''} /><span>从本机 gh CLI 加密刷新 GitHub 令牌（${st.ghReady ? 'gh 已就绪 ✓' : '当前未检测到 gh 令牌，将保留旧包或仅离线包'}）</span></label>
      <div style="margin-top:10px;">
        <button class="btn btn-primary btn-lg" data-action="sync" ${state.syncing || st.guestLock?.locked ? 'disabled' : ''}>
          ${state.syncing ? '正在加密打包同步到 U 盘...' : isFirstPack ? '一键初始化并备份到 U 盘' : '一键更新 U 盘'}
        </button>
      </div>
      ${driveGuardAlert}
      ${mismatchAlert}
      ${syncSuccessCard}
      <div class="action-bar">
        <button class="btn btn-sm" data-action="open-dir" ${!pocket?.exists ? 'disabled' : ''}>打开 U 盘目录</button>
        <button class="btn btn-sm" data-action="eject-drive" ${!canEject || state.ejecting ? 'disabled' : ''}>${state.ejecting ? '弹出中...' : '安全弹出 U 盘'}</button>
        <button class="btn btn-sm" data-action="goto-verify" ${!pocket?.hasVault ? 'disabled' : ''}>出门前验包</button>
      </div>
    </div>
  `;
}

function renderManifestTab(st) {
  const m = st.manifest;
  const assets = st.localAssets || {};
  const plugins = assets.plugins || [];
  const extraDirs = m.capture?.extraDataDirs || [];
  const clientPrefsEnabled = m.capture?.clientPrefs?.enabled !== false;
  const recentL3Days = normalizeRecentL3DaysClient(m.capture?.recentL3?.journalDays);
  const recentL3IncludeWorks = recentL3Days > 0 && m.capture?.recentL3?.includeWorks === true;
  const guestLocked = Boolean(st.guestLock?.locked);

  return `
    <form id="manifest-form" class="card">
      <div class="card-head">
        <h3 class="card-title">个人资产打包清单</h3>
        <span class="badge ${st.manifestExists ? 'badge-ok' : 'badge-warn'}">${st.manifestExists ? '已初始化' : '未落盘（首次保存或打包将自动生成）'}</span>
      </div>
      <label class="check-row">
        <input type="checkbox" name="configJson" ${m.capture?.configJson ? 'checked' : ''} />
        <div><strong>客户端设置 (config.json)</strong><div class="muted-text">${assets.configJson ? '本机已检测到' : '本机暂无'}</div></div>
      </label>
      <label class="check-row">
        <input type="checkbox" name="clientPrefsEnabled" ${clientPrefsEnabled ? 'checked' : ''} />
        <div>
          <strong>客户端习惯偏好 (app_storage.json 白名单)</strong>
          <div class="muted-text">${assets.clientPrefs ? '本机已检测到 app_storage.json' : '本机暂无 app_storage.json'}（仅同步后台运行、防休眠、快捷键、字体与对比度等 7 项白名单，绝不带走登录态）</div>
        </div>
      </label>
      <label class="check-row">
        <input type="checkbox" name="mcpConfig" ${m.capture?.mcpConfig ? 'checked' : ''} />
        <div><strong>全局 MCP 配置 (mcp_config.json)</strong><div class="muted-text">打包时自动抽离本机绝对路径占位符</div></div>
      </label>
      <label class="check-row">
        <input type="checkbox" name="plugins" ${m.capture?.plugins ? 'checked' : ''} />
        <div>
          <strong>已安装插件目录（共 ${plugins.length} 个）</strong>
          <div class="pill-list">${plugins.map((p) => `<span class="badge">${escapeHtml(p)}</span>`).join('') || '<span class="muted-text">无</span>'}</div>
        </div>
      </label>
      <label class="check-row">
        <input type="checkbox" name="memoryData" ${m.capture?.memoryData ? 'checked' : ''} />
        <div><strong>哈基秘书记忆账本 (~/.agy-memory)</strong><div class="muted-text">远程仓库：${escapeHtml(assets.memoryRepo || m.repos?.memoryData?.repo || '未配置（仅离线快照）')}</div></div>
      </label>
      <div class="sub-control-box">
        <div class="select-row">
          <div>
            <strong>近期 L3 原话随行携带</strong>
            <div class="muted-text">按本地自然日加密打包至 U 盘（单片 ≤ 32 MB、总量 ≤ 256 MB），出门离线可读</div>
          </div>
          <select id="sel-recent-l3-days" name="recentL3JournalDays" class="input select-inline">
            <option value="0" ${recentL3Days === 0 ? 'selected' : ''}>关闭（默认，借机按需云端拉取）</option>
            <option value="3" ${recentL3Days === 3 ? 'selected' : ''}>最近 3 天对话原话 (journal)</option>
            <option value="7" ${recentL3Days === 7 ? 'selected' : ''}>最近 7 天对话原话 (journal)</option>
          </select>
        </div>
        <label id="row-recent-l3-works" class="check-row ${recentL3Days === 0 ? 'check-row-disabled' : ''}" style="padding-bottom:0;margin-top:4px;">
          <input id="chk-recent-l3-works" type="checkbox" name="recentL3IncludeWorks" ${recentL3IncludeWorks ? 'checked' : ''} ${recentL3Days === 0 ? 'disabled' : ''} />
          <span>同时随行工具执行记录（works，体积较大，默认关闭）</span>
        </label>
      </div>
      <div class="kv-box" style="margin:6px 0;">
        <div class="kv-label">额外插件数据目录（自动纳管增删与借机清痕）</div>
        <div class="pill-list">${extraDirs.map((x) => `<span class="badge badge-accent">${escapeHtml(x.dirName)}</span>`).join('') || '<span class="muted-text">无</span>'}</div>
      </div>
      <label class="check-row">
        <input type="checkbox" name="rcloneEnabled" ${m.capture?.rclone?.enabled ? 'checked' : ''} />
        <div><strong>rclone 云备配置</strong><div class="muted-text">${assets.rcloneConf ? '本机已检测到 rclone.conf（仅永久换机模式写入）' : '本机未检测到 rclone.conf'}</div></div>
      </label>
      <label class="check-row">
        <input type="checkbox" name="localizationEnabled" ${m.capture?.localization?.enabled ? 'checked' : ''} />
        <div><strong>Antigravity 客户端补丁套件</strong><div class="muted-text">${assets.localization ? '本机已检测到客户端补丁目录（借机模式默认跳过）' : '本机未检测到'}</div></div>
      </label>
      <label class="check-row">
        <input type="checkbox" name="scheduledTaskEnabled" ${m.capture?.scheduledTask?.enabled ? 'checked' : ''} />
        <div><strong>永久换机后自动注册每日冷备计划任务</strong><div class="muted-text">每日 ${escapeHtml(m.capture?.scheduledTask?.time || '22:00')} 备份</div></div>
      </label>
      <div class="action-bar">
        <button type="button" class="btn btn-primary" data-action="save-manifest" ${state.savingManifest || guestLocked ? 'disabled' : ''}>${state.savingManifest ? '保存中...' : guestLocked ? '借机锁定态不可修改清单' : '保存资产清单'}</button>
      </div>
    </form>
  `;
}

function renderVerifyTab(st) {
  const pocket = st.selectedPocket;
  const v = state.verifyResult;
  const deltas = pocket?.guestDeltas || [];
  const mergedDeltas = pocket?.mergedDeltas || [];
  const mergedBytes = pocket?.mergedDeltasBytes || 0;
  const dp = state.deltaPreview;
  const dm = state.deltaMergeResult;
  const busyDelta = state.previewingDeltas || state.mergingDeltas;

  const previewSection = (() => {
    if (!dp) return '';
    if (dp.ok === false) {
      return `<div class="banner banner-danger" style="margin-top:8px;"><div>❌ 预览失败：${escapeHtml(dp.message || '未知错误')}</div></div>`;
    }
    if (dp.empty) {
      return `<div class="muted-text" style="margin-top:8px;">当前没有待合并的借机增量包。</div>`;
    }
    const s = dp.summary || {};
    const items = dp.previewItems || [];
    const noWrites = (s.totalAdd || 0) === 0 && (s.totalUpdate || 0) === 0;
    return `
      <div style="margin-top:10px;">
        <div class="kv-grid">
          <div class="kv-box"><div class="kv-label">新增记忆/事件</div><div class="kv-val">${(s.memoryRecordsAdd || 0) + (s.memoryEventsAdd || 0)} 条${s.journalAdd ? ` · 日记 +${s.journalAdd}` : ''}</div></div>
          <div class="kv-box"><div class="kv-label">项目/偏好</div><div class="kv-val">+${(s.projectsAdd || 0) + (s.preferencesAdd || 0)} · ~${(s.projectsUpdate || 0) + (s.preferencesUpdate || 0)}</div></div>
          <div class="kv-box"><div class="kv-label">主题页/随笔</div><div class="kv-val">+${(s.topicsAdd || 0) + (s.scratchpadAdd || 0)} · ~${(s.topicsUpdate || 0) + (s.scratchpadUpdate || 0)}</div></div>
          <div class="kv-box"><div class="kv-label">幂等跳过重复</div><div class="kv-val">${s.totalSkip || 0} 项${s.conflictsKeptLocal ? `（冲突保留 ${s.conflictsKeptLocal}）` : ''}</div></div>
        </div>
        ${
          noWrites
            ? '<div class="banner banner-info" style="margin-top:8px;"><div>增量包内条目已全部存在于主力机（无新内容需写入），点击「一键合并归巢」将直接归档该增量包。</div></div>'
            : ''
        }
        ${
          items.length > 0
            ? `<div class="delta-list">
                ${items
                  .map((it) => {
                    const cls =
                      it.action === 'add'
                        ? 'badge-ok'
                        : it.action === 'update'
                          ? 'badge-accent'
                          : 'badge-warn';
                    const txt =
                      it.action === 'add' ? '新增' : it.action === 'update' ? '更新' : '保留';
                    return `
                      <div class="delta-item">
                        <span class="badge ${cls}">${txt}</span>
                        <div class="delta-item-body">
                          <div>${escapeHtml(it.label)}</div>
                          ${it.detail ? `<div class="muted-text">${escapeHtml(it.detail)}</div>` : ''}
                        </div>
                      </div>
                    `;
                  })
                  .join('')}
                ${dp.truncatedCount > 0 ? `<div class="muted-text" style="padding:4px 0;">另有 ${dp.truncatedCount} 项未展开...</div>` : ''}
              </div>`
            : ''
        }
      </div>
    `;
  })();

  const mergeResultSection = (() => {
    if (!dm) return '';
    if (dm.ok === false) {
      return `<div class="banner banner-danger" style="margin-top:8px;"><div>❌ 合并未完成：${escapeHtml(dm.message || '未知错误')}</div></div>`;
    }
    const s = dm.summary || {};
    const prunedCount = dm.prunedMerged?.removedFiles?.length || 0;
    const backupCount = dm.backupsCreated?.length || 0;
    const gitMsg = dm.gitSync?.message ? `Git 同步：${dm.gitSync.message}` : '';
    return `
      <div class="banner banner-ok" style="margin-top:10px;flex-direction:column;align-items:stretch;">
        <div>
          <strong>✅ 已完成借机增量合并归巢</strong>：新增 ${s.totalAdd || 0} 项、更新 ${s.totalUpdate || 0} 项、跳过重复 ${s.totalSkip || 0} 项；已归档 ${(dm.archivedFiles || []).length} 份${prunedCount > 0 ? `，自动轮转清理 ${prunedCount} 份旧归档` : ''}${backupCount > 0 ? `，覆盖前留存 ${backupCount} 份 .pre-merge.bak` : ''}。
        </div>
        ${gitMsg ? `<div class="muted-text" style="margin-top:4px;color:inherit;">${escapeHtml(gitMsg)}</div>` : ''}
        ${(dm.warnings || []).length > 0 ? `<div style="margin-top:4px;color:var(--warn);">⚠️ ${escapeHtml(dm.warnings.join('；'))}</div>` : ''}
        <div class="action-bar" style="margin-top:6px;">
          <button class="btn btn-sm" data-action="goto-sync">顺手刷新 U 盘快照</button>
        </div>
      </div>
    `;
  })();

  return `
    <div class="card">
      <div class="card-head">
        <h3 class="card-title">出门前只读验包</h3>
        <span class="mono muted-text">${escapeHtml(state.selectedDestDir || '未选中目录')}</span>
      </div>
      <div class="muted-text" style="margin-bottom:8px;">解密验证主口令与所有快照文件的 SHA-256 完整性，只读检查、不修改任何文件。</div>
      <div class="input-row" style="margin-bottom:8px;">
        <input id="verify-pass-input" class="input" type="password" placeholder="${st.hasSavedPassphrase || st.hasSessionPassphrase ? '留空将直接复用已记住的主口令，或在此输入新口令测试' : '输入主口令进行只读验包 / 解密增量'}" value="${escapeHtml(state.verifyPassphraseInput)}" />
        <button class="btn btn-primary" data-action="verify" ${state.verifying || !pocket?.hasVault ? 'disabled' : ''}>${state.verifying ? '校验中...' : '开始验包'}</button>
      </div>
      ${
        v && v.ok === false && !v.vaultOk
          ? `<div class="banner banner-danger"><div>❌ 验包失败：${escapeHtml(v.error)}</div></div>`
          : ''
      }
      ${
        v && v.vaultOk
          ? `${
              v.failedDeltaCount > 0
                ? `<div class="banner banner-warn"><div>⚠️ 主快照通过（${v.entryCount} 个文件 SHA-256 完整），但有 ${v.failedDeltaCount} 份借机增量解密失败！</div></div>`
                : `<div class="banner banner-ok"><div>✅ 验包通过：全部 ${v.entryCount} 个文件 SHA-256 完整，口令正确！</div></div>`
            }
             <div class="kv-grid">
               <div class="kv-box"><div class="kv-label">打包时间</div><div class="kv-val">${escapeHtml(formatTimeAgo(v.packedAt))}</div></div>
               <div class="kv-box"><div class="kv-label">来源主机</div><div class="kv-val">${escapeHtml(v.sourceHost || '—')}</div></div>
               <div class="kv-box"><div class="kv-label">记忆与随行 L3</div><div class="kv-val">${v.memoryFileCount} 个${v.recentL3FileCount ? ` · L3 ${v.recentL3FileCount} 片` : ''}</div></div>
               <div class="kv-box"><div class="kv-label">凭证与客户端偏好</div><div class="kv-val">GH ${v.hasGithubToken ? '✓' : '✗'} · rclone ${v.hasRcloneConf ? '✓' : '✗'} · 偏好 ${v.hasClientPrefs ? '✓' : '✗'}</div></div>
             </div>
             <div style="margin-top:8px;">
               <div class="muted-text">包内插件 (${(v.plugins || []).length} 个)：</div>
               <div class="pill-list">${(v.plugins || []).map((p) => `<span class="badge">${escapeHtml(p)}</span>`).join('')}</div>
             </div>`
          : ''
      }
    </div>
    <div class="card">
      <div class="card-head">
        <h3 class="card-title">借机增量合并归巢 (guest-delta)</h3>
        <span class="badge ${deltas.length > 0 ? 'badge-accent' : ''}">${deltas.length} 份待合并</span>
      </div>
      ${
        deltas.length === 0
          ? '<div class="muted-text">当前 U 盘中没有待合并的借机增量包。</div>'
          : `${deltas
              .map((d) => {
                const rep = v?.deltaReports?.find((r) => r.fileName === d.fileName);
                return `
                  <div class="kv-box" style="margin-bottom:6px;">
                    <div class="card-head" style="margin-bottom:2px;">
                      <strong class="mono">${escapeHtml(d.fileName)}</strong>
                      <span class="muted-text">${formatBytes(d.bytes)}</span>
                    </div>
                    ${
                      rep
                        ? rep.ok
                          ? `<div class="muted-text">来自主机：${escapeHtml(rep.fromGuestHost || '未知')} · 共 ${rep.entryCount} 个文件</div>`
                          : `<div style="color:var(--danger);font-size:12px;">解密失败：${escapeHtml(rep.error)}</div>`
                        : '<div class="muted-text">支持先只读预览差异，或直接一键去重合并回主力机。</div>'
                    }
                  </div>
                `;
              })
              .join('')}
             <label class="check-row"><input id="chk-merge-git-push" type="checkbox" ${state.autoGitPushOnMerge ? 'checked' : ''} /><span>合并后自动 git push 同步 ~/.agy-memory 远端记忆仓（失败不回滚本地数据）</span></label>
             <div class="action-bar">
               <button class="btn" data-action="preview-deltas" ${busyDelta ? 'disabled' : ''}>${state.previewingDeltas ? '正在解析差异...' : '预览差异（只读）'}</button>
               <button class="btn btn-primary" data-action="merge-deltas" ${busyDelta || st.guestLock?.locked ? 'disabled' : ''}>${state.mergingDeltas ? '正在合并归巢...' : '一键合并归巢（归档保留最近 10 份）'}</button>
             </div>`
      }
      ${previewSection}
      ${mergeResultSection}
      <div class="kv-box" style="margin-top:10px;">
        <div class="card-head" style="margin-bottom:2px;">
          <span class="kv-label">历史已合并归档 (vault/merged/ · 自动轮转保留最近 10 份)</span>
          <span class="muted-text">${mergedDeltas.length} 份 · ${formatBytes(mergedBytes)}</span>
        </div>
        ${
          mergedDeltas.length > 0
            ? `<div class="action-bar" style="margin-top:6px;">
                 <button class="btn btn-sm btn-danger" data-action="clean-merged-deltas" ${state.cleaningMerged ? 'disabled' : ''}>${state.cleaningMerged ? '清理中...' : '清空历史归档'}</button>
               </div>`
            : '<div class="muted-text">暂无历史归档堆积。</div>'
        }
      </div>
    </div>
  `;
}

function render() {
  const root = document.getElementById('root');
  if (!root) return;
  const st = state.status;
  const badge = st ? STATUS_BADGE[st.statusLevel] || STATUS_BADGE.fresh : null;

  const headerHtml = `
    <header class="header">
      <div>
        <h1 class="brand-title">随身哈基米 · AGY Pocket</h1>
        <div class="brand-sub">U 盘加密随身同步与出门体检中心</div>
      </div>
      <div style="display:flex;align-items:center;gap:6px;">
        ${badge ? `<span class="badge ${badge.cls}">${escapeHtml(badge.text)}</span>` : ''}
        <button class="btn btn-sm" data-action="refresh" ${state.loading ? 'disabled' : ''}>${state.loading ? '扫描中...' : '刷新扫描'}</button>
      </div>
    </header>
    <nav class="tabs">
      ${TABS.map((t) => `<button class="tab-btn ${state.activeTab === t.id ? 'active' : ''}" data-action="tab" data-tab="${t.id}">${escapeHtml(t.label)}</button>`).join('')}
    </nav>
  `;

  let bodyHtml = '';
  if (state.error) {
    bodyHtml = `<div class="empty-box">${escapeHtml(state.error)}<div style="margin-top:10px;"><button class="btn btn-sm" data-action="refresh">重试</button></div></div>`;
  } else if (!st) {
    bodyHtml = '<div class="empty-box">正在探测本机 U 盘与随身配置...</div>';
  } else {
    bodyHtml =
      renderBanners(st) +
      (state.activeTab === 'sync'
        ? renderSyncTab(st)
        : state.activeTab === 'manifest'
          ? renderManifestTab(st)
          : renderVerifyTab(st));
  }

  root.innerHTML = `${headerHtml}${bodyHtml}<div id="toast-box" class="toast hidden"></div>`;
  renderToast();
}

function bindEvents() {
  const root = document.getElementById('root');
  if (!root) return;

  root.addEventListener('input', (ev) => {
    const t = ev.target;
    if (t.id === 'passphrase-input') state.passphraseInput = t.value;
    if (t.id === 'verify-pass-input') state.verifyPassphraseInput = t.value;
    if (t.id === 'custom-dest-input') state.customDestInput = t.value;
    if (t.id === 'guest-l3-pass-input') state.guestL3Passphrase = t.value;
    if (t.id === 'guest-l3-date-from') state.guestL3DateFrom = t.value;
    if (t.id === 'guest-l3-date-to') state.guestL3DateTo = t.value;
    if (t.id === 'guest-l3-device-id') state.guestL3DeviceId = t.value;
  });

  root.addEventListener('change', (ev) => {
    const t = ev.target;
    if (t.id === 'chk-remember-pass') state.rememberPassphrase = t.checked;
    if (t.id === 'chk-with-runtime') state.withRuntime = t.checked;
    if (t.id === 'chk-use-gh') state.useGhToken = t.checked;
    if (t.id === 'chk-merge-git-push') state.autoGitPushOnMerge = t.checked;
    if (t.id === 'chk-guest-l3-journal') state.guestL3IncludeJournal = t.checked;
    if (t.id === 'chk-guest-l3-works') state.guestL3IncludeWorks = t.checked;
    if (t.id === 'guest-l3-date-from') state.guestL3DateFrom = t.value;
    if (t.id === 'guest-l3-date-to') state.guestL3DateTo = t.value;
    if (t.id === 'sel-recent-l3-days') {
      const days = normalizeRecentL3DaysClient(t.value);
      const worksChk = typeof document !== 'undefined' ? document.getElementById('chk-recent-l3-works') : null;
      const worksRow = typeof document !== 'undefined' ? document.getElementById('row-recent-l3-works') : null;
      if (worksChk) {
        worksChk.disabled = days === 0;
        if (days === 0) worksChk.checked = false;
      }
      if (worksRow && worksRow.classList) {
        worksRow.classList.toggle('check-row-disabled', days === 0);
      }
    }
  });

  root.addEventListener('click', (ev) => {
    const btn = ev.target.closest('[data-action]');
    if (!btn) return;
    const action = btn.dataset.action;

    if (action === 'tab') {
      state.activeTab = btn.dataset.tab;
      render();
    } else if (action === 'refresh') {
      refreshStatus(undefined, true);
    } else if (action === 'select-drive') {
      switchSelectedDestDir(btn.dataset.dir || '');
      refreshStatus(state.selectedDestDir);
    } else if (action === 'copy-fix-cmd') {
      copyTextSafe(btn.dataset.cmd || '');
    } else if (action === 'toggle-custom') {
      state.showCustomDest = !state.showCustomDest;
      render();
    } else if (action === 'apply-custom-dest') {
      const val = (state.customDestInput || '').trim();
      if (!val) {
        showToast('请输入有效目录路径');
        return;
      }
      switchSelectedDestDir(val);
      refreshStatus(val);
    } else if (action === 'toggle-pass-vis') {
      state.showPassphraseText = !state.showPassphraseText;
      render();
    } else if (action === 'toggle-guest-l3-pass-vis') {
      state.showGuestL3Passphrase = !state.showGuestL3Passphrase;
      render();
    } else if (action === 'guest-l3-range') {
      const range = getDefaultGuestL3Range(Number(btn.dataset.days) || 7);
      state.guestL3DateFrom = range.dateFrom;
      state.guestL3DateTo = range.dateTo;
      render();
    } else if (action === 'guest-pull-l3') {
      runGuestPullL3();
    } else if (action === 'manual-pass') {
      state.forceManualPassphrase = true;
      render();
    } else if (action === 'forget-pass') {
      forgetSavedPassphrase();
    } else if (action === 'sync') {
      runSync(false, false);
    } else if (action === 'force-sync-new-pass') {
      runSync(true, false);
    } else if (action === 'force-sync-fixed-drive') {
      runSync(false, true);
    } else if (action === 'open-dir') {
      openPocketFolder();
    } else if (action === 'eject-drive') {
      ejectCurrentDrive();
    } else if (action === 'goto-verify') {
      state.activeTab = 'verify';
      render();
    } else if (action === 'goto-manifest') {
      state.activeTab = 'manifest';
      render();
    } else if (action === 'goto-sync') {
      state.activeTab = 'sync';
      render();
    } else if (action === 'verify') {
      runVerify();
    } else if (action === 'preview-deltas') {
      runDeltaPreview();
    } else if (action === 'merge-deltas') {
      runDeltaMerge();
    } else if (action === 'clean-merged-deltas') {
      runCleanMergedDeltas();
    } else if (action === 'save-manifest') {
      saveManifestToggles();
    }
  });
}

async function bootstrap() {
  bindEvents();
  render();

  app.ontoolinput = ({ arguments: args }) => {
    if (!args || typeof args !== 'object') return;
    if (args.tab && TABS.some((t) => t.id === args.tab)) {
      state.activeTab = args.tab;
    }
    if (typeof args.destDir === 'string' && args.destDir.trim()) {
      const nextInputDir = args.destDir.trim();
      if (nextInputDir.toLowerCase() !== (state.selectedDestDir || '').toLowerCase()) {
        switchSelectedDestDir(nextInputDir);
      }
    }
    render();
  };

  app.ontoolresult = (result) => {
    const payload = extractPayload(result);
    if (!payload) return;
    if (state.fallbackTimer) {
      clearTimeout(state.fallbackTimer);
      state.fallbackTimer = null;
    }
    if (payload.initialTab && TABS.some((t) => t.id === payload.initialTab)) {
      state.activeTab = payload.initialTab;
    }
    if (payload.initialStatus) {
      state.hydrated = true;
      applyStatus(payload.initialStatus);
      render();
      if (
        !payload.initialStatus.guestLock?.locked &&
        (!Array.isArray(payload.initialStatus.recentActiveSessions) ||
          payload.initialStatus.recentActiveSessions.length === 0)
      ) {
        schedulePrivateStatusHydrate();
      }
    }
  };

  app.ontoolcancelled = ({ reason }) => {
    state.loading = false;
    state.syncing = false;
    state.verifying = false;
    state.previewingDeltas = false;
    state.mergingDeltas = false;
    state.cleaningMerged = false;
    state.guestL3Pulling = false;
    showToast(reason ? `已取消：${reason}` : '操作已取消');
    render();
  };

  app.onhostcontextchanged = (ctx) => {
    applyHostCtx(ctx);
  };

  app.onteardown = async () => {
    stopFocusRefresh();
    stopPrivateRefresh();
    state.passphraseInput = '';
    state.verifyPassphraseInput = '';
    state.guestL3Passphrase = '';
    if (state.fallbackTimer && typeof clearTimeout === 'function') {
      clearTimeout(state.fallbackTimer);
      state.fallbackTimer = null;
    }
    return {};
  };

  try {
    await app.connect();
    applyHostCtx(app.getHostContext());
    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') {
          scheduleFocusRefresh();
        }
      });
    }
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('focus', scheduleFocusRefresh);
    }
    if (!state.hydrated && !state.status) {
      state.fallbackTimer = setTimeout(() => {
        state.fallbackTimer = null;
        if (!state.hydrated && !state.status) {
          refreshStatus(undefined, true);
        }
      }, 600);
    }
  } catch (err) {
    state.loading = false;
    state.error = err?.message || '连接 Antigravity 宿主失败，请刷新重试';
    render();
  }
}

bootstrap();
