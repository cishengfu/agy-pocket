#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { ejectRemovableDrive, openFolderInExplorer } from '../lib/drives.mjs';
import {
  buildPanelStatusAsync,
  cleanMergedDeltasFromPanel,
  forgetPassphraseFromPanel,
  invalidatePanelCache,
  mergeGuestDeltasFromPanel,
  previewGuestDeltasFromPanel,
  pullCloudL3ForGuestFromPanel,
  readGuestLockInfo,
  saveManifestFromPanel,
  syncPocketFromPanel,
  verifyPocketVault,
} from '../lib/panel-service.mjs';

const PANEL_URI = 'ui://agy-pocket/panel.html';
const PANEL_MIME = 'text/html;profile=mcp-app';
const DEFAULT_PANEL_HTML_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../ui/pocket.html'
);

const PKG_VERSION = (() => {
  try {
    const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    return pkg.version || '0.5.2';
  } catch {
    return '0.5.2';
  }
})();

let sessionPassphrase = '';

function readPanelHtml() {
  const overridePath = process.env.AGY_POCKET_APP_HTML?.trim();
  const targetPath = overridePath ? path.resolve(overridePath) : DEFAULT_PANEL_HTML_PATH;
  if (!fs.existsSync(targetPath)) {
    throw new Error(`未找到随身哈基米面板 HTML 文件：${targetPath}（请先运行 npm run build:ui）`);
  }
  return fs.readFileSync(targetPath, 'utf8');
}

const SERVER_INFO = {
  name: 'agy-pocket',
  version: PKG_VERSION,
};

const TOOLS = [
  {
    name: 'pocket_panel',
    title: '随身哈基米 · U盘控制中心',
    description:
      '打开随身哈基米可视化侧边栏/控制面板：自动探测已插入 U 盘、对比本机新改动、一键加密更新 U 盘、出门前只读验包、可视化配置资产清单并查看借机带回增量包。所有参数均可选。',
    inputSchema: {
      type: 'object',
      properties: {
        tab: {
          type: 'string',
          enum: ['sync', 'manifest', 'verify'],
          description: '可选初始标签页：sync（U盘同步）/ manifest（资产清单）/ verify（验包与增量）。',
        },
        destDir: {
          type: 'string',
          description: '可选目标 U 盘随身包路径（如 U 盘根目录下的 AGY-Pocket）。',
        },
      },
    },
    _meta: {
      ui: {
        resourceUri: PANEL_URI,
      },
      'com.google.antigravity/ui': {
        entrypoints: [
          { type: 'aux_pane', title: '随身哈基米 · U盘控制' },
          { type: 'global', title: '随身哈基米' },
        ],
      },
    },
  },
  {
    name: 'pocket_status',
    description:
      '只读查询当前 U 盘插入情况、上次加密同步时间、本机是否有未同步改动、借机锁定态及借机增量包数量（绝不返回口令或密钥）。',
    inputSchema: {
      type: 'object',
      properties: {
        destDir: {
          type: 'string',
          description: '可选指定目标随身包目录。',
        },
      },
    },
  },
  {
    name: 'pocket_ui_status',
    description: '（仅面板调用）扫描 U 盘并返回完整无敏感状态快照。',
    inputSchema: {
      type: 'object',
      properties: {
        destDir: { type: 'string' },
        force: { type: 'boolean' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pocket_ui_sync',
    description: '（仅面板调用）执行一键更新/加密备份到 U 盘。',
    inputSchema: {
      type: 'object',
      properties: {
        destDir: { type: 'string' },
        passphrase: { type: 'string' },
        rememberPassphrase: { type: 'boolean' },
        withRuntime: { type: 'boolean' },
        useGhToken: { type: 'boolean' },
        allowPassphraseChange: { type: 'boolean' },
        allowFixedDrive: { type: 'boolean' },
        forceInGuestMode: { type: 'boolean' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pocket_ui_verify',
    description: '（仅面板调用）出门前只读验包：验证口令、SHA-256 完整性与增量包清单。',
    inputSchema: {
      type: 'object',
      properties: {
        destDir: { type: 'string' },
        passphrase: { type: 'string' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pocket_ui_save_manifest',
    description: '（仅面板调用）保存资产清单开关勾选。',
    inputSchema: {
      type: 'object',
      properties: {
        configJson: { type: 'boolean' },
        mcpConfig: { type: 'boolean' },
        plugins: { type: 'boolean' },
        memoryData: { type: 'boolean' },
        recentL3JournalDays: { type: 'number', enum: [0, 3, 7] },
        recentL3IncludeWorks: { type: 'boolean' },
        clientPrefsEnabled: { type: 'boolean' },
        rcloneEnabled: { type: 'boolean' },
        localizationEnabled: { type: 'boolean' },
        scheduledTaskEnabled: { type: 'boolean' },
        extraDataDirs: { type: 'array', items: { type: 'object' } },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pocket_ui_forget_passphrase',
    description: '（仅面板调用）清除本机 DPAPI 保存的口令与当前会话内存口令。',
    inputSchema: { type: 'object', properties: {} },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pocket_ui_open_dir',
    description: '（仅面板调用）在系统资源管理器打开目标随身包目录。',
    inputSchema: {
      type: 'object',
      properties: {
        dirPath: { type: 'string' },
      },
      required: ['dirPath'],
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pocket_ui_eject_drive',
    description: '（仅面板调用）安全弹出可移动 U 盘。',
    inputSchema: {
      type: 'object',
      properties: {
        deviceId: { type: 'string' },
      },
      required: ['deviceId'],
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pocket_ui_preview_deltas',
    description: '（仅面板调用）只读预览借机增量包与主力机的差异计划（不改写文件）。',
    inputSchema: {
      type: 'object',
      properties: {
        destDir: { type: 'string' },
        passphrase: { type: 'string' },
        fileNames: { type: 'array', items: { type: 'string' } },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pocket_ui_merge_deltas',
    description: '（仅面板调用）一键合并借机增量包回主力机记忆与随笔，并归档轮转旧增量。',
    inputSchema: {
      type: 'object',
      properties: {
        destDir: { type: 'string' },
        passphrase: { type: 'string' },
        fileNames: { type: 'array', items: { type: 'string' } },
        gitPush: { type: 'boolean' },
        keepMerged: { type: 'number' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pocket_ui_clean_merged_deltas',
    description: '（仅面板调用）清理 U 盘 vault/merged/ 历史已合并增量归档。',
    inputSchema: {
      type: 'object',
      properties: {
        destDir: { type: 'string' },
        keep: { type: 'number' },
      },
    },
    _meta: { ui: { visibility: ['app'] } },
  },
  {
    name: 'pocket_ui_guest_pull_l3',
    description:
      '（仅面板调用）借机模式下通过 --config NUL 内存注入按日期从云端拉取 L3 原话分片至本地借机临时缓存（绝不读取或缓存口令）。',
    inputSchema: {
      type: 'object',
      properties: {
        destDir: { type: 'string' },
        passphrase: { type: 'string' },
        books: {
          type: 'array',
          items: { type: 'string', enum: ['journal', 'works'] },
        },
        dateFrom: { type: 'string' },
        dateTo: { type: 'string' },
        deviceId: { type: 'string' },
      },
      required: ['passphrase', 'dateFrom', 'dateTo'],
    },
    _meta: { ui: { visibility: ['app'] } },
  },
];

function writeRpc(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

function sendResult(id, result) {
  writeRpc({ jsonrpc: '2.0', id, result });
}

function sendError(id, code, message) {
  writeRpc({ jsonrpc: '2.0', id, error: { code, message } });
}

function textResult(text, isError = false) {
  const out = { content: [{ type: 'text', text: String(text) }] };
  if (isError) out.isError = true;
  return out;
}

function appResult(text, structuredContent, isError = false) {
  const out = {
    content: [{ type: 'text', text: String(text) }],
    structuredContent,
  };
  if (isError) out.isError = true;
  return out;
}

function formatStatusText(status) {
  const lines = [
    `随身哈基米状态：${status.statusMessage}`,
    `- 检测到可用磁盘/随身包：${status.drives.length} 个${
      status.drives.length > 0
        ? `（${status.drives.map((d) => `${d.deviceId} ${d.volumeName}${d.hasPocket ? '·已有包' : ''}`).join('，')}）`
        : ''
    }`,
    `- 当前选中目录：${status.selectedDestDir || '未选中'}`,
    `- 宿主机借机锁：${status.guestLock?.locked ? '已锁定' : '未锁定'}`,
  ];
  if (status.selectedPocket?.lastPackedAt) {
    lines.push(`- 上次同步时间：${status.selectedPocket.lastPackedAt}`);
  }
  const changedCats = status.selectedPocket?.localChanges?.changedCategories || [];
  if (changedCats.length > 0) {
    lines.push('- 待同步本机改动明细：');
    for (const cat of changedCats) {
      const files = Array.isArray(cat.changedFiles) ? cat.changedFiles : [];
      const preview = files.slice(0, 5).map((f) => f.path).join('、');
      const total = Number(cat.changedCount || files.length || 0);
      const suffix = total > 5 ? ` 等共 ${total} 个文件` : total > 0 ? `（共 ${total} 个文件）` : '';
      lines.push(`  * ${cat.label}${preview ? `：${preview}${suffix}` : ''}`);
    }
  }
  if (status.selectedPocket?.guestDeltas?.length > 0) {
    lines.push(`- 发现待合并借机增量包：${status.selectedPocket.guestDeltas.length} 份`);
  }
  if (status.selectedPocket?.mergedDeltas?.length > 0) {
    lines.push(`- 历史已归档增量包：${status.selectedPocket.mergedDeltas.length} 份`);
  }
  return lines.join('\n');
}

async function handleToolCall(name, args = {}) {
  if (name === 'pocket_panel') {
    const initialTab = ['sync', 'manifest', 'verify'].includes(args.tab) ? args.tab : 'sync';
    const status = await buildPanelStatusAsync({
      destDir: args.destDir,
      sessionPassphrase,
    });
    // 公开 MCP 工具结果不回传跨工作区会话预览，由面板内仅应用可见的 pocket_ui_status 拉取
    const publicInitialStatus = {
      ...status,
      recentActiveSessions: [],
    };
    return appResult(formatStatusText(status), {
      initialTab,
      initialStatus: publicInitialStatus,
    });
  }

  if (name === 'pocket_status') {
    const status = await buildPanelStatusAsync({
      destDir: args.destDir,
      sessionPassphrase,
    });
    return textResult(formatStatusText(status));
  }

  if (name === 'pocket_ui_status') {
    const status = await buildPanelStatusAsync({
      destDir: args.destDir,
      sessionPassphrase,
      forceRefresh: args.force === true,
    });
    return appResult(status.statusMessage, status);
  }

  if (name === 'pocket_ui_sync') {
    const syncRes = syncPocketFromPanel({
      destDir: args.destDir,
      passphrase: args.passphrase,
      rememberPassphrase: args.rememberPassphrase,
      withRuntime: args.withRuntime,
      useGhToken: args.useGhToken,
      allowPassphraseChange: args.allowPassphraseChange,
      allowFixedDrive: args.allowFixedDrive === true,
      forceInGuestMode: args.forceInGuestMode,
      sessionPassphrase,
    });

    if (!syncRes.ok) {
      return appResult(syncRes.message || '同步失败', syncRes, false);
    }

    if (syncRes.effectivePassphrase && !readGuestLockInfo().locked) {
      sessionPassphrase = syncRes.effectivePassphrase;
    }
    // 剥离内部口令字段，严禁返回给前端或日志
    const { effectivePassphrase: _ignored, ...safeSync } = syncRes;
    invalidatePanelCache();
    const status = await buildPanelStatusAsync({
      destDir: safeSync.destDir,
      sessionPassphrase,
      forceRefresh: true,
    });
    const payload = { ...safeSync, status };
    return appResult(
      `已更新 U 盘：${safeSync.destDir}（${safeSync.entryCount} 个条目）`,
      payload
    );
  }

  if (name === 'pocket_ui_verify') {
    const guestLocked = readGuestLockInfo().locked;
    const verifyRes = verifyPocketVault({
      pocketDir: args.destDir,
      passphrase: args.passphrase,
      sessionPassphrase: guestLocked ? '' : sessionPassphrase,
    });
    if (!guestLocked && typeof args.passphrase === 'string' && args.passphrase) {
      sessionPassphrase = args.passphrase;
    }
    const failedCount = Number(verifyRes.failedDeltaCount || 0);
    const summaryText =
      failedCount > 0
        ? `主快照通过（${verifyRes.entryCount} 个文件完整），但有 ${failedCount} 份借机增量解密失败`
        : `验包通过：共 ${verifyRes.entryCount} 个文件 SHA-256 完整`;
    return appResult(summaryText, verifyRes);
  }

  if (name === 'pocket_ui_save_manifest') {
    const res = saveManifestFromPanel(args);
    if (!res.ok) {
      return appResult(res.message || '保存清单失败', res, false);
    }
    invalidatePanelCache();
    const status = await buildPanelStatusAsync({ sessionPassphrase, forceRefresh: true });
    return appResult('已保存个人资产清单', { ...res, status });
  }

  if (name === 'pocket_ui_forget_passphrase') {
    sessionPassphrase = '';
    const cleared = forgetPassphraseFromPanel();
    invalidatePanelCache();
    const status = await buildPanelStatusAsync({ sessionPassphrase, forceRefresh: true });
    return appResult(cleared.message || '已清除本机记住的主口令', { ...cleared, status });
  }

  if (name === 'pocket_ui_open_dir') {
    const res = openFolderInExplorer(args.dirPath);
    return appResult(`已打开目录：${res.path}`, res);
  }

  if (name === 'pocket_ui_eject_drive') {
    const res = ejectRemovableDrive(args.deviceId);
    invalidatePanelCache();
    const status = await buildPanelStatusAsync({ sessionPassphrase, forceRefresh: true });
    return appResult(res.message, { ...res, status });
  }

  if (name === 'pocket_ui_preview_deltas') {
    const guestLocked = readGuestLockInfo().locked;
    let previewRes;
    try {
      previewRes = previewGuestDeltasFromPanel({
        destDir: args.destDir,
        passphrase: args.passphrase,
        fileNames: args.fileNames,
        sessionPassphrase: guestLocked ? '' : sessionPassphrase,
      });
    } catch (err) {
      if (err?.code === 'PASSPHRASE_REQUIRED') {
        return appResult(
          err.message,
          { ok: false, code: 'PASSPHRASE_REQUIRED', message: err.message },
          false
        );
      }
      throw err;
    }
    if (!guestLocked && previewRes.effectivePassphrase) {
      sessionPassphrase = previewRes.effectivePassphrase;
    }
    const { effectivePassphrase: _ignored, ...safePreview } = previewRes;
    return appResult(
      safePreview.empty
        ? '当前没有待合并的借机增量包'
        : `差异预览完成：新增 ${safePreview.summary.totalAdd}、更新 ${safePreview.summary.totalUpdate}、跳过重复 ${safePreview.summary.totalSkip}`,
      safePreview
    );
  }

  if (name === 'pocket_ui_merge_deltas') {
    const guestLocked = readGuestLockInfo().locked;
    const mergeRes = mergeGuestDeltasFromPanel({
      destDir: args.destDir,
      passphrase: args.passphrase,
      fileNames: args.fileNames,
      gitPush: args.gitPush,
      keepMerged: args.keepMerged,
      sessionPassphrase: guestLocked ? '' : sessionPassphrase,
    });
    if (!mergeRes.ok) {
      return appResult(mergeRes.message || '增量合并失败', mergeRes, false);
    }
    if (!guestLocked && mergeRes.effectivePassphrase) {
      sessionPassphrase = mergeRes.effectivePassphrase;
    }
    const { effectivePassphrase: _ignored, ...safeMerge } = mergeRes;
    invalidatePanelCache();
    const status = await buildPanelStatusAsync({
      destDir: safeMerge.pocketDir || args.destDir,
      sessionPassphrase,
      forceRefresh: true,
    });
    return appResult(
      safeMerge.empty
        ? '当前没有待合并的借机增量包'
        : `已完成增量合并归巢：新增 ${safeMerge.summary.totalAdd}、更新 ${safeMerge.summary.totalUpdate}、归档 ${safeMerge.archivedFiles.length} 份`,
      { ...safeMerge, status }
    );
  }

  if (name === 'pocket_ui_clean_merged_deltas') {
    const cleanRes = cleanMergedDeltasFromPanel({
      destDir: args.destDir,
      keep: args.keep,
    });
    if (!cleanRes.ok) {
      return appResult(cleanRes.message || '清理归档增量失败', cleanRes, false);
    }
    invalidatePanelCache();
    const status = await buildPanelStatusAsync({
      destDir: args.destDir,
      sessionPassphrase,
      forceRefresh: true,
    });
    return appResult(
      `已清理 ${cleanRes.removedFiles.length} 份历史归档增量包`,
      { ...cleanRes, status }
    );
  }

  if (name === 'pocket_ui_guest_pull_l3') {
    // 借机云端拉取严禁使用或写入 sessionPassphrase / DPAPI，仅使用本次显式传入口令
    const pullRes = pullCloudL3ForGuestFromPanel({
      destDir: args.destDir,
      passphrase: args.passphrase,
      books: args.books,
      dateFrom: args.dateFrom,
      dateTo: args.dateTo,
      deviceId: args.deviceId,
    });
    if (!pullRes.ok && !pullRes.partial) {
      return appResult(pullRes.message || '借机云端拉取失败', pullRes, false);
    }
    let summaryText;
    if (pullRes.pulledCount > 0) {
      summaryText = `已拉取 ${pullRes.pulledCount} 份云端 L3 分片至本地借机缓存` +
        (pullRes.cachedCount > 0 ? `（另有 ${pullRes.cachedCount} 份已命中本地缓存）` : '') +
        (pullRes.partial ? '，部分分片存在冲突或拉取失败' : '');
    } else if (pullRes.cachedCount > 0 || pullRes.keptNewerLocalCount > 0) {
      summaryText = `所选时段分片均已在本地借机缓存就绪（命中 ${pullRes.cachedCount} 份` +
        (pullRes.keptNewerLocalCount > 0 ? `，保留更新本地随行 ${pullRes.keptNewerLocalCount} 份` : '') +
        '）';
    } else {
      summaryText = `云端在 ${pullRes.dateFrom} ~ ${pullRes.dateTo} 未发现匹配的 L3 分片`;
    }
    return appResult(summaryText, pullRes);
  }

  return textResult(`未知工具：${name}`, true);
}

async function handleMessage(msg) {
  if (!msg || typeof msg !== 'object') return;
  const { id, method, params } = msg;
  if (id === undefined || id === null) return;

  try {
    if (method === 'initialize') {
      return sendResult(id, {
        protocolVersion: params?.protocolVersion || '2024-11-05',
        capabilities: { tools: {}, resources: {} },
        serverInfo: SERVER_INFO,
      });
    }

    if (method === 'ping') {
      return sendResult(id, {});
    }

    if (method === 'tools/list') {
      return sendResult(id, { tools: TOOLS });
    }

    if (method === 'tools/call') {
      const result = await handleToolCall(params?.name, params?.arguments || {});
      return sendResult(id, result);
    }

    if (method === 'resources/list') {
      return sendResult(id, {
        resources: [
          {
            uri: PANEL_URI,
            name: '随身哈基米控制面板',
            description: 'Antigravity U 盘随身转生与加密备份控制中心',
            mimeType: PANEL_MIME,
            _meta: {
              ui: {
                prefersBorder: false,
              },
            },
          },
        ],
      });
    }

    if (method === 'resources/read') {
      const uri = params?.uri;
      if (uri !== PANEL_URI) {
        return sendError(id, -32602, `未知资源 URI：${uri || ''}`);
      }
      return sendResult(id, {
        contents: [
          {
            uri: PANEL_URI,
            mimeType: PANEL_MIME,
            text: readPanelHtml(),
            _meta: {
              ui: {
                prefersBorder: false,
              },
            },
          },
        ],
      });
    }

    return sendError(id, -32601, `Method not found: ${method}`);
  } catch (err) {
    if (method === 'tools/call') {
      return sendResult(id, textResult(`执行失败：${err?.message || err}`, true));
    }
    return sendError(id, -32603, err?.message || String(err));
  }
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const parsed = JSON.parse(trimmed);
    Promise.resolve(handleMessage(parsed)).catch((err) => {
      process.stderr.write(`[agy-pocket:mcp] 未捕获异常: ${err?.message || err}\n`);
    });
  } catch (err) {
    process.stderr.write(`[agy-pocket:mcp] JSON 解析失败: ${err?.message || err}\n`);
  }
});
