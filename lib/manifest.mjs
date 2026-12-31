import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { resolveEnv, sanitizeGitRemoteUrl } from './paths.mjs';
import { atomicWriteJson, parseJsonText } from './shared-utils.mjs';

export function getPocketConfigDir(env) {
  const { homeDir } = resolveEnv(env);
  return path.join(homeDir, '.agy-pocket');
}

export function getManifestPath(env) {
  return path.join(getPocketConfigDir(env), 'manifest.json');
}

export const FORCED_PLUGIN_EXCLUDES = Object.freeze([
  '*.log',
  '*.pid',
  '*.tmp',
  '.bundle-cache',
  'turn_baselines.json',
  'prompt_quota_log.json',
  '.relaunch-prompt-state.json',
]);

export const FORCED_MEMORY_EXCLUDES = Object.freeze([
  '.agy-backup-owner',
  'journal',
  'works',
  'l3-cursors.json',
  'session-privacy.json',
  '.guest-l3-cache',
  '.guest-mode.json',
]);

export const FORCED_LOCALIZATION_EXCLUDES = Object.freeze([
  'state.json',
  'neko-hooks-cache',
  '*.log',
  '*.tmp',
]);

export const ALLOWED_RECENT_L3_DAYS = Object.freeze([0, 3, 7]);
export const RECENT_L3_MAX_TOTAL_MB_MIN = 16;
export const RECENT_L3_MAX_TOTAL_MB_MAX = 512;

/**
 * 规范化可选的近期 L3 随行总上限（单位 MB，范围 16–512）；未配置或非法值返回 undefined（走引擎默认 256 MB）。
 * @param {unknown} raw
 * @returns {number | undefined}
 */
export function normalizeRecentL3MaxTotalMB(raw) {
  if (raw === undefined || raw === null || raw === '') return undefined;
  let n = NaN;
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    n = Math.floor(raw);
  } else if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    n = Number(raw.trim());
  }
  if (!Number.isSafeInteger(n) || n < RECENT_L3_MAX_TOTAL_MB_MIN || n > RECENT_L3_MAX_TOTAL_MB_MAX) {
    return undefined;
  }
  return n;
}

/**
 * 严格规范化近期 L3 随行天数：仅允许 0 | 3 | 7，其余非法值一律回退 0（关闭）。
 * @param {unknown} raw
 * @returns {0 | 3 | 7}
 */
export function normalizeRecentL3Days(raw) {
  let n = NaN;
  if (typeof raw === 'number' && Number.isSafeInteger(raw)) {
    n = raw;
  } else if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    n = Number(raw.trim());
  }
  return ALLOWED_RECENT_L3_DAYS.includes(n) ? /** @type {0 | 3 | 7} */ (n) : 0;
}

export const CLIENT_PREF_WHITELIST = Object.freeze([
  'runInBackground',
  'keepComputerAwake',
  'sendMessageShortcut',
  'defaultLinkOpenTarget',
  'contextUsageIndicatorEnabled',
  'jetski.typeface',
  'jetski.contrast',
]);

/**
 * 严格按 CLIENT_PREF_WHITELIST 固定键序提取合法短字符串偏好项（仅限 string 且长度 <= 256）。
 * @param {any} rawObj
 * @returns {Record<string, string>}
 */
export function extractClientPrefsWhitelist(rawObj) {
  const out = {};
  if (!rawObj || typeof rawObj !== 'object' || Array.isArray(rawObj)) {
    return out;
  }
  for (const key of CLIENT_PREF_WHITELIST) {
    if (Object.prototype.hasOwnProperty.call(rawObj, key)) {
      const val = rawObj[key];
      if (typeof val === 'string' && val.length <= 256) {
        out[key] = val;
      }
    }
  }
  return out;
}

/**
 * 按 CLIENT_PREF_WHITELIST 固定键序计算客户端偏好白名单的确定性 SHA-256 摘要。
 * @param {any} rawObj
 * @returns {string}
 */
export function computeClientPrefsSha256(rawObj) {
  const filtered = extractClientPrefsWhitelist(rawObj);
  return crypto.createHash('sha256').update(JSON.stringify(filtered), 'utf8').digest('hex');
}

export const DEFAULT_EXTRA_DATA_DIRS = [
  { id: 'agy-scratchpad', dirName: '.agy-scratchpad', exclude: ['.git', '.write-locks', '*.tmp'] },
  {
    id: 'agy-ctx-guard',
    dirName: '.agy-ctx-guard',
    exclude: ['latest-status.json', 'state.json', '*.tmp'],
  },
  {
    id: 'agy-pulse',
    dirName: '.agy-pulse',
    exclude: ['secrets.json', '.write-locks', 'notify-state.json', 'state.json', '*.tmp'],
  },
  {
    id: 'agy-engineer',
    dirName: '.agy-engineer',
    exclude: ['.git', '.write-locks', '*.tmp'],
  },
  {
    id: 'agy-teacher',
    dirName: '.agy-teacher',
    exclude: ['.git', '.write-locks', '*.tmp'],
  },
  {
    id: 'agy-porter',
    dirName: '.agy-porter',
    exclude: [
      'secrets.json',
      'staging',
      '.agy-porter.lock',
      'locks',
      'logs',
      'auto-archive',
      'pipeline.json',
      'state.json',
      '*.tmp',
    ],
  },
];

// 旧清单可增补排除项，不能撤销内置插件的机器专属项。别名和自定义目录分别按目录、ID 兜底。
export const MANDATORY_EXTRA_EXCLUDES = new Map(
  DEFAULT_EXTRA_DATA_DIRS.flatMap(({ id, dirName, exclude }) => [[id, exclude], [dirName, exclude]])
);

export function extraTransferExcludes(item) {
  return [...new Set([
    ...(Array.isArray(item.exclude) ? item.exclude.map(String) : ['.git']),
    'secrets.json', '.write-locks', '*.tmp',
    ...(MANDATORY_EXTRA_EXCLUDES.get(String(item.id).toLowerCase()) || []),
    ...(MANDATORY_EXTRA_EXCLUDES.get(String(item.dirName).toLowerCase()) || []),
  ])];
}

function sanitizeExtraDataDirs(list) {
  const arr = Array.isArray(list) ? list : DEFAULT_EXTRA_DATA_DIRS;
  const seen = new Set();
  const out = [];
  for (const item of arr) {
    if (!item || typeof item !== 'object') continue;
    const id = String(item.id || '').trim();
    const dirName = String(item.dirName || '').trim();
    if (!id || !dirName) continue;
    if (
      id === '.' ||
      id === '..' ||
      dirName === '.' ||
      dirName === '..' ||
      id.includes('..') ||
      id.includes('/') ||
      id.includes('\\') ||
      dirName.includes('..') ||
      dirName.includes('/') ||
      dirName.includes('\\') ||
      /^[A-Za-z]:/.test(dirName)
    ) {
      throw new Error(`extraDataDirs 包含非法相对名称：${id} / ${dirName}`);
    }
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({
      id,
      dirName,
      exclude: extraTransferExcludes({ id, dirName, exclude: item.exclude }),
    });
  }
  return out;
}

/**
 * 严格解析位于 baseDir 下的一级子目录，拒绝 "."、".."、路径分隔符与目录逃逸。
 * @param {string} baseDir
 * @param {string} dirName
 * @param {string} [label]
 * @returns {string}
 */
export function resolveStrictSubdir(baseDir, dirName, label = '目标目录') {
  const base = path.resolve(String(baseDir || ''));
  const cleanName = String(dirName || '').trim();
  if (
    !cleanName ||
    cleanName === '.' ||
    cleanName === '..' ||
    cleanName.includes('..') ||
    cleanName.includes('/') ||
    cleanName.includes('\\') ||
    cleanName.includes('\0') ||
    cleanName.includes(':') ||
    /^[A-Za-z]:/.test(cleanName)
  ) {
    throw new Error(`${label} 目标目录名非法：${dirName}`);
  }
  const resolved = path.resolve(base, cleanName);
  if (resolved === base || path.dirname(resolved) !== base) {
    throw new Error(`${label} 目标路径越界：${resolved}`);
  }
  return resolved;
}

/**
 * 严格解析位于 homeDir 下的一级子目录，拒绝 "."、".."、路径分隔符与主目录逃逸。
 * @param {string} homeDir
 * @param {string} dirName
 * @returns {string}
 */
export function resolveStrictHomeSubdir(homeDir, dirName) {
  return resolveStrictSubdir(homeDir, dirName, 'extraDataDirs');
}

/**
 * 返回默认脱敏清单结构（预留 platform 字段便于未来扩展 macOS / Linux）。
 */
export function createDefaultManifest() {
  return {
    schemaVersion: 1,
    platform: 'win32',
    repos: {
      memoryData: {
        repo: '',
        branch: 'main',
      },
    },
    capture: {
      configJson: true,
      mcpConfig: true,
      plugins: true,
      memoryData: true,
      recentL3: {
        journalDays: 0,
        includeWorks: false,
      },
      clientPrefs: {
        enabled: true,
      },
      extraDataDirs: DEFAULT_EXTRA_DATA_DIRS.map((x) => ({ ...x, exclude: [...x.exclude] })),
      rclone: {
        enabled: true,
        remote: 'gdrive:AGY-Memory-Backups',
      },
      scheduledTask: {
        enabled: true,
        taskName: 'AGY-Memory-AutoBackup',
        backupDest: 'H:\\agy-memory-backups',
        time: '22:00',
      },
      localization: {
        enabled: true,
        dirName: 'AntigravityChineseLocalization',
      },
    },
    excludes: {
      pluginFiles: ['runtime_server.json', '.git', 'node_modules', ...FORCED_PLUGIN_EXCLUDES],
      memoryFiles: [
        '.git',
        '.agy-memory.lock',
        '.agy-backup-owner',
        'backup.log',
        'maintenance.log',
        'dream-snapshots',
        'device.json',
        'sessions.jsonl',
        'state.json',
        'l3-cursors.json',
        'session-privacy.json',
        'journal',
        'works',
        '.guest-l3-cache',
        '.guest-mode.json',
      ],
      localizationDirs: ['backups', 'downloads', 'staged', 'check.log', 'state.json', 'neko-hooks-cache'],
    },
    guestDefaults: {
      applyRclone: false,
      applyScheduledTask: false,
      applyLocalization: false,
    },
  };
}

/**
 * 规范化合并清单对象，补齐缺失默认值。
 * 注：`repos.personalPlugins` 与 `repos.publicPlugins` 为历史废弃字段（@deprecated），
 * 当前引擎已全量采集 `~/.gemini/config/plugins/`，仅在旧清单显式存在时做只读透传兼容。
 * @param {any} raw
 */
export function normalizeManifest(raw = {}) {
  const base = createDefaultManifest();
  const src = raw && typeof raw === 'object' ? raw : {};
  const reposOut = {
    memoryData: {
      repo: sanitizeGitRemoteUrl(src.repos?.memoryData?.repo || ''),
      branch: String(src.repos?.memoryData?.branch || 'main'),
    },
  };
  // 历史废弃字段仅在旧清单存在时兼容保留，避免新清单产生误导性僵尸配置
  if (src.repos?.personalPlugins && typeof src.repos.personalPlugins === 'object') {
    reposOut.personalPlugins = {
      repo: sanitizeGitRemoteUrl(src.repos.personalPlugins.repo || ''),
      branch: String(src.repos.personalPlugins.branch || 'main'),
    };
  }
  if (Array.isArray(src.repos?.publicPlugins) && src.repos.publicPlugins.length > 0) {
    reposOut.publicPlugins = src.repos.publicPlugins;
  }

  const maxTotalMB = normalizeRecentL3MaxTotalMB(src.capture?.recentL3?.maxTotalMB);
  const recentL3Out = {
    journalDays: normalizeRecentL3Days(src.capture?.recentL3?.journalDays),
    includeWorks: src.capture?.recentL3?.includeWorks === true,
    ...(maxTotalMB !== undefined ? { maxTotalMB } : {}),
  };

  return {
    schemaVersion: 1,
    platform: typeof src.platform === 'string' && src.platform.trim() ? src.platform.trim() : base.platform,
    repos: reposOut,
    capture: {
      configJson: src.capture?.configJson !== false,
      mcpConfig: src.capture?.mcpConfig !== false,
      plugins: src.capture?.plugins !== false,
      memoryData: src.capture?.memoryData !== false,
      recentL3: recentL3Out,
      clientPrefs: {
        enabled: src.capture?.clientPrefs?.enabled !== false,
      },
      extraDataDirs: sanitizeExtraDataDirs(src.capture?.extraDataDirs),
      rclone: {
        enabled: src.capture?.rclone?.enabled !== false,
        remote: String(src.capture?.rclone?.remote || base.capture.rclone.remote),
      },
      scheduledTask: {
        enabled: src.capture?.scheduledTask?.enabled !== false,
        taskName: String(src.capture?.scheduledTask?.taskName || base.capture.scheduledTask.taskName),
        backupDest: String(src.capture?.scheduledTask?.backupDest || base.capture.scheduledTask.backupDest),
        time: String(src.capture?.scheduledTask?.time || base.capture.scheduledTask.time),
      },
      localization: (() => {
        const rawLocDir = src.capture?.localization?.dirName;
        const locDirName =
          rawLocDir !== undefined && rawLocDir !== null && String(rawLocDir).trim() !== ''
            ? String(rawLocDir).trim()
            : base.capture.localization.dirName;
        if (
          locDirName === '.' ||
          locDirName === '..' ||
          locDirName.includes('..') ||
          locDirName.includes('/') ||
          locDirName.includes('\\') ||
          locDirName.includes('\0') ||
          locDirName.includes(':') ||
          /^[A-Za-z]:/.test(locDirName)
        ) {
          throw new Error(`localization.dirName 包含非法目录名：${locDirName}`);
        }
        return {
          enabled: src.capture?.localization?.enabled !== false,
          dirName: locDirName,
        };
      })(),
    },
    excludes: {
      pluginFiles: Array.isArray(src.excludes?.pluginFiles)
        ? src.excludes.pluginFiles
        : base.excludes.pluginFiles,
      memoryFiles: Array.isArray(src.excludes?.memoryFiles)
        ? src.excludes.memoryFiles
        : base.excludes.memoryFiles,
      localizationDirs: Array.isArray(src.excludes?.localizationDirs)
        ? src.excludes.localizationDirs
        : base.excludes.localizationDirs,
    },
    guestDefaults: {
      applyRclone: Boolean(src.guestDefaults?.applyRclone),
      applyScheduledTask: Boolean(src.guestDefaults?.applyScheduledTask),
      applyLocalization: Boolean(src.guestDefaults?.applyLocalization),
    },
  };
}

/**
 * 读取指定环境下的 manifest.json；不存在时返回 null。
 * @param {any} [env]
 */
export function readManifest(env) {
  const filePath = getManifestPath(env);
  if (!fs.existsSync(filePath)) return null;
  return normalizeManifest(parseJsonText(fs.readFileSync(filePath, 'utf8')));
}

/**
 * 原子写入 manifest.json。
 * @param {any} manifest
 * @param {any} [env]
 */
export function writeManifest(manifest, env) {
  const filePath = getManifestPath(env);
  const normalized = normalizeManifest(manifest);
  atomicWriteJson(filePath, normalized);
  return { filePath, manifest: normalized };
}
