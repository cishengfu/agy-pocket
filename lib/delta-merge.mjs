import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { unpackBufferToEntries } from './bundle.mjs';
import { decryptBuffer } from './crypto-vault.mjs';
import { getGuestLockPath } from './guest-guard.mjs';
import { DEFAULT_EXTRA_DATA_DIRS, readManifest, resolveStrictHomeSubdir } from './manifest.mjs';
import { tryAcquireOwnedLock } from './owned-lock.mjs';
import { resolveEnv } from './paths.mjs';
import {
  WIN_RESERVED_NAME_RE,
  atomicWriteBuffer,
  atomicWriteText,
  isSafeAbsoluteDirString,
  parseJsonText,
} from './shared-utils.mjs';

export { atomicWriteText };

export const DEFAULT_KEEP_MERGED = 10;
export const UNIT_BASELINES_SCHEMA_VERSION = 1;
const MAX_BASELINE_UNIT_FILE_BYTES = 16 * 1024 * 1024;
const PREVIEW_ITEM_LIMIT = 80;
const DELTA_NAME_RE = /^guest-delta-[A-Za-z0-9._-]+\.agyp\.enc$/i;

/**
 * 严格解析非负安全整数参数，拒绝类似 "1O"、负数或浮点数静默回退为 0。
 * @param {unknown} raw
 * @param {string} [paramName]
 * @returns {number}
 */
export function parseNonNegativeIntStrict(raw, paramName = '数值参数') {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new Error(`${paramName} 必须为非负整数（收到：${raw}）`);
    }
    return raw;
  }
  const s = String(raw ?? '').trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`${paramName} 必须为非负整数（收到：${raw}）`);
  }
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Error(`${paramName} 超出安全整数范围（收到：${raw}）`);
  }
  return n;
}

function findExistingFileCaseInsensitive(dirPath, targetFileName) {
  if (!fs.existsSync(dirPath)) return '';
  const targetLower = targetFileName.toLowerCase();
  try {
    for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.toLowerCase() === targetLower) {
        return entry.name;
      }
    }
  } catch {
    return '';
  }
  return '';
}
const IGNORED_MEMORY_FILES = new Set([
  'device.json',
  'state.json',
  'sessions.jsonl',
  'session-privacy.json',
  'backup.log',
  'l3-cursors.json',
  'config.json',
  '.gitignore',
]);

const JOURNAL_REL_RE = /^journal\/([A-Za-z0-9._-]{1,40})\/(\d{4}-\d{2}-\d{2})\.jsonl$/i;

function checkedMember(root, ...parts) {
  let file = path.resolve(root);
  for (const name of parts) {
    if (!name || name === '.' || name === '..' || /[\\/<>:"|?*\x00-\x1f]|[. ]$/.test(name) ||
        WIN_RESERVED_NAME_RE.test(name)) {
      throw new Error('增量包包含不安全的路径成员');
    }
    file = path.join(file, name);
    const stat = fs.lstatSync(file, { throwIfNoEntry: false });
    if (stat?.isSymbolicLink()) throw new Error('增量合并目标内含符号链接或目录联接，已保留原数据');
  }
  return file;
}

function resolveL3TargetRoot(memoryDir, opts = {}) {
  const tryCandidate = (raw) => (isSafeAbsoluteDirString(raw) ? path.resolve(raw.trim()) : '');
  const explicit = tryCandidate(opts.l3Dir) || tryCandidate(process.env.AGY_MEMORY_L3_DIR);
  if (explicit) return explicit;
  try {
    const cfgPath = path.join(memoryDir, 'config.json');
    const st = fs.lstatSync(cfgPath, { throwIfNoEntry: false });
    if (st && st.isFile() && !st.isSymbolicLink() && st.size <= 65536) {
      const parsed = parseJsonText(fs.readFileSync(cfgPath, 'utf8'));
      const cfgDir = tryCandidate(parsed?.l3ArchiveDir);
      if (cfgDir) return cfgDir;
    }
  } catch {
    // 忽略损坏的 config.json，安全回退默认 memoryDir
  }
  return memoryDir;
}

function journalRowKey(row) {
  // 同一会话步骤可以有不同版本；只折叠身份、时间及原话均相同的记录。
  const key = [row.convId ?? '', row.stepIndex ?? null, row.role ?? '', row.ts ?? '', row.text ?? ''];
  return crypto.createHash('sha256').update(JSON.stringify(key)).digest('hex');
}

function scanExistingJournalKeys(filePath) {
  const keys = new Set();
  if (!fs.existsSync(filePath)) return keys;
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const row = JSON.parse(trimmed);
        if (row && typeof row === 'object' && !Array.isArray(row)) {
          keys.add(journalRowKey(row));
        }
      } catch {
        // 跳过本地历史损坏行
      }
    }
  } catch {
    // 忽略不可读分片
  }
  return keys;
}

/**
 * 与 agy-memory/lib/store.mjs 兼容的跨进程目录锁。
 * @template T
 * @param {string} memoryDir
 * @param {() => T} fn
 * @param {{ timeoutMs?: number, staleMs?: number }} [opts]
 * @returns {T}
 */
export function withMemoryLock(memoryDir, fn, opts = {}) {
  fs.mkdirSync(memoryDir, { recursive: true });
  const lockDir = path.join(memoryDir, '.agy-memory.lock');
  const timeout = Number(opts.timeoutMs);
  const stale = Number(opts.staleMs);
  const timeoutMs = Number.isFinite(timeout) && timeout > 0 ? timeout : 3000;
  const staleMs = Number.isFinite(stale) && stale > 0 ? stale : 5000;
  const deadline = Date.now() + timeoutMs;
  const waitBuffer = new Int32Array(new SharedArrayBuffer(4));
  let release;
  while (!(release = tryAcquireOwnedLock(lockDir, staleMs))) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error('获取记忆账本写锁超时，请稍后重试');
    Atomics.wait(waitBuffer, 0, 0, Math.min(15, remaining));
  }
  try {
    return fn();
  } finally {
    try { release(); } catch {}
  }
}

function writePreMergeBackup(srcFilePath, backupPath) {
  if (!fs.existsSync(srcFilePath)) return false;
  fs.mkdirSync(path.dirname(backupPath), { recursive: true });
  atomicWriteBuffer(backupPath, fs.readFileSync(srcFilePath));
  return true;
}

function moveFileCrossSafe(srcPath, dstPath) {
  fs.mkdirSync(path.dirname(dstPath), { recursive: true });
  try {
    fs.renameSync(srcPath, dstPath);
  } catch (err) {
    if (err && (err.code === 'EXDEV' || err.code === 'EPERM' || err.code === 'EACCES')) {
      fs.copyFileSync(srcPath, dstPath);
      fs.rmSync(srcPath, { force: true });
      return;
    }
    throw err;
  }
}

function extractDeltaStampKey(fileName) {
  const m = String(fileName || '').match(/^guest-delta-(\d{8}-\d{6})/i);
  return m ? m[1] : '';
}

function compareDeltaAsc(a, b) {
  const ka = extractDeltaStampKey(a.fileName);
  const kb = extractDeltaStampKey(b.fileName);
  if (ka && kb && ka !== kb) return ka.localeCompare(kb);
  if (a.mtimeMs !== b.mtimeMs) return a.mtimeMs - b.mtimeMs;
  return a.fileName.localeCompare(b.fileName);
}

/**
 * 列出待合并的借机增量包，按时间正序（旧 -> 新）排列。
 * @param {string} pocketDir
 * @param {string[]} [fileNames]
 */
export function listPendingDeltaFiles(pocketDir, fileNames) {
  const resolvedPocket = path.resolve(String(pocketDir || ''));
  const vaultDir = checkedMember(resolvedPocket, 'vault');
  if (!fs.existsSync(vaultDir)) return [];

  const targetList = [];
  if (Array.isArray(fileNames) && fileNames.length > 0) {
    const seen = new Set();
    for (const rawName of fileNames) {
      const name = String(rawName || '').trim();
      if (
        !name ||
        name.includes('/') ||
        name.includes('\\') ||
        name.includes('..') ||
        !DELTA_NAME_RE.test(name)
      ) {
        throw new Error(`非法的增量包文件名：${rawName}`);
      }
      if (seen.has(name)) continue;
      seen.add(name);
      const fullPath = checkedMember(vaultDir, name);
      if (!fs.existsSync(fullPath)) {
        throw new Error(`未找到指定的增量包：${fullPath}`);
      }
      const st = fs.statSync(fullPath);
      targetList.push({ fileName: name, fullPath, bytes: st.size, mtimeMs: st.mtimeMs });
    }
  } else {
    for (const entry of fs.readdirSync(vaultDir, { withFileTypes: true })) {
      if (!entry.isFile() || !DELTA_NAME_RE.test(entry.name)) continue;
      const fullPath = path.join(vaultDir, entry.name);
      const st = fs.statSync(fullPath);
      targetList.push({ fileName: entry.name, fullPath, bytes: st.size, mtimeMs: st.mtimeMs });
    }
  }

  targetList.sort(compareDeltaAsc);
  return targetList;
}

function normalizeNewlines(text) {
  return String(text ?? '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
}

function parseFlexibleTimeMs(raw) {
  const s = String(raw || '').trim();
  if (!s) return 0;
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    const ms = Date.parse(`${s}T00:00:00`);
    return Number.isFinite(ms) ? ms : 0;
  }
  const spaceTime = s.match(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}(?::\d{2})?)$/);
  if (spaceTime) {
    const ms = Date.parse(`${spaceTime[1]}T${spaceTime[2]}`);
    return Number.isFinite(ms) ? ms : 0;
  }
  const ms = Date.parse(s);
  return Number.isFinite(ms) ? ms : 0;
}

function isIgnoredMemoryRel(subRel) {
  const norm = subRel.replace(/\\/g, '/');
  const lower = norm.toLowerCase();
  if (!norm || norm.startsWith('.agy-memory.lock/') || norm === '.agy-memory.lock') return true;
  if (lower === '.agy-backup-owner' || lower.startsWith('.agy-backup-owner/')) return true;
  if (lower === 'works' || lower.startsWith('works/')) return true;
  if (IGNORED_MEMORY_FILES.has(lower)) return true;
  if (lower.split('/').includes('session-privacy.json')) return true;
  if (lower.endsWith('.bak') || lower.endsWith('.tmp')) return true;
  return false;
}

function sanitizeShardFileName(name) {
  const base = path.basename(String(name || '')).replace(/[^A-Za-z0-9._-]/g, '-');
  if (!base || base === '.jsonl' || !base.toLowerCase().endsWith('.jsonl')) {
    return 'guest-imported.jsonl';
  }
  return base;
}

function eventSignature(row) {
  return `${row.type}|${row.targetId}|${row.ts || ''}|${row.reason || ''}`;
}

function scanLocalMemoryIndices(memoryDir) {
  const seenIds = new Set();
  const seenEvents = new Set();
  const files = [];

  const legacyPath = checkedMember(memoryDir, 'memories.jsonl');
  if (fs.existsSync(legacyPath)) files.push(legacyPath);

  const shardsDir = checkedMember(memoryDir, 'memories');
  if (fs.existsSync(shardsDir)) {
    for (const d of fs.readdirSync(shardsDir, { withFileTypes: true })) {
      if (
        d.isFile() &&
        d.name.toLowerCase().endsWith('.jsonl') &&
        !d.name.toLowerCase().endsWith('.tmp') &&
        !d.name.toLowerCase().endsWith('.bak')
      ) {
        files.push(path.join(shardsDir, d.name));
      }
    }
  }

  for (const fp of files) {
    const raw = fs.readFileSync(fp, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const row = JSON.parse(trimmed);
        if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
        if ((row.type === 'forget' || row.type === 'unforget') && typeof row.targetId === 'string' && row.targetId) {
          seenEvents.add(eventSignature(row));
        } else if (typeof row.id === 'string' && row.id) {
          seenIds.add(row.id);
        }
      } catch {
        // 跳过损坏行
      }
    }
  }

  return { seenIds, seenEvents };
}

function parseProjectSections(raw) {
  const text = normalizeNewlines(raw);
  const lines = text.split('\n');
  const preambleLines = [];
  const sections = [];
  let current = null;

  for (const line of lines) {
    const m = line.trim().match(/^##\s+\[([^\]]+)\]/);
    if (m) {
      if (current) sections.push(current);
      current = {
        workspace: m[1].trim(),
        key: m[1].trim().toLowerCase(),
        lines: [line],
      };
    } else if (current) {
      current.lines.push(line);
    } else {
      preambleLines.push(line);
    }
  }
  if (current) sections.push(current);

  for (const sec of sections) {
    while (sec.lines.length > 0 && sec.lines[sec.lines.length - 1] === '') {
      sec.lines.pop();
    }
    sec.rawSection = sec.lines.join('\n').trim();
    const updatedMatch = sec.rawSection.match(/^-\s+\*\*更新时间\*\*[：:]\s*(.+)$/m);
    sec.updatedAt = updatedMatch ? updatedMatch[1].trim() : '';
    sec.updatedMs = parseFlexibleTimeMs(sec.updatedAt);
  }

  return {
    preamble: preambleLines.join('\n').trimEnd(),
    sections,
  };
}

function parsePreferenceKey(line) {
  const trimmed = line.trim();
  if (!trimmed.startsWith('- ')) return null;
  const dateMatch = trimmed.match(/（更新：(\d{4}-\d{2}-\d{2})）$/);
  const dateStr = dateMatch ? dateMatch[1] : '';
  const body = trimmed
    .slice(2)
    .replace(/（更新：\d{4}-\d{2}-\d{2}）$/, '')
    .split(' — ')[0]
    .trim()
    .toLowerCase();
  if (!body) return null;
  return {
    key: body,
    line: trimmed,
    dateStr,
    dateMs: parseFlexibleTimeMs(dateStr),
  };
}

function parseFrontmatterDateAndBody(raw) {
  const text = normalizeNewlines(raw);
  if (!text.startsWith('---\n')) {
    return { updated: '', updatedMs: 0, body: text.trim() };
  }
  const endIdx = text.indexOf('\n---', 3);
  if (endIdx === -1) {
    return { updated: '', updatedMs: 0, body: text.trim() };
  }
  const front = text.slice(4, endIdx);
  const body = text.slice(endIdx + 4).replace(/^\n+/, '').trim();
  let updated = '';
  for (const line of front.split('\n')) {
    const kv = line.trim().match(/^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$/);
    if (!kv) continue;
    const k = kv[1].toLowerCase();
    const v = kv[2].trim().replace(/^['"]|['"]$/g, '');
    if (k === 'updated' || k === 'updatedat') {
      updated = v;
    }
  }
  return { updated, updatedMs: parseFlexibleTimeMs(updated), body };
}

/**
 * 计算 UTF-8 规范化文本的 SHA-256 十六进制摘要。
 * @param {unknown} text
 * @returns {string}
 */
export function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text ?? ''), 'utf8').digest('hex');
}

function isPlainObject(val) {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function normalizeFiniteMs(ms) {
  return typeof ms === 'number' && Number.isFinite(ms) ? ms : 0;
}

function setOwnDataProp(target, key, value) {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

/**
 * 校验出发基线对象是否满足 schemaVersion === 1 结构约定。
 * @param {unknown} raw
 * @returns {boolean}
 */
export function isValidUnitBaselines(raw) {
  if (!isPlainObject(raw) || raw.schemaVersion !== UNIT_BASELINES_SCHEMA_VERSION) return false;
  if (raw.projects !== undefined && !isPlainObject(raw.projects)) return false;
  if (raw.preferences !== undefined && !isPlainObject(raw.preferences)) return false;
  if (raw.topics !== undefined && !isPlainObject(raw.topics)) return false;
  return true;
}

function getBaselineUnit(unitBaselines, kind, unitKey) {
  if (!unitBaselines) return null;
  const bucket = unitBaselines[kind];
  if (!isPlainObject(bucket)) return null;
  if (!Object.prototype.hasOwnProperty.call(bucket, unitKey)) return null;
  const entry = bucket[unitKey];
  if (!isPlainObject(entry) || typeof entry.sha256 !== 'string' || !entry.sha256) return null;
  return entry;
}

function normalizeBaselineEntryRel(rawRel) {
  const norm = String(rawRel || '').replace(/\\/g, '/').trim();
  if (!norm || norm.includes('\0') || norm.startsWith('/') || /^[A-Za-z]:/.test(norm)) {
    return null;
  }
  const parts = norm.split('/').filter(Boolean);
  if (parts.length === 0 || parts.includes('.') || parts.includes('..')) {
    return null;
  }
  const joined = parts.join('/');
  const fromMemoryPrefix = joined.startsWith('memory/');
  const subRel = fromMemoryPrefix ? joined.slice('memory/'.length) : joined;
  if (!subRel || isIgnoredMemoryRel(subRel)) return null;
  return { subRel, fromMemoryPrefix };
}

function decodeBaselineEntryText(entry) {
  if (!entry || typeof entry !== 'object' || entry.isSymbolicLink === true) return null;
  const data = entry.data;
  if (Buffer.isBuffer(data)) {
    if (data.length > MAX_BASELINE_UNIT_FILE_BYTES) return null;
    return data.toString('utf8');
  }
  if (data instanceof Uint8Array) {
    if (data.byteLength > MAX_BASELINE_UNIT_FILE_BYTES) return null;
    return Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString('utf8');
  }
  if (typeof data === 'string') {
    if (Buffer.byteLength(data, 'utf8') > MAX_BASELINE_UNIT_FILE_BYTES) return null;
    return data;
  }
  return null;
}

/**
 * 按合并单位（项目段落 / 偏好键 / 主题页）从快照或记忆条目数组中提取出发基线 SHA-256。
 * 复用与 planDeltaMerge 完全一致的解析器（零解析分叉、零明文存储），自动跳过软链标记与超大文件。
 * @param {Array<{ relPath: string, data: Buffer | Uint8Array | string, isSymbolicLink?: boolean }>} entries
 */
export function extractUnitBaselinesFromEntries(entries) {
  const projects = {};
  const preferences = {};
  const topics = {};

  if (!Array.isArray(entries) || entries.length === 0) {
    return {
      schemaVersion: UNIT_BASELINES_SCHEMA_VERSION,
      projects,
      preferences,
      topics,
    };
  }

  // 若同时出现无前缀与 memory/ 前缀条目，优先以 memory/ 前缀条目为准
  const normalizedItems = [];
  for (const entry of entries) {
    const parsedRel = normalizeBaselineEntryRel(entry?.relPath);
    if (!parsedRel) continue;
    normalizedItems.push({ entry, ...parsedRel });
  }
  normalizedItems.sort((a, b) => Number(a.fromMemoryPrefix) - Number(b.fromMemoryPrefix));

  for (const item of normalizedItems) {
    const { subRel, entry } = item;
    if (subRel === 'projects.md') {
      const text = decodeBaselineEntryText(entry);
      if (text === null) continue;
      const parsed = parseProjectSections(text);
      for (const sec of parsed.sections) {
        setOwnDataProp(projects, sec.key, {
          sha256: sha256Text(sec.rawSection),
          updatedMs: normalizeFiniteMs(sec.updatedMs),
        });
      }
      continue;
    }

    if (subRel === 'preferences.md') {
      const text = decodeBaselineEntryText(entry);
      if (text === null) continue;
      const lines = normalizeNewlines(text).split('\n');
      for (const line of lines) {
        const parsed = parsePreferenceKey(line);
        if (!parsed) continue;
        setOwnDataProp(preferences, parsed.key, {
          sha256: sha256Text(parsed.line),
          dateMs: normalizeFiniteMs(parsed.dateMs),
        });
      }
      continue;
    }

    if (/^topics\/[^/]+\.md$/i.test(subRel)) {
      const text = decodeBaselineEntryText(entry);
      if (text === null) continue;
      const rawFileName = path.basename(subRel);
      const normContent = normalizeNewlines(text);
      const parsed = parseFrontmatterDateAndBody(normContent);
      setOwnDataProp(topics, rawFileName.toLowerCase(), {
        sha256: sha256Text(normContent),
        updatedMs: normalizeFiniteMs(parsed.updatedMs),
      });
    }
  }

  return {
    schemaVersion: UNIT_BASELINES_SCHEMA_VERSION,
    projects,
    preferences,
    topics,
  };
}

/**
 * 从借机刚落盘的记忆目录只读提取出发基线（用于在线 git-live 降临模式，跳过软链与超大文件）。
 * @param {string} memoryDir
 */
export function extractUnitBaselinesFromMemoryDir(memoryDir) {
  const entries = [];
  if (!memoryDir) return extractUnitBaselinesFromEntries(entries);
  const rootPath = path.resolve(memoryDir);
  const rootStat = fs.lstatSync(rootPath, { throwIfNoEntry: false });
  if (!rootStat || rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    return extractUnitBaselinesFromEntries(entries);
  }

  const readRegularFile = (filePath, relPath) => {
    const st = fs.lstatSync(filePath, { throwIfNoEntry: false });
    if (!st || st.isSymbolicLink() || !st.isFile() || st.size > MAX_BASELINE_UNIT_FILE_BYTES) return;
    entries.push({ relPath, data: fs.readFileSync(filePath) });
  };

  readRegularFile(path.join(rootPath, 'projects.md'), 'memory/projects.md');
  readRegularFile(path.join(rootPath, 'preferences.md'), 'memory/preferences.md');

  const topicsDir = path.join(rootPath, 'topics');
  const topicsStat = fs.lstatSync(topicsDir, { throwIfNoEntry: false });
  if (topicsStat && !topicsStat.isSymbolicLink() && topicsStat.isDirectory()) {
    for (const dirent of fs.readdirSync(topicsDir, { withFileTypes: true })) {
      if (!dirent.name.toLowerCase().endsWith('.md')) continue;
      readRegularFile(path.join(topicsDir, dirent.name), `memory/topics/${dirent.name}`);
    }
  }

  return extractUnitBaselinesFromEntries(entries);
}

function parseScratchpadMeta(raw, fallbackId) {
  const text = normalizeNewlines(raw);
  let id = fallbackId;
  let title = fallbackId;
  let updatedAt = '';

  if (text.startsWith('---\n')) {
    const endIdx = text.indexOf('\n---', 3);
    if (endIdx !== -1) {
      const front = text.slice(4, endIdx);
      for (const line of front.split('\n')) {
        const idx = line.indexOf(':');
        if (idx <= 0) continue;
        const k = line.slice(0, idx).trim();
        const rawVal = line.slice(idx + 1).trim();
        let val = rawVal;
        try {
          val = JSON.parse(rawVal);
        } catch {
          val = rawVal.replace(/^['"]|['"]$/g, '');
        }
        if (k === 'id' && typeof val === 'string' && val.trim()) id = val.trim();
        if (k === 'title' && typeof val === 'string' && val.trim()) title = val.trim();
        if (k === 'updatedAt' && typeof val === 'string' && val.trim()) updatedAt = val.trim();
      }
    }
  }

  return {
    id,
    title,
    updatedAt,
    updatedMs: parseFlexibleTimeMs(updatedAt),
  };
}

function fileMatches(file, data) {
  const stat = fs.lstatSync(file, { throwIfNoEntry: false });
  return stat?.isFile() && stat.size === data.length && fs.readFileSync(file).equals(data);
}

function buildExtraDirMap(manifest, env) {
  const saved = manifest || readManifest(env);
  const list =
    Array.isArray(saved?.capture?.extraDataDirs)
      ? saved.capture.extraDataDirs
      : DEFAULT_EXTRA_DATA_DIRS;
  const map = new Map();
  for (const item of list) {
    if (item?.id && item?.dirName) {
      map.set(item.id, item.dirName);
    }
  }
  return map;
}

/**
 * 只读预演借机增量包的合并计划与冲突分析（绝不改动任何本地或 U 盘文件）。
 * @param {{
 *   pocketDir: string,
 *   fileNames?: string[],
 *   passphrase: string,
 *   env?: any,
 *   manifest?: any
 * }} opts
 */
export function planDeltaMerge(opts = {}) {
  const pocketDir = path.resolve(String(opts.pocketDir || ''));
  if (!opts.pocketDir) {
    throw new Error('请先指定 U 盘随身包目录 pocketDir');
  }
  const passphrase = String(opts.passphrase || '');
  if (!passphrase) {
    const err = new Error('请输入主口令以解密增量包');
    err.code = 'PASSPHRASE_REQUIRED';
    throw err;
  }

  const env = resolveEnv(opts.env);
  const caseInsensitiveFs = env.platform === 'win32' || env.platform === 'darwin';
  const memoryDir = path.join(env.homeDir, '.agy-memory');
  const extraDirMap = buildExtraDirMap(opts.manifest, env);
  const deltaFiles = listPendingDeltaFiles(pocketDir, opts.fileNames);

  if (deltaFiles.length === 0) {
    return {
      ok: true,
      empty: true,
      pocketDir,
      deltas: [],
      summary: {
        deltaCount: 0,
        totalAdd: 0,
        totalUpdate: 0,
        totalSkip: 0,
        memoryRecordsAdd: 0,
        memoryEventsAdd: 0,
        projectsAdd: 0,
        projectsUpdate: 0,
        preferencesAdd: 0,
        preferencesUpdate: 0,
        topicsAdd: 0,
        topicsUpdate: 0,
        scratchpadAdd: 0,
        scratchpadUpdate: 0,
        journalAdd: 0,
        extraAdd: 0,
        conflictsKeptLocal: 0,
        corruptLineCount: 0,
      },
      corruptLines: [],
      previewItems: [],
      truncatedCount: 0,
      _internalPlan: null,
    };
  }

  const { seenIds, seenEvents } = scanLocalMemoryIndices(memoryDir);
  const memoryAppends = new Map(); // targetShardName -> string[] (JSON lines)

  const localProjectsPath = checkedMember(memoryDir, 'projects.md');
  const localProjectsRaw = fs.existsSync(localProjectsPath)
    ? normalizeNewlines(fs.readFileSync(localProjectsPath, 'utf8'))
    : '# 跨工作区项目地图\n\n<!-- 由 agy-memory 维护：每个工作区保留简洁一节（当前状态、关键经验与踩坑、路径） -->\n';
  const projectsState = parseProjectSections(localProjectsRaw);
  const projectMap = new Map(projectsState.sections.map((s) => [s.key, s]));
  const projectOrder = projectsState.sections.map((s) => s.key);
  const projectOriginals = new Map(projectsState.sections.map((s) => [s.key, s.rawSection]));
  const initialProjectHashes = new Map(
    projectsState.sections.map((s) => [s.key, sha256Text(s.rawSection)])
  );
  const projectMergedFromDelta = new Set();

  const localPrefsPath = checkedMember(memoryDir, 'preferences.md');
  const localPrefsRaw = fs.existsSync(localPrefsPath)
    ? normalizeNewlines(fs.readFileSync(localPrefsPath, 'utf8'))
    : '# 跨工作区协作偏好\n\n<!-- 由 agy-memory 维护：记录长期稳定的沟通方式、工作习惯与通用约定，不写单项目临时细节 -->\n';
  const prefLines = localPrefsRaw.split('\n');
  const prefKeyIndex = new Map();
  const prefOriginals = new Map();
  const initialPrefHashes = new Map();
  const prefMergedFromDelta = new Set();
  for (let i = 0; i < prefLines.length; i++) {
    const parsed = parsePreferenceKey(prefLines[i]);
    if (!parsed) continue;
    prefKeyIndex.set(parsed.key, { index: i, ...parsed });
    prefOriginals.set(parsed.key, parsed.line);
    initialPrefHashes.set(parsed.key, sha256Text(parsed.line));
  }

  // 合并过程中跨包追踪最新状态（Windows/macOS 大小写不敏感文件系统归并键）
  const topicPlans = new Map(); // canonicalKey -> { fileName, action, targetPath, content, existed, conflictKeptLocal, title }
  const initialLocalTopics = new Map(); // canonicalKey -> { exists, content, sha256, updatedMs }
  const topicMergedFromDelta = new Set();
  const scratchPlans = new Map(); // canonicalKey -> { fileName, action, targetPath, backupPath, content, existed, conflictKeptLocal, title }
  const extraPlans = new Map(); // `${id}/${subRel}` -> { action, targetPath, data, id, subRel }
  const journalPlans = new Map(); // canonicalKey -> { relLabel, targetPath, seenKeys, lines, added }
  const l3TargetRoot = resolveL3TargetRoot(memoryDir, opts);

  const previewItems = [];
  const deltas = [];
  const corruptLines = [];
  const corruptDeltaFiles = new Set();
  const extraConflictFiles = new Set();
  const unregisteredExtras = new Map();
  let memoryRecordsAdd = 0;
  let memoryEventsAdd = 0;
  let journalAdd = 0;
  let totalSkip = 0;
  let conflictsKeptLocal = 0;

  for (const df of deltaFiles) {
    const plain = decryptBuffer(fs.readFileSync(df.fullPath), passphrase);
    const unpacked = unpackBufferToEntries(plain);
    const rawUnitBaselines = unpacked.meta?.unitBaselines;
    const hasBaseline = isValidUnitBaselines(rawUnitBaselines);
    const unitBaselines = hasBaseline ? rawUnitBaselines : null;
    deltas.push({
      fileName: df.fileName,
      fullPath: df.fullPath,
      bytes: df.bytes,
      capturedAt: String(unpacked.meta?.capturedAt || ''),
      fromGuestHost: String(unpacked.meta?.fromGuestHost || ''),
      entryCount: unpacked.entries.length,
      hasUnitBaselines: hasBaseline,
    });

    for (const entry of unpacked.entries) {
      const rel = entry.relPath.replace(/\\/g, '/');

      if (rel.startsWith('memory/')) {
        const subRel = rel.slice('memory/'.length);
        if (isIgnoredMemoryRel(subRel)) continue;

        if (subRel === 'memories.jsonl' || /^memories\/[^/]+\.jsonl$/i.test(subRel)) {
          const targetShard =
            subRel === 'memories.jsonl' ? 'guest-imported.jsonl' : sanitizeShardFileName(subRel);
          const text = entry.data.toString('utf8');
          const rawLines = text.split(/\r?\n/);
          for (let lineIdx = 0; lineIdx < rawLines.length; lineIdx++) {
            const trimmed = rawLines[lineIdx].trim();
            if (!trimmed) continue;
            let row;
            try {
              row = JSON.parse(trimmed);
            } catch {
              const info = {
                deltaFile: df.fileName,
                shard: subRel,
                lineNumber: lineIdx + 1,
                snippet: trimmed.slice(0, 80),
              };
              corruptLines.push(info);
              corruptDeltaFiles.add(df.fileName);
              previewItems.push({
                kind: 'warning',
                action: 'corrupt',
                label: `损坏 JSONL 行已跳过（${df.fileName} · ${subRel}:${lineIdx + 1}）`,
                detail: '该增量包将保留在待处理区，不参与自动归档轮转',
              });
              continue;
            }
            if (!row || typeof row !== 'object' || Array.isArray(row)) continue;

            if ((row.type === 'forget' || row.type === 'unforget') && typeof row.targetId === 'string' && row.targetId) {
              const sig = eventSignature(row);
              if (seenEvents.has(sig)) {
                totalSkip += 1;
                continue;
              }
              seenEvents.add(sig);
              memoryEventsAdd += 1;
              if (!memoryAppends.has(targetShard)) memoryAppends.set(targetShard, []);
              memoryAppends.get(targetShard).push(JSON.stringify(row));
              previewItems.push({
                kind: 'memory-event',
                action: 'add',
                label: `${row.type === 'forget' ? '遗忘标记' : '恢复记忆'} ${row.targetId}`,
                detail: row.reason ? `原因：${row.reason}` : `分片：${targetShard}`,
              });
            } else if (typeof row.id === 'string' && row.id) {
              if (seenIds.has(row.id)) {
                totalSkip += 1;
                continue;
              }
              seenIds.add(row.id);
              memoryRecordsAdd += 1;
              if (!memoryAppends.has(targetShard)) memoryAppends.set(targetShard, []);
              memoryAppends.get(targetShard).push(JSON.stringify(row));
              previewItems.push({
                kind: 'memory',
                action: 'add',
                label: `[${row.workspace || 'global'}] ${String(row.summary || row.id).slice(0, 60)}`,
                detail: `ID: ${row.id} → ${targetShard}`,
              });
            }
          }
          continue;
        }

        if (subRel === 'projects.md') {
          const guestParsed = parseProjectSections(entry.data.toString('utf8'));
          for (const gSec of guestParsed.sections) {
            const existing = projectMap.get(gSec.key);
            if (!hasBaseline) {
              if (!existing) {
                projectMap.set(gSec.key, gSec);
                projectOrder.push(gSec.key);
                projectMergedFromDelta.add(gSec.key);
                previewItems.push({
                  kind: 'project',
                  action: 'add',
                  label: `新增项目地图 [${gSec.workspace}]`,
                  detail: gSec.updatedAt ? `更新时间：${gSec.updatedAt}` : '',
                });
              } else if (existing.rawSection === gSec.rawSection) {
                totalSkip += 1;
              } else if (gSec.updatedMs > existing.updatedMs) {
                projectMap.set(gSec.key, gSec);
                projectMergedFromDelta.add(gSec.key);
                previewItems.push({
                  kind: 'project',
                  action: 'update',
                  label: `更新项目地图 [${gSec.workspace}]`,
                  detail: `${existing.updatedAt || '旧'} → ${gSec.updatedAt || '新'}`,
                });
              } else {
                totalSkip += 1;
                if (gSec.updatedMs > 0 && gSec.updatedMs === existing.updatedMs) {
                  conflictsKeptLocal += 1;
                }
                previewItems.push({
                  kind: 'project',
                  action: 'skip',
                  label: `保留主力机项目 [${gSec.workspace}]`,
                  detail: '主力机版本时间不早于借机包',
                  conflictKeptLocal: gSec.updatedMs === existing.updatedMs,
                });
              }
              continue;
            }

            // 三方判别（存在出发基线 unitBaselines）
            const baseEntry = getBaselineUnit(unitBaselines, 'projects', gSec.key);
            const baseHash = baseEntry ? baseEntry.sha256 : null;
            const guestHash = sha256Text(gSec.rawSection);
            const guestChanged = baseHash === null ? true : guestHash !== baseHash;
            const initialLocalHash = initialProjectHashes.get(gSec.key) ?? null;
            const localChanged = initialLocalHash !== baseHash;
            const earlierDeltaMerged = projectMergedFromDelta.has(gSec.key);
            const currentHash = existing ? sha256Text(existing.rawSection) : null;

            if (!guestChanged) {
              totalSkip += 1;
              continue;
            }

            if (!localChanged) {
              if (!existing) {
                projectMap.set(gSec.key, gSec);
                projectOrder.push(gSec.key);
                projectMergedFromDelta.add(gSec.key);
                previewItems.push({
                  kind: 'project',
                  action: 'add',
                  label: `新增项目地图 [${gSec.workspace}]`,
                  detail: gSec.updatedAt ? `更新时间：${gSec.updatedAt}` : '',
                });
              } else if (guestHash === currentHash) {
                totalSkip += 1;
              } else if (!earlierDeltaMerged || gSec.updatedMs >= existing.updatedMs) {
                projectMap.set(gSec.key, gSec);
                projectMergedFromDelta.add(gSec.key);
                previewItems.push({
                  kind: 'project',
                  action: 'update',
                  label: `更新项目地图 [${gSec.workspace}]`,
                  detail: `${existing.updatedAt || '旧'} → ${gSec.updatedAt || '新'}`,
                });
              } else {
                totalSkip += 1;
              }
              continue;
            }

            // 双端并发修改同一单位（guestChanged && localChanged）
            if (guestHash === currentHash) {
              totalSkip += 1;
            } else if (!existing) {
              const baseUpdatedMs = normalizeFiniteMs(baseEntry?.updatedMs);
              if (gSec.updatedMs > baseUpdatedMs) {
                projectMap.set(gSec.key, gSec);
                projectOrder.push(gSec.key);
                projectMergedFromDelta.add(gSec.key);
                previewItems.push({
                  kind: 'project',
                  action: 'add',
                  label: `新增项目地图 [${gSec.workspace}]`,
                  detail: gSec.updatedAt ? `更新时间：${gSec.updatedAt}` : '',
                });
              } else {
                totalSkip += 1;
                conflictsKeptLocal += 1;
                previewItems.push({
                  kind: 'project',
                  action: 'skip',
                  label: `保留主力机项目 [${gSec.workspace}]`,
                  detail: '双端并发修改同一单位（主力机已移除，保守保留主力机状态）',
                  conflictKeptLocal: true,
                });
              }
            } else if (gSec.updatedMs > existing.updatedMs) {
              projectMap.set(gSec.key, gSec);
              projectMergedFromDelta.add(gSec.key);
              previewItems.push({
                kind: 'project',
                action: 'update',
                label: `更新项目地图 [${gSec.workspace}]`,
                detail: `${existing.updatedAt || '旧'} → ${gSec.updatedAt || '新'}`,
              });
            } else {
              totalSkip += 1;
              if (!earlierDeltaMerged) {
                conflictsKeptLocal += 1;
                previewItems.push({
                  kind: 'project',
                  action: 'skip',
                  label: `保留主力机项目 [${gSec.workspace}]`,
                  detail: '双端并发修改同一单位，保守保留主力机版本',
                  conflictKeptLocal: true,
                });
              }
            }
          }
          continue;
        }

        if (subRel === 'preferences.md') {
          const gLines = normalizeNewlines(entry.data.toString('utf8')).split('\n');
          for (const gLine of gLines) {
            const parsed = parsePreferenceKey(gLine);
            if (!parsed) continue;
            const existing = prefKeyIndex.get(parsed.key);
            if (!hasBaseline) {
              if (!existing) {
                while (prefLines.length > 0 && prefLines[prefLines.length - 1] === '') {
                  prefLines.pop();
                }
                const idx = prefLines.length;
                prefLines.push(parsed.line);
                prefKeyIndex.set(parsed.key, { index: idx, ...parsed });
                prefMergedFromDelta.add(parsed.key);
                previewItems.push({
                  kind: 'preference',
                  action: 'add',
                  label: `新增偏好：${parsed.key}`,
                  detail: parsed.dateStr || '',
                });
              } else if (existing.line === parsed.line) {
                totalSkip += 1;
              } else if (parsed.dateMs > existing.dateMs) {
                prefLines[existing.index] = parsed.line;
                prefKeyIndex.set(parsed.key, { index: existing.index, ...parsed });
                prefMergedFromDelta.add(parsed.key);
                previewItems.push({
                  kind: 'preference',
                  action: 'update',
                  label: `更新偏好：${parsed.key}`,
                  detail: `${existing.dateStr || '旧'} → ${parsed.dateStr || '新'}`,
                });
              } else {
                totalSkip += 1;
              }
              continue;
            }

            // 三方判别（存在出发基线 unitBaselines）
            const baseEntry = getBaselineUnit(unitBaselines, 'preferences', parsed.key);
            const baseHash = baseEntry ? baseEntry.sha256 : null;
            const guestHash = sha256Text(parsed.line);
            const guestChanged = baseHash === null ? true : guestHash !== baseHash;
            const initialLocalHash = initialPrefHashes.get(parsed.key) ?? null;
            const localChanged = initialLocalHash !== baseHash;
            const earlierDeltaMerged = prefMergedFromDelta.has(parsed.key);
            const currentHash = existing ? sha256Text(existing.line) : null;

            if (!guestChanged) {
              totalSkip += 1;
              continue;
            }

            const appendNewPref = () => {
              while (prefLines.length > 0 && prefLines[prefLines.length - 1] === '') {
                prefLines.pop();
              }
              const idx = prefLines.length;
              prefLines.push(parsed.line);
              prefKeyIndex.set(parsed.key, { index: idx, ...parsed });
              prefMergedFromDelta.add(parsed.key);
              previewItems.push({
                kind: 'preference',
                action: 'add',
                label: `新增偏好：${parsed.key}`,
                detail: parsed.dateStr || '',
              });
            };

            if (!localChanged) {
              if (!existing) {
                appendNewPref();
              } else if (guestHash === currentHash) {
                totalSkip += 1;
              } else if (!earlierDeltaMerged || parsed.dateMs >= existing.dateMs) {
                prefLines[existing.index] = parsed.line;
                prefKeyIndex.set(parsed.key, { index: existing.index, ...parsed });
                prefMergedFromDelta.add(parsed.key);
                previewItems.push({
                  kind: 'preference',
                  action: 'update',
                  label: `更新偏好：${parsed.key}`,
                  detail: `${existing.dateStr || '旧'} → ${parsed.dateStr || '新'}`,
                });
              } else {
                totalSkip += 1;
              }
              continue;
            }

            // 双端并发修改同一单位（guestChanged && localChanged）
            if (guestHash === currentHash) {
              totalSkip += 1;
            } else if (!existing) {
              const baseDateMs = normalizeFiniteMs(baseEntry?.dateMs);
              if (parsed.dateMs > baseDateMs) {
                appendNewPref();
              } else {
                totalSkip += 1;
                conflictsKeptLocal += 1;
                previewItems.push({
                  kind: 'preference',
                  action: 'skip',
                  label: `保留主力机偏好：${parsed.key}`,
                  detail: '双端并发修改同一单位（主力机已移除，保守保留主力机状态）',
                  conflictKeptLocal: true,
                });
              }
            } else if (parsed.dateMs > existing.dateMs) {
              prefLines[existing.index] = parsed.line;
              prefKeyIndex.set(parsed.key, { index: existing.index, ...parsed });
              prefMergedFromDelta.add(parsed.key);
              previewItems.push({
                kind: 'preference',
                action: 'update',
                label: `更新偏好：${parsed.key}`,
                detail: `${existing.dateStr || '旧'} → ${parsed.dateStr || '新'}`,
              });
            } else {
              totalSkip += 1;
              if (!earlierDeltaMerged) {
                conflictsKeptLocal += 1;
                previewItems.push({
                  kind: 'preference',
                  action: 'skip',
                  label: `保留主力机偏好：${parsed.key}`,
                  detail: '双端并发修改同一单位，保守保留主力机版本',
                  conflictKeptLocal: true,
                });
              }
            }
          }
          continue;
        }

        if (/^topics\/[^/]+\.md$/i.test(subRel)) {
          const rawFileName = path.basename(subRel);
          const topicsDir = checkedMember(memoryDir, 'topics');
          const existingCaseName = caseInsensitiveFs
            ? findExistingFileCaseInsensitive(topicsDir, rawFileName)
            : '';
          const planKey = caseInsensitiveFs ? rawFileName.toLowerCase() : rawFileName;
          const prevPlan = topicPlans.get(planKey);
          const effectiveFileName = existingCaseName || prevPlan?.fileName || rawFileName;
          const targetPath = checkedMember(topicsDir, effectiveFileName);
          const guestContent = normalizeNewlines(entry.data.toString('utf8'));
          let initialTopic = initialLocalTopics.get(planKey);
          if (!initialTopic) {
            const localExistsNow = fs.existsSync(targetPath);
            if (localExistsNow) {
              const rawLocal = normalizeNewlines(fs.readFileSync(targetPath, 'utf8'));
              const parsedLocal = parseFrontmatterDateAndBody(rawLocal);
              initialTopic = {
                exists: true,
                content: rawLocal,
                sha256: sha256Text(rawLocal),
                updatedMs: parsedLocal.updatedMs,
              };
            } else {
              initialTopic = { exists: false, content: null, sha256: null, updatedMs: 0 };
            }
            initialLocalTopics.set(planKey, initialTopic);
          }

          const localExists = initialTopic.exists;
          const baseContent = prevPlan ? prevPlan.content : initialTopic.content;

          if (!hasBaseline) {
            if (baseContent === null) {
              topicPlans.set(planKey, {
                fileName: effectiveFileName,
                action: 'add',
                targetPath,
                content: guestContent,
                existed: false,
                title: effectiveFileName.slice(0, -3),
              });
              topicMergedFromDelta.add(planKey);
            } else if (baseContent === guestContent) {
              totalSkip += 1;
            } else {
              const baseParsed = parseFrontmatterDateAndBody(baseContent);
              const guestParsed = parseFrontmatterDateAndBody(guestContent);
              const isStrictSuperset =
                guestParsed.updatedMs === baseParsed.updatedMs &&
                baseParsed.body &&
                guestParsed.body.includes(baseParsed.body) &&
                guestParsed.body.length > baseParsed.body.length;

              if (guestParsed.updatedMs > baseParsed.updatedMs || isStrictSuperset) {
                topicPlans.set(planKey, {
                  fileName: effectiveFileName,
                  action: localExists ? 'update' : 'add',
                  targetPath,
                  content: guestContent,
                  existed: localExists,
                  title: effectiveFileName.slice(0, -3),
                });
                topicMergedFromDelta.add(planKey);
              } else {
                totalSkip += 1;
                const isTieConflict = guestParsed.updatedMs === baseParsed.updatedMs;
                if (isTieConflict) conflictsKeptLocal += 1;
                previewItems.push({
                  kind: 'topic',
                  action: 'skip',
                  label: `保留主力机主题页 ${effectiveFileName}`,
                  detail: isTieConflict ? '同日内容存在差异，保守保留主力机版本' : '主力机版本更新',
                  conflictKeptLocal: isTieConflict,
                });
              }
            }
            continue;
          }

          // 三方判别（存在出发基线 unitBaselines）
          const baseEntry = getBaselineUnit(unitBaselines, 'topics', rawFileName.toLowerCase());
          const baseHash = baseEntry ? baseEntry.sha256 : null;
          const guestHash = sha256Text(guestContent);
          const guestChanged = baseHash === null ? true : guestHash !== baseHash;
          const localChanged = initialTopic.sha256 !== baseHash;
          const earlierDeltaMerged = topicMergedFromDelta.has(planKey);
          const currentHash = prevPlan ? sha256Text(prevPlan.content) : initialTopic.sha256;

          if (!guestChanged) {
            totalSkip += 1;
            continue;
          }

          const acceptGuestTopic = () => {
            topicPlans.set(planKey, {
              fileName: effectiveFileName,
              action: localExists ? 'update' : 'add',
              targetPath,
              content: guestContent,
              existed: localExists,
              title: effectiveFileName.slice(0, -3),
            });
            topicMergedFromDelta.add(planKey);
          };

          if (!localChanged) {
            if (baseContent === null) {
              acceptGuestTopic();
            } else if (guestHash === currentHash) {
              totalSkip += 1;
            } else if (!earlierDeltaMerged) {
              acceptGuestTopic();
            } else {
              const currentParsed = parseFrontmatterDateAndBody(baseContent);
              const guestParsed = parseFrontmatterDateAndBody(guestContent);
              if (guestParsed.updatedMs >= currentParsed.updatedMs) {
                acceptGuestTopic();
              } else {
                totalSkip += 1;
              }
            }
            continue;
          }

          // 双端并发修改同一主题页（guestChanged && localChanged）
          if (guestHash === currentHash) {
            totalSkip += 1;
          } else if (baseContent === null) {
            const guestParsed = parseFrontmatterDateAndBody(guestContent);
            const baseUpdatedMs = normalizeFiniteMs(baseEntry?.updatedMs);
            if (guestParsed.updatedMs > baseUpdatedMs) {
              acceptGuestTopic();
            } else {
              totalSkip += 1;
              conflictsKeptLocal += 1;
              previewItems.push({
                kind: 'topic',
                action: 'skip',
                label: `保留主力机主题页 ${effectiveFileName}`,
                detail: '双端并发修改同一单位（主力机已移除，保守保留主力机状态）',
                conflictKeptLocal: true,
              });
            }
          } else {
            const baseParsed = parseFrontmatterDateAndBody(baseContent);
            const guestParsed = parseFrontmatterDateAndBody(guestContent);
            const isStrictSuperset =
              guestParsed.updatedMs === baseParsed.updatedMs &&
              baseParsed.body &&
              guestParsed.body.includes(baseParsed.body) &&
              guestParsed.body.length > baseParsed.body.length;

            if (guestParsed.updatedMs > baseParsed.updatedMs || isStrictSuperset) {
              acceptGuestTopic();
            } else {
              totalSkip += 1;
              if (!earlierDeltaMerged) {
                conflictsKeptLocal += 1;
                previewItems.push({
                  kind: 'topic',
                  action: 'skip',
                  label: `保留主力机主题页 ${effectiveFileName}`,
                  detail: '双端并发修改同一单位，保守保留主力机版本',
                  conflictKeptLocal: true,
                });
              }
            }
          }
          continue;
        }

        const jm = JOURNAL_REL_RE.exec(subRel);
        if (jm) {
          const deviceId = jm[1];
          const dateStr = jm[2];
          if (
            deviceId === '.' ||
            deviceId === '..' ||
            deviceId.endsWith('.') ||
            /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(deviceId)
          ) continue;
          const relLabel = `${deviceId}/${dateStr}.jsonl`;
          const planKey = caseInsensitiveFs ? relLabel.toLowerCase() : relLabel;
          let state = journalPlans.get(planKey);
          if (!state) {
            const targetPath = checkedMember(l3TargetRoot, 'journal', deviceId, `${dateStr}.jsonl`);
            state = {
              relLabel,
              targetPath,
              seenKeys: scanExistingJournalKeys(targetPath),
              lines: [],
              added: 0,
            };
            journalPlans.set(planKey, state);
          }

          const rawLines = entry.data.toString('utf8').split(/\r?\n/);
          for (let lineIdx = 0; lineIdx < rawLines.length; lineIdx++) {
            const trimmed = rawLines[lineIdx].trim();
            if (!trimmed) continue;
            let row;
            try {
              row = JSON.parse(trimmed);
            } catch {
              corruptLines.push({
                deltaFile: df.fileName,
                shard: subRel,
                lineNumber: lineIdx + 1,
                snippet: trimmed.slice(0, 80),
              });
              corruptDeltaFiles.add(df.fileName);
              previewItems.push({
                kind: 'warning',
                action: 'corrupt',
                label: `损坏 L3 日记行已跳过（${df.fileName} · ${subRel}:${lineIdx + 1}）`,
                detail: '该增量包将保留在待处理区，不参与自动归档轮转',
              });
              continue;
            }
            if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
            const rk = journalRowKey(row);
            if (state.seenKeys.has(rk)) {
              totalSkip += 1;
              continue;
            }
            state.seenKeys.add(rk);
            state.lines.push(JSON.stringify(row));
            state.added += 1;
            journalAdd += 1;
          }
          continue;
        }
      }

      if (rel.startsWith('extra-data/')) {
        const rest = rel.slice('extra-data/'.length);
        const slashIdx = rest.indexOf('/');
        if (slashIdx <= 0) continue;
        const id = rest.slice(0, slashIdx);
        const subRel = rest.slice(slashIdx + 1);
        if (!subRel || subRel.toLowerCase().endsWith('.tmp') || subRel.toLowerCase().endsWith('.bak')) {
          continue;
        }
        const dirName = extraDirMap.get(id);
        if (!dirName) {
          if (!unregisteredExtras.has(df.fileName)) unregisteredExtras.set(df.fileName, new Set());
          const ids = unregisteredExtras.get(df.fileName);
          if (!ids.has(id)) {
            ids.add(id);
            previewItems.push({
              kind: 'warning', action: 'skip', label: `附加数据尚未在本机清单登记：${id}`,
              detail: `已保留 ${df.fileName}，登记本机目标目录后可再次合并`,
            });
          }
          totalSkip += 1;
          continue;
        }
        const baseExtraDir = resolveStrictHomeSubdir(env.homeDir, dirName);

        if (id === 'agy-scratchpad') {
          if (!/^notes\/[^/]+\.md$/i.test(subRel)) continue;
          const rawFileName = path.basename(subRel);
          const notesDir = checkedMember(baseExtraDir, 'notes');
          const existingCaseName = caseInsensitiveFs
            ? findExistingFileCaseInsensitive(notesDir, rawFileName)
            : '';
          const planKey = caseInsensitiveFs ? rawFileName.toLowerCase() : rawFileName;
          const prevPlan = scratchPlans.get(planKey);
          const effectiveFileName = existingCaseName || prevPlan?.fileName || rawFileName;
          const baseId = effectiveFileName.slice(0, -3);
          const targetPath = checkedMember(notesDir, effectiveFileName);
          const backupPath = checkedMember(baseExtraDir, '.merge-backups', `${baseId}.pre-merge.bak`);
          const guestContent = normalizeNewlines(entry.data.toString('utf8'));
          const localExists = fs.existsSync(targetPath);
          const baseContent = prevPlan
            ? prevPlan.content
            : localExists
              ? normalizeNewlines(fs.readFileSync(targetPath, 'utf8'))
              : null;

          const guestMeta = parseScratchpadMeta(guestContent, baseId);
          if (baseContent === null) {
            scratchPlans.set(planKey, {
              fileName: effectiveFileName,
              action: 'add',
              targetPath,
              backupPath,
              content: guestContent,
              existed: false,
              title: guestMeta.title,
            });
          } else if (baseContent === guestContent) {
            totalSkip += 1;
          } else {
            const baseMeta = parseScratchpadMeta(baseContent, baseId);
            if (guestMeta.updatedMs > baseMeta.updatedMs) {
              scratchPlans.set(planKey, {
                fileName: effectiveFileName,
                action: localExists ? 'update' : 'add',
                targetPath,
                backupPath,
                content: guestContent,
                existed: localExists,
                title: guestMeta.title,
              });
            } else {
              totalSkip += 1;
              const isTieConflict = guestMeta.updatedMs > 0 && guestMeta.updatedMs === baseMeta.updatedMs;
              if (isTieConflict) conflictsKeptLocal += 1;
              previewItems.push({
                kind: 'scratchpad',
                action: 'skip',
                label: `保留主力机随笔《${baseMeta.title}》`,
                detail: '主力机修改时间不早于借机包',
                conflictKeptLocal: isTieConflict,
              });
            }
          }
          continue;
        }

        // 其他声明式 extra-data/<id> 通用留门策略：仅补充主力机缺失的文件
        const targetPath = checkedMember(baseExtraDir, ...subRel.split('/'));
        const key = caseInsensitiveFs ? targetPath.toLowerCase() : targetPath;
        if (!fs.existsSync(targetPath) && !extraPlans.has(key)) {
          extraPlans.set(key, {
            action: 'add',
            id,
            subRel,
            targetPath,
            data: entry.data,
            deltaFile: df.fileName,
          });
        } else {
          totalSkip += 1;
          const pending = extraPlans.get(key);
          const same = pending ? pending.data.equals(entry.data) : fileMatches(targetPath, entry.data);
          if (!same) {
            extraConflictFiles.add(df.fileName);
            conflictsKeptLocal += 1;
            previewItems.push({
              kind: 'extra', action: 'skip', label: `同名内容不同：${id}/${subRel}`,
              detail: `保留现有文件；${df.fileName} 将留在待处理区供取回`,
              conflictKeptLocal: true,
            });
          }
        }
      }
    }
  }

  // 汇总 projects.md 是否有实质变化
  let projectsAdd = 0;
  let projectsUpdate = 0;
  let nextProjectsContent = null;
  for (const key of projectOrder) {
    const sec = projectMap.get(key);
    const orig = projectOriginals.get(key);
    if (!orig) projectsAdd += 1;
    else if (orig !== sec.rawSection) projectsUpdate += 1;
  }
  if (projectsAdd > 0 || projectsUpdate > 0) {
    const bodyBlocks = projectOrder.map((k) => projectMap.get(k).rawSection);
    nextProjectsContent =
      [projectsState.preamble, ...bodyBlocks].filter(Boolean).join('\n\n').trimEnd() + '\n';
  }

  // 汇总 preferences.md 是否有实质变化
  let preferencesAdd = 0;
  let preferencesUpdate = 0;
  let nextPreferencesContent = null;
  for (const [key, info] of prefKeyIndex.entries()) {
    const orig = prefOriginals.get(key);
    if (!orig) preferencesAdd += 1;
    else if (orig !== info.line) preferencesUpdate += 1;
  }
  if (preferencesAdd > 0 || preferencesUpdate > 0) {
    nextPreferencesContent = prefLines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n';
  }

  let topicsAdd = 0;
  let topicsUpdate = 0;
  for (const tp of topicPlans.values()) {
    if (tp.action === 'add') topicsAdd += 1;
    else topicsUpdate += 1;
    previewItems.push({
      kind: 'topic',
      action: tp.action,
      label: `${tp.action === 'add' ? '新增' : '更新'}主题页 ${tp.fileName}`,
      detail: tp.existed ? '覆盖前将保留 .pre-merge.bak' : '',
    });
  }

  let scratchpadAdd = 0;
  let scratchpadUpdate = 0;
  for (const sp of scratchPlans.values()) {
    if (sp.action === 'add') scratchpadAdd += 1;
    else scratchpadUpdate += 1;
    previewItems.push({
      kind: 'scratchpad',
      action: sp.action,
      label: `${sp.action === 'add' ? '新增' : '更新'}随笔《${sp.title}》`,
      detail: sp.existed ? `覆盖前备份至 .merge-backups/${path.basename(sp.backupPath)}` : sp.fileName,
    });
  }

  const extraAdd = extraPlans.size;
  for (const ep of extraPlans.values()) {
    previewItems.push({
      kind: 'extra',
      action: 'add',
      label: `补充 ${ep.id}/${ep.subRel}`,
      detail: '主力机缺失文件',
    });
  }

  for (const jp of journalPlans.values()) {
    if (jp.added <= 0) continue;
    previewItems.push({
      kind: 'journal',
      action: 'add',
      label: `补录原话日记 ${jp.relLabel} (+${jp.added} 条)`,
      detail: 'L3 日记分片（独立归档，不入 Git 记忆仓）',
    });
  }

  const totalAdd =
    memoryRecordsAdd +
    memoryEventsAdd +
    projectsAdd +
    preferencesAdd +
    topicsAdd +
    scratchpadAdd +
    journalAdd +
    extraAdd;
  const totalUpdate = projectsUpdate + preferencesUpdate + topicsUpdate + scratchpadUpdate;

  const truncatedCount = Math.max(0, previewItems.length - PREVIEW_ITEM_LIMIT);
  const summary = {
    deltaCount: deltaFiles.length,
    totalAdd,
    totalUpdate,
    totalSkip,
    memoryRecordsAdd,
    memoryEventsAdd,
    projectsAdd,
    projectsUpdate,
    preferencesAdd,
    preferencesUpdate,
    topicsAdd,
    topicsUpdate,
    scratchpadAdd,
    scratchpadUpdate,
    journalAdd,
    extraAdd,
    conflictsKeptLocal,
    corruptLineCount: corruptLines.length,
  };

  return {
    ok: true,
    empty: false,
    pocketDir,
    deltas,
    summary,
    corruptLines,
    previewItems: previewItems.slice(0, PREVIEW_ITEM_LIMIT),
    truncatedCount,
    _internalPlan: {
      deltaFiles,
      corruptDeltaFiles: [...corruptDeltaFiles],
      extraConflictFiles: [...extraConflictFiles],
      unregisteredExtras,
      memoryDir,
      memoryAppends,
      journalAppends: [...journalPlans.values()]
        .filter((jp) => jp.added > 0)
        .map((jp) => ({ targetPath: jp.targetPath, lines: jp.lines })),
      localProjectsPath,
      nextProjectsContent,
      localPrefsPath,
      nextPreferencesContent,
      topicPlans: [...topicPlans.values()],
      scratchPlans: [...scratchPlans.values()],
      extraPlans: [...extraPlans.values()],
    },
  };
}

/**
 * 清理/轮转 vault/merged/ 下的历史已合并增量包，防止 U 盘长期堆积垃圾。
 * @param {string} pocketDir
 * @param {{ keep?: number }} [opts]
 */
export function pruneMergedDeltas(pocketDir, opts = {}) {
  const resolvedPocket = path.resolve(String(pocketDir || ''));
  if (!pocketDir) {
    throw new Error('请先指定 U 盘随身包目录 pocketDir');
  }
  const keep =
    opts.keep === undefined ? 0 : parseNonNegativeIntStrict(opts.keep, 'keep');

  const mergedDir = checkedMember(resolvedPocket, 'vault', 'merged');
  if (!fs.existsSync(mergedDir)) {
    return {
      ok: true,
      removedFiles: [],
      removedBytes: 0,
      remainingCount: 0,
      remainingBytes: 0,
    };
  }

  const files = [];
  for (const entry of fs.readdirSync(mergedDir, { withFileTypes: true })) {
    if (!entry.isFile() || !DELTA_NAME_RE.test(entry.name)) continue;
    const fullPath = path.join(mergedDir, entry.name);
    const st = fs.statSync(fullPath);
    files.push({ fileName: entry.name, fullPath, bytes: st.size, mtimeMs: st.mtimeMs });
  }

  // 按时间倒序（最新在前）
  files.sort((a, b) => compareDeltaAsc(b, a));
  const kept = files.slice(0, keep);
  const toRemove = files.slice(keep);

  const removedFiles = [];
  let removedBytes = 0;
  for (const item of toRemove) {
    fs.rmSync(item.fullPath, { force: true });
    removedFiles.push(item.fileName);
    removedBytes += item.bytes;
  }

  const remainingBytes = kept.reduce((acc, x) => acc + x.bytes, 0);
  return {
    ok: true,
    removedFiles,
    removedBytes,
    remainingCount: kept.length,
    remainingBytes,
  };
}

function appendJsonlAtomic(filePath, newLines) {
  if (!newLines || newLines.length === 0) return;
  const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath) : Buffer.alloc(0);
  const separator = existing.length && existing.at(-1) !== 10 ? '\n' : '';
  const addition = Buffer.from(separator + newLines.join('\n') + '\n', 'utf8');
  atomicWriteBuffer(filePath, Buffer.concat([existing, addition]));
}

function defaultGitRunner(args, cwd) {
  const res = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 20000,
  });
  return {
    ok: res.status === 0,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

function pushMemoryRepoIfEnabled({ memoryDir, modifiedPaths = [], archivedFiles, gitRunner }) {
  if (!fs.existsSync(path.join(memoryDir, '.git'))) {
    return {
      attempted: false,
      ok: false,
      skipped: true,
      message: '本机 ~/.agy-memory 未绑定 Git 仓库，已跳过自动推送',
    };
  }
  const uniquePaths = [...new Set((modifiedPaths || []).map((p) => String(p).replace(/\\/g, '/')).filter(Boolean))];
  if (uniquePaths.length === 0) {
    return {
      attempted: false,
      ok: true,
      skipped: true,
      message: '本次合并未改动记忆仓文件，无需 Git 提交推送',
    };
  }
  const literalSpecs = uniquePaths.map((p) => `:(literal)${p}`);
  const runGit = gitRunner || defaultGitRunner;
  const st = runGit(['status', '--porcelain', '--', ...literalSpecs], memoryDir);
  if (!st.ok) {
    return {
      attempted: true,
      ok: false,
      message: `检查 Git 状态失败：${(st.stderr || st.stdout || '').trim() || '未知错误'}`,
    };
  }
  if (!String(st.stdout || '').trim()) {
    return {
      attempted: true,
      ok: true,
      skipped: true,
      message: '记忆仓本次合并文件无新改动，无需推送',
    };
  }

  const addRes = runGit(['add', '--', ...literalSpecs], memoryDir);
  if (!addRes.ok) {
    return {
      attempted: true,
      ok: false,
      message: `git add 失败：${(addRes.stderr || addRes.stdout || '').trim()}`,
    };
  }

  const commitMsg = `chore(pocket): merge ${archivedFiles.length} guest delta(s)`;
  const commitRes = runGit(['commit', '--only', '-m', commitMsg, '--', ...literalSpecs], memoryDir);
  if (!commitRes.ok) {
    const out = `${commitRes.stderr || ''} ${commitRes.stdout || ''}`.trim();
    if (!/nothing to commit/i.test(out)) {
      return {
        attempted: true,
        ok: false,
        message: `git commit 失败：${out}`,
      };
    }
  }

  const pushRes = runGit(['push'], memoryDir);
  if (!pushRes.ok) {
    return {
      attempted: true,
      ok: false,
      message: `git push 失败（本地数据已安全合龙）：${(pushRes.stderr || pushRes.stdout || '').trim()}`,
    };
  }

  return {
    attempted: true,
    ok: true,
    skipped: false,
    message: '已自动提交并推送 ~/.agy-memory 本次合并改动至远端 Git 仓库',
  };
}

/**
 * 执行借机增量包一键合并归巢：持锁规划并写入主力机账本/随笔 -> .pre-merge.bak 兜底 -> 归档并轮转清理 -> 精准 Git 推送。
 * @param {{
 *   pocketDir: string,
 *   fileNames?: string[],
 *   passphrase: string,
 *   env?: any,
 *   manifest?: any,
 *   keepMerged?: number,
 *   gitPush?: boolean,
 *   gitRunner?: (args: string[], cwd: string) => { ok: boolean, stdout?: string, stderr?: string },
 *   forceInGuestMode?: boolean
 * }} opts
 */
export function applyDeltaMerge(opts = {}) {
  const env = resolveEnv(opts.env);
  const lockPath = getGuestLockPath(env);
  if (fs.existsSync(lockPath) && !opts.forceInGuestMode) {
    const err = new Error('当前电脑处于临时借机锁定态，已禁止将增量包合并到借机环境。请先执行清痕还原并回到主力机合并。');
    err.code = 'GUEST_LOCKED';
    throw err;
  }

  const keepMerged =
    opts.keepMerged === undefined
      ? DEFAULT_KEEP_MERGED
      : parseNonNegativeIntStrict(opts.keepMerged, 'keepMerged');

  const memoryDir = path.join(env.homeDir, '.agy-memory');
  const backupsCreated = [];
  const warnings = [];
  const modifiedMemoryRelPaths = [];

  // 1. 持锁后再执行最终规划与 ~/.agy-memory 写入，避免锁外规划造成重复追加或无备份覆盖
  const plan = withMemoryLock(memoryDir, () => {
    const lockedPlan = planDeltaMerge(opts);
    if (lockedPlan.empty || !lockedPlan._internalPlan) {
      return lockedPlan;
    }
    const internal = lockedPlan._internalPlan;

    for (const [shardName, lines] of internal.memoryAppends.entries()) {
      const shardPath = checkedMember(internal.memoryDir, 'memories', shardName);
      appendJsonlAtomic(shardPath, lines);
      modifiedMemoryRelPaths.push(`memories/${shardName}`);
    }

    // L3 原话日记独立归档（不加入 modifiedMemoryRelPaths，严防误推 Git 记忆仓）
    for (const jp of internal.journalAppends || []) {
      appendJsonlAtomic(jp.targetPath, jp.lines);
    }

    if (internal.nextProjectsContent !== null) {
      if (writePreMergeBackup(internal.localProjectsPath, `${internal.localProjectsPath}.pre-merge.bak`)) {
        backupsCreated.push(`${internal.localProjectsPath}.pre-merge.bak`);
      }
      atomicWriteText(internal.localProjectsPath, internal.nextProjectsContent);
      modifiedMemoryRelPaths.push('projects.md');
    }

    if (internal.nextPreferencesContent !== null) {
      if (writePreMergeBackup(internal.localPrefsPath, `${internal.localPrefsPath}.pre-merge.bak`)) {
        backupsCreated.push(`${internal.localPrefsPath}.pre-merge.bak`);
      }
      atomicWriteText(internal.localPrefsPath, internal.nextPreferencesContent);
      modifiedMemoryRelPaths.push('preferences.md');
    }

    for (const tp of internal.topicPlans) {
      const existsNow = fs.existsSync(tp.targetPath);
      if (existsNow && writePreMergeBackup(tp.targetPath, `${tp.targetPath}.pre-merge.bak`)) {
        backupsCreated.push(`${tp.targetPath}.pre-merge.bak`);
      }
      atomicWriteText(tp.targetPath, tp.content);
      modifiedMemoryRelPaths.push(`topics/${tp.fileName}`);
    }

    return lockedPlan;
  });

  if (plan.empty || !plan._internalPlan) {
    return {
      ok: true,
      empty: true,
      pocketDir: plan.pocketDir,
      summary: plan.summary,
      archivedFiles: [],
      prunedMerged: {
        ok: true,
        removedFiles: [],
        removedBytes: 0,
        remainingCount: 0,
        remainingBytes: 0,
      },
      backupsCreated: [],
      gitSync: null,
      warnings: [],
    };
  }

  const internal = plan._internalPlan;

  // 2. 写入 ~/.agy-scratchpad 与其他声明式 extra-data（即时复检存在性确保留备份）
  for (const sp of internal.scratchPlans) {
    if (fs.existsSync(sp.targetPath) && writePreMergeBackup(sp.targetPath, sp.backupPath)) {
      backupsCreated.push(sp.backupPath);
    }
    atomicWriteText(sp.targetPath, sp.content);
  }

  const extraConflictFiles = new Set(internal.extraConflictFiles);
  for (const ep of internal.extraPlans) {
    if (!fs.existsSync(ep.targetPath)) {
      atomicWriteBuffer(ep.targetPath, ep.data);
    } else if (!fileMatches(ep.targetPath, ep.data)) {
      extraConflictFiles.add(ep.deltaFile);
    }
  }
  for (const [file, ids] of internal.unregisteredExtras) {
    warnings.push(`本机清单未登记 ${[...ids].join('、')}，增量包 ${file} 仍在待处理区；登记目标目录后可再次合并。`);
  }
  if (extraConflictFiles.size) {
    warnings.push(`附加数据存在同名异文，已保留本地文件；以下增量包仍在待处理区供取回借机版本：${[...extraConflictFiles].join(', ')}`);
  }

  // 3. 归档已合并增量包到 vault/merged/（含 JSONL 坏行的包保留在待处理区以便人工核查恢复）
  const corruptSet = new Set(internal.corruptDeltaFiles || []);
  const mergedDir = checkedMember(plan.pocketDir, 'vault', 'merged');
  const archivedFiles = [];
  const retainedCorruptFiles = [];
  for (const df of internal.deltaFiles) {
    if (corruptSet.has(df.fileName)) {
      retainedCorruptFiles.push(df.fileName);
      continue;
    }
    if (extraConflictFiles.has(df.fileName) || internal.unregisteredExtras.has(df.fileName)) continue;
    const dst = checkedMember(mergedDir, df.fileName);
    moveFileCrossSafe(df.fullPath, dst);
    archivedFiles.push(df.fileName);
  }

  if (plan.corruptLines?.length > 0) {
    warnings.push(
      `检测到 ${plan.corruptLines.length} 行损坏 JSONL 已跳过；为保护原始字节，以下含坏行增量包保留在待处理区未归档：${retainedCorruptFiles.join(', ')}`
    );
  }

  const prunedMerged = pruneMergedDeltas(plan.pocketDir, { keep: keepMerged });

  // 4. 可选精准 Git 推送（仅暂存/提交本次修改的记忆路径，失败绝不回滚本地已合并数据）
  let gitSync = null;
  if (opts.gitPush === true) {
    gitSync = pushMemoryRepoIfEnabled({
      memoryDir: internal.memoryDir,
      modifiedPaths: modifiedMemoryRelPaths,
      archivedFiles,
      gitRunner: opts.gitRunner,
    });
    if (gitSync.attempted && !gitSync.ok && gitSync.message) {
      warnings.push(gitSync.message);
    }
  }

  return {
    ok: true,
    empty: false,
    pocketDir: plan.pocketDir,
    summary: plan.summary,
    archivedFiles,
    prunedMerged,
    backupsCreated,
    gitSync,
    warnings,
  };
}
