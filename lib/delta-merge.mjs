import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { unpackBufferToEntries } from './bundle.mjs';
import { decryptBuffer } from './crypto-vault.mjs';
import { getGuestLockPath } from './guest-guard.mjs';
import { DEFAULT_EXTRA_DATA_DIRS, readManifest } from './manifest.mjs';
import { resolveEnv } from './paths.mjs';

export const DEFAULT_KEEP_MERGED = 10;
const PREVIEW_ITEM_LIMIT = 80;
const DELTA_NAME_RE = /^guest-delta-[A-Za-z0-9._-]+\.agyp\.enc$/i;
const IGNORED_MEMORY_FILES = new Set([
  'device.json',
  'state.json',
  'sessions.jsonl',
  'backup.log',
  '.gitignore',
]);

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
  const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 3000;
  const staleMs = Number(opts.staleMs) > 0 ? Number(opts.staleMs) : 5000;
  const deadline = Date.now() + timeoutMs;

  while (true) {
    try {
      fs.mkdirSync(lockDir);
      break;
    } catch (err) {
      if (err && (err.code === 'EEXIST' || err.code === 'EPERM' || err.code === 'EACCES')) {
        try {
          const stat = fs.statSync(lockDir);
          if (Date.now() - stat.mtimeMs > staleMs) {
            fs.rmSync(lockDir, { recursive: true, force: true });
            continue;
          }
        } catch {
          continue;
        }
        if (Date.now() >= deadline) {
          throw new Error('获取记忆账本写锁超时，请稍后重试');
        }
        const waitUntil = Date.now() + 5 + Math.floor(Math.random() * 16);
        while (Date.now() < waitUntil) {
          // 短暂忙等，与 agy-memory 同步锁接口保持一致
        }
        continue;
      }
      throw err;
    }
  }

  try {
    return fn();
  } finally {
    try {
      fs.rmSync(lockDir, { recursive: true, force: true });
    } catch {
      // 忽略释放锁异常
    }
  }
}

function atomicWriteBuffer(filePath, buf) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${crypto.randomBytes(3).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpPath, buf);
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        fs.renameSync(tmpPath, filePath);
        return;
      } catch (err) {
        if (err && (err.code === 'EPERM' || err.code === 'EBUSY' || err.code === 'EACCES') && attempt < 2) {
          const waitUntil = Date.now() + 25 * (attempt + 1);
          while (Date.now() < waitUntil) {
            // 等待 Windows 文件占用释放
          }
          continue;
        }
        throw err;
      }
    }
  } finally {
    if (fs.existsSync(tmpPath)) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // 忽略清理失败
      }
    }
  }
}

export function atomicWriteText(filePath, content) {
  atomicWriteBuffer(filePath, Buffer.from(String(content ?? ''), 'utf8'));
}

function writePreMergeBackup(srcFilePath, backupPath) {
  if (!fs.existsSync(srcFilePath)) return false;
  fs.mkdirSync(path.dirname(backupPath), { recursive: true });
  fs.copyFileSync(srcFilePath, backupPath);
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
  const vaultDir = path.join(resolvedPocket, 'vault');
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
      const fullPath = path.join(vaultDir, name);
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
  if (IGNORED_MEMORY_FILES.has(lower)) return true;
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

  const legacyPath = path.join(memoryDir, 'memories.jsonl');
  if (fs.existsSync(legacyPath)) files.push(legacyPath);

  const shardsDir = path.join(memoryDir, 'memories');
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

function buildExtraDirMap(manifest, env) {
  const saved = manifest || readManifest(env);
  const list =
    Array.isArray(saved?.capture?.extraDataDirs) && saved.capture.extraDataDirs.length > 0
      ? saved.capture.extraDataDirs
      : DEFAULT_EXTRA_DATA_DIRS;
  const map = new Map();
  for (const item of list) {
    if (item?.id && item?.dirName) {
      map.set(item.id, item.dirName);
    }
  }
  for (const def of DEFAULT_EXTRA_DATA_DIRS) {
    if (!map.has(def.id)) {
      map.set(def.id, def.dirName);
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
        extraAdd: 0,
        conflictsKeptLocal: 0,
      },
      previewItems: [],
      truncatedCount: 0,
      _internalPlan: null,
    };
  }

  const { seenIds, seenEvents } = scanLocalMemoryIndices(memoryDir);
  const memoryAppends = new Map(); // targetShardName -> string[] (JSON lines)

  const localProjectsPath = path.join(memoryDir, 'projects.md');
  const localProjectsRaw = fs.existsSync(localProjectsPath)
    ? normalizeNewlines(fs.readFileSync(localProjectsPath, 'utf8'))
    : '# 跨工作区项目地图\n\n<!-- 由 agy-memory 维护：每个工作区保留简洁一节（当前状态、关键经验与踩坑、路径） -->\n';
  const projectsState = parseProjectSections(localProjectsRaw);
  const projectMap = new Map(projectsState.sections.map((s) => [s.key, s]));
  const projectOrder = projectsState.sections.map((s) => s.key);
  const projectOriginals = new Map(projectsState.sections.map((s) => [s.key, s.rawSection]));

  const localPrefsPath = path.join(memoryDir, 'preferences.md');
  const localPrefsRaw = fs.existsSync(localPrefsPath)
    ? normalizeNewlines(fs.readFileSync(localPrefsPath, 'utf8'))
    : '# 跨工作区协作偏好\n\n<!-- 由 agy-memory 维护：记录长期稳定的沟通方式、工作习惯与通用约定，不写单项目临时细节 -->\n';
  const prefLines = localPrefsRaw.split('\n');
  const prefKeyIndex = new Map();
  const prefOriginals = new Map();
  for (let i = 0; i < prefLines.length; i++) {
    const parsed = parsePreferenceKey(prefLines[i]);
    if (!parsed) continue;
    prefKeyIndex.set(parsed.key, { index: i, ...parsed });
    prefOriginals.set(parsed.key, parsed.line);
  }

  // 合并过程中跨包追踪最新状态
  const topicPlans = new Map(); // fileName -> { action, targetPath, content, existed, conflictKeptLocal, title }
  const scratchPlans = new Map(); // fileName -> { action, targetPath, backupPath, content, existed, conflictKeptLocal, title }
  const extraPlans = new Map(); // `${id}/${subRel}` -> { action, targetPath, data, id, subRel }

  const previewItems = [];
  const deltas = [];
  let memoryRecordsAdd = 0;
  let memoryEventsAdd = 0;
  let totalSkip = 0;
  let conflictsKeptLocal = 0;

  for (const df of deltaFiles) {
    const plain = decryptBuffer(fs.readFileSync(df.fullPath), passphrase);
    const unpacked = unpackBufferToEntries(plain);
    deltas.push({
      fileName: df.fileName,
      fullPath: df.fullPath,
      bytes: df.bytes,
      capturedAt: String(unpacked.meta?.capturedAt || ''),
      fromGuestHost: String(unpacked.meta?.fromGuestHost || ''),
      entryCount: unpacked.entries.length,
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
          for (const line of text.split(/\r?\n/)) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            let row;
            try {
              row = JSON.parse(trimmed);
            } catch {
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
            if (!existing) {
              projectMap.set(gSec.key, gSec);
              projectOrder.push(gSec.key);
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
          }
          continue;
        }

        if (subRel === 'preferences.md') {
          const gLines = normalizeNewlines(entry.data.toString('utf8')).split('\n');
          for (const gLine of gLines) {
            const parsed = parsePreferenceKey(gLine);
            if (!parsed) continue;
            const existing = prefKeyIndex.get(parsed.key);
            if (!existing) {
              while (prefLines.length > 0 && prefLines[prefLines.length - 1] === '') {
                prefLines.pop();
              }
              const idx = prefLines.length;
              prefLines.push(parsed.line);
              prefKeyIndex.set(parsed.key, { index: idx, ...parsed });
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
              previewItems.push({
                kind: 'preference',
                action: 'update',
                label: `更新偏好：${parsed.key}`,
                detail: `${existing.dateStr || '旧'} → ${parsed.dateStr || '新'}`,
              });
            } else {
              totalSkip += 1;
            }
          }
          continue;
        }

        if (/^topics\/[^/]+\.md$/i.test(subRel)) {
          const fileName = path.basename(subRel);
          const targetPath = path.join(memoryDir, 'topics', fileName);
          const guestContent = normalizeNewlines(entry.data.toString('utf8'));
          const prevPlan = topicPlans.get(fileName);
          const localExists = fs.existsSync(targetPath);
          const baseContent = prevPlan
            ? prevPlan.content
            : localExists
              ? normalizeNewlines(fs.readFileSync(targetPath, 'utf8'))
              : null;

          if (baseContent === null) {
            topicPlans.set(fileName, {
              action: 'add',
              targetPath,
              content: guestContent,
              existed: false,
              title: fileName.slice(0, -3),
            });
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
              topicPlans.set(fileName, {
                action: localExists ? 'update' : 'add',
                targetPath,
                content: guestContent,
                existed: localExists,
                title: fileName.slice(0, -3),
              });
            } else {
              totalSkip += 1;
              const isTieConflict = guestParsed.updatedMs === baseParsed.updatedMs;
              if (isTieConflict) conflictsKeptLocal += 1;
              previewItems.push({
                kind: 'topic',
                action: 'skip',
                label: `保留主力机主题页 ${fileName}`,
                detail: isTieConflict ? '同日内容存在差异，保守保留主力机版本' : '主力机版本更新',
                conflictKeptLocal: isTieConflict,
              });
            }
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
        if (!dirName) continue;
        const baseExtraDir = path.join(env.homeDir, dirName);

        if (id === 'agy-scratchpad') {
          if (!/^notes\/[^/]+\.md$/i.test(subRel)) continue;
          const fileName = path.basename(subRel);
          const baseId = fileName.slice(0, -3);
          const targetPath = path.join(baseExtraDir, 'notes', fileName);
          const backupPath = path.join(baseExtraDir, '.merge-backups', `${baseId}.pre-merge.bak`);
          const guestContent = normalizeNewlines(entry.data.toString('utf8'));
          const prevPlan = scratchPlans.get(fileName);
          const localExists = fs.existsSync(targetPath);
          const baseContent = prevPlan
            ? prevPlan.content
            : localExists
              ? normalizeNewlines(fs.readFileSync(targetPath, 'utf8'))
              : null;

          const guestMeta = parseScratchpadMeta(guestContent, baseId);
          if (baseContent === null) {
            scratchPlans.set(fileName, {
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
              scratchPlans.set(fileName, {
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
        const targetPath = path.join(baseExtraDir, ...subRel.split('/'));
        const key = `${id}/${subRel}`;
        if (!fs.existsSync(targetPath) && !extraPlans.has(key)) {
          extraPlans.set(key, {
            action: 'add',
            id,
            subRel,
            targetPath,
            data: entry.data,
          });
        } else {
          totalSkip += 1;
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
  for (const [fileName, tp] of topicPlans.entries()) {
    if (tp.action === 'add') topicsAdd += 1;
    else topicsUpdate += 1;
    previewItems.push({
      kind: 'topic',
      action: tp.action,
      label: `${tp.action === 'add' ? '新增' : '更新'}主题页 ${fileName}`,
      detail: tp.existed ? '覆盖前将保留 .pre-merge.bak' : '',
    });
  }

  let scratchpadAdd = 0;
  let scratchpadUpdate = 0;
  for (const [fileName, sp] of scratchPlans.entries()) {
    if (sp.action === 'add') scratchpadAdd += 1;
    else scratchpadUpdate += 1;
    previewItems.push({
      kind: 'scratchpad',
      action: sp.action,
      label: `${sp.action === 'add' ? '新增' : '更新'}随笔《${sp.title}》`,
      detail: sp.existed ? `覆盖前备份至 .merge-backups/${path.basename(sp.backupPath)}` : fileName,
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

  const totalAdd =
    memoryRecordsAdd +
    memoryEventsAdd +
    projectsAdd +
    preferencesAdd +
    topicsAdd +
    scratchpadAdd +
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
    extraAdd,
    conflictsKeptLocal,
  };

  return {
    ok: true,
    empty: false,
    pocketDir,
    deltas,
    summary,
    previewItems: previewItems.slice(0, PREVIEW_ITEM_LIMIT),
    truncatedCount,
    _internalPlan: {
      deltaFiles,
      memoryDir,
      memoryAppends,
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
  const keepRaw = opts.keep === undefined ? 0 : Number(opts.keep);
  const keep = Number.isFinite(keepRaw) && keepRaw >= 0 ? Math.floor(keepRaw) : 0;

  const mergedDir = path.join(resolvedPocket, 'vault', 'merged');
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
  let prefix = '';
  if (fs.existsSync(filePath)) {
    prefix = fs.readFileSync(filePath, 'utf8');
    if (prefix && !prefix.endsWith('\n')) {
      prefix += '\n';
    }
  }
  atomicWriteText(filePath, prefix + newLines.join('\n') + '\n');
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

function pushMemoryRepoIfEnabled({ memoryDir, archivedFiles, gitRunner }) {
  if (!fs.existsSync(path.join(memoryDir, '.git'))) {
    return {
      attempted: false,
      ok: false,
      skipped: true,
      message: '本机 ~/.agy-memory 未绑定 Git 仓库，已跳过自动推送',
    };
  }
  const runGit = gitRunner || defaultGitRunner;
  const st = runGit(['status', '--porcelain'], memoryDir);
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
      message: '记忆仓无新改动，无需推送',
    };
  }

  const addRes = runGit(['add', '-A'], memoryDir);
  if (!addRes.ok) {
    return {
      attempted: true,
      ok: false,
      message: `git add 失败：${(addRes.stderr || addRes.stdout || '').trim()}`,
    };
  }

  const commitMsg = `chore(pocket): merge ${archivedFiles.length} guest delta(s)`;
  const commitRes = runGit(['commit', '-m', commitMsg], memoryDir);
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
    message: '已自动提交并推送 ~/.agy-memory 至远端 Git 仓库',
  };
}

/**
 * 执行借机增量包一键合并归巢：写入主力机账本/随笔 -> .pre-merge.bak 兜底 -> 归档并轮转清理 -> 可选 Git 推送。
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

  const plan = planDeltaMerge(opts);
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
  const backupsCreated = [];
  const warnings = [];

  // 1. 写入 ~/.agy-memory（使用兼容的 .agy-memory.lock 防并发覆盖）
  const hasMemoryWrites =
    internal.memoryAppends.size > 0 ||
    internal.nextProjectsContent !== null ||
    internal.nextPreferencesContent !== null ||
    internal.topicPlans.length > 0;

  if (hasMemoryWrites) {
    withMemoryLock(internal.memoryDir, () => {
      for (const [shardName, lines] of internal.memoryAppends.entries()) {
        const shardPath = path.join(internal.memoryDir, 'memories', shardName);
        appendJsonlAtomic(shardPath, lines);
      }

      if (internal.nextProjectsContent !== null) {
        if (writePreMergeBackup(internal.localProjectsPath, `${internal.localProjectsPath}.pre-merge.bak`)) {
          backupsCreated.push(`${internal.localProjectsPath}.pre-merge.bak`);
        }
        atomicWriteText(internal.localProjectsPath, internal.nextProjectsContent);
      }

      if (internal.nextPreferencesContent !== null) {
        if (writePreMergeBackup(internal.localPrefsPath, `${internal.localPrefsPath}.pre-merge.bak`)) {
          backupsCreated.push(`${internal.localPrefsPath}.pre-merge.bak`);
        }
        atomicWriteText(internal.localPrefsPath, internal.nextPreferencesContent);
      }

      for (const tp of internal.topicPlans) {
        if (tp.existed && writePreMergeBackup(tp.targetPath, `${tp.targetPath}.pre-merge.bak`)) {
          backupsCreated.push(`${tp.targetPath}.pre-merge.bak`);
        }
        atomicWriteText(tp.targetPath, tp.content);
      }
    });
  }

  // 2. 写入 ~/.agy-scratchpad 与其他声明式 extra-data
  for (const sp of internal.scratchPlans) {
    if (sp.existed && writePreMergeBackup(sp.targetPath, sp.backupPath)) {
      backupsCreated.push(sp.backupPath);
    }
    atomicWriteText(sp.targetPath, sp.content);
  }

  for (const ep of internal.extraPlans) {
    if (!fs.existsSync(ep.targetPath)) {
      atomicWriteBuffer(ep.targetPath, ep.data);
    }
  }

  // 3. 归档已合并增量包到 vault/merged/，并执行自动轮转防膨胀
  const mergedDir = path.join(plan.pocketDir, 'vault', 'merged');
  const archivedFiles = [];
  for (const df of internal.deltaFiles) {
    const dst = path.join(mergedDir, df.fileName);
    moveFileCrossSafe(df.fullPath, dst);
    archivedFiles.push(df.fileName);
  }

  const keepMerged =
    opts.keepMerged === undefined ? DEFAULT_KEEP_MERGED : Math.max(0, Math.floor(Number(opts.keepMerged) || 0));
  const prunedMerged = pruneMergedDeltas(plan.pocketDir, { keep: keepMerged });

  // 4. 可选自动 Git 推送（失败绝不回滚本地已合并数据）
  let gitSync = null;
  if (opts.gitPush === true) {
    gitSync = pushMemoryRepoIfEnabled({
      memoryDir: internal.memoryDir,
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
