import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const MAGIC = Buffer.from('AGYB', 'ascii');
const BUNDLE_VERSION = 1;

/**
 * 规范化并严格校验归档内相对路径，拦截绝对路径与路径穿越（..）。
 * @param {string} relPath
 * @returns {string}
 */
export function normalizeSafeRelPath(relPath) {
  const raw = String(relPath || '').replace(/\\/g, '/').trim();
  if (!raw || raw.startsWith('/') || /^[A-Za-z]:/.test(raw) || raw.includes('\0')) {
    throw new Error(`非法的归档相对路径：${relPath}`);
  }
  const parts = raw.split('/').filter(Boolean);
  if (parts.length === 0) {
    throw new Error(`空的归档相对路径：${relPath}`);
  }
  for (const seg of parts) {
    if (seg === '.' || seg === '..') {
      throw new Error(`检测到路径穿越片段：${relPath}`);
    }
  }
  return parts.join('/');
}

/**
 * 递归采集目录下所有文件条目（原生支持 UTF-8 中文路径）。
 * @param {string} rootDir
 * @param {{ prefix?: string, excludeNames?: string[], excludeRelPaths?: string[], hostEmptyDirs?: string[] }} [opts]
 * @returns {Array<{ relPath: string, data: Buffer }>}
 */
export function collectDirEntries(rootDir, opts = {}) {
  if (!fs.existsSync(rootDir)) return [];
  const prefix = opts.prefix ? normalizeSafeRelPath(opts.prefix) : '';
  const exactExcludes = new Set();
  const suffixExcludes = [];
  for (const pat of opts.excludeNames || []) {
    const s = String(pat || '').trim();
    if (!s) continue;
    if (s.startsWith('*.') && s.length > 2) {
      suffixExcludes.push(s.slice(1).toLowerCase());
    } else {
      exactExcludes.add(s.toLowerCase());
    }
  }
  const isExcludedName = (name) => {
    const lower = name.toLowerCase();
    if (exactExcludes.has(lower)) return true;
    return suffixExcludes.some((ext) => lower.endsWith(ext));
  };
  const excludeRelPaths = new Set((opts.excludeRelPaths || []).map((p) => p.replace(/\\/g, '/')));
  const results = [];

  function walk(absDir, relDir) {
    const dirents = fs.readdirSync(absDir, { withFileTypes: true });
    if (opts.hostEmptyDirs && relDir && dirents.length === 0) {
      opts.hostEmptyDirs.push(normalizeSafeRelPath(`${prefix}/${relDir}`));
    }
    dirents.sort((a, b) => a.name.localeCompare(b.name));
    for (const dirent of dirents) {
      if (isExcludedName(dirent.name)) continue;
      const absChild = path.join(absDir, dirent.name);
      const localRel = relDir ? `${relDir}/${dirent.name}` : dirent.name;
      if (excludeRelPaths.has(localRel)) continue;

      if (dirent.isDirectory()) {
        walk(absChild, localRel);
      } else if (dirent.isFile()) {
        const fullRel = prefix ? `${prefix}/${localRel}` : localRel;
        results.push({
          relPath: normalizeSafeRelPath(fullRel),
          data: fs.readFileSync(absChild),
        });
      } else if (opts.hostEmptyDirs) {
        throw new Error(`宿主目录含无法原样还原的链接或特殊条目，已停止借机并保留原件：${absChild}`);
      }
    }
  }

  walk(path.resolve(rootDir), '');
  return results;
}

/**
 * 将内存条目表打包为零依赖 gzip(.agyp) 二进制归档。
 * 格式：gzip([4B "AGYB"][4B u32BE headerLen][header JSON][concatenated raw bytes])
 * @param {Array<{ relPath: string, data: Buffer|Uint8Array|string }>} entries
 * @param {Record<string, unknown>} [meta]
 * @returns {Buffer}
 */
export function packEntriesToBuffer(entries, meta = {}) {
  const seen = new Set();
  const manifestFiles = [];
  const chunks = [];

  for (const item of entries || []) {
    const relPath = normalizeSafeRelPath(item.relPath);
    if (seen.has(relPath)) {
      throw new Error(`归档存在重复路径：${relPath}`);
    }
    seen.add(relPath);

    const buf = Buffer.isBuffer(item.data)
      ? item.data
      : typeof item.data === 'string'
        ? Buffer.from(item.data, 'utf8')
        : Buffer.from(item.data || []);

    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    manifestFiles.push({
      relPath,
      size: buf.length,
      sha256,
    });
    chunks.push(buf);
  }

  const headerBuf = Buffer.from(
    JSON.stringify({
      version: BUNDLE_VERSION,
      meta,
      files: manifestFiles,
    }),
    'utf8'
  );
  const lenBuf = Buffer.allocUnsafe(4);
  lenBuf.writeUInt32BE(headerBuf.length, 0);

  const raw = Buffer.concat([MAGIC, lenBuf, headerBuf, ...chunks]);
  return zlib.gzipSync(raw, { level: 6 });
}

/**
 * 解包 .agyp 归档并校验全部文件长度与 SHA-256。
 * @param {Buffer|Uint8Array} gzBuf
 * @returns {{ meta: Record<string, unknown>, entries: Array<{ relPath: string, data: Buffer, sha256: string }> }}
 */
export function unpackBufferToEntries(gzBuf) {
  let raw;
  try {
    raw = zlib.gunzipSync(Buffer.isBuffer(gzBuf) ? gzBuf : Buffer.from(gzBuf));
  } catch {
    throw new Error('归档解压缩失败：文件可能已损坏');
  }

  if (raw.length < 8 || !raw.subarray(0, 4).equals(MAGIC)) {
    throw new Error('归档格式无效：缺少 AGYB 魔数头');
  }
  const headerLen = raw.readUInt32BE(4);
  const headerStart = 8;
  const headerEnd = headerStart + headerLen;
  if (headerLen <= 0 || headerEnd > raw.length) {
    throw new Error('归档头长度异常');
  }

  let header;
  try {
    header = JSON.parse(raw.subarray(headerStart, headerEnd).toString('utf8'));
  } catch {
    throw new Error('归档头 JSON 解析失败');
  }
  if (header?.version !== BUNDLE_VERSION || !Array.isArray(header.files)) {
    throw new Error(`不支持的归档版本：${header?.version}`);
  }

  const entries = [];
  let cursor = headerEnd;
  for (const fileMeta of header.files) {
    const relPath = normalizeSafeRelPath(fileMeta.relPath);
    const size = Number(fileMeta.size);
    if (!Number.isInteger(size) || size < 0 || cursor + size > raw.length) {
      throw new Error(`归档条目尺寸越界：${relPath}`);
    }
    const data = Buffer.from(raw.subarray(cursor, cursor + size));
    cursor += size;

    const actualHash = crypto.createHash('sha256').update(data).digest('hex');
    if (actualHash !== fileMeta.sha256) {
      throw new Error(`归档文件校验失败（SHA-256 不匹配）：${relPath}`);
    }
    entries.push({ relPath, data, sha256: actualHash });
  }

  if (cursor !== raw.length) {
    throw new Error('归档尾部存在未声明的额外字节');
  }

  return {
    meta: header.meta && typeof header.meta === 'object' ? header.meta : {},
    entries,
  };
}

/**
 * 将 .agyp 归档安全释放到指定目标目录。
 * @param {Buffer|Uint8Array} gzBuf
 * @param {string} targetDir
 */
export function extractBundleToDir(gzBuf, targetDir) {
  const { meta, entries } = unpackBufferToEntries(gzBuf);
  const resolvedRoot = path.resolve(targetDir);
  fs.mkdirSync(resolvedRoot, { recursive: true });

  for (const entry of entries) {
    const safeRel = normalizeSafeRelPath(entry.relPath);
    const dstPath = path.resolve(resolvedRoot, safeRel);
    const relBack = path.relative(resolvedRoot, dstPath);
    if (relBack.startsWith('..') || path.isAbsolute(relBack)) {
      throw new Error(`检测到目标路径逃逸：${safeRel}`);
    }
    fs.mkdirSync(path.dirname(dstPath), { recursive: true });
    fs.writeFileSync(dstPath, entry.data);
  }
  return { meta, count: entries.length };
}
