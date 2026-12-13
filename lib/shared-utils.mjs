import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const SAFE_DEVICE_ID_RE = /^[A-Za-z0-9._-]{1,40}$/;

export const WIN_RESERVED_NAME_RE =
  /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³]) *(?:\.|$)/i;

const TRANSIENT_FS_ERRORS = new Set(['EBUSY', 'EPERM', 'EACCES']);
const waitBuf = new Int32Array(new SharedArrayBuffer(4));

/**
 * 校验设备名/单级目录段是否为安全的 L3 设备标识符（拦截路径分隔符、控制字符、尾随点/空格与 Windows 保留设备名）。
 * @param {unknown} name
 * @returns {boolean}
 */
export function isSafeDeviceId(name) {
  if (typeof name !== 'string' || !SAFE_DEVICE_ID_RE.test(name)) return false;
  if (name === '.' || name === '..') return false;
  if (/[<>:"|?*\x00-\x1f\\/]|[. ]$/.test(name)) return false;
  if (WIN_RESERVED_NAME_RE.test(name)) return false;
  return true;
}

/**
 * 校验 YYYY-MM-DD 是否为真实存在的公历日期（例如拒绝 2026-02-30）。
 * @param {unknown} dateStr
 * @returns {boolean}
 */
export function isValidCalendarDate(dateStr) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(dateStr || ''));
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const d = new Date(year, month - 1, day);
  return d.getFullYear() === year && d.getMonth() === month - 1 && d.getDate() === day;
}

/**
 * 校验目录路径是否为安全的绝对目录字符串（拦截控制字符、设备路径前缀、相对盘符与 ".." 段）。
 * @param {unknown} raw
 * @returns {boolean}
 */
export function isSafeAbsoluteDirString(raw) {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed) return false;
  if (/[\x00-\x1f]/.test(trimmed)) return false;
  if (/^[\\/]{2}[?.][\\/]|^[\\/]\?\?[\\/]|^[A-Za-z]:(?![\\/])/.test(trimmed)) return false;
  if (trimmed.split(/[\\/]/).includes('..')) return false;
  return path.isAbsolute(trimmed);
}

/**
 * 去除可选 UTF-8 BOM 后解析 JSON 文本。
 * @param {unknown} rawText
 * @returns {any}
 */
export function parseJsonText(rawText) {
  return JSON.parse(String(rawText || '').replace(/^\uFEFF/, ''));
}

/**
 * 读取 JSON 文件；文件不存在时返回 null。
 * 默认容错模式（throwOnParseError=false）在解析/读取异常时返回 null；
 * 如需显式感知损坏 JSON（如 app_storage.json 校验），传入 `{ throwOnParseError: true }`。
 * @param {string} filePath
 * @param {{ throwOnParseError?: boolean }} [opts]
 * @returns {any}
 */
export function readJsonSafe(filePath, opts = {}) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  if (opts.throwOnParseError) {
    return parseJsonText(fs.readFileSync(filePath, 'utf8'));
  }
  try {
    return parseJsonText(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

/**
 * 带 Windows 瞬时文件占用重试的原子写入（排他 wx 临时文件 + rename 替换 + finally 兜底清理）。
 * @param {string} filePath
 * @param {Buffer} buf
 * @param {{ mode?: number, retries?: number, retryDelayMs?: number }} [opts]
 */
export function atomicWriteBuffer(filePath, buf, opts = {}) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
  const maxRetries = Number.isInteger(opts.retries) && opts.retries >= 0 ? opts.retries : 3;
  const retryDelayMs = Number.isFinite(opts.retryDelayMs) && opts.retryDelayMs > 0 ? opts.retryDelayMs : 25;
  const openMode = typeof opts.mode === 'number' ? opts.mode : 0o600;

  let fd;
  try {
    fd = fs.openSync(tmpPath, 'wx', openMode);
    try {
      fs.writeFileSync(fd, buf);
    } finally {
      fs.closeSync(fd);
      fd = undefined;
    }

    for (let attempt = 0; ; attempt++) {
      try {
        fs.renameSync(tmpPath, filePath);
        return;
      } catch (err) {
        if (!TRANSIENT_FS_ERRORS.has(err?.code) || attempt >= maxRetries) {
          throw err;
        }
        Atomics.wait(waitBuf, 0, 0, retryDelayMs * (attempt + 1));
      }
    }
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // 忽略关闭异常
      }
    }
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // 忽略临时文件清理失败
    }
  }
}

/**
 * 原子写入 UTF-8 文本文件。
 * @param {string} filePath
 * @param {unknown} content
 * @param {{ mode?: number, retries?: number, retryDelayMs?: number }} [opts]
 */
export function atomicWriteText(filePath, content, opts = {}) {
  atomicWriteBuffer(filePath, Buffer.from(String(content ?? ''), 'utf8'), opts);
}

/**
 * 原子写入格式化 JSON 文件（末尾保留换行）。
 * @param {string} filePath
 * @param {any} obj
 * @param {{ mode?: number, retries?: number, retryDelayMs?: number }} [opts]
 */
export function atomicWriteJson(filePath, obj, opts = {}) {
  atomicWriteText(filePath, JSON.stringify(obj, null, 2) + '\n', opts);
}
