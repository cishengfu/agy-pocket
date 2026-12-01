import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const waitBuffer = new Int32Array(new SharedArrayBuffer(4));
const transientErrors = new Set(['EBUSY', 'EPERM', 'EACCES']);
const temporaryRelease = new Map();
const ownerName = /^(owner|done)-(\d+)-([0-9a-f]{32})$/;

function processBirth(pid) {
  if (process.platform === 'linux') {
    try {
      const boot = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
      const stat = fs.readFileSync('/proc/' + pid + '/stat', 'utf8');
      const ticks = stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19];
      if (/^[0-9a-f-]{36}$/i.test(boot) && /^\d+$/.test(ticks)) return 'linux:' + boot + '/' + ticks;
    } catch {}
    return '';
  }
  return pid === process.pid ? 'node-before:' + Math.ceil(performance.timeOrigin) : '';
}

function statLock(dir) {
  return fs.lstatSync(dir, { bigint: true, throwIfNoEntry: false });
}

function sameLock(dir, observed) {
  const now = statLock(dir);
  return now?.isDirectory() && !now.isSymbolicLink() && now.dev === observed.dev &&
    now.ino === observed.ino && now.birthtimeNs === observed.birthtimeNs;
}

function removeObserved(dir, observed, marker) {
  if (!sameLock(dir, observed)) return;
  if (marker) {
    try { fs.unlinkSync(path.join(dir, marker)); }
    catch (err) { if (err.code !== 'ENOENT') throw err; }
  }
  if (!sameLock(dir, observed)) return;
  try { fs.rmdirSync(dir); }
  catch (err) {
    if (!['ENOENT', 'ENOTEMPTY', 'EEXIST'].includes(err.code)) throw err;
  }
}

function recover(dir, staleMs) {
  const observed = statLock(dir);
  if (!observed) return true;
  if (!observed.isDirectory() || observed.isSymbolicLink()) return false;
  const names = fs.readdirSync(dir);
  const aged = Date.now() - Number(observed.mtimeMs) >= staleMs;
  if (names.length === 0) {
    if (!aged) return false;
    removeObserved(dir, observed);
    return true;
  }
  if (names.length !== 1) return false;
  const marker = names[0];
  const parsed = ownerName.exec(marker);
  if (!parsed) return false;
  const markerPath = path.join(dir, marker);
  if (parsed[1] === 'owner' && !temporaryRelease.has(markerPath)) {
    const pid = Number(parsed[2]);
    if (!Number.isSafeInteger(pid) || pid <= 0) return false;
    try {
      process.kill(pid, 0);
      if (!aged) return false;
      const info = fs.lstatSync(markerPath, { throwIfNoEntry: false });
      if (!info?.isFile() || !info.size || info.size > 160) return false;
      const birth = processBirth(pid);
      const recorded = fs.readFileSync(markerPath, 'utf8');
      if (!birth || !recorded.startsWith(birth.split(':')[0] + ':') || recorded === birth) return false;
    } catch (err) {
      if (err.code === 'EPERM') return false;
      if (err.code !== 'ESRCH') throw err;
    }
  }
  removeObserved(dir, observed, marker);
  return true;
}

function release(dir, observed, marker) {
  const key = path.join(dir, marker);
  clearTimeout(temporaryRelease.get(key));
  temporaryRelease.delete(key);
  for (let attempt = 0; ; attempt++) {
    try {
      removeObserved(dir, observed, marker);
      return;
    } catch (err) {
      if (!transientErrors.has(err.code)) throw err;
      if (attempt === 4) {
        const timer = setTimeout(() => { try { release(dir, observed, marker); } catch {} }, 1000);
        temporaryRelease.set(key, timer.unref());
        throw err;
      }
      Atomics.wait(waitBuffer, 0, 0, 40);
    }
  }
}

// 与 agy-memory 的同步目录锁共享 owner/done 标记格式，按归属释放。
export function tryAcquireOwnedLock(dir, staleMs) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      fs.mkdirSync(dir);
    } catch (err) {
      if (err.code !== 'EEXIST') {
        if (!transientErrors.has(err.code) || !statLock(dir)) throw err;
      }
      if (attempt === 0) {
        try { if (recover(dir, staleMs)) continue; }
        catch (err) { if (err.code === 'ENOENT') continue; if (!transientErrors.has(err.code)) throw err; }
      }
      return null;
    }
    const observed = statLock(dir);
    const marker = 'owner-' + process.pid + '-' + crypto.randomBytes(16).toString('hex');
    try {
      fs.writeFileSync(path.join(dir, marker), processBirth(process.pid), { flag: 'wx', mode: 0o600 });
    } catch (err) {
      try { release(dir, observed, marker); } catch {}
      throw err;
    }
    return () => release(dir, observed, marker);
  }
  return null;
}
