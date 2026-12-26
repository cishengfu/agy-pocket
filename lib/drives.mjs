import { execFile, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { resolveEnv } from './paths.mjs';
import { readJsonSafe } from './shared-utils.mjs';

const DEFAULT_PS_TIMEOUT_MS = 5000;
const DRIVE_LIST_PS_SCRIPT = [
  '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
  '$disks = @(Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -in 2, 3 } | Select-Object DeviceID, VolumeName, DriveType, Size, FreeSpace)',
  'ConvertTo-Json -InputObject $disks -Compress',
].join('\n');

function encodePowerShell(script) {
  return Buffer.from(script, 'utf16le').toString('base64');
}

function defaultPowerShellRunner(script, opts = {}) {
  const res = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodePowerShell(script)],
    {
      encoding: 'utf8',
      windowsHide: true,
      timeout: opts.timeoutMs || DEFAULT_PS_TIMEOUT_MS,
    }
  );
  return {
    ok: res.status === 0,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

function defaultPowerShellRunnerAsync(script, opts = {}) {
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodePowerShell(script)],
      {
        encoding: 'utf8',
        windowsHide: true,
        timeout: opts.timeoutMs || DEFAULT_PS_TIMEOUT_MS,
      },
      (err, stdout, stderr) => {
        resolve({
          ok: !err,
          stdout: stdout || '',
          stderr: stderr || (err ? err.message : ''),
        });
      }
    );
  });
}

function testDirWriteProbe(dirPath) {
  const probePath = path.join(dirPath, `.agyp-write-probe-${process.pid}-${Date.now()}`);
  try {
    fs.writeFileSync(probePath, '1', 'utf8');
    fs.rmSync(probePath, { force: true });
    return { ok: true };
  } catch (err) {
    try {
      if (fs.existsSync(probePath)) fs.rmSync(probePath, { force: true });
    } catch {
      // 忽略清理失败
    }
    return { ok: false, code: err?.code || 'EPERM', blockedPath: dirPath };
  }
}

function testFileWritable(filePath) {
  let fd;
  try {
    fd = fs.openSync(filePath, 'r+');
    return { ok: true };
  } catch (err) {
    return { ok: false, code: err?.code || 'EPERM', blockedPath: filePath };
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // 忽略关闭异常
      }
    }
  }
}

/**
 * 轻量检测目标随身包目录及已有关键文件对当前进程是否真实可写（不留任何探针文件）。
 * @param {string} targetDir
 */
export function checkDirWritable(targetDir) {
  if (!targetDir) {
    return { writable: false, code: 'EINVAL', blockedPath: '' };
  }
  const resolved = path.resolve(String(targetDir));
  if (!fs.existsSync(resolved)) {
    let cursor = path.dirname(resolved);
    while (cursor && !fs.existsSync(cursor)) {
      const parent = path.dirname(cursor);
      if (parent === cursor) break;
      cursor = parent;
    }
    if (!cursor || !fs.existsSync(cursor)) {
      return { writable: false, code: 'ENOENT', blockedPath: resolved };
    }
    const probe = testDirWriteProbe(cursor);
    return probe.ok
      ? { writable: true, code: '', blockedPath: '' }
      : { writable: false, code: probe.code, blockedPath: probe.blockedPath };
  }

  for (const dir of [resolved, path.join(resolved, 'engine'), path.join(resolved, 'vault')]) {
    if (!fs.existsSync(dir)) continue;
    const probe = testDirWriteProbe(dir);
    if (!probe.ok) {
      return { writable: false, code: probe.code, blockedPath: probe.blockedPath };
    }
  }

  for (const keyFile of [
    path.join(resolved, 'vault', 'vault.enc.json'),
    path.join(resolved, 'vault', 'snapshot.agyp.enc'),
    path.join(resolved, 'engine', 'package.json'),
  ]) {
    if (!fs.existsSync(keyFile)) continue;
    const res = testFileWritable(keyFile);
    if (!res.ok) {
      return { writable: false, code: res.code, blockedPath: res.blockedPath };
    }
  }

  return { writable: true, code: '', blockedPath: '' };
}

function hasPortableGit(pocketDir) {
  const candidates = [
    path.join(pocketDir, 'runtime', 'git', 'cmd', 'git.exe'),
    path.join(pocketDir, 'runtime', 'git', 'bin', 'git.exe'),
  ];
  for (const c of candidates) {
    try {
      const st = fs.statSync(c);
      if (st.isFile()) return true;
    } catch {
      // 忽略不存在或不可访问
    }
  }
  return false;
}

/**
 * 探测指定 U 盘随身包目录的只读健康信息（兼容无 pocket-meta.json 的已有旧包）。
 * @param {string} pocketDir
 */
export function inspectPocketDir(pocketDir) {
  const resolved = pocketDir ? path.resolve(String(pocketDir)) : '';
  if (!resolved || !fs.existsSync(resolved)) {
    return {
      pocketDir: resolved,
      exists: false,
      writable: true,
      writeCheck: null,
      hasVault: false,
      hasSnapshot: false,
      hasBatLaunchers: false,
      hasRuntimeNode: false,
      hasRuntimeRclone: false,
      hasRuntimeGit: false,
      snapshotBytes: 0,
      lastPackedAt: '',
      meta: null,
      activeGuestSession: null,
      guestDeltas: [],
      mergedDeltas: [],
      mergedDeltasBytes: 0,
    };
  }

  const vaultDir = path.join(resolved, 'vault');
  const vaultPath = path.join(vaultDir, 'vault.enc.json');
  const snapshotPath = path.join(vaultDir, 'snapshot.agyp.enc');
  const metaPath = path.join(vaultDir, 'pocket-meta.json');
  const bat1 = path.join(resolved, '01-一键降临（永久换机或临时借机）.bat');
  const bat2 = path.join(resolved, '02-借机结束一键清痕还原.bat');
  const runtimeNode = path.join(resolved, 'runtime', 'node.exe');
  const runtimeRclone = path.join(resolved, 'runtime', 'rclone.exe');
  const activeSessionPath = path.join(resolved, 'host-backup', 'active-session.json');

  const hasVault = fs.existsSync(vaultPath);
  const hasSnapshot = fs.existsSync(snapshotPath);
  const snapshotBytes = hasSnapshot ? fs.statSync(snapshotPath).size : 0;
  const meta = readJsonSafe(metaPath);

  let lastPackedAt = '';
  if (meta && typeof meta.packedAt === 'string' && meta.packedAt.trim()) {
    lastPackedAt = meta.packedAt.trim();
  } else if (hasSnapshot) {
    lastPackedAt = fs.statSync(snapshotPath).mtime.toISOString();
  } else if (hasVault) {
    lastPackedAt = fs.statSync(vaultPath).mtime.toISOString();
  }

  let activeGuestSession = null;
  const hostBackupStat = fs.lstatSync(path.join(resolved, 'host-backup'), { throwIfNoEntry: false });
  const activeSessionStat =
    hostBackupStat && !hostBackupStat.isSymbolicLink() && hostBackupStat.isDirectory()
      ? fs.lstatSync(activeSessionPath, { throwIfNoEntry: false })
      : null;
  const rawSession =
    activeSessionStat && !activeSessionStat.isSymbolicLink() && activeSessionStat.isFile()
      ? readJsonSafe(activeSessionPath)
      : null;
  if (rawSession && typeof rawSession === 'object') {
    activeGuestSession = {
      hostName: String(rawSession.hostName || ''),
      createdAt: String(rawSession.createdAt || ''),
      backupFile: String(rawSession.backupFile || ''),
    };
  }

  const guestDeltas = [];
  if (fs.existsSync(vaultDir)) {
    for (const entry of fs.readdirSync(vaultDir, { withFileTypes: true })) {
      if (!entry.isFile()) continue;
      if (!/^guest-delta-.*\.agyp\.enc$/i.test(entry.name)) continue;
      const fullPath = path.join(vaultDir, entry.name);
      const st = fs.statSync(fullPath);
      guestDeltas.push({
        fileName: entry.name,
        fullPath,
        bytes: st.size,
        mtime: st.mtime.toISOString(),
      });
    }
    guestDeltas.sort((a, b) => b.mtime.localeCompare(a.mtime));
  }

  const mergedDir = path.join(vaultDir, 'merged');
  const mergedDeltas = [];
  let mergedDeltasBytes = 0;
  if (fs.existsSync(mergedDir)) {
    for (const entry of fs.readdirSync(mergedDir, { withFileTypes: true })) {
      if (!entry.isFile()) continue;
      if (!/^guest-delta-.*\.agyp\.enc$/i.test(entry.name)) continue;
      const fullPath = path.join(mergedDir, entry.name);
      const st = fs.statSync(fullPath);
      mergedDeltasBytes += st.size;
      mergedDeltas.push({
        fileName: entry.name,
        fullPath,
        bytes: st.size,
        mtime: st.mtime.toISOString(),
      });
    }
    mergedDeltas.sort((a, b) => b.mtime.localeCompare(a.mtime));
  }

  const writeCheck = checkDirWritable(resolved);

  return {
    pocketDir: resolved,
    exists: true,
    writable: writeCheck.writable,
    writeCheck,
    hasVault,
    hasSnapshot,
    hasBatLaunchers: fs.existsSync(bat1) && fs.existsSync(bat2),
    hasRuntimeNode: fs.existsSync(runtimeNode),
    hasRuntimeRclone: fs.existsSync(runtimeRclone),
    hasRuntimeGit: hasPortableGit(resolved),
    snapshotBytes,
    lastPackedAt,
    meta: meta
      ? {
          entryCount: Number(meta.entryCount) || 0,
          pluginCount: Number(meta.pluginCount) || 0,
          capture: meta.capture && typeof meta.capture === 'object' ? meta.capture : null,
        }
      : null,
    activeGuestSession,
    guestDeltas,
    mergedDeltas,
    mergedDeltasBytes,
  };
}

function parseLogicalDisksOutput(res) {
  if (!res?.ok) {
    return {
      supported: true,
      drives: [],
      error: res?.stderr || '枚举磁盘失败',
    };
  }

  let rawItems = [];
  const trimmed = String(res.stdout || '').trim();
  if (trimmed) {
    try {
      const parsed = JSON.parse(trimmed);
      rawItems = Array.isArray(parsed) ? parsed : parsed && typeof parsed === 'object' ? [parsed] : [];
    } catch {
      return {
        supported: true,
        drives: [],
        error: '磁盘枚举输出解析失败',
      };
    }
  }

  const drives = [];
  for (const item of rawItems) {
    const deviceId = String(item?.DeviceID || '').trim().toUpperCase();
    if (!/^[A-Z]:$/.test(deviceId)) continue;
    const driveType = Number(item?.DriveType);
    const isRemovable = driveType === 2;
    const pocketDir = path.join(`${deviceId}\\`, 'AGY-Pocket');
    const hasPocket = fs.existsSync(path.join(pocketDir, 'vault', 'vault.enc.json'));

    // 固定磁盘（含移动固态盘挂载为 Type 3）仅在已存在随身包时自动纳入，避免混入系统盘
    if (!isRemovable && !hasPocket) continue;

    const sizeBytes = Number(item?.Size) || 0;
    const freeBytes = Number(item?.FreeSpace) || 0;
    drives.push({
      deviceId,
      volumeName: String(item?.VolumeName || '').trim() || (isRemovable ? '可移动磁盘' : '本地/移动硬盘'),
      driveType,
      isRemovable,
      sizeBytes,
      freeBytes,
      pocketDir,
      hasPocket,
    });
  }

  drives.sort((a, b) => {
    if (a.hasPocket !== b.hasPocket) return a.hasPocket ? -1 : 1;
    if (a.isRemovable !== b.isRemovable) return a.isRemovable ? -1 : 1;
    return a.deviceId.localeCompare(b.deviceId);
  });

  return {
    supported: true,
    drives,
  };
}

/**
 * 探测指定目标路径所在磁盘属性（是否系统盘、固定盘、可移动 U 盘）。
 * @param {string} targetPath
 * @param {{ env?: any, psRunner?: (script: string, opts?: any) => { ok: boolean, stdout: string, stderr: string } }} [opts]
 */
export function inspectDriveForPath(targetPath, opts = {}) {
  const env = resolveEnv(opts.env);
  if (env.platform !== 'win32') {
    return {
      supported: false,
      deviceId: '',
      driveType: 0,
      volumeName: '',
      isRemovable: false,
      isFixedDrive: false,
      isSystemDrive: false,
    };
  }

  const resolved = path.resolve(String(targetPath || ''));
  const match = resolved.match(/^([A-Za-z]):/);
  if (!match) {
    return {
      supported: false,
      deviceId: '',
      driveType: 0,
      volumeName: '',
      isRemovable: false,
      isFixedDrive: false,
      isSystemDrive: false,
    };
  }

  const deviceId = `${match[1].toUpperCase()}:`;
  const sysDrive = String(process.env.SystemDrive || 'C:').trim().toUpperCase().replace(/\\+$/, '');
  const isSystemDrive = deviceId === sysDrive;

  const runner = opts.psRunner || defaultPowerShellRunner;
  const script = [
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
    `$d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='${deviceId}'" | Select-Object DeviceID, VolumeName, DriveType`,
    'if ($d) { ConvertTo-Json -InputObject $d -Compress }',
  ].join('\n');
  const res = runner(script, { timeoutMs: DEFAULT_PS_TIMEOUT_MS });
  if (!res?.ok) {
    return {
      supported: true,
      deviceId,
      driveType: 0,
      volumeName: '',
      isRemovable: false,
      isFixedDrive: false,
      isSystemDrive,
      error: res?.stderr || '探测目标磁盘类型失败',
    };
  }

  const trimmed = String(res.stdout || '').trim();
  if (!trimmed) {
    return {
      supported: true,
      deviceId,
      driveType: 0,
      volumeName: '',
      isRemovable: false,
      isFixedDrive: false,
      isSystemDrive,
    };
  }

  let parsed = null;
  try {
    parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) parsed = parsed[0] || null;
  } catch {
    return {
      supported: true,
      deviceId,
      driveType: 0,
      volumeName: '',
      isRemovable: false,
      isFixedDrive: false,
      isSystemDrive,
      error: '解析目标磁盘信息失败',
    };
  }

  const driveType = Number(parsed?.DriveType) || 0;
  return {
    supported: true,
    deviceId,
    driveType,
    volumeName: String(parsed?.VolumeName || '').trim(),
    isRemovable: driveType === 2,
    isFixedDrive: driveType === 3,
    isSystemDrive,
  };
}

/**
 * 列出当前接入的可移动 U 盘及已有 AGY-Pocket 的移动/本地磁盘（非 Windows 留门优雅降级）。
 * @param {{ env?: any, psRunner?: (script: string, opts?: any) => { ok: boolean, stdout: string, stderr: string } }} [opts]
 */
export function listCandidateDrives(opts = {}) {
  const env = resolveEnv(opts.env);
  if (env.platform !== 'win32') {
    return {
      supported: false,
      drives: [],
      message: `当前平台（${env.platform}）暂不支持自动探测 U 盘，请手动填写目标目录。`,
    };
  }

  const runner = opts.psRunner || defaultPowerShellRunner;
  const res = runner(DRIVE_LIST_PS_SCRIPT, { timeoutMs: DEFAULT_PS_TIMEOUT_MS });
  return parseLogicalDisksOutput(res);
}

/**
 * 异步非阻塞枚举当前接入的可移动 U 盘及已有随身包磁盘（防止阻塞 Node 主线程和 MCP resources/read）。
 * @param {{ env?: any, psRunner?: (script: string, opts?: any) => any }} [opts]
 */
export async function listCandidateDrivesAsync(opts = {}) {
  const env = resolveEnv(opts.env);
  if (env.platform !== 'win32') {
    return {
      supported: false,
      drives: [],
      message: `当前平台（${env.platform}）暂不支持自动探测 U 盘，请手动填写目标目录。`,
    };
  }

  const res = opts.psRunner
    ? await opts.psRunner(DRIVE_LIST_PS_SCRIPT, { timeoutMs: DEFAULT_PS_TIMEOUT_MS })
    : await defaultPowerShellRunnerAsync(DRIVE_LIST_PS_SCRIPT, { timeoutMs: DEFAULT_PS_TIMEOUT_MS });
  return parseLogicalDisksOutput(res);
}

/**
 * 在系统文件浏览器中打开指定目录。
 * @param {string} dirPath
 * @param {{ env?: any, spawnFn?: typeof spawn }} [opts]
 */
export function openFolderInExplorer(dirPath, opts = {}) {
  const env = resolveEnv(opts.env);
  const resolved = path.resolve(String(dirPath || ''));
  if (!dirPath || !fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
    throw new Error(`目录不存在或无法打开：${resolved || '(空)'}`);
  }
  if (env.platform !== 'win32') {
    throw new Error(`当前平台（${env.platform}）暂不支持直接唤起资源管理器`);
  }
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';
  const candidateExe = path.join(sysRoot, 'explorer.exe');
  const explorerBin = fs.existsSync(candidateExe) ? candidateExe : 'explorer.exe';
  const spawnFn = opts.spawnFn || spawn;
  const child = spawnFn(explorerBin, [resolved], {
    detached: true,
    stdio: 'ignore',
    windowsHide: false,
  });
  if (typeof child?.unref === 'function') {
    child.unref();
  }
  return { ok: true, path: resolved };
}

function sleepSync(ms) {
  const arr = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(arr, 0, 0, Math.max(0, ms));
}

/**
 * 安全弹出可移动 U 盘（严禁对固定磁盘执行；使用 cfgmgr32.dll 兼容多分区 U 盘）。
 * @param {string} deviceId
 * @param {{ env?: any, psRunner?: any, waitMs?: number }} [opts]
 */
export function ejectRemovableDrive(deviceId, opts = {}) {
  const env = resolveEnv(opts.env);
  if (env.platform !== 'win32') {
    throw new Error(`当前平台（${env.platform}）暂不支持安全弹出 U 盘`);
  }

  const normalized = String(deviceId || '').trim().toUpperCase();
  if (!/^[A-Z]:$/.test(normalized)) {
    throw new Error(`非法的磁盘盘符格式：${deviceId}`);
  }

  const probe = listCandidateDrives({ env, psRunner: opts.psRunner });
  const target = probe.drives.find((d) => d.deviceId === normalized);
  if (!target) {
    throw new Error(`未检测到可移动磁盘 ${normalized}，或该磁盘不支持安全弹出`);
  }
  if (!target.isRemovable) {
    throw new Error(`安全拦截：${normalized} 属于固定/本地磁盘类型（DriveType=${target.driveType}），拒绝执行弹出操作`);
  }

  const runner = opts.psRunner || defaultPowerShellRunner;
  const psScript = [
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
    `$drive = '${normalized}'`,
    '$part = Get-CimInstance -Query "ASSOCIATORS OF {Win32_LogicalDisk.DeviceID=\'$drive\'} WHERE AssocClass=Win32_LogicalDiskToPartition" | Select-Object -First 1',
    'if (-not $part) { throw "未找到磁盘分区：$drive" }',
    '$disk = Get-CimInstance -Query "ASSOCIATORS OF {Win32_DiskPartition.DeviceID=\'$($part.DeviceID)\'} WHERE AssocClass=Win32_DiskDriveToDiskPartition" | Select-Object -First 1',
    'if (-not $disk) { throw "未找到物理磁盘：$drive" }',
    'if ($disk.InterfaceType -ne \'USB\' -and $disk.PNPDeviceID -notlike \'USBSTOR\\*\') { throw "安全拦截：目标非 USB 磁盘（$($disk.InterfaceType)）" }',
    'Add-Type -TypeDefinition @"',
    'using System;',
    'using System.Runtime.InteropServices;',
    'using System.Text;',
    'public static class AgyUsbEject {',
    '  [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]',
    '  public static extern int CM_Locate_DevNodeW(out uint pdnDevInst, string pDeviceID, int ulFlags);',
    '  [DllImport("cfgmgr32.dll")]',
    '  public static extern int CM_Get_Parent(out uint pdnDevInst, uint dnDevInst, int ulFlags);',
    '  [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]',
    '  public static extern int CM_Get_Device_IDW(uint dnDevInst, StringBuilder buffer, int bufferLen, int ulFlags);',
    '  [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]',
    '  public static extern int CM_Request_Device_EjectW(uint dnDevInst, out int pVetoType, StringBuilder pszVetoName, int ulNameLength, int ulFlags);',
    '}',
    '"@',
    '$dev = [uint32]0',
    '$rcLoc = [AgyUsbEject]::CM_Locate_DevNodeW([ref]$dev, $disk.PNPDeviceID, 0)',
    'if ($rcLoc -ne 0) { throw "定位 USB 设备节点失败（CR=$rcLoc）" }',
    '$targetNode = $dev',
    '$targetId = $disk.PNPDeviceID',
    '$parent = [uint32]0',
    'if ([AgyUsbEject]::CM_Get_Parent([ref]$parent, $dev, 0) -eq 0) {',
    '  $idBuf = New-Object System.Text.StringBuilder 512',
    '  if ([AgyUsbEject]::CM_Get_Device_IDW($parent, $idBuf, $idBuf.Capacity, 0) -eq 0) {',
    '    $pidStr = $idBuf.ToString()',
    '    if ($pidStr -like \'USB\\*\') { $targetNode = $parent; $targetId = $pidStr }',
    '  }',
    '}',
    '$cr = -1; $vetoType = 0; $vetoName = \'\'',
    'for ($i = 0; $i -lt 3; $i++) {',
    '  $vBuf = New-Object System.Text.StringBuilder 512',
    '  $vt = 0',
    '  $cr = [AgyUsbEject]::CM_Request_Device_EjectW($targetNode, [ref]$vt, $vBuf, $vBuf.Capacity, 0)',
    '  $vetoType = $vt',
    '  $vetoName = $vBuf.ToString()',
    '  if ($cr -eq 0 -and $vt -eq 0) { break }',
    '  Start-Sleep -Milliseconds 400',
    '}',
    'ConvertTo-Json -InputObject ([pscustomobject]@{ ok = ($cr -eq 0 -and $vetoType -eq 0); cr = $cr; vetoType = $vetoType; vetoName = $vetoName; targetId = $targetId }) -Compress',
  ].join('\n');

  const res = runner(psScript, { timeoutMs: 15000 });
  if (!res.ok) {
    throw new Error(`安全弹出 ${normalized} 失败：${res.stderr || '执行弹出脚本失败'}`);
  }

  let ejectInfo;
  try {
    ejectInfo = JSON.parse(String(res.stdout || '').trim());
  } catch {
    throw new Error(`安全弹出 ${normalized} 返回解析失败`);
  }

  if (!ejectInfo?.ok) {
    const veto = ejectInfo?.vetoName ? `（占用者：${ejectInfo.vetoName}）` : '';
    return {
      ok: false,
      deviceId: normalized,
      ejected: false,
      vetoType: Number(ejectInfo?.vetoType) || 0,
      vetoName: String(ejectInfo?.vetoName || ''),
      message: `无法安全弹出 ${normalized}：仍有窗口或程序正在占用 U 盘${veto}，请关闭后重试。`,
    };
  }

  const waitMs = typeof opts.waitMs === 'number' ? opts.waitMs : 600;
  if (waitMs > 0) {
    sleepSync(waitMs);
  }
  const afterProbe = listCandidateDrives({ env, psRunner: opts.psRunner });
  const stillPresent = afterProbe.drives.some((d) => d.deviceId === normalized);

  return {
    ok: true,
    deviceId: normalized,
    ejected: !stillPresent,
    message: !stillPresent
      ? `已安全弹出 ${normalized}，现在可以放心拔出 U 盘。`
      : `已触发 ${normalized} 安全弹出（如资源管理器仍残留盘符，请关闭相关窗口后拔出）。`,
  };
}
