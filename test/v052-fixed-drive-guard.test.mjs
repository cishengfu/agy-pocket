import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { buildPanelStatus, syncPocketFromPanel } from '../lib/panel-service.mjs';

function makeHostEnv(t, prefix) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const env = {
    homeDir: path.join(root, 'home'),
    localAppData: path.join(root, 'local'),
    appData: path.join(root, 'roaming'),
    nodeExe: path.join(root, 'node.fixture'),
    hostName: 'test-host',
    userName: 'test-user',
    platform: 'win32',
  };
  fs.mkdirSync(env.homeDir, { recursive: true });
  fs.mkdirSync(env.localAppData, { recursive: true });
  fs.mkdirSync(env.appData, { recursive: true });
  fs.writeFileSync(env.nodeExe, 'fixture');
  return { root, env };
}

test('v0.5.2: 系统盘即使传 allowFixedDrive=true 也强制拦截返回 SYSTEM_DRIVE_BLOCKED', t => {
  const { root, env } = makeHostEnv(t, 'agyp-sysblock-');
  const destDir = path.join(root, 'should-not-create');
  const res = syncPocketFromPanel({
    destDir,
    passphrase: 'StrongPassword!123',
    allowFixedDrive: true,
    withRuntime: false,
    useGhToken: false,
    env,
    exeProbe: () => '',
    driveInspector: () => ({
      supported: true,
      deviceId: 'C:',
      driveType: 3,
      volumeName: '系统',
      isRemovable: false,
      isFixedDrive: true,
      isSystemDrive: true,
    }),
  });
  assert.equal(res.ok, false);
  assert.equal(res.code, 'SYSTEM_DRIVE_BLOCKED');
  assert.equal(fs.existsSync(destDir), false);
});

test('v0.5.2: 非系统固定盘默认拦截返回 FIXED_DRIVE_CONFIRM_REQUIRED 且不建目录，显式确认后允许写入', t => {
  const { root, env } = makeHostEnv(t, 'agyp-fixedguard-');
  const destDir = path.join(root, 'fixed-ssd-pocket');
  const fixedInspector = () => ({
    supported: true,
    deviceId: 'I:',
    driveType: 3,
    volumeName: 'M-Team',
    isRemovable: false,
    isFixedDrive: true,
    isSystemDrive: false,
  });

  const blocked = syncPocketFromPanel({
    destDir,
    passphrase: 'StrongPassword!123',
    withRuntime: false,
    useGhToken: false,
    env,
    exeProbe: () => '',
    driveInspector: fixedInspector,
  });
  assert.equal(blocked.ok, false);
  assert.equal(blocked.code, 'FIXED_DRIVE_CONFIRM_REQUIRED');
  assert.equal(fs.existsSync(destDir), false);

  const allowed = syncPocketFromPanel({
    destDir,
    passphrase: 'StrongPassword!123',
    allowFixedDrive: true,
    withRuntime: false,
    useGhToken: false,
    env,
    exeProbe: () => '',
    driveInspector: fixedInspector,
  });
  assert.equal(allowed.ok, true);
  assert.equal(fs.existsSync(path.join(destDir, 'vault', 'vault.enc.json')), true);
});

test('v0.5.2: 可移动盘（DriveType=2）正常直接放行写入', t => {
  const { root, env } = makeHostEnv(t, 'agyp-usbok-');
  const destDir = path.join(root, 'usb-pocket');
  const res = syncPocketFromPanel({
    destDir,
    passphrase: 'StrongPassword!123',
    withRuntime: false,
    useGhToken: false,
    env,
    exeProbe: () => '',
    driveInspector: () => ({
      supported: true,
      deviceId: 'J:',
      driveType: 2,
      volumeName: '优启通u盘',
      isRemovable: true,
      isFixedDrive: false,
      isSystemDrive: false,
    }),
  });
  assert.equal(res.ok, true);
});

test('v0.5.2: 无 U 盘时 lastDestDir 若缺少 vault.enc.json（仅空目录）则保持 no_usb 不误回退选中', t => {
  const { root, env } = makeHostEnv(t, 'agyp-lastdest-');
  const emptyFixedDir = path.join(root, 'stale-empty-dir');
  fs.mkdirSync(emptyFixedDir, { recursive: true });
  const cfgDir = path.join(env.homeDir, '.agy-pocket');
  fs.mkdirSync(cfgDir, { recursive: true });
  fs.writeFileSync(
    path.join(cfgDir, 'ui-state.json'),
    JSON.stringify({ lastDestDir: emptyFixedDir, customDirHistory: [emptyFixedDir] }),
    'utf8'
  );

  const st = buildPanelStatus({
    env,
    psRunner: () => ({ ok: true, stdout: '[]', stderr: '' }),
    ghTokenReader: () => '',
    exeProbe: () => '',
  });
  assert.equal(st.statusLevel, 'no_usb');
  assert.equal(st.selectedDestDir, '');
});
