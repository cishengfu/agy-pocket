import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { installPlugin } from '../scripts/install.mjs';

const repo = fileURLToPath(new URL('../', import.meta.url));
function sandbox(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pocket-install-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('安装前验证目录归属，保留个人文件，并允许正常升级', t => {
  const root = sandbox(t);
  const targetDir = path.join(root, 'plugin');
  const dataDir = path.join(root, 'data');
  fs.mkdirSync(targetDir);
  const readme = path.join(targetDir, 'README.md');
  fs.writeFileSync(readme, '我的说明');
  assert.throws(() => installPlugin({ targetDir, dataDir }), /保留原目录/);
  assert.equal(fs.readFileSync(readme, 'utf8'), '我的说明');
  assert.throws(() => installPlugin({ targetDir: dataDir, dataDir }), /各自独立/);
  assert.equal(fs.existsSync(dataDir), false);
  const correct = path.join(root, 'owned');
  installPlugin({ targetDir: correct, dataDir });
  fs.writeFileSync(path.join(dataDir, 'manifest.json'), '个人配置');
  installPlugin({ targetDir: correct, dataDir });
  assert.equal(fs.readFileSync(path.join(dataDir, 'manifest.json'), 'utf8'), '个人配置');
  assert.equal(JSON.parse(fs.readFileSync(path.join(correct, 'plugin.json'))).name, 'agy-pocket');
});

test('缺少安装参数时给出中文错误并保留模拟用户目录', t => {
  const root = sandbox(t);
  const result = spawnSync(process.execPath, [path.join(repo, 'scripts', 'install.mjs'), '--target'], {
    cwd: root, env: { ...process.env, HOME: root, USERPROFILE: root }, encoding: 'utf8',
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /需要目录路径/);
  assert.deepEqual(fs.readdirSync(root), []);
});

test('Windows 安装入口原样传递中文、空格、感叹号和百分号', { skip: process.platform !== 'win32' }, t => {
  const root = sandbox(t);
  const appData = path.join(root, 'appdata');
  const bin = path.join(appData, 'Antigravity', 'bin');
  fs.mkdirSync(bin, { recursive: true });
  fs.writeFileSync(path.join(bin, 'agy-node.cmd'), '@echo off\r\n"%POCKET_TEST_NODE%" %*\r\nexit /b %errorlevel%\r\n');
  const target = '插件 ! %POCKET_TEST_MARK%';
  const env = { ...process.env, HOME: root, USERPROFILE: root, APPDATA: appData,
    POCKET_TEST_NODE: process.execPath, POCKET_TEST_MARK: '替换值', POCKET_TEST_TARGET: target };
  const command = '""' + path.join(repo, 'install.bat') + '" --no-pause --target "%POCKET_TEST_TARGET%" --data-dir "data""';
  const result = spawnSync(process.env.ComSpec, ['/d', '/v:off', '/s', '/c', command], {
    cwd: root, env, windowsVerbatimArguments: true, encoding: 'utf8', timeout: 15000,
  });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.ok(fs.existsSync(path.join(root, target, 'plugin.json')));
});
