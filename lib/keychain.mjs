import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { getPocketConfigDir } from './manifest.mjs';
import { resolveEnv } from './paths.mjs';

const ENTROPY_LABEL = 'agy-pocket-dpapi-v1';

function encodePowerShell(script) {
  return Buffer.from(script, 'utf16le').toString('base64');
}

function defaultDpapiRunner(script, stdinText) {
  const res = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodePowerShell(script)],
    {
      input: stdinText,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 8000,
    }
  );
  return {
    ok: res.status === 0,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

export function getKeychainPath(env) {
  return path.join(getPocketConfigDir(env), 'passphrase.dpapi.json');
}

export function isDpapiSupported(env) {
  return resolveEnv(env).platform === 'win32';
}

export function hasSavedPassphrase(env) {
  const filePath = getKeychainPath(env);
  if (!fs.existsSync(filePath)) return false;
  try {
    const data = JSON.parse(fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, ''));
    return Boolean(typeof data?.ciphertextBase64 === 'string' && data.ciphertextBase64.trim());
  } catch {
    return false;
  }
}

/**
 * 使用 Windows DPAPI (CurrentUser) 在本机安全加密保存主口令（明文仅经 stdin 传输，绝不落盘也不进命令行）。
 * @param {string} passphrase
 * @param {any} [env]
 * @param {(script: string, stdinText: string) => { ok: boolean, stdout: string, stderr: string }} [runner]
 */
export function savePassphraseDpapi(passphrase, env, runner = defaultDpapiRunner) {
  if (!isDpapiSupported(env)) {
    throw new Error('当前操作系统不支持 Windows DPAPI 本机安全记住口令');
  }
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new Error('不能保存空的主口令');
  }

  const psScript = [
    '[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)',
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
    'Add-Type -AssemblyName System.Security',
    '$plainB64 = [Console]::In.ReadToEnd().Trim()',
    '$plainBytes = [Convert]::FromBase64String($plainB64)',
    `$entropy = [System.Text.Encoding]::UTF8.GetBytes('${ENTROPY_LABEL}')`,
    '$encBytes = [System.Security.Cryptography.ProtectedData]::Protect($plainBytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
    '[Console]::Out.Write([Convert]::ToBase64String($encBytes))',
  ].join('\n');

  const stdinB64 = Buffer.from(passphrase, 'utf8').toString('base64');
  const res = runner(psScript, stdinB64);
  const cipherB64 = String(res.stdout || '').trim();
  if (!res.ok || !cipherB64) {
    throw new Error(`Windows DPAPI 加密保存口令失败：${res.stderr || '未知错误'}`);
  }

  const filePath = getKeychainPath(env);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const payload = {
    schemaVersion: 1,
    scope: 'CurrentUser',
    alg: 'DPAPI',
    updatedAt: new Date().toISOString(),
    ciphertextBase64: cipherB64,
  };
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  fs.renameSync(tmpPath, filePath);
  return { ok: true, filePath };
}

/**
 * 使用 Windows DPAPI 读取并解密本机记住的主口令（仅返回给后端内存使用，严禁输出到日志或前端）。
 * @param {any} [env]
 * @param {(script: string, stdinText: string) => { ok: boolean, stdout: string, stderr: string }} [runner]
 * @returns {string}
 */
export function loadPassphraseDpapi(env, runner = defaultDpapiRunner) {
  if (!isDpapiSupported(env)) return '';
  const filePath = getKeychainPath(env);
  if (!fs.existsSync(filePath)) return '';

  let payload;
  try {
    payload = JSON.parse(fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, ''));
  } catch {
    throw new Error('本机 DPAPI 口令文件格式损坏，请清除后重新输入');
  }
  const cipherB64 = String(payload?.ciphertextBase64 || '').trim();
  if (!cipherB64) return '';

  const psScript = [
    '[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)',
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
    'Add-Type -AssemblyName System.Security',
    '$cipherB64 = [Console]::In.ReadToEnd().Trim()',
    '$cipherBytes = [Convert]::FromBase64String($cipherB64)',
    `$entropy = [System.Text.Encoding]::UTF8.GetBytes('${ENTROPY_LABEL}')`,
    '$plainBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($cipherBytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
    '[Console]::Out.Write([Convert]::ToBase64String($plainBytes))',
  ].join('\n');

  const res = runner(psScript, cipherB64);
  const plainB64 = String(res.stdout || '').trim();
  if (!res.ok || !plainB64) {
    throw new Error('本机 DPAPI 口令解密失败（可能非同一台电脑或同一账户），请清除后重新输入主口令');
  }
  return Buffer.from(plainB64, 'base64').toString('utf8');
}

/**
 * 清除本机保存的 DPAPI 口令文件。
 * @param {any} [env]
 */
export function clearSavedPassphrase(env) {
  const filePath = getKeychainPath(env);
  if (!fs.existsSync(filePath)) {
    return { ok: true, removed: false };
  }
  fs.rmSync(filePath, { force: true });
  return { ok: true, removed: true };
}
