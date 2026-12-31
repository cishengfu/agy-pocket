import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { isSafeAbsoluteDirString, parseJsonText } from '../lib/shared-utils.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function parseArgs(argv) {
  let targetDir = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'agy-pocket');
  let dataDir;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg !== '--target' && arg !== '--data-dir') continue;
    const value = argv[++i];
    if (!value?.trim() || value.startsWith('--')) throw new Error(arg + ' 需要目录路径');
    if (arg === '--target') targetDir = path.resolve(value);
    else dataDir = path.resolve(value);
  }
  return { targetDir, dataDir };
}

function physicalPath(dir) {
  if (fs.existsSync(dir)) return fs.realpathSync.native(dir);
  const parent = path.dirname(dir);
  if (parent === dir) throw new Error('安装路径所在的根目录不可访问');
  return path.join(physicalPath(parent), path.basename(dir));
}

function contains(root, member) {
  const rel = path.relative(root, member);
  return !path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep);
}

// root 是用户选定的目录，可以本身就是 Junction；内部成员逐级检查。
function targetFile(root, relative) {
  let current = root;
  const parts = relative.split('/');
  for (const [index, part] of parts.entries()) {
    current = path.join(current, part);
    const st = fs.lstatSync(current, { throwIfNoEntry: false });
    if (st && (st.isSymbolicLink() || (index === parts.length - 1 ? !st.isFile() : !st.isDirectory()))) {
      throw new Error('安装目录成员不是普通文件或目录：' + relative);
    }
  }
  return current;
}

function collectInstallFiles() {
  const files = [];
  function visit(rel) {
    const item = path.join(REPO_ROOT, rel);
    const st = fs.lstatSync(item, { throwIfNoEntry: false });
    if (!st) return;
    if (st.isFile()) files.push(rel);
    else if (st.isDirectory()) {
      for (const entry of fs.readdirSync(item)) visit(rel + '/' + entry);
    } else throw new Error('插件源目录含链接或特殊文件：' + rel);
  }
  for (const name of ['plugin.json', 'README.md', 'package.json', 'manifest.example.json',
    'lib', 'scripts', 'skills', 'assets']) visit(name);
  if (fs.existsSync(targetFile(REPO_ROOT, 'ui/pocket.html'))) files.push('ui/pocket.html');
  return files;
}

function atomicWriteFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = path.join(path.dirname(filePath), '.install-' + randomUUID() + '.tmp');
  const fd = fs.openSync(tmpPath, 'wx');
  try {
    try { fs.writeFileSync(fd, content); } finally { fs.closeSync(fd); }
    fs.renameSync(tmpPath, filePath);
  } finally { try { fs.rmSync(tmpPath, { force: true }); } catch {} }
}

/**
 * 解析当前 Node 运行时（兼容普通 node 与 Antigravity 内置 agy-node）。
 * @param {NodeJS.ProcessEnv} [env]
 * @param {string} [execPath]
 */
export function resolveNodeRuntime(env = process.env, execPath = process.execPath) {
  if (env?.ELECTRON_RUN_AS_NODE !== '1') {
    return { mcpCommand: execPath, mcpEnvExtra: {} };
  }
  return {
    mcpCommand: execPath,
    mcpEnvExtra: { ELECTRON_RUN_AS_NODE: '1' },
  };
}

function readInstallConfig(file) {
  if (!fs.existsSync(file)) return {};
  try {
    const cfg = parseJsonText(fs.readFileSync(file, 'utf8'));
    const server = cfg?.mcpServers?.['agy-pocket'];
    for (const obj of [cfg, cfg?.mcpServers, server, server?.env, server?.tools]) {
      if (obj !== undefined && (!obj || typeof obj !== 'object' || Array.isArray(obj))) throw new Error();
    }
    return cfg;
  } catch {
    throw new Error('无法安全合并已有 mcp_config.json，请检查文件格式或读取权限，已保留原安装');
  }
}

function resolveDataDir(explicit, previous) {
  if (explicit !== undefined) return path.resolve(explicit);
  if (previous === undefined) return path.join(os.homedir(), '.agy-pocket');
  if (!isSafeAbsoluteDirString(previous) || previous !== previous.trim() ||
      path.resolve(previous) === path.parse(previous).root ||
      (process.platform === 'win32' && !/^(?:[A-Za-z]:[\\/]|[\\/]{2}[^\\/]+[\\/])/.test(previous)) ||
      (fs.existsSync(previous) && !fs.statSync(previous).isDirectory())) {
    throw new Error('已有 AGY_POCKET_HOME 绑定无效，请显式指定 --data-dir 后重试');
  }
  return previous;
}

/**
 * 将 agy-pocket 插件壳（含 MCP Server 与单文件侧边栏 UI）安装到 ~/.gemini/config/plugins/agy-pocket，
 * 并幂等初始化 ~/.agy-pocket/。
 * @param {{ targetDir?: string, dataDir?: string }} [opts]
 */
export function installPlugin(opts = {}) {
  const targetDir =
    opts.targetDir || path.join(os.homedir(), '.gemini', 'config', 'plugins', 'agy-pocket');
  const [source, target] = [REPO_ROOT, targetDir].map(dir => physicalPath(path.resolve(dir)));
  if (fs.existsSync(target) && fs.readdirSync(target).length) {
    const manifest = targetFile(target, 'plugin.json');
    let name;
    try { name = JSON.parse(fs.readFileSync(manifest, 'utf8')).name; } catch {}
    if (name !== 'agy-pocket') throw new Error('非空目标没有 agy-pocket 安装清单，已保留原目录');
  }
  const configFile = targetFile(target, 'mcp_config.json');
  const mcpConfig = readInstallConfig(configFile);
  const servers = mcpConfig.mcpServers ??= {};
  const previous = servers['agy-pocket'] || {};
  const dataDir = resolveDataDir(opts.dataDir, previous.env?.AGY_POCKET_HOME);
  const data = physicalPath(dataDir);
  for (const [a, b] of [[source, target], [target, data], [source, data]]) {
    if (contains(a, b) || contains(b, a)) throw new Error('插件源、安装目标及个人清单目录必须各自独立');
  }
  const files = collectInstallFiles().map(name => ({
    src: path.join(REPO_ROOT, name), dest: targetFile(target, name),
  }));
  fs.mkdirSync(dataDir, { recursive: true });
  for (const { src, dest } of files) atomicWriteFile(dest, fs.readFileSync(src));

  // 生成已解析本机绝对路径的 mcp_config.json（跨机时由 rebirth.mjs 自动重写）
  const runtime = resolveNodeRuntime();
  const mcpServerPath = path.join(targetDir, 'scripts', 'mcp-server.mjs');
  const { ELECTRON_RUN_AS_NODE: _oldRuntime, ...env } = previous.env || {};
  servers['agy-pocket'] = {
    ...previous,
    command: runtime.mcpCommand,
    args: [mcpServerPath],
    env: { ...env, AGY_POCKET_HOME: dataDir, ...runtime.mcpEnvExtra },
    tools: {
      ...previous.tools,
      pocket_panel: { ...previous.tools?.pocket_panel, eager: false },
      pocket_status: { ...previous.tools?.pocket_status, eager: false },
    },
  };
  atomicWriteFile(configFile, JSON.stringify(mcpConfig, null, 2) + '\n');
  return { targetDir, dataDir, mcpServerPath };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    const { targetDir, dataDir } = parseArgs(process.argv.slice(2));
    const res = installPlugin({ targetDir, dataDir });
    console.log(`已安装 agy-pocket 插件到: ${res.targetDir}`);
    console.log(`个人随身清单目录已就绪（未覆盖已有清单）: ${res.dataDir}`);
    console.log('已配置随身哈基米侧边栏控制中心（MCP App），新开会话或刷新 MCP 即可在左侧栏与 + 菜单打开。');
  } catch (error) {
    console.error('安装失败：' + error.message);
    process.exitCode = 1;
  }
}
