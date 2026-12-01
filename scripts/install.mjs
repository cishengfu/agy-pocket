import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function parseArgs(argv) {
  let targetDir = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'agy-pocket');
  let dataDir = path.join(os.homedir(), '.agy-pocket');

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--target' && argv[i + 1]) {
      targetDir = path.resolve(argv[++i]);
    } else if (arg === '--data-dir' && argv[i + 1]) {
      dataDir = path.resolve(argv[++i]);
    }
  }
  return { targetDir, dataDir };
}

function copyFileEnsure(src, dst) {
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}

function copyDirRecursive(srcDir, dstDir) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, dstPath);
    } else if (entry.isFile()) {
      copyFileEnsure(srcPath, dstPath);
    }
  }
}

function atomicWriteFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, content, 'utf8');
  fs.renameSync(tmpPath, filePath);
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

/**
 * 将 agy-pocket 插件壳（含 MCP Server 与单文件侧边栏 UI）安装到 ~/.gemini/config/plugins/agy-pocket，
 * 并幂等初始化 ~/.agy-pocket/。
 * @param {{ targetDir?: string, dataDir?: string }} [opts]
 */
export function installPlugin(opts = {}) {
  const targetDir =
    opts.targetDir || path.join(os.homedir(), '.gemini', 'config', 'plugins', 'agy-pocket');
  const dataDir = opts.dataDir || path.join(os.homedir(), '.agy-pocket');

  fs.mkdirSync(targetDir, { recursive: true });

  for (const fileName of ['plugin.json', 'README.md', 'package.json', 'manifest.example.json']) {
    const src = path.join(REPO_ROOT, fileName);
    if (fs.existsSync(src)) {
      copyFileEnsure(src, path.join(targetDir, fileName));
    }
  }

  for (const dirName of ['lib', 'scripts', 'skills', 'assets']) {
    const src = path.join(REPO_ROOT, dirName);
    if (fs.existsSync(src)) {
      copyDirRecursive(src, path.join(targetDir, dirName));
    }
  }

  // 仅复制单文件自包含 MCP App HTML，不带入开发期 ui/src 或 node_modules
  const panelHtmlSrc = path.join(REPO_ROOT, 'ui', 'pocket.html');
  if (fs.existsSync(panelHtmlSrc)) {
    copyFileEnsure(panelHtmlSrc, path.join(targetDir, 'ui', 'pocket.html'));
  }

  // 生成已解析本机绝对路径的 mcp_config.json（跨机时由 rebirth.mjs 自动重写）
  const runtime = resolveNodeRuntime();
  const mcpServerPath = path.join(targetDir, 'scripts', 'mcp-server.mjs');
  const mcpConfig = {
    mcpServers: {
      'agy-pocket': {
        command: runtime.mcpCommand,
        args: [mcpServerPath],
        env: {
          AGY_POCKET_HOME: dataDir,
          ...runtime.mcpEnvExtra,
        },
        tools: {
          pocket_panel: { eager: true },
          pocket_status: { eager: true },
        },
      },
    },
  };
  atomicWriteFile(path.join(targetDir, 'mcp_config.json'), JSON.stringify(mcpConfig, null, 2) + '\n');

  fs.mkdirSync(dataDir, { recursive: true });
  return { targetDir, dataDir, mcpServerPath };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const { targetDir, dataDir } = parseArgs(process.argv.slice(2));
  const res = installPlugin({ targetDir, dataDir });
  console.log(`已安装 agy-pocket 插件到: ${res.targetDir}`);
  console.log(`个人随身清单目录已就绪（未覆盖已有清单）: ${res.dataDir}`);
  console.log('已配置随身哈基米侧边栏控制中心（MCP App），新开会话或刷新 MCP 即可在左侧栏与 + 菜单打开。');
}
