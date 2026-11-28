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

/**
 * 将 agy-pocket 插件壳安装到 ~/.gemini/config/plugins/agy-pocket 并幂等初始化 ~/.agy-pocket/。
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

  fs.mkdirSync(dataDir, { recursive: true });
  return { targetDir, dataDir };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const { targetDir, dataDir } = parseArgs(process.argv.slice(2));
  const res = installPlugin({ targetDir, dataDir });
  console.log(`已安装 agy-pocket 插件到: ${res.targetDir}`);
  console.log(`个人随身清单目录已就绪（未覆盖已有清单）: ${res.dataDir}`);
  console.log('可使用 node scripts/cli.mjs init 生成本机清单并盘点资产。');
}
