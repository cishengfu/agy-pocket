import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC_DIR = path.join(REPO_ROOT, 'ui', 'src');
const OUT_FILE = path.join(REPO_ROOT, 'ui', 'pocket.html');
const MAX_BYTES = 1024 * 1024;

async function main() {
  const entryJs = path.join(SRC_DIR, 'app.js');
  const templatePath = path.join(SRC_DIR, 'template.html');
  const stylesPath = path.join(SRC_DIR, 'styles.css');

  const bundled = await esbuild.build({
    entryPoints: [entryJs],
    bundle: true,
    write: false,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    minify: true,
  });

  const jsCode = bundled.outputFiles?.[0]?.text || '';
  if (!jsCode.trim()) {
    throw new Error('esbuild 打包结果为空');
  }

  const template = fs.readFileSync(templatePath, 'utf8');
  const cssCode = fs.readFileSync(stylesPath, 'utf8');
  const safeJs = jsCode.replace(/<\/script/gi, '<\\/script');

  const html = template
    .replace('/*__CSS__*/', () => cssCode)
    .replace('/*__JS__*/', () => safeJs);

  const byteLen = Buffer.byteLength(html, 'utf8');
  if (byteLen === 0 || byteLen >= MAX_BYTES) {
    throw new Error(`pocket.html 体积异常：${byteLen} bytes（上限 ${MAX_BYTES} bytes）`);
  }

  fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true });
  fs.writeFileSync(OUT_FILE, html, 'utf8');
  console.log(`已打包自包含 MCP App 面板: ${OUT_FILE} (${(byteLen / 1024).toFixed(1)} KB)`);
}

main().catch((err) => {
  console.error('[agy-pocket:build-ui]', err);
  process.exit(1);
});
