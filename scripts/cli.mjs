#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { discoverLocalProfile, getPackBlocker, packPocket } from '../lib/collector.mjs';
import {
  DEFAULT_KEEP_MERGED,
  applyDeltaMerge,
  parseNonNegativeIntStrict,
  planDeltaMerge,
  pruneMergedDeltas,
} from '../lib/delta-merge.mjs';
import { getActiveSessionPath, getGuestLockPath, promptCleanOptions, restoreHostAndClean } from '../lib/guest-guard.mjs';
import { getManifestPath, readManifest, writeManifest } from '../lib/manifest.mjs';
import { resolveEnv } from '../lib/paths.mjs';
import { descendPocket } from '../lib/rebirth.mjs';

function parseCliArgs(argv) {
  const [cmd = 'help', ...rest] = argv;
  const options = {
    help: [], '--help': [], '-h': [],
    init: ['force'],
    pack: ['dest', 'passphrase', 'confirm-passphrase', 'use-gh-token', 'github-token', 'no-runtime', 'with-runtime'],
    status: ['pocket'],
    descend: ['pocket', 'mode', 'source', 'passphrase', 'include-localization', 'skip-task'],
    clean: ['pocket', 'passphrase', 'force', 'discard-delta'],
    merge: ['pocket', 'passphrase', 'dry-run', 'git-push', 'keep-merged'],
    'clean-merged': ['pocket', 'keep'],
  };
  if (!Object.hasOwn(options, cmd)) throw new Error('未知命令，请运行 help 查看用法');
  const withValue = new Set(['pocket', 'dest', 'passphrase', 'github-token', 'mode', 'source', 'keep', 'keep-merged']);
  const flags = {};
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i];
    const eq = tok.indexOf('=');
    const key = tok.slice(2, eq < 0 ? undefined : eq);
    if (!tok.startsWith('--') || !options[cmd].includes(key)) {
      throw new Error(`${cmd} 收到未知参数，请运行 help 查看用法`);
    }
    if (Object.hasOwn(flags, key)) throw new Error(`重复参数 --${key}`);
    if (!withValue.has(key)) {
      if (eq >= 0) throw new Error(`--${key} 是开关，不接受参数值`);
      flags[key] = true;
      continue;
    }
    const value = eq < 0 ? rest[++i] : tok.slice(eq + 1);
    if (!value?.trim() || (eq < 0 && value.startsWith('--'))) throw new Error(`--${key} 缺少参数值`);
    flags[key] = value;
  }
  if (flags['discard-delta'] && flags.passphrase) throw new Error('不能同时指定 --discard-delta 和 --passphrase');
  return { cmd, flags };
}

function findExeOnPath(exeName) {
  const finder = process.platform === 'win32' ? 'where' : 'which';
  const res = spawnSync(finder, [exeName], { encoding: 'utf8', windowsHide: true });
  if (res.status !== 0) return '';
  const firstLine = (res.stdout || '').split(/\r?\n/).map((s) => s.trim()).find(Boolean);
  return firstLine && fs.existsSync(firstLine) ? firstLine : '';
}

function readGhAuthToken() {
  const res = spawnSync('gh', ['auth', 'token'], { encoding: 'utf8', windowsHide: true });
  const token = String(res.stdout || '').trim();
  if (res.status !== 0 || !token) {
    throw new Error('未能从本机 gh CLI 读取 GitHub 令牌，请先确认已执行 gh auth login');
  }
  return token;
}

function promptHidden(question) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      resolve('');
      return;
    }
    process.stdout.write(question);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    let value = '';
    const onData = (buf) => {
      const s = buf.toString('utf8');
      for (const ch of s) {
        const code = ch.charCodeAt(0);
        if (ch === '\r' || ch === '\n') {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.off('data', onData);
          process.stdout.write('\n');
          resolve(value);
          return;
        }
        if (code === 3) {
          process.stdin.setRawMode(false);
          process.exit(130);
        }
        if (code === 8 || code === 127) {
          if (value.length > 0) {
            value = value.slice(0, -1);
            process.stdout.write('\b \b');
          }
          continue;
        }
        value += ch;
        process.stdout.write('*');
      }
    };
    process.stdin.on('data', onData);
  });
}

async function main() {
  const { cmd, flags } = parseCliArgs(process.argv.slice(2));
  const env = resolveEnv();

  if (cmd === 'init') {
    const existing = readManifest(env);
    const discovered = discoverLocalProfile(env);
    if (existing && !flags.force) {
      console.log(`已存在个人清单（未覆盖，如需重扫请加 --force）：${getManifestPath(env)}`);
    } else {
      const { filePath } = writeManifest(discovered.manifest, env);
      console.log(`已生成个人清单：${filePath}`);
    }
    console.log('本机资产盘点：');
    console.log(`- 插件 (${discovered.assets.plugins.length} 个)：${discovered.assets.plugins.join(', ') || '无'}`);
    console.log(`- 记忆仓库：${discovered.assets.memoryRepo || '未绑定远程 Git'}`);
    console.log(
      `- 额外插件数据目录：${discovered.assets.extraDataDirs?.join(', ') || '无'}`
    );
    console.log(`- rclone 配置：${discovered.assets.rcloneConf ? '已发现' : '未发现'}`);
    console.log(`- 客户端补丁套件：${discovered.assets.localization ? '已发现' : '未发现'}`);
    return;
  }

  if (cmd === 'pack') {
    const destDir = String(flags.dest || '').trim();
    if (!destDir) {
      throw new Error('请通过 --dest <目录> 指定 U 盘输出目录');
    }
    const blocker = getPackBlocker(path.resolve(destDir), env);
    if (blocker) throw new Error(blocker.message);
    const manifest = readManifest(env) || discoverLocalProfile(env).manifest;
    let passphrase;
    if (typeof flags.passphrase === 'string') {
      passphrase = flags.passphrase;
    } else {
      passphrase = await promptHidden('请输入用于加密 U 盘保险箱的主口令: ');
      if (process.stdin.isTTY || flags['confirm-passphrase'] === true) {
        const confirm = await promptHidden('请再次输入主口令以防输错: ');
        if (passphrase !== confirm) {
          throw new Error('两次输入的主口令不一致，已取消打包');
        }
      }
    }
    const githubToken = flags['use-gh-token']
      ? readGhAuthToken()
      : typeof flags['github-token'] === 'string'
        ? flags['github-token']
        : process.env.AGY_POCKET_GITHUB_TOKEN || '';

    const includeRuntime = flags['no-runtime'] ? false : Boolean(flags['with-runtime']);
    const rcloneExe = includeRuntime ? findExeOnPath('rclone') : '';

    const res = packPocket({
      manifest,
      secrets: { githubToken },
      passphrase,
      destDir,
      includeRuntime,
      runtimeSources: { nodeExe: process.execPath, rcloneExe },
      env,
    });
    console.log(`✅ 打包完成：${res.destDir}`);
    console.log(`- 快照条目数：${res.entryCount}`);
    console.log(`- 加密快照体积：${(res.snapshotBytes / 1024).toFixed(1)} KB`);
    if (res.runtimeCopied.length > 0) {
      console.log(`- 便携运行时：${res.runtimeCopied.map((r) => `${r.name}(${r.updated ? '已更新' : '已复用'})`).join(', ')}`);
    }
    if (Array.isArray(res.warnings) && res.warnings.length > 0) {
      for (const w of res.warnings) {
        console.warn(`⚠️ ${w}`);
      }
    }
    return;
  }

  if (cmd === 'status') {
    const lockPath = getGuestLockPath(env);
    const manifestPath = getManifestPath(env);
    console.log(`- 个人清单：${fs.existsSync(manifestPath) ? manifestPath : '未初始化'}`);
    console.log(`- 宿主借机锁：${fs.existsSync(lockPath) ? `已锁定 (${lockPath})` : '未锁定'}`);
    if (flags.pocket) {
      const pocketDir = path.resolve(String(flags.pocket));
      const activeSession = getActiveSessionPath(pocketDir);
      console.log(`- U 盘保险箱：${fs.existsSync(path.join(pocketDir, 'vault', 'vault.enc.json')) ? '已就绪' : '缺失'}`);
      console.log(`- U 盘借机会话：${fs.existsSync(activeSession) ? `待清痕 (${activeSession})` : '无'}`);
    }
    return;
  }

  if (cmd === 'descend') {
    const pocketDir = String(flags.pocket || '').trim();
    if (!pocketDir) throw new Error('请通过 --pocket <U盘目录> 指定随身包路径');
    const passphrase =
      typeof flags.passphrase === 'string'
        ? flags.passphrase
        : await promptHidden('请输入 U 盘保险箱主口令: ');
    const res = descendPocket({
      pocketDir,
      passphrase,
      mode: flags.mode === 'permanent' ? 'permanent' : 'guest',
      source: flags.source || 'auto',
      includeLocalization: flags['include-localization'] === true ? true : undefined,
      skipScheduledTask: flags['skip-task'] === true,
      env,
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'clean') {
    const pocketDir = String(flags.pocket || '').trim();
    if (!pocketDir) throw new Error('请通过 --pocket <U盘目录> 指定随身包路径');
    const cleanOptions = flags['discard-delta'] || flags.passphrase
      ? { discardDelta: flags['discard-delta'], passphrase: flags.passphrase }
      : await promptCleanOptions(promptHidden);
    const res = restoreHostAndClean({
      pocketDir,
      ...cleanOptions,
      force: flags.force === true,
      env,
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'merge') {
    const pocketDir = String(flags.pocket || '').trim();
    if (!pocketDir) throw new Error('请通过 --pocket <U盘目录> 指定随身包路径');
    const passphrase =
      typeof flags.passphrase === 'string'
        ? flags.passphrase
        : await promptHidden('请输入 U 盘保险箱主口令: ');

    if (flags['dry-run'] === true) {
      const plan = planDeltaMerge({
        pocketDir,
        passphrase,
        env,
        manifest: readManifest(env),
      });
      const { _internalPlan: _ignored, ...safePlan } = plan;
      console.log(JSON.stringify(safePlan, null, 2));
      return;
    }

    const keepMerged =
      flags['keep-merged'] !== undefined
        ? parseNonNegativeIntStrict(flags['keep-merged'], '--keep-merged')
        : DEFAULT_KEEP_MERGED;
    const res = applyDeltaMerge({
      pocketDir,
      passphrase,
      env,
      manifest: readManifest(env),
      keepMerged,
      gitPush: flags['git-push'] === true,
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'clean-merged') {
    const pocketDir = String(flags.pocket || '').trim();
    if (!pocketDir) throw new Error('请通过 --pocket <U盘目录> 指定随身包路径');
    if (flags.keep === undefined) throw new Error('请显式指定 --keep <N>，清空历史归档须传 --keep 0');
    const keep = parseNonNegativeIntStrict(flags.keep, '--keep');
    const res = pruneMergedDeltas(pocketDir, { keep });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  console.log('随身哈基米（AGY Pocket）CLI 用法:');
  console.log('  node scripts/cli.mjs init [--force]');
  console.log('  node scripts/cli.mjs pack --dest <目录> [--with-runtime] [--use-gh-token] [--passphrase <口令>]');
  console.log('  node scripts/cli.mjs status [--pocket <目录>]');
  console.log('  node scripts/cli.mjs descend --pocket <目录> [--mode guest|permanent] [--source auto|offline|online]');
  console.log('  node scripts/cli.mjs clean --pocket <目录> [--force] [--passphrase <口令> | --discard-delta]');
  console.log('  node scripts/cli.mjs merge --pocket <目录> [--dry-run] [--git-push] [--keep-merged <N>] [--passphrase <口令>]');
  console.log('  node scripts/cli.mjs clean-merged --pocket <目录> --keep <N>（清空须显式传 0）');
}

main().catch((err) => {
  console.error(`❌ ${err?.message || err}`);
  process.exit(1);
});
