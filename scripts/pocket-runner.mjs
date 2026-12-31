#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { getActiveSessionPath, getGuestLockPath, promptCleanOptions, restoreHostAndClean } from '../lib/guest-guard.mjs';
import { descendPocket } from '../lib/rebirth.mjs';

function promptLine(question) {
  return new Promise((resolve) => {
    process.stdout.write(question);
    let buf = '';
    const onData = (chunk) => {
      const text = chunk.toString('utf8');
      for (const ch of text) {
        if (ch === '\r' || ch === '\n') {
          process.stdin.off('data', onData);
          if (process.stdin.isTTY) process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdout.write('\n');
          resolve(buf);
          return;
        }
        buf += ch;
      }
    };
    process.stdin.resume();
    process.stdin.on('data', onData);
  });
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
          process.stdout.write('\n已取消。\n');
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

async function runDescendInteractive(pocketDir) {
  console.log('====================================================');
  console.log('  随身哈基米 · AGY Pocket — 一键降临 / 转生');
  console.log('====================================================\n');
  console.log('提示：建议先退出 Antigravity 客户端再执行降临，避免后台进程占用或退出回写覆盖新配置。\n');
  console.log('请选择本次降临模式：');
  console.log('  [1] 临时借用朋友电脑（推荐：先原子备份宿主原配置，用完可一键清痕还原）');
  console.log('  [2] 永久换机恢复（全量写入记忆、插件、rclone 云备、计划任务与汉化套件）\n');

  const choice = (await promptLine('请输入序号 [1/2，默认 1]: ')).trim();
  const mode = choice === '2' ? 'permanent' : 'guest';
  const passphrase = await promptHidden('请输入 U 盘保险箱主口令: ');

  console.log(`\n正在以「${mode === 'guest' ? '临时借机' : '永久换机'}」模式执行降临...\n`);
  const res = descendPocket({
    pocketDir,
    passphrase,
    mode,
  });

  console.log('✅ 降临完成！');
  console.log(`- 记忆数据源：${res.memorySource}`);
  console.log(`- 绑定 Node 运行时：${res.targetNodeExe}`);
  console.log(`- 已恢复插件（${res.restoredPlugins.length} 个）：${res.restoredPlugins.join(', ') || '无'}`);
  if (res.skippedMcpServers.length > 0) {
    console.log('- 已自动跳过目标机缺失依赖的外部 MCP：');
    for (const s of res.skippedMcpServers) {
      console.log(`  * ${s.name}: ${s.reason}`);
    }
  }
  if (res.mode === 'guest') {
    console.log('- 宿主防覆盖保护已开启：用完后请双击「02-借机结束一键清痕还原.bat」。');
  } else {
    console.log(`- rclone 云备配置：${res.rcloneRestored ? '已恢复' : '未启用或未包含'}`);
    console.log(`- 客户端习惯偏好（白名单 7 项）：${res.clientPrefsRestored ? '已合并恢复' : '未启用或未包含'}`);
    console.log(`- 定时冷备计划任务：${res.scheduledTaskRegistered ? '已注册' : '未注册'}`);
    if (res.localizationRestored) {
      console.log('- 汉化套件已恢复到 %LOCALAPPDATA%\\AntigravityChineseLocalization（按需运行其中更新批处理即可）。');
    }
  }
  for (const w of res.warnings) {
    console.log(`⚠ ${w}`);
  }
  console.log('\n现在请重新打开或重启一次 Antigravity 即可无缝开干！');
}

async function runCleanInteractive(pocketDir, discardDelta) {
  console.log('====================================================');
  console.log('  随身哈基米 · AGY Pocket — 借机结束一键清痕还原');
  console.log('====================================================\n');
  console.log('提示：请先完全退出 Antigravity 客户端，避免后台插件进程占用文件导致还原受阻。\n');

  const activeFile = getActiveSessionPath(pocketDir);
  if (!fs.lstatSync(activeFile, { throwIfNoEntry: false })) {
    if (fs.lstatSync(getGuestLockPath(), { throwIfNoEntry: false })) {
      throw new Error('宿主借机锁仍在，当前包没有活动记录，请换回原随身包清痕');
    }
    console.log('未发现待清理的借机会话记录（active-session.json），宿主已是干净状态。');
    return;
  }

  const options = discardDelta ? { discardDelta: true } : await promptCleanOptions(promptHidden);
  const res = restoreHostAndClean({ pocketDir, ...options });

  console.log('\n✅ 清痕与宿主还原全部完成！');
  console.log(`- 已还原宿主原始条目：${res.restoredEntryCount} 个`);
  if (res.deltaSavedPath) {
    console.log(`- 借机新增记忆已加密归档至：${res.deltaSavedPath}`);
  }
  for (const w of res.warnings) {
    console.log(`⚠ ${w}`);
  }
  console.log('- 个人记忆、插件与锁定文件已零残留抹除，朋友电脑已恢复原样。');
}

async function main() {
  const [action, rawPocketDir, option, ...rest] = process.argv.slice(2);
  if (rest.length || rawPocketDir?.startsWith('--') ||
      (option !== undefined && (action !== 'clean' || option !== '--discard-delta'))) {
    throw new Error('参数错误，只有 clean <pocketDir> 后可加 --discard-delta');
  }
  const pocketDir = path.resolve(rawPocketDir || process.cwd());

  if (action === 'descend') {
    await runDescendInteractive(pocketDir);
    return;
  }
  if (action === 'clean') {
    await runCleanInteractive(pocketDir, option === '--discard-delta');
    return;
  }

  console.error('用法: node pocket-runner.mjs <descend|clean> <pocketDir> [--discard-delta]');
  process.exit(1);
}

main().catch((err) => {
  console.error(`\n❌ 执行失败：${err?.message || err}`);
  process.exit(1);
});
