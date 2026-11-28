---
name: agy-pocket
description: 使用随身哈基米（AGY Pocket）打开侧边栏 U 盘控制中心、初始化个人清单、把 Antigravity 配置/插件/记忆加密打包到 U 盘、检查状态或执行异机降临与借机清痕还原。
---

# 随身哈基米 · AGY Pocket 技能指引

当用户希望通过侧边栏控制 U 盘同步、或把 Google Antigravity 环境（记忆、插件、客户端设置、MCP 配置、冷备规则与汉化套件）同步到 U 盘，或在异机执行降临/清痕时使用本技能。

## 侧边栏与 MCP 工具

- `pocket_panel`：打开「随身哈基米 · U盘控制中心」可视化面板（同时提供左侧全局栏「随身哈基米」与右侧分屏 `+` 菜单入口），支持自动检测 U 盘插拔、提示未插盘、差异体检、Windows DPAPI 安全记住主口令、一键加密更新、出门前只读验包、清单勾选与安全弹出 U 盘。
- `pocket_status`：只读查询当前 U 盘插入状态、上次打包时间、本机未同步改动、借机锁定态与借机增量包数量（绝不返回口令或密钥）。

## 常用 CLI 命令

脚本位于插件安装目录 `~/.gemini/config/plugins/agy-pocket/scripts/cli.mjs`（或源码仓 `scripts/cli.mjs`）：

1. **初始化并自动盘点本机资产**：
   ```bash
   node scripts/cli.mjs init
   ```
   会在 `~/.agy-pocket/manifest.json` 生成个人清单（不覆盖已有文件），并列出侦测到的插件、记忆仓与路径。

2. **打包或增量刷新到 U 盘目录**：
   ```bash
   node scripts/cli.mjs pack --dest <U盘目标目录> --with-runtime --use-gh-token
   ```
   - 交互提示输入并二次确认主口令（或自动化测试时传 `--passphrase`），配合 `--use-gh-token` 可在内存中直接从已登录的 `gh` CLI 读取 GitHub 令牌加密写入 `<U盘目标目录>/vault/`（绝不落盘明文）。
   - 附带 `--with-runtime` 会拷贝本机 `node.exe` 与 `rclone.exe` 到 `runtime/`（已存在同尺寸同时间文件则自动跳过）。

3. **查看状态（宿主锁、清单、U 盘包）**：
   ```bash
   node scripts/cli.mjs status --pocket <U盘目录>
   ```

4. **异机降临与借机清痕（通常直接在 U 盘双击 `.bat`）**：
   - `01-一键降临（永久换机或临时借机）.bat`
   - `02-借机结束一键清痕还原.bat`

5. **借机增量一键合并归巢与归档清理（回到主力机后）**：
   - 在侧边栏「验包与增量」页可直接「预览差异（只读）」并「一键合并归巢」，自动去重合并记忆分片、墓碑事件、项目地图、偏好、主题页与灵感随笔（覆盖前自动留 `.pre-merge.bak`，可选自动 `git push`），已合并增量包自动移入 `vault/merged/` 并轮转保留最近 10 份，也可一键清空历史归档。
   - 对应 CLI：
     ```bash
     node scripts/cli.mjs merge --pocket <U盘目录> [--dry-run] [--git-push] [--keep-merged 10]
     node scripts/cli.mjs clean-merged --pocket <U盘目录> [--keep 0]
     ```

## 安全红线

- **严禁将明文主口令、GitHub PAT 或 `rclone.conf` 内容写入仓库、`manifest.json`、日志或记忆账本**。
- 本机 DPAPI 仅保存当前用户加密后的 `passphrase.dpapi.json`，严禁在工具返回或对话中输出或索要明文口令。
- 在用户未明确确认前，**不要对真实宿主目录直接执行 `descend --mode guest` 或 `clean`**；演练验证应使用隔离临时目录或测试套件 `node --test test/all.test.mjs`。
