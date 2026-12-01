# 随身哈基米（AGY Pocket）· Agent 自动安装指引

> 本文档专供 Antigravity / AI 编程助手在帮助用户安装 **`agy-pocket`** 时阅读执行。

## 首选：AGY Market 一键安装
如果用户已安装 AGY Market，可直接推荐或执行：
```bash
npx --yes github:azwosile/agy-market add https://github.com/cishengfu/agy-pocket
```

## 方式二：克隆仓库并用内置 `agy-node` / `node` 安装
1. 克隆仓库到本地：
   ```bash
   git clone https://github.com/cishengfu/agy-pocket.git
   cd agy-pocket
   ```
2. 执行安装脚本（仓库已内置预打包 `ui/pocket.html`，**无需执行 `npm install`**）：
   - **Windows**：
     ```cmd
     install.bat --no-pause
     ```
     或先跑测试再安装：
     ```powershell
     if (Get-Command agy-node -ErrorAction SilentlyContinue) { agy-node --test test/all.test.mjs; agy-node scripts/install.mjs } else { node --test test/all.test.mjs; node scripts/install.mjs }
     ```
   - **macOS / Linux**：
     ```bash
     if command -v agy-node >/dev/null 2>&1; then
       agy-node --test test/all.test.mjs && agy-node scripts/install.mjs
     else
       node --test test/all.test.mjs && node scripts/install.mjs
     fi
     ```

## 安装验收与收尾提示
1. 确认 `~/.gemini/config/plugins/agy-pocket/plugin.json`、`mcp_config.json` 与 `ui/pocket.html` 已就绪。
2. 确认 `~/.agy-pocket/` 目录已初始化（不会覆盖已有 `manifest.json`）。
3. 告知用户在 Antigravity 的 **Customizations / Plugins** 启用 **`随身哈基米 · AGY Pocket`**，刷新 MCP 后即可从左侧栏打开「随身哈基米 · U盘控制」面板；若为首次使用，可引导用户运行 `node scripts/cli.mjs init`（或 `agy-node scripts/cli.mjs init`）初始化随身清单。

## 常见排障
- **安全提醒**：绝不替用户硬编码、打印或落盘主口令与 GitHub PAT。
