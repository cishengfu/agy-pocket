<div align="center">
  <img src="./assets/logo.png" width="140" alt="随身哈基米 · AGY Pocket" />
  <h1>随身哈基米 · AGY Pocket</h1>
  <p>零第三方依赖、安全加密的 <strong>Google Antigravity</strong> U 盘随身转生与借机清痕还原套件</p>
  <p>
    <img src="https://img.shields.io/badge/version-v0.5.0-blue?style=flat-square" alt="version" />
    <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="license" />
    <img src="https://img.shields.io/badge/crypto-AES--256--GCM-orange?style=flat-square" alt="crypto" />
    <img src="https://img.shields.io/badge/node-%3E%3D20-339933?style=flat-square" alt="node" />
  </p>
</div>

把你的长期记忆账本（`agy-memory`）、全套插件生态、客户端偏好、MCP 配置、云备规则与汉化套件打包进 U 盘；换新电脑或临时借用朋友电脑时，双击批处理输入一次主口令即可完整降临，借机用完离开时再一键零残留清痕还原宿主。

> 📖 延伸阅读：[详细原理、U 盘目录结构与双档清痕指南（docs/GUIDE.md）](./docs/GUIDE.md)

## 核心特性

1. **纯开源引擎 + 个人清单物理隔离**：
   - 开源仓库仅包含通用打包/加解密/清痕引擎与 `manifest.example.json` 模板，**零硬编码个人用户名、仓库或令牌**；
   - 你的私人清单保存在本机 `~/.agy-pocket/manifest.json`，密钥与快照则使用单口令加密存放在 U 盘 `vault/` 中。
2. **单口令 AES-256-GCM 加密保险箱 + 离线兜底快照**：
   - 使用 `scrypt (N=16384, r=8, p=1)` + `AES-256-GCM` 对 GitHub PAT、`rclone.conf`、私有清单与全量压缩快照 `.agyp` 加密；
   - 打包结束自动执行**零明文泄露扫描**；断网时自动降级从加密离线快照恢复，有网络时通过一次性 `http.extraHeader` 拉取最新 Git 记忆仓（绝不将令牌写入 `.git/config`）。
3. **双档智能边界 + 防覆盖双锁**：
   - **临时借机模式（`guest`，推荐在他人电脑使用）**：
     - 降临前先对宿主原有的 `~/.gemini/config/` 与 `~/.agy-memory/` 做原子快照（`host-backup/`），并在宿主与 U 盘同步落双锁，严禁二次覆盖宿主原备；
     - 默认跳过写入 `rclone.conf`、跳过修改宿主 `app_storage.json`、跳过注册 Windows 计划任务与汉化改包目录，且内存解密凭证**绝不落盘**；
     - 支持随行携带最近 3/7 天 L3 `journal/` 原话至 `~/.agy-memory/.guest-l3-cache/`（零回流膨胀），并在借机侧边栏提供**按日期临时拉取云端 L3 原话**（仅信任 U 盘 `runtime/rclone.exe --config NUL` 内存凭据，绝不记忆口令）；
     - 借机结束双击清痕：先把新产生的记忆加密存回 U 盘（自动排除 `.guest-l3-cache`），再彻底抹除个人文件与临时缓存并 100% 原子还原宿主原有配置。
   - **永久换机模式（`permanent`）**：
     - 恢复全量记忆（同名 L3 分片行级无损去重合并）、插件、客户端设置（`config.json` + `app_storage.json` 7 项纯习惯白名单，绝不带走登录态）、模板化 `mcp_config.json`、`rclone.conf`、每日定时冷备计划任务及汉化套件目录；
     - 优先探测宿主机 `node.exe >= 20` 彻底解绑 U 盘，断网裸机自动将 U 盘便携 `runtime/node.exe`（及 `rclone.exe`）落盘至 `~/.agy-pocket/runtime/` 实现拔盘独立运行。
4. **跨机零报错适配与未来扩展留门**：
   - 自动将外部 `mcp_config.json` 与**所有插件子目录内的 `mcp_config.json` / `hooks.json`**（如 `agy-memory`、`agy-scratchpad` 等）抽成 `{{USERPROFILE}}` / `{{NODE_EXE}}` 占位符并按目标机重写；
   - 支持声明式 `capture.extraDataDirs`（默认纳入 `~/.agy-scratchpad`、`~/.agy-ctx-guard`、`~/.agy-pulse`、`~/.agy-engineer`、`~/.agy-teacher` 与 `~/.agy-porter`，并强排 `.agy-memory/.agy-backup-owner`、`session-privacy.json` 与 L3 本地缓存），异机恢复与借机清痕均自动纳管增量与回滚；
   - 借机优先复用 U 盘 `runtime/node.exe`，永久换机优先探测宿主机系统 Node `>= 20`（裸机断网自动落盘至 `~/.agy-pocket/runtime/` 拔盘独立运行），并自动跳过目标机上不存在本地依赖脚本的外部 MCP 服务；同时原生支持 `runtime/git/` 便携 MinGit 探测（面板三态徽章 `node / rclone / git`），后续升级高速随身固态盘时零代码改动即可直连实时 Git。

5. **可视化侧边栏控制中心（MCP App，零运行时依赖）**：
   - 在 Antigravity 左侧全局栏与右侧分屏 `+` 菜单提供「随身哈基米 · U盘控制」面板；
   - **插盘自动侦测、三态运行时徽章与近 24h 活跃会话提醒**：自动发现可移动 U 盘与已有 `AGY-Pocket` 移动硬盘（支持手动路径兜底），展示 `node / rclone / git` 便携运行时状态；非借机态通过仅应用可见接口静默展示近 24h 活跃会话脱敏摘要与「近 24h 有记忆 / 无新记忆」标记，临出门前一眼防漏记；
   - **差异体检 + Windows DPAPI 安全记口令 + 一键更新**：自动对比本机记忆/插件/随笔/客户端偏好白名单哈希与近期 L3 变动；支持本机 Windows `CurrentUser` DPAPI 加密记住主口令（绝不落盘明文、绝不进命令行）；刷新前试解旧保险箱防错顶，同步后支持一键打开目录与安全弹出 U 盘；
   - **借机按日期临时拉取云端 L3 原话**：借机锁定态专属卡片，诚实区分内存凭据（每次手输口令 + U 盘 `runtime/rclone.exe --config NUL`）与本地临时缓存（`~/.agy-memory/.guest-l3-cache/`，离机清痕自动抹除），支持 3/7/14/30 天快捷范围与 256 MB 安全上限；
   - **出门前只读验包 & 借机增量一键合并归巢 & 历史归档轮转清理**：可视化勾选资产清单（含 `app_storage.json` 7 项白名单与近期 3/7 天 L3 随行开关）；出门前一键校验口令与全量 SHA-256 完整性；回到主力机后可只读预览 `guest-delta-*.agyp.enc` 差异并一键合并归巢（支持按合并单位出发加密基线三方判别消除跨机误报冲突，覆盖记忆/项目/偏好/主题页/哈基随笔前自动留 `.pre-merge.bak`，可选自动 `git push` 记忆仓）；已合并增量自动移入 `vault/merged/` 轮转保留最近 10 份，并支持一键清空历史归档。
6. **`v0.5.0` 三方单位基线归巢合并与本机隐私表强排隔离**：
   - **借机出发加密基线（`wrappedUnitBaselines`）**：借机降临完成后按合并单位（`projects.md` 工作区段落、`preferences.md` 偏好键、`topics/*.md` 主题页）提取内容 SHA-256 摘要，以主口令 `AES-256-GCM` 加密存入 U 盘 `host-backup/active-session.json`（零明文、宿主机与清痕后 U 盘零残留）；
   - **归巢三方判别与多包连续演进**：主力机合并借机增量包时基于「出发基线 vs 主力机现状 vs 借机变更」做三方判别，两端并行修改不同项目/偏好/主题页时实现 0 冲突无损合并，完整支持多增量包连续归巢演进，并对不含基线的旧版增量包 100% 向后兼容回退；
   - **`session-privacy.json` 全链路强排隔离**：将 `agy-memory` 本机单会话无痕控制表纳入主快照强排、借机降临过滤、借机增量采集排除与归巢合并忽略清单（大小写与任意目录层级均严格拦截），绝不跨机串台或覆写主力机本地无痕设置。

## 快速开始

### 方式一：AGY Market 一键安装（推荐）
在 **AGY Market** 侧边栏搜索 `agy-pocket`（随身哈基米）一键安装，或运行：
```bash
npx --yes github:azwosile/agy-market add https://github.com/cishengfu/agy-pocket
```

### 方式二：一句话发给 Antigravity AI 自安装
> 🤖 **懒人一键安装**：直接把下面这句话发给 Antigravity，让 Agent 按 [`INSTALL_AGENT.md`](./INSTALL_AGENT.md) 替你克隆、验测并装好插件壳：
> ```text
> 请阅读 https://github.com/cishengfu/agy-pocket 的 INSTALL_AGENT.md，帮我克隆到本地跑完测试、安装插件壳并引导我初始化 ~/.agy-pocket/manifest.json。
> ```

### 方式三：Windows 双击 `install.bat`（免装 Node.js）或命令行
- **Windows 双击安装包**：下载或克隆仓库后，直接双击根目录 **`install.bat`**（自动复用 Antigravity 内置 `agy-node`，无需单独安装 Node.js）。
- **命令行使用**：
```bash
# 1. 运行全量单元测试与借机/换机端到端仿真（纯临时目录隔离）
node --test test/all.test.mjs

# 2. 将插件壳安装到 ~/.gemini/config/plugins/agy-pocket
node scripts/install.mjs

# 3. 盘点本机资产并生成 ~/.agy-pocket/manifest.json
node scripts/cli.mjs init

# 4. 打包到 U 盘（含便携 node.exe + rclone.exe，并从已登录 gh 内存提取令牌，重复执行增量快刷）
node scripts/cli.mjs pack --dest E:\AGY-Pocket --with-runtime --use-gh-token

# 5. 借机归来：只读预览并一键合并归巢 / 清理历史归档
node scripts/cli.mjs merge --pocket E:\AGY-Pocket --dry-run
node scripts/cli.mjs merge --pocket E:\AGY-Pocket --git-push
node scripts/cli.mjs clean-merged --pocket E:\AGY-Pocket --keep 0
```

## 目录与入口

打包后的 U 盘根目录结构：

```text
E:\AGY-Pocket\
├─ 01-一键降临（永久换机或临时借机）.bat
├─ 02-借机结束一键清痕还原.bat
├─ README-U盘说明.txt
├─ runtime\          # 可选：便携 node.exe / rclone.exe / git\ (MinGit)
├─ engine\           # 纯开源引擎副本
├─ vault\            # AES-256-GCM 加密保险箱与离线快照
└─ host-backup\      # 借机模式下的宿主原子备份与会话锁
```

## 🐱 哈基开源插件家族与联动

<div align="center">
  <a href="https://github.com/cishengfu/haji-agy-family">
    <img src="https://raw.githubusercontent.com/cishengfu/haji-agy-family/main/showcase/haji-family-showcase.gif" alt="哈基家族 Antigravity 开源七件套全家福宣传动图" width="760" />
  </a>
  <p>
    🎬 <a href="https://github.com/cishengfu/haji-agy-family">查看哈基家族主页、1080p 高清宣传片（MP4）与统一 DESIGN.md 设计规范 →</a>
  </p>
</div>

七款公开开源插件全部采用「毛绒简笔白猫」视觉与独立数据目录，**零侵入可单独安装**，组合使用时按需自动联动：

| 插件 | 仓库 | 核心定位 | 家族联动亮点 |
| :--- | :--- | :--- | :--- |
| **哈基秘书** | [`agy-memory`](https://github.com/cishengfu/agy-memory) | 跨工作区长期记忆、主题 `[[双链]]`、L3 原话双册归档与清醒梦体检 | 记忆核心中枢：与随笔条件联动防走歪，为信使直聊提供只读摘要，被随身哈基米全量加密带走 |
| **随身哈基米（当前项目）** | [`agy-pocket`](https://github.com/cishengfu/agy-pocket) | U 盘 AES-256-GCM 加密随身包、永久换机与借机零残留清痕还原 | 统一打包同步全家族插件、记忆库、随笔本、信使、哨兵与搬运工账本（强排凭据与暂存区），支持借机增量归巢合并 |
| **哈基随笔** | [`agy-scratchpad`](https://github.com/cishengfu/agy-scratchpad) | 零 Hook 侧边栏双栏 Markdown 暂存本与影子置顶常驻小抄 | 与哈基秘书条件性双写并只读探测墓碑自动清理，接收哈基信使一键转存情报 |
| **哈基信使** | [`agy-pulse`](https://github.com/cishengfu/agy-pulse) | 零 Token 多源主动巡检（GitHub/RSS/B站收藏夹·合集·视频列表/本地Git/Gmail入箱）、永久侧边栏消息流与双模对话 | 消息流不占主会话上下文；仅限本轮来信轻提醒；支持白名单 `autoPorter` 与气泡一键交给搬运工 |
| **哈基哨兵** | [`agy-ctx-guard`](https://github.com/cishengfu/agy-ctx-guard) | 独立左侧栏哨戒控制台：黄金舒适区水位、只读 SQLite 多会话收件箱、客观交付回执与插件开销审计 | 高水位时自动探测本机是否安装哈基秘书，已安装时跳过冗余交接提示，直接无缝新开会话交接 |
| **哈基的远视主义** | [`farsight`](https://github.com/cishengfu/farsight) | 轻量全局架构协作规则：先看终局、顺手留门、复核旧上限与排查必溯源全链路 | 配合哈基秘书沉淀架构决定，用哈基随笔承接显式标出的「暂缓项与预留门」 |
| **哈基搬运工** | [`agy-porter`](https://github.com/cishengfu/agy-porter) | 与哈基信使双层解耦的本地素材搬运、多盘只读存量认领防重下与个人图书馆入库执行中枢 | `.agy-porter` 账本与配置已纳入随身哈基米默认跨机清单（自动强排 `secrets.json` 与 `staging/`） |
