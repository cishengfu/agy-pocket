# Changelog

All notable changes to `agy-pocket` (随身哈基米 · AGY Pocket) are documented in this file.

## [0.5.3] - 2026-12-31

### Fixed
- **借机数据保护与显式决策门禁**：要求明确选择保留或丢弃策略，写入前核验目标目录与双锁状态，隔离完整宿主备份与过滤后的随身旅行包数据。
- **账本恢复与安装绑定保护**：保护本地账本、二进制附件、待处理冲突与既有 `AGY_POCKET_HOME` 安装绑定，对内嵌凭据发出明确告警并补齐 12 项安全回归测试。
