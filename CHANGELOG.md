# 更新日志

## 0.2.0 - 2026-11-26

首个公开版本。

安全：
- SQL 拒绝对写语句用 `EXPLAIN ANALYZE`，拒绝 `sleep`、`get_lock`、`pg_terminate_backend` 等有副作用的函数
- Redis 去掉 `MEMORY` 命令
- HTTP 只允许 `base_url` 下的相对路径；非 GET 请求需要终端确认
- `profile enable` 需要终端确认
- MCP server 每次调用都检查 profile 是否被禁用
- 脱敏增加 `pass`、`pwd`、`access_key` 等关键词

新增：
- `devi install-skill --agent`，安装包内自带 skill 文件
- `references/` 目录，SKILL.md 重写
- 审计记录增加来源、退出码、耗时
- MCP 连接缓存上限和空闲超时，SSH 断线自动重连
- 测试、CI、SECURITY.md、CONTRIBUTING.md

变更：
- 默认值和示例改为通用名称
- 文档改为中文

## 0.1.0

内部版本。
