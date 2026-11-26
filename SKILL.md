---
name: dev-env-inspector
description: 用 `devi` CLI 只读查看 test/local 环境：MySQL/Postgres、Docker 容器和日志、Redis、RabbitMQ、OpenSearch、HTTP API。当任务需要运行中环境的真实数据（表结构、数据分布、报错日志、队列状态、索引文档数）来排障、测试或做需求分析时使用（live environment inspection, read-only database query, container logs）。不用于生产环境，不做任何修改。
license: MIT
compatibility: 需要已安装 `devi`（Python 3.10+）以及到 test/local 环境的 SSH 或本地访问。支持 macOS、Linux。
metadata:
  version: "0.2.0"
---

# dev-env-inspector

`devi` 只能读，不能改。需要改动时用 `devi propose` 生成命令，交给用户执行。

## 开始前

1. `command -v devi`：没装就请用户安装，不要自己装。
2. `devi profile list`：确认用哪个 profile。
3. `devi doctor --profile <name>`：只用显示 `[ok]` 的部分。

## 遇到这些情况，停下来告诉用户

| 情况 | 让用户做什么 |
|---|---|
| 没装 devi | `uv tool install git+https://github.com/qiyec/dev-env-inspector` |
| 没有 profile | 运行 `devi init --name <env>` |
| 报错 `未设置的变量: NAME` | 运行 `devi secrets set NAME`。不要在聊天里要密码 |
| profile 已禁用 | 问用户，不要自己启用 |
| 需要重启、改数据、删消息 | 用 `devi propose "<命令>"` 生成命令给用户 |

## 常用命令

每条都要带 `--profile <name>`；要解析结果时加 `--json`。

```bash
devi docker ps
devi docker logs --container <c> --since 30m --tail 200 --grep 'ERROR|Exception'
devi db schema <table>
devi db query "SELECT status, COUNT(*) FROM orders GROUP BY status LIMIT 20"
devi redis get <key>
devi redis scan '<prefix>:*'
devi mq queues
devi mq consumers
devi os count <index>
devi os search <index> --query '{"match":{"status":"FAILED"}}'
devi http get /api/health
devi propose "docker restart <c>"
```

全部命令和限制见 [references/commands.md](references/commands.md)，profile 格式见 [references/profile.md](references/profile.md)。

## 注意

- SQL 只能是单条 SELECT/WITH/SHOW/DESCRIBE/EXPLAIN，查询都要加 `LIMIT`；日志都要加 `--since` / `--tail`。
- 输出超过 100 KB 会被截断。
- 退出码 2 表示被 devi 拒绝，看提示信息，不要重试同样的命令。
- 输出里的密码会显示为 `***`。如果仍看到像密码的内容，不要在回复中复述。
- 不要用 `devi http request`，它是给人在终端里用的。
- 支持 MCP 的话，`devi mcp` 提供同样的 `devi_*` 工具。
