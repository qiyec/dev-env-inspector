# 环境查看（dev-env-inspector）

复制到项目的 `AGENTS.md` 中使用。

需要查看 test/local 环境的数据库、日志、容器、队列、索引时，使用只读的 `devi` CLI。

- 先运行 `devi profile list` 和 `devi doctor --profile <name>`。
- 常用：`devi docker logs`、`devi db query`、`devi redis get`、`devi mq queues`、`devi os search`、`devi http get`，加 `--json` 方便解析。
- 不要启停服务、删消息、改数据。需要变更时用 `devi propose "<命令>"` 交给用户执行。
- 报 `未设置的变量: NAME` 时，让用户运行 `devi secrets set NAME`，不要索要密码。
- 没有 profile 或 profile 被禁用时，问用户，不要自己创建或启用。
- 不要读取密钥文件，不要用 `devi http request`。
