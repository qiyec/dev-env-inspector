# 命令参考

通用参数：`--profile <名称或路径>`（默认取 `$DEVI_PROFILE`）、`--json`、`--timeout <秒>`（默认 30）。

`--json` 输出格式：`{"ok", "rc", "stdout", "stderr"}`。退出码 2 表示被 devi 拒绝。

## 环境

```bash
devi env        # 系统信息、磁盘、内存、容器
devi doctor     # 检查各组件连通性
devi discover   # 列出容器、可用客户端、OpenSearch 索引
```

## Docker

```bash
devi docker ps
devi docker logs --container <c> [--since 10m] [--tail 200] [--grep <正则>]
devi docker inspect --container <c>     # 前 300 行，密码类环境变量已脱敏
devi docker stats --container <c>
```

## SQL

```bash
devi db schema <table>
devi db query "<sql>"
```

- 只允许单条 `SELECT`、`WITH`、`SHOW`、`DESCRIBE`、`EXPLAIN`
- 在只读事务中执行，结束后回滚
- 拒绝：写关键字（含 `REPLACE()` 函数）、`INTO OUTFILE`、`FOR UPDATE`、对写语句的 `EXPLAIN ANALYZE`、有副作用的函数（`sleep`、`get_lock`、`load_file`、`pg_terminate_backend`、`pg_read_file`、`set_config` 等）

## Redis

```bash
devi redis get <key>
devi redis hgetall <key>
devi redis scan '<pattern>'
devi redis info
```

## RabbitMQ

```bash
devi mq queues      # 队列名、消息数、消费者数
devi mq consumers
devi mq bindings
devi mq exchanges
```

## OpenSearch

```bash
devi os count <index> [--query '<json>']
devi os search <index> [--query '<json>']   # 不传 query 时返回 10 条
devi os mapping <index>
```

`--query` 只写 query 内部，例如 `'{"term":{"status":"FAILED"}}'`。索引名支持通配符。

## HTTP

```bash
devi http get <path>     # 只能是 base_url 下的相对路径，如 /api/health
```

`devi http request <METHOD> <path>` 发非 GET 请求，需要 profile 设置 `allow_write: true` 且在终端手动确认，Agent 无法使用。

## 其他

```bash
devi propose "<命令>"                 # 只打印，不执行
devi history [--limit 20] [--failed]  # 审计记录
```

## 用户自己运行的命令

```bash
devi init --name <env> [--host H --user U --auth key|password] [--discover]
devi init --ssh-config <alias>        # 复用 ~/.ssh/config
devi init --from-file <yaml>
devi secrets set NAME                 # 存密码
devi secrets list                     # 只显示名称
devi profile list
devi profile disable <name>           # 立即禁用
devi profile enable <name>            # 需要终端确认
devi install-skill [--agent agents|claude|all] [--target DIR]
devi mcp
```

## MCP 工具

`devi_list_profiles` `devi_env` `devi_doctor` `devi_db_schema` `devi_db_query` `devi_logs` `devi_mq_queues` `devi_mq_consumers` `devi_redis_get` `devi_redis_hgetall` `devi_redis_scan` `devi_os_count` `devi_os_search` `devi_os_mapping` `devi_http_get` `devi_history` `devi_propose`

被拒绝时返回 `{"ok": false, "error": "..."}`。
