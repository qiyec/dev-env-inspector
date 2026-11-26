<h1 align="center">dev-env-inspector</h1>

<p align="center"><strong>让 AI Agent 只读查看测试环境的数据库、日志和中间件</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/version-v0.2.0-orange" alt="version">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="license">
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-green" alt="python">
  <img src="https://img.shields.io/badge/MCP-supported-purple" alt="MCP">
  <img src="https://img.shields.io/badge/Agent%20Skill-supported-informational" alt="Agent Skill">
</p>

<p align="center">一个只读的环境查看 CLI（<code>devi</code>），附带 <b>Agent Skill</b> 和 <b>MCP Server</b>，Claude Code、Codex、Cursor 等 Agent 可以直接使用。</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="references/commands.md">命令一览</a> ·
  <a href="#mcp-server">MCP Server</a> ·
  <a href="references/profile.md">配置格式</a> ·
  <a href="#安全说明">安全说明</a>
</p>

---

## 解决什么问题

Agent 能读代码，但看不到环境里实际发生了什么。排查问题时，你只能自己登录服务器查日志、连数据库跑 SQL，再把结果贴给它。

直接给 Agent 一个 SSH shell 又不放心：它可能顺手重启服务、改数据，或者把密码打在对话里。

devi 的做法：**只给 Agent 读的能力。**

| 痛点 | devi 的处理 |
|---|---|
| Agent 看不到真实的表结构、数据、日志 | 提供查日志、查库、查 Redis/MQ/索引的命令，Agent 自己去查 |
| 怕 Agent 执行危险操作 | 只开放只读命令；SQL 在只读事务中执行；需要改动时只打印命令，由你执行 |
| 怕密码泄露到对话里 | 配置里只写 `${VAR}`，密码存在本地，Agent 读不到；输出自动脱敏 |
| 怕连错到生产环境 | 只接受标记为 `test` / `local` 的环境 |
| 出事后想追溯、想立即停用 | 每条命令都有审计记录；`devi profile disable` 立即禁用 |

## 定位

- **适合**：开发、测试阶段排障，用真实数据核对需求和表结构，检查队列、索引、服务状态。
- **不适合**：生产环境，以及部署、发布、修数据等需要写操作的运维工作。
- **支持的组件**：Docker（日志/状态）、MySQL、Postgres、Redis、RabbitMQ、OpenSearch/Elasticsearch、HTTP API。通过 SSH 远程或在本机执行。

## 快速开始

需要 Python 3.10+ 和 uv（或 pipx），支持 macOS / Linux。

```bash
# 1. 安装
uv tool install git+https://github.com/qiyec/dev-env-inspector
devi install-skill --agent claude    # 或不带参数，安装到 ~/.agents/skills

# 2. 配置环境（自动识别 Docker 里的数据库、Redis 等）
devi init --name myapp-test --host 10.0.0.10 --user deploy --auth key --discover
devi secrets set MYSQL_PASSWORD      # 隐藏输入，存到本地

# 3. 检查连通性
devi doctor --profile myapp-test
```

之后直接让 Agent 干活，比如："测试环境订单一直是 PENDING，帮我查一下原因"。

不支持 skill 的 Agent：把 [AGENTS.md](AGENTS.md) 的内容复制到项目的 `AGENTS.md`。

## 常用命令

```bash
devi docker logs --container myapp-api-1 --since 30m --grep ERROR --profile myapp-test
devi db query "SELECT status, COUNT(*) FROM orders GROUP BY status" --profile myapp-test
devi redis get session:123 --profile myapp-test
devi mq queues --profile myapp-test
devi os count events-* --profile myapp-test
devi http get /api/health --profile myapp-test
devi propose "docker restart myapp-api-1"    # 只打印，不执行
```

加 `--json` 输出 JSON。全部命令见 [references/commands.md](references/commands.md)。

## MCP Server

```json
{ "mcpServers": { "dev-env-inspector": { "command": "devi", "args": ["mcp"] } } }
```

提供 17 个只读工具，例如 `devi_db_query`、`devi_logs`、`devi_os_search`、`devi_propose`。

## 安全说明

这是防 Agent 误操作的护栏，不是安全沙箱。

- SQL 只允许单条 `SELECT/WITH/SHOW/DESCRIBE/EXPLAIN`，在只读事务里执行后回滚
- Redis、RabbitMQ、OpenSearch、Docker 都只开放读命令
- HTTP 只允许 `base_url` 下的 GET/HEAD
- `devi profile disable <name>` 立即禁用某个环境，重新启用需要人在终端确认
- 所有命令记录在 `~/.config/dev-env-inspector/audit/`，可用 `devi history` 查看

建议给数据库等服务配置只读账号。详见 [SECURITY.md](SECURITY.md)。

## 开发

```bash
uv sync --extra dev
uv run pytest -q
./install.sh    # 把 ~/.local/bin/devi 链接到当前仓库
```

## 许可证

MIT
