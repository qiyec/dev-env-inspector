# Profile 格式

位置：`~/.config/dev-env-inspector/profiles/<name>.yaml`（可用 `DEVI_CONFIG_DIR` 修改目录）。

密码写成 `${VAR}`，实际值从环境变量或 `devi secrets set VAR` 中读取。

```yaml
name: myapp-test
environment: test            # 只能是 test 或 local

transport:
  type: ssh                  # ssh | local | system_ssh
  host: 10.0.0.10
  port: 22
  user: deploy
  auth:
    type: key                # key | password
    key_path: ~/.ssh/id_ed25519
    # password: ${SSH_PASSWORD}
  host_key: "SHA256:..."     # 可选，固定主机指纹
  # 有跳板机时改用：
  # type: system_ssh
  # alias: myapp-test        # ~/.ssh/config 里的 Host

sql:
  kind: mysql                # mysql | postgres
  container: myapp-mysql-1   # 在容器内执行；不填则用 host/port
  database: app
  user: app_readonly
  password: ${MYSQL_PASSWORD}

redis:
  container: myapp-redis-1
  password: ${REDIS_PASSWORD}

rabbitmq:
  container: myapp-rabbitmq-1

opensearch:
  url: https://127.0.0.1:9200
  verify_tls: false
  username: admin
  password: ${OPENSEARCH_PASSWORD}

http:
  base_url: http://127.0.0.1:8080
  headers:
    Authorization: Bearer ${API_TOKEN}
```

各组件可选 `via: ssh`（在远端执行，SSH 模式默认）或 `via: local`（在本机执行）。

## 跳板机需要密码或 OTP

先手动建隧道，再用本地模式：

```bash
ssh -N -L 3306:db:3306 user@bastion
```

```yaml
transport: {type: local}
sql: {kind: mysql, via: local, host: 127.0.0.1, port: 3306, database: app, user: app_readonly, password: ${MYSQL_PASSWORD}}
```

## 建议

- 数据库、Redis 等使用只读账号
- SSH 用密钥登录并配置 `host_key`
- SSH 尽量不用 root
