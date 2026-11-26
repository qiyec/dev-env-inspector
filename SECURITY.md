# 安全说明

devi 用来防止 Agent 误操作（比如重启服务、改数据），不能防御恶意攻击。所有限制都在 CLI 内实现，能修改 profile 或控制远端账号的人可以绕过。

## 使用建议

- 不要连生产环境。`environment` 字段是自己填的，工具无法真正识别。
- 数据库、Redis、OpenSearch 使用只读账号。
- SSH 用密钥登录，配置 `host_key`，尽量不用 root。
- 查询结果和日志会发给 Agent 的模型服务商，注意测试数据里的个人信息。

## 已知限制

- 数据库和 Redis 密码通过环境变量传给远端命令，OpenSearch 密码通过 `curl -u` 传递，远端其他用户可能在进程列表中看到。
- 没配 `host_key` 时，首次连接会信任任何主机。
- 脱敏基于正则，格式特殊的密码可能漏掉。
- SQL 检查会误拒部分正常查询，比如用到 `REPLACE()` 函数。

## 报告漏洞

请通过 GitHub 的 Security Advisories 私下报告，附上 `devi --version` 和复现命令。
