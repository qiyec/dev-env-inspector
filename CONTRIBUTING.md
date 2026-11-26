# 参与贡献

原则：devi 不能有任何修改环境的能力。

```bash
uv sync --extra dev
uv run pytest -q
```

测试不连接真实环境。

新增命令时：

1. 只加只读操作，用白名单限制，不用黑名单。
2. 用户输入进 shell 前要校验并 `shlex.quote`。
3. 通过 `Context.run` 执行（会记审计），通过 `_print_result` 输出（会脱敏）。
4. 补测试：断言生成的命令，并验证写操作会被拒绝。
5. 更新 `references/commands.md` 和 CHANGELOG。

安全问题请看 [SECURITY.md](SECURITY.md)，不要公开提 issue。
