import pytest

from dev_env_inspector.cli import DeviError, build_parser, check_sql, expand_env, redact


def test_select_ok():
    assert check_sql("SELECT 1") == "SELECT 1"
    assert check_sql("  select * from t limit 1;  ") == "select * from t limit 1"


def test_show_create_allowed():
    assert check_sql("SHOW CREATE TABLE t") == "SHOW CREATE TABLE t"
    assert check_sql("DESCRIBE t") == "DESCRIBE t"
    assert check_sql("EXPLAIN DELETE FROM t") == "EXPLAIN DELETE FROM t"


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM t",
        "UPDATE t SET a=1",
        "INSERT INTO t VALUES (1)",
        "DROP TABLE t",
        "SELECT 1; DELETE FROM t",
        "SELECT * INTO OUTFILE '/tmp/x' FROM t",
        "SELECT * FROM t FOR UPDATE",
    ],
)
def test_writes_rejected(sql):
    with pytest.raises(DeviError):
        check_sql(sql)


def test_redact():
    assert "secret" not in redact("MYSQL_PWD=secret docker exec")
    assert "abc" not in redact("Cookie: API_TOKEN=abc")
    assert "pass" not in redact("-u admin:pass http://x")
    assert "https://user:pass@host" not in redact("https://user:pass@host")
    assert "ecd2a452" not in redact('{"apiKey":"ecd2a4523d1fe394","name":"x"}')
    assert "topsecret" not in redact('{"token":"topsecret"}')


def test_redact_container_env_vars():
    text = '"MYSQL_ROOT_PASSWORD=a1",\n"REDIS_PASS=a2",\n"DB_PWD=a3",\n"AWS_SECRET_ACCESS_KEY=a4",\n"JWT_TOKEN=a5"'
    out = redact(text)
    for v in ["a1", "a2", "a3", "a4", "a5"]:
        assert v not in out


def test_expand_env(monkeypatch):
    monkeypatch.setenv("FOO", "bar")
    assert expand_env({"x": "${FOO}", "y": ["$FOO"]}) == {"x": "bar", "y": ["bar"]}

    monkeypatch.delenv("FOO", raising=False)
    with pytest.raises(DeviError):
        expand_env("${FOO}")


def test_parser_profile_after_subcommand():
    args = build_parser().parse_args(["db", "query", "SELECT 1", "--profile", "app-test"])
    assert args.profile == "app-test"
    assert args.sql == ["SELECT 1"]


def test_parser_os_mapping():
    args = build_parser().parse_args(["os", "mapping", "idx", "--profile", "p"])
    assert args.os_cmd == "mapping"
    assert args.index == "idx"
    assert not hasattr(args, "query")


def test_parser_json_flag():
    args = build_parser().parse_args(["db", "query", "SELECT 1", "--profile", "p", "--json"])
    assert args.json is True
    assert args.sql == ["SELECT 1"]


def test_parser_mcp():
    args = build_parser().parse_args(["mcp"])
    assert args.cmd == "mcp"
