"""Read-only guarantees, checked against the exact commands each adapter builds."""
import json
import shlex

import pytest

import dev_env_inspector.cli as cli


class FakeTransport:
    def __init__(self):
        self.commands: list[str] = []

    def run(self, command, timeout=cli.DEFAULT_TIMEOUT):
        self.commands.append(command)
        return 0, "ok", ""

    def close(self):
        pass


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    profile = {
        "name": "p",
        "_environment": "test",
        "transport": {"type": "ssh", "host": "h"},
        "sql": {"kind": "mysql", "container": "db", "database": "app", "user": "app", "password": "pw"},
        "redis": {"container": "cache", "password": "rpw"},
        "rabbitmq": {"container": "mq"},
        "opensearch": {"via": "ssh", "url": "https://127.0.0.1:9200", "username": "admin", "password": "opw"},
        "http": {"via": "ssh", "base_url": "http://127.0.0.1:8080", "headers": {"Authorization": "Bearer tok"}},
    }
    t = FakeTransport()
    c = cli.Context(profile, t)
    c.fake = t
    return c


# --- SQL ---------------------------------------------------------------------

@pytest.mark.parametrize(
    "sql",
    [
        "EXPLAIN ANALYZE DELETE FROM t",
        "explain (analyze) update t set a = 1",
        "SELECT pg_terminate_backend(123)",
        "SELECT pg_cancel_backend(pid) FROM pg_stat_activity",
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT set_config('x', 'y', false)",
        "SELECT pg_advisory_lock(1)",
        "SELECT SLEEP(10)",
        "SELECT LOAD_FILE('/etc/passwd')",
        "SELECT GET_LOCK('x', 10)",
        "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
        "COPY t TO PROGRAM 'id'",
        "SET GLOBAL read_only = 0",
    ],
)
def test_sql_side_effects_rejected(sql):
    with pytest.raises(cli.DeviError):
        cli.check_sql(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "EXPLAIN SELECT * FROM t",
        "EXPLAIN ANALYZE SELECT * FROM t",
        "SELECT sleep_minutes FROM jobs",  # column name, not a function call
        "SHOW TABLES",
    ],
)
def test_sql_reads_allowed(sql):
    assert cli.check_sql(sql)


def test_mysql_query_runs_in_read_only_transaction(ctx):
    cli.SQLAdapter(ctx, ctx.profile["sql"]).query("SELECT 1")
    cmd = ctx.fake.commands[-1]
    assert "START TRANSACTION READ ONLY" in cmd
    assert "ROLLBACK" in cmd


def test_postgres_query_runs_in_read_only_transaction(ctx):
    cfg = dict(ctx.profile["sql"], kind="postgres")
    cli.SQLAdapter(ctx, cfg).query("SELECT 1")
    cmd = ctx.fake.commands[-1]
    assert "BEGIN READ ONLY" in cmd and "ROLLBACK" in cmd


def test_schema_rejects_injection(ctx):
    with pytest.raises(cli.DeviError):
        cli.SQLAdapter(ctx, ctx.profile["sql"]).schema("t; DROP TABLE t")


# --- Redis / RabbitMQ / Docker -----------------------------------------------

@pytest.mark.parametrize("cmd", ["set", "del", "flushall", "config", "memory", "eval", "keys"])
def test_redis_writes_rejected(ctx, cmd):
    with pytest.raises(cli.DeviError):
        cli.RedisAdapter(ctx, ctx.profile["redis"]).run([cmd, "k"])


def test_redis_args_are_quoted(ctx):
    cli.RedisAdapter(ctx, ctx.profile["redis"]).run(["get", "a; rm -rf /"])
    assert "'a; rm -rf /'" in ctx.fake.commands[-1]


@pytest.mark.parametrize("sub", ["delete_queue", "purge_queue", "stop_app", "eval"])
def test_rabbitmq_writes_rejected(ctx, sub):
    with pytest.raises(cli.DeviError):
        cli.RabbitMQAdapter(ctx, ctx.profile["rabbitmq"]).run(sub)


def test_docker_container_name_validated(ctx):
    with pytest.raises(cli.DeviError):
        cli.DockerAdapter(ctx, {}).logs("x; docker rm -f y", "10m", 100, None)


def test_docker_logs_grep_quoted(ctx):
    pattern = "ERROR'; rm -rf /"
    cli.DockerAdapter(ctx, {}).logs("app", "10m", 100, pattern)
    assert ctx.fake.commands[-1].endswith("grep -E " + shlex.quote(pattern))


# --- OpenSearch ----------------------------------------------------------------

def test_opensearch_only_search_count(ctx):
    a = cli.OpenSearchAdapter(ctx, ctx.profile["opensearch"])
    with pytest.raises(cli.DeviError):
        a._request("POST", "/idx/_delete_by_query", {})
    with pytest.raises(cli.DeviError):
        a._request("PUT", "/idx", {})
    with pytest.raises(cli.DeviError):
        a.count("idx/_doc/1")


# --- HTTP ----------------------------------------------------------------------

@pytest.mark.parametrize("path", ["http://evil.example/x", "https://evil.example", "//evil.example/x", "file:///etc/passwd"])
def test_http_absolute_urls_rejected(ctx, path):
    with pytest.raises(cli.DeviError):
        cli.HTTPAdapter(ctx, ctx.profile["http"]).request("GET", path)
    assert ctx.fake.commands == []


def test_http_get_stays_on_base_url(ctx):
    cli.HTTPAdapter(ctx, ctx.profile["http"]).request("GET", "/api/health")
    assert ctx.fake.commands[-1].endswith(" http://127.0.0.1:8080/api/health")


def test_http_write_needs_allow_write_and_confirmation(ctx):
    a = cli.HTTPAdapter(ctx, ctx.profile["http"])
    with pytest.raises(cli.DeviError):
        a.request("POST", "/x", "{}")
    a = cli.HTTPAdapter(ctx, dict(ctx.profile["http"], allow_write=True))
    with pytest.raises(cli.DeviError):
        a.request("POST", "/x", "{}")  # not confirmed by a human
    a.request("POST", "/x", "{}", confirmed=True)
    assert "-X POST" in ctx.fake.commands[-1]


def test_http_request_cli_refuses_without_tty(ctx, monkeypatch):
    monkeypatch.setattr(cli, "_interactive", lambda: False)
    ctx.profile["http"]["allow_write"] = True
    args = type("A", (), {"http_cmd": "request", "method": "delete", "path": "/x", "body": None})()
    with pytest.raises(cli.DeviError):
        cli.cmd_http(ctx, args)
    assert ctx.fake.commands == []


# --- Audit -----------------------------------------------------------------------

def test_audit_records_rc_duration_source_and_redacts(ctx, tmp_path):
    cli.SQLAdapter(ctx, ctx.profile["sql"]).query("SELECT 1")
    files = list((tmp_path / "audit").glob("*.jsonl"))
    row = json.loads(files[0].read_text().splitlines()[-1])
    assert row["rc"] == 0
    assert row["source"] == "cli"
    assert isinstance(row["duration_ms"], int)
    assert "pw" not in row["command"].replace("MYSQL_PWD=***", "")


def test_production_profile_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(cli, "DISABLED_DIR", tmp_path / "disabled")
    monkeypatch.setattr(cli, "SECRETS_PATH", tmp_path / "secrets.json")
    p = tmp_path / "prod.yaml"
    p.write_text("name: prod\nenvironment: production\ntransport: {type: local}\n", encoding="utf-8")
    with pytest.raises(cli.DeviError):
        cli.load_profile(str(p))
