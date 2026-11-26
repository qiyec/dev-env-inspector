"""devi — read-only inspector for dev/test environments.

Design goals:
- Give agents/engineers live facts (DB/logs/containers/queues/indexes) without mutations.
- Profiles keep connection info; secrets come from environment variables.
- Only curated read-only subcommands; mutations are printed by `propose`, never executed.
"""
from __future__ import annotations

import argparse
import atexit
import base64
import contextlib
import getpass
import hashlib
import hmac
import io
import json
import os
import re
import shlex
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

try:
    from importlib.metadata import PackageNotFoundError, version as _pkg_version
    __version__ = _pkg_version("dev-env-inspector")
except Exception:  # pragma: no cover - running from a source tree without metadata
    __version__ = "0.0.0+unknown"

try:
    import paramiko
except ImportError:  # pragma: no cover - gives a clear message at runtime
    paramiko = None

CONFIG_DIR = Path(os.environ.get("DEVI_CONFIG_DIR", str(Path.home() / ".config" / "dev-env-inspector"))).expanduser()
SECRETS_PATH = CONFIG_DIR / "secrets.json"
DISABLED_DIR = CONFIG_DIR / "disabled"
DEFAULT_TIMEOUT = 30
MAX_OUTPUT = 100_000

ALLOWED_ENVIRONMENTS = {"test", "local"}


class DeviError(Exception):
    """User-facing error; printed without a traceback."""


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def expand_env(value: Any, secrets: dict[str, str] | None = None) -> Any:
    secrets = secrets or {}
    if isinstance(value, dict):
        return {k: expand_env(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_env(v, secrets) for v in value]
    if isinstance(value, str):
        def repl(m: re.Match[str]) -> str:
            name = m.group(1) or m.group(2)
            if name in os.environ:
                return os.environ[name]
            if name in secrets:
                return secrets[name]
            raise DeviError(
                f"profile 引用了未设置的变量: {name}\n"
                f"请在终端运行（不要在本聊天里粘贴密码）:\n"
                f"  devi secrets set {name}"
            )
        return _ENV_RE.sub(repl, value)
    return value


def load_secrets() -> dict[str, str]:
    if not SECRETS_PATH.exists():
        return {}
    try:
        data = json.loads(SECRETS_PATH.read_text(encoding="utf-8"))
    except Exception as e:
        raise DeviError(f"读取本地密钥库失败: {SECRETS_PATH}: {e}") from e
    if not isinstance(data, dict):
        raise DeviError(f"本地密钥库格式错误: {SECRETS_PATH}")
    return {str(k): str(v) for k, v in data.items()}


def save_secrets(secrets: dict[str, str]) -> None:
    SECRETS_PATH.parent.mkdir(parents=True, exist_ok=True)
    SECRETS_PATH.write_text(json.dumps(secrets, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        SECRETS_PATH.chmod(0o600)
    except OSError:
        pass


def is_disabled(name: str) -> bool:
    return (DISABLED_DIR / name).exists()


def resolve_profile_path(ref: str) -> Path:
    p = Path(ref).expanduser()
    if p.exists():
        return p
    for suffix in (".yaml", ".yml"):
        candidate = CONFIG_DIR / "profiles" / f"{ref}{suffix}"
        if candidate.exists():
            return candidate
    raise DeviError(
        f"profile 不存在: {ref}\n"
        f"已有 profile: devi profile list\n"
        f"创建 profile（需在终端由用户运行）: devi init --name {ref}"
    )


def load_profile(ref: str) -> dict[str, Any]:
    path = resolve_profile_path(ref)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception as e:
        raise DeviError(f"读取 profile 失败: {path}: {e}") from e
    profile_name = str(data.get("name") or path.stem)
    if is_disabled(profile_name) or is_disabled(path.stem):
        raise DeviError(
            f"profile 已禁用: {profile_name}\n"
            f"启用: devi profile enable {profile_name}"
        )
    data = expand_env(data, load_secrets())
    env = str(data.get("environment", "")).lower()
    if env not in ALLOWED_ENVIRONMENTS:
        raise DeviError(f"只允许 environment=test/local，当前: {env or '<empty>'}")
    if not data.get("transport"):
        raise DeviError("profile 缺少 transport")
    data["_path"] = str(path)
    data.setdefault("name", path.stem)
    data["_environment"] = env
    return data


# ---------------------------------------------------------------------------
# Redaction / audit
# ---------------------------------------------------------------------------

_REDACT = [
    (re.compile(r"(?i)(MYSQL_PWD=)([^\s]+)"), r"\1***"),
    (re.compile(r"(?i)(PGPASSWORD=)([^\s]+)"), r"\1***"),
    (re.compile(r"(?i)(REDISCLI_AUTH=)([^\s]+)"), r"\1***"),
    (re.compile(r"""(?ix)(["']?(?:password|passwd|pass|pwd|secret|token|credentials?|api[_-]?key|access[_-]?key|private[_-]?key)["']?\s*[=:]\s*)(["']?)([^"',;\s]+)"""), r"\1\2***"),
    (re.compile(r"(?i)(authorization:\s*bearer\s+)([^\s]+)"), r"\1***"),
    (re.compile(r"(?i)(cookie:\s*)([^\n]+)"), r"\1***"),
    (re.compile(r"(-u\s+\S+?:)(\S+)"), r"\1***"),
    (re.compile(r"(--user\s+\S+?:)(\S+)"), r"\1***"),
    (re.compile(r"(https?://[^:/\s]+:)([^@\s]+)(?=@)"), r"\1***"),
]


def redact(text: str | None) -> str:
    if not text:
        return ""
    for pattern, repl in _REDACT:
        text = pattern.sub(repl, text)
    return text


AUDIT_SOURCE = "cli"


def audit(profile: dict[str, Any], command: str, rc: int | None = None, duration_ms: int | None = None) -> None:
    try:
        d = CONFIG_DIR / "audit"
        d.mkdir(parents=True, exist_ok=True)
        line = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "profile": profile.get("name"),
            "environment": profile.get("_environment"),
            "source": AUDIT_SOURCE,
            "command": redact(command),
            "rc": rc,
            "duration_ms": duration_ms,
        }
        with (d / f"{datetime.now():%Y-%m-%d}.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
    except Exception:
        # auditing must never break a read-only query
        pass


# ---------------------------------------------------------------------------
# Transports
# ---------------------------------------------------------------------------

class LocalTransport:
    def run(self, command: str, timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str, str]:
        try:
            p = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            return 124, "", f"timeout after {timeout}s"

    def close(self) -> None:
        pass


def _sha256_fingerprint(key: Any) -> str:
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


class _FingerprintPolicy(paramiko.MissingHostKeyPolicy):
    """Pin the SSH host key fingerprint before authentication."""

    def __init__(self, expected: str):
        self.expected = expected.strip()

    def missing_host_key(self, client: Any, hostname: str, key: Any) -> None:
        actual = _sha256_fingerprint(key)
        if not hmac.compare_digest(actual, self.expected):
            raise paramiko.SSHException(
                f"host key mismatch for {hostname}: expected {self.expected}, got {actual}"
            )


class SystemSSHTransport:
    """Use the system ssh binary (supports ~/.ssh/config, ProxyJump, agent, keys).

    No interactive password support: use key/agent, or a manual tunnel.
    """

    def __init__(self, cfg: dict[str, Any]):
        self.alias = cfg.get("alias") or cfg.get("host")
        if not self.alias:
            raise DeviError("system_ssh transport 缺少 alias")
        self.ssh_command = cfg.get("ssh_command", "ssh")

    def run(self, command: str, timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str, str]:
        try:
            p = subprocess.run(
                [self.ssh_command, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", self.alias, command],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            return 124, "", f"timeout after {timeout}s"

    def close(self) -> None:
        pass


def transport_from_ssh_config(alias: str) -> dict[str, Any]:
    """Read ~/.ssh/config via `ssh -G <alias>`; use system ssh when ProxyJump/ProxyCommand exists."""
    try:
        p = subprocess.run(["ssh", "-G", alias], capture_output=True, text=True, timeout=10)
    except Exception as e:
        raise DeviError(f"读取 ssh config 失败: {e}") from e
    if p.returncode != 0:
        raise DeviError(f"ssh -G {alias} 失败: {p.stderr.strip()}")
    fields: dict[str, str] = {}
    identity = []
    for line in p.stdout.splitlines():
        key, _, value = line.partition(" ")
        value = value.strip()
        if key == "identityfile" and value and value.lower() != "none":
            identity.append(value)
        elif key not in fields:
            fields[key] = value
    proxy = (fields.get("proxyjump", "none") or "none").lower()
    proxy_cmd = (fields.get("proxycommand", "none") or "none").lower()
    if proxy not in {"none", ""} or proxy_cmd not in {"none", ""}:
        return {"type": "system_ssh", "alias": alias}
    host = fields.get("hostname") or fields.get("host") or alias
    return {
        "type": "ssh",
        "host": host,
        "port": int(fields.get("port", 22)),
        "user": fields.get("user", "root"),
        "auth": {"type": "key", "key_path": identity[0] if identity else "~/.ssh/id_ed25519"},
    }


class SSHTransport:
    def __init__(self, cfg: dict[str, Any]):
        if paramiko is None:
            raise DeviError("缺少 paramiko，请先运行 install.sh / uv sync")
        self.cfg = cfg
        self.client: Any = None

    def _connect(self) -> None:
        if self.client is not None:
            t = self.client.get_transport()
            if t is not None and t.is_active():
                return
            self.close()  # dropped connection: reconnect
        auth = self.cfg.get("auth") or {}
        kind = str(auth.get("type", "key")).lower()
        kwargs: dict[str, Any] = {
            "hostname": self.cfg["host"],
            "port": int(self.cfg.get("port", 22)),
            "username": self.cfg.get("user", "root"),
            "timeout": 10,
        }
        if kind == "password":
            if not auth.get("password"):
                raise DeviError("SSH auth.type=password 但缺少 password")
            kwargs["password"] = auth["password"]
        else:
            kwargs["key_filename"] = os.path.expanduser(auth.get("key_path", "~/.ssh/id_ed25519"))
            if auth.get("passphrase"):
                kwargs["passphrase"] = auth["passphrase"]
        client = paramiko.SSHClient()
        host_key = self.cfg.get("host_key") or auth.get("host_key")
        if host_key:
            if not str(host_key).startswith("SHA256:"):
                raise DeviError("transport.host_key 必须是 SHA256:... 指纹")
            client.set_missing_host_key_policy(_FingerprintPolicy(str(host_key)))
        else:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(**kwargs)
        except Exception as e:
            try:
                client.close()
            except Exception:
                pass
            raise DeviError(f"SSH 连接失败: {e}") from e
        self.client = client

    def run(self, command: str, timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str, str]:
        self._connect()
        try:
            _stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
            out = stdout.read().decode("utf-8", "replace")
            err = stderr.read().decode("utf-8", "replace")
            rc = stdout.channel.recv_exit_status()
            return rc, out, err
        except Exception as e:
            return 1, "", f"ssh error: {e}"

    def close(self) -> None:
        if self.client is not None:
            try:
                self.client.close()
            finally:
                self.client = None


def make_transport(profile: dict[str, Any]) -> LocalTransport | SSHTransport | SystemSSHTransport:
    t = profile["transport"]
    kind = str(t.get("type", "local")).lower()
    if kind == "local":
        return LocalTransport()
    if kind == "ssh":
        return SSHTransport(t)
    if kind in {"system_ssh", "ssh_config"}:
        return SystemSSHTransport(t)
    raise DeviError(f"未知 transport.type: {kind}")


class Context:
    def __init__(self, profile: dict[str, Any], transport: Any, timeout: int = DEFAULT_TIMEOUT):
        self.profile = profile
        self.transport = transport
        self.timeout = timeout
        self._local = LocalTransport()
        self.last_used = time.monotonic()

    def run(self, command: str, via: str | None = None, timeout: int | None = None) -> tuple[int, str, str]:
        timeout = timeout or self.timeout
        via = (via or self.profile["transport"].get("type", "local")).lower()
        self.last_used = time.monotonic()
        started = time.monotonic()
        rc: int | None = None
        try:
            if via == "local":
                result = self._local.run(command, timeout)
            else:
                result = self.transport.run(command, timeout)
            rc = result[0]
            return result
        finally:
            audit(self.profile, command, rc, int((time.monotonic() - started) * 1000))

    def close(self) -> None:
        self.transport.close()


# ---------------------------------------------------------------------------
# Guards
# ---------------------------------------------------------------------------

_SQL_WRITE = re.compile(
    r"\b(insert|update|delete|alter|drop|truncate|create|grant|revoke|replace|merge|call|lock|unlock)\b",
    re.I,
)
# Functions with side effects that still run inside a READ ONLY transaction
# (session kill, config reload, file access, locks, sleeps).
_SQL_DANGEROUS_FUNCS = re.compile(
    r"\b(pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile|pg_promote"
    r"|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_import|lo_export|dblink\w*"
    r"|set_config|pg_advisory\w*|pg_try_advisory\w*|pg_sleep\w*"
    r"|load_file|get_lock|release_lock|release_all_locks|sleep|benchmark)\s*\(",
    re.I,
)
_IDENT = re.compile(r"^[A-Za-z0-9_\.]+$")
_INDEX = re.compile(r"^[A-Za-z0-9_\.\*\-]+$")
_CONTAINER = re.compile(r"^[A-Za-z0-9_\.\-]+$")


def check_sql(sql: str) -> str:
    s = (sql or "").strip()
    if s.endswith(";"):
        s = s[:-1].rstrip()
    if not s:
        raise DeviError("SQL 为空")
    if ";" in s:
        raise DeviError("只允许单条 SQL")
    first_match = re.match(r"^\s*(\w+)", s)
    if not first_match:
        raise DeviError("无法识别的 SQL")
    first = first_match.group(1).lower()
    if first in {"show", "describe", "desc"}:
        return s
    if first == "explain":
        # EXPLAIN ANALYZE actually executes the statement (Postgres/MySQL 8).
        if re.search(r"\banalyze\b", s, re.I) and (_SQL_WRITE.search(s) or _SQL_DANGEROUS_FUNCS.search(s)):
            raise DeviError("禁止 EXPLAIN ANALYZE 写语句（会真实执行）")
        return s
    if first not in {"select", "with"}:
        raise DeviError("只允许 SELECT/SHOW/DESCRIBE/EXPLAIN")
    if _SQL_WRITE.search(s):
        raise DeviError("只允许只读 SQL（检测到写关键字）")
    if _SQL_DANGEROUS_FUNCS.search(s):
        raise DeviError("禁止有副作用的函数（kill/锁/文件读写/sleep 等）")
    if re.search(r"\binto\s+(outfile|dumpfile)\b", s, re.I):
        raise DeviError("禁止 INTO OUTFILE/DUMPFILE")
    if re.search(r"\bfor\s+update\b|\block\s+in\s+share\s+mode\b", s, re.I):
        raise DeviError("禁止锁定读")
    return s


def check_identifier(name: str, what: str = "标识符") -> str:
    name = (name or "").strip()
    if not _IDENT.match(name):
        raise DeviError(f"非法{what}: {name}")
    return name


def check_index(name: str) -> str:
    name = (name or "").strip()
    if not _INDEX.match(name):
        raise DeviError(f"非法索引名: {name}")
    return name


def check_container(name: str) -> str:
    name = (name or "").strip()
    if not _CONTAINER.match(name):
        raise DeviError(f"非法容器名: {name}")
    return name


_REDIS_READ = {
    "get", "mget", "hget", "hgetall", "hkeys", "hvals", "scan", "sscan", "zscan",
    "ttl", "pttl", "exists", "type", "llen", "lrange", "smembers", "zcard",
    "zrange", "info", "dbsize", "ping",
}
_MQ_READ = {
    "list_queues", "list_consumers", "list_bindings", "list_exchanges",
    "list_connections", "list_channels", "status", "environment",
}


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------

class Adapter:
    def __init__(self, ctx: Context, cfg: dict[str, Any] | None):
        self.ctx = ctx
        self.cfg = cfg or {}

    def via(self) -> str:
        return str(self.cfg.get("via") or self.ctx.profile["transport"].get("type", "local")).lower()

    def run(self, command: str) -> tuple[int, str, str]:
        return self.ctx.run(command, via=self.via())


class DockerAdapter(Adapter):
    def ps(self) -> tuple[int, str, str]:
        return self.run("docker ps --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'")

    def logs(self, container: str, since: str, tail: int, grep: str | None) -> tuple[int, str, str]:
        c = check_container(container)
        cmd = f"docker logs {shlex.quote(c)} --since {shlex.quote(since)} --tail {int(tail)} 2>&1"
        if grep:
            cmd += f" | grep -E {shlex.quote(grep)}"
        return self.run(cmd)

    def inspect(self, container: str) -> tuple[int, str, str]:
        c = check_container(container)
        return self.run(f"docker inspect {shlex.quote(c)} | head -300")

    def stats(self, container: str) -> tuple[int, str, str]:
        c = check_container(container)
        return self.run(f"docker stats --no-stream {shlex.quote(c)}")


class SQLAdapter(Adapter):
    def _basic(self) -> dict[str, Any]:
        c = self.cfg
        if not c:
            raise DeviError("profile 未配置 sql")
        return c

    def _mysql_command(self, sql: str) -> str:
        c = self._basic()
        user = c.get("user", "")
        db = c.get("database", "")
        password = c.get("password", "")
        container = c.get("container")
        wrapper = f"SET SESSION TRANSACTION READ ONLY; START TRANSACTION READ ONLY; {sql}; ROLLBACK;"
        quoted = shlex.quote(wrapper)
        if container:
            return (
                f"docker exec -e MYSQL_PWD={shlex.quote(password)} "
                f"{shlex.quote(container)} mysql -u{shlex.quote(user)} {shlex.quote(db)} -e {quoted}"
            )
        host = c.get("host", "127.0.0.1")
        port = int(c.get("port", 3306))
        return (
            f"MYSQL_PWD={shlex.quote(password)} mysql -h{shlex.quote(str(host))} -P{port} "
            f"-u{shlex.quote(user)} {shlex.quote(db)} -e {quoted}"
        )

    def _pg_command(self, sql: str) -> str:
        c = self._basic()
        user = c.get("user", "")
        db = c.get("database", "")
        password = c.get("password", "")
        container = c.get("container")
        wrapper = f"BEGIN READ ONLY; {sql}; ROLLBACK;"
        quoted = shlex.quote(wrapper)
        if container:
            return (
                f"docker exec -e PGPASSWORD={shlex.quote(password)} "
                f"{shlex.quote(container)} psql -U{shlex.quote(user)} -d{shlex.quote(db)} "
                f"-v ON_ERROR_STOP=1 -c {quoted}"
            )
        host = c.get("host", "127.0.0.1")
        port = int(c.get("port", 5432))
        return (
            f"PGPASSWORD={shlex.quote(password)} psql -h{shlex.quote(str(host))} -p{port} "
            f"-U{shlex.quote(user)} -d{shlex.quote(db)} -v ON_ERROR_STOP=1 -c {quoted}"
        )

    def query(self, sql: str) -> tuple[int, str, str]:
        sql = check_sql(sql)
        kind = str(self._basic().get("kind", "mysql")).lower()
        command = self._pg_command(sql) if kind == "postgres" else self._mysql_command(sql)
        return self.run(command)

    def schema(self, table: str) -> tuple[int, str, str]:
        t = check_identifier(table, "表名")
        kind = str(self._basic().get("kind", "mysql")).lower()
        if kind == "postgres":
            sql = (
                "SELECT column_name, data_type, is_nullable, column_default "
                "FROM information_schema.columns "
                f"WHERE table_name = '{t}' ORDER BY ordinal_position"
            )
        else:
            sql = f"SHOW COLUMNS FROM {t}"
        return self.query(sql)


class RedisAdapter(Adapter):
    def run(self, args: list[str]) -> tuple[int, str, str]:
        if not args or args[0].lower() not in _REDIS_READ:
            raise DeviError(f"只允许 Redis 读命令: {', '.join(sorted(_REDIS_READ))}")
        c = self.cfg
        password = c.get("password", "")
        container = c.get("container")
        if container:
            command = (
                f"docker exec -e REDISCLI_AUTH={shlex.quote(password)} "
                f"{shlex.quote(container)} redis-cli " + " ".join(shlex.quote(a) for a in args)
            )
        else:
            host = c.get("host", "127.0.0.1")
            port = int(c.get("port", 6379))
            command = (
                f"REDISCLI_AUTH={shlex.quote(password)} redis-cli -h{shlex.quote(str(host))} "
                f"-p{port} " + " ".join(shlex.quote(a) for a in args)
            )
        return self.ctx.run(command, via=self.via())

    def scan(self, pattern: str) -> tuple[int, str, str]:
        c = self.cfg
        password = c.get("password", "")
        container = c.get("container")
        if container:
            command = (
                f"docker exec -e REDISCLI_AUTH={shlex.quote(password)} "
                f"{shlex.quote(container)} redis-cli --scan --pattern {shlex.quote(pattern)}"
            )
        else:
            host = c.get("host", "127.0.0.1")
            port = int(c.get("port", 6379))
            command = (
                f"REDISCLI_AUTH={shlex.quote(password)} redis-cli -h{shlex.quote(str(host))} "
                f"-p{port} --scan --pattern {shlex.quote(pattern)}"
            )
        return self.ctx.run(command, via=self.via())


class RabbitMQAdapter(Adapter):
    def run(self, sub: str, extra: str = "") -> tuple[int, str, str]:
        if sub not in _MQ_READ:
            raise DeviError(f"只允许 RabbitMQ 读命令: {', '.join(sorted(_MQ_READ))}")
        c = self.cfg
        container = c.get("container")
        if container:
            command = f"docker exec {shlex.quote(container)} rabbitmqctl {sub}"
        else:
            command = f"rabbitmqctl {sub}"
        if extra:
            command += " " + extra
        return self.ctx.run(command, via=self.via())


class OpenSearchAdapter(Adapter):
    def _url(self, path: str) -> str:
        base = str(self.cfg.get("url", "http://127.0.0.1:9200")).rstrip("/")
        return base + "/" + path.lstrip("/")

    def _request(self, method: str, path: str, body: Any = None) -> tuple[int, str, str]:
        method = method.upper()
        if method not in {"GET", "POST"}:
            raise DeviError("OpenSearch 只允许 GET/POST 查询")
        if method == "POST" and not (path.endswith("/_search") or path.endswith("/_count")):
            raise DeviError("OpenSearch POST 只允许 _search/_count")
        url = self._url(path)
        payload = json.dumps(body, ensure_ascii=False) if body is not None else None
        username = self.cfg.get("username")
        password = self.cfg.get("password")
        insecure = not bool(self.cfg.get("verify_tls", True))
        if self.via() == "ssh":
            auth = f"-u {shlex.quote(str(username))}:{shlex.quote(str(password))} " if username else ""
            curl_flag = "-sk" if insecure else "-s"
            cmd = f"curl {curl_flag} {auth}-H 'Content-Type: application/json' -X {method} {shlex.quote(url)}"
            if payload is not None:
                cmd += f" --data-binary {shlex.quote(payload)}"
            return self.ctx.run(cmd, via="ssh")
        req = urllib.request.Request(url, data=payload.encode() if payload else None, method=method)
        req.add_header("Content-Type", "application/json")
        if username:
            token = base64.b64encode(f"{username}:{password}".encode()).decode()
            req.add_header("Authorization", f"Basic {token}")
        context = ssl._create_unverified_context() if (insecure and url.startswith("https://")) else None
        try:
            with urllib.request.urlopen(req, timeout=self.ctx.timeout, context=context) as r:
                return 0, r.read().decode("utf-8", "replace"), ""
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace"), ""
        except Exception as e:
            return 1, "", str(e)

    def count(self, index: str, query: Any = None) -> tuple[int, str, str]:
        idx = check_index(index)
        body = {"query": query} if query else {"query": {"match_all": {}}}
        return self._request("POST", f"/{idx}/_count", body)

    def search(self, index: str, query: Any = None) -> tuple[int, str, str]:
        idx = check_index(index)
        body = {"query": query} if query else {"query": {"match_all": {}}, "size": 10}
        return self._request("POST", f"/{idx}/_search", body)

    def mapping(self, index: str) -> tuple[int, str, str]:
        idx = check_index(index)
        return self._request("GET", f"/{idx}/_mapping")


class HTTPAdapter(Adapter):
    def request(self, method: str, path: str, body: str | None = None,
                confirmed: bool = False) -> tuple[int, str, str]:
        method = method.upper()
        if method not in {"GET", "HEAD"}:
            if not bool(self.cfg.get("allow_write", False)):
                raise DeviError("profile.http.allow_write=false，只允许 GET/HEAD")
            if not confirmed:
                raise DeviError(f"{method} 请求需要用户在交互式终端中确认；agent 请改用 devi propose")
        base = str(self.cfg.get("base_url", "")).rstrip("/")
        if not base:
            raise DeviError("profile 未配置 http.base_url")
        path = (path or "").strip()
        # Only paths relative to base_url: an absolute URL would send the profile's
        # auth headers to another host.
        if re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*:", path) or path.startswith("//") or "\\" in path:
            raise DeviError("http path 只能是相对 base_url 的路径，例如 /api/health")
        url = base + "/" + path.lstrip("/")
        headers = self.cfg.get("headers") or {}
        if self.via() == "ssh":
            header_args = " ".join(f"-H {shlex.quote(f'{k}: {v}')}" for k, v in headers.items())
            cmd = f"curl -s -X {method} {header_args} {shlex.quote(url)}"
            if body is not None:
                cmd += f" --data-binary {shlex.quote(body)}"
            return self.ctx.run(cmd, via="ssh")
        req = urllib.request.Request(url, data=body.encode() if body else None, method=method)
        for k, v in headers.items():
            req.add_header(k, str(v))
        try:
            with urllib.request.urlopen(req, timeout=self.ctx.timeout) as r:
                return 0, r.read().decode("utf-8", "replace"), ""
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace"), ""
        except Exception as e:
            return 1, "", str(e)


class EnvAdapter(Adapter):
    def env(self) -> None:
        print(f"profile: {self.ctx.profile.get('name')} ({self.ctx.profile.get('_environment')})")
        print(f"transport: {self.ctx.profile['transport'].get('type')}")
        commands = [
            ("uname", "uname -a"),
            ("uptime", "uptime"),
            ("disk", "df -h"),
            ("memory", "free -m 2>/dev/null || true"),
            ("containers", "docker ps --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'"),
        ]
        for label, cmd in commands:
            print(f"\n## {label}")
            rc, out, err = self.ctx.run(cmd)
            if out:
                print(out.rstrip())
            elif err:
                print(f"[warn] {redact(err).rstrip()}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _print_result(result: tuple[int, str, str]) -> int:
    rc, out, err = result
    if out:
        print(redact(out)[:MAX_OUTPUT].rstrip())
    if rc != 0 and err:
        print(redact(err)[:MAX_OUTPUT].rstrip(), file=sys.stderr)
    return rc


def _run_capture(fn: Any, args: argparse.Namespace) -> int:
    """Run a command; with --json wrap stdout/stderr into one JSON object."""
    if not getattr(args, "json", False):
        return int(fn() or 0)
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = int(fn() or 0)
    print(json.dumps({
        "ok": rc == 0,
        "rc": rc,
        "stdout": redact(out.getvalue())[:MAX_OUTPUT],
        "stderr": redact(err.getvalue())[:MAX_OUTPUT],
    }, ensure_ascii=False))
    return rc


def cmd_env(ctx: Context, _args: argparse.Namespace) -> int:
    EnvAdapter(ctx, ctx.profile.get("docker")).env()
    return 0


def cmd_doctor(ctx: Context, _args: argparse.Namespace) -> int:
    def check(name: str, fn: Any) -> None:
        try:
            rc, out, err = fn()
            if rc == 0:
                print(f"[ok]   {name}")
            else:
                print(f"[fail] {name}: {redact(err or out).strip()[:300]}")
        except Exception as e:
            print(f"[fail] {name}: {e}")

    check("transport", lambda: ctx.run("uname -a"))
    check("docker", lambda: ctx.run("docker ps -q"))
    if ctx.profile.get("sql"):
        check("sql", lambda: SQLAdapter(ctx, ctx.profile["sql"]).query("SELECT 1"))
    if ctx.profile.get("redis"):
        check("redis", lambda: RedisAdapter(ctx, ctx.profile["redis"]).run(["PING"]))
    if ctx.profile.get("rabbitmq"):
        check("rabbitmq", lambda: RabbitMQAdapter(ctx, ctx.profile["rabbitmq"]).run("status"))
    if ctx.profile.get("opensearch"):
        check("opensearch", lambda: OpenSearchAdapter(ctx, ctx.profile["opensearch"])._request("GET", "/_cluster/health"))
    if ctx.profile.get("http"):
        try:
            check("http", lambda: HTTPAdapter(ctx, ctx.profile["http"]).request("GET", "/"))
        except Exception as e:
            print(f"[fail] http: {e}")
    return 0


def cmd_discover(ctx: Context, _args: argparse.Namespace) -> int:
    commands = [
        ("containers", "docker ps --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'"),
        ("clients", "command -v mysql psql redis-cli curl 2>/dev/null"),
        ("opensearch", "curl -s -m 3 http://127.0.0.1:9200/_cat/indices 2>/dev/null | head -30"),
    ]
    for label, cmd in commands:
        print(f"\n## {label}")
        rc, out, err = ctx.run(cmd)
        if out:
            print(out.rstrip())
        elif err:
            print(f"[warn] {redact(err).rstrip()}")
    return 0


def cmd_docker(ctx: Context, args: argparse.Namespace) -> int:
    adapter = DockerAdapter(ctx, ctx.profile.get("docker"))
    if args.docker_cmd == "ps":
        return _print_result(adapter.ps())
    if args.docker_cmd == "logs":
        return _print_result(adapter.logs(args.container, args.since, args.tail, args.grep))
    if args.docker_cmd == "inspect":
        return _print_result(adapter.inspect(args.container))
    if args.docker_cmd == "stats":
        return _print_result(adapter.stats(args.container))
    raise DeviError("未知 docker 子命令")


def cmd_db(ctx: Context, args: argparse.Namespace) -> int:
    adapter = SQLAdapter(ctx, ctx.profile.get("sql"))
    if args.db_cmd == "schema":
        return _print_result(adapter.schema(args.table))
    if args.db_cmd == "query":
        sql = " ".join(args.sql).strip()
        return _print_result(adapter.query(sql))
    raise DeviError("未知 db 子命令")


def cmd_redis(ctx: Context, args: argparse.Namespace) -> int:
    adapter = RedisAdapter(ctx, ctx.profile.get("redis"))
    if args.redis_cmd == "scan":
        return _print_result(adapter.scan(args.pattern))
    if args.redis_cmd == "info":
        return _print_result(adapter.run(["info"]))
    if args.redis_cmd in {"get", "hgetall"}:
        return _print_result(adapter.run([args.redis_cmd, args.key]))
    raise DeviError("未知 redis 子命令")


def cmd_mq(ctx: Context, args: argparse.Namespace) -> int:
    adapter = RabbitMQAdapter(ctx, ctx.profile.get("rabbitmq"))
    sub = {"queues": "list_queues name messages consumers", "consumers": "list_consumers",
           "bindings": "list_bindings", "exchanges": "list_exchanges name type durable"}.get(args.mq_cmd)
    if not sub:
        raise DeviError("未知 mq 子命令")
    name, extra = sub.split(" ", 1) if " " in sub else (sub, "")
    return _print_result(adapter.run(name, extra))


def cmd_os(ctx: Context, args: argparse.Namespace) -> int:
    adapter = OpenSearchAdapter(ctx, ctx.profile.get("opensearch"))
    query = json.loads(args.query) if getattr(args, "query", None) else None
    if args.os_cmd == "count":
        return _print_result(adapter.count(args.index, query))
    if args.os_cmd == "search":
        return _print_result(adapter.search(args.index, query))
    if args.os_cmd == "mapping":
        return _print_result(adapter.mapping(args.index))
    raise DeviError("未知 os 子命令")


def cmd_http(ctx: Context, args: argparse.Namespace) -> int:
    adapter = HTTPAdapter(ctx, ctx.profile.get("http"))
    if args.http_cmd == "get":
        return _print_result(adapter.request("GET", args.path))
    if args.http_cmd == "request":
        method = args.method.upper()
        confirmed = False
        if method not in {"GET", "HEAD"}:
            if not _interactive():
                raise DeviError(f"{method} 请求只能由用户在交互式终端运行；agent 请改用 devi propose")
            print(f"即将对 {ctx.profile.get('name')} 发送 {method} {args.path}", file=sys.stderr)
            confirmed = _yesno("确认执行这个写请求?", False)
            if not confirmed:
                print("已取消。", file=sys.stderr)
                return 1
        return _print_result(adapter.request(method, args.path, args.body, confirmed=confirmed))
    raise DeviError("未知 http 子命令")


def cmd_secrets(args: argparse.Namespace) -> int:
    if args.secrets_cmd == "path":
        print(SECRETS_PATH)
        return 0
    if args.secrets_cmd == "list":
        keys = sorted(load_secrets())
        print("\n".join(keys) if keys else "(empty)")
        return 0
    key = args.key.strip()
    if not _VAR_RE.match(key):
        raise DeviError(f"变量名不合法: {key}")
    secrets = load_secrets()
    if args.secrets_cmd == "unset":
        if key in secrets:
            del secrets[key]
            save_secrets(secrets)
            print(f"removed {key}")
        else:
            print(f"{key} 不存在")
        return 0
    if args.secrets_cmd == "set":
        if args.stdin:
            value = sys.stdin.readline().rstrip("\n")
        else:
            if not sys.stdin.isatty():
                raise DeviError("非交互式终端请用 --stdin 从标准输入读取（不会回显）")
            value = getpass.getpass(f"{key}: ")
        if not value:
            raise DeviError("值为空")
        secrets[key] = value
        save_secrets(secrets)
        print(f"saved {key} (value hidden)")
        return 0
    raise DeviError("未知 secrets 子命令")


def cmd_propose(_ctx: Context | None, args: argparse.Namespace) -> int:
    parts = list(args.command)
    json_output = bool(getattr(args, "json", False))
    # REMAINDER swallows options after the command; support `... "cmd" --json`.
    if parts and parts[-1] == "--json":
        parts = parts[:-1]
        json_output = True
    command = " ".join(parts).strip()
    if json_output:
        print(json.dumps({"ok": True, "executed": False, "command": redact(command)}, ensure_ascii=False))
    else:
        print("# dev-env-inspector 是只读工具，未执行任何操作。")
        print("# 请人工确认后自行运行：")
        print(redact(command))
    return 0


# ---------------------------------------------------------------------------
# devi init
# ---------------------------------------------------------------------------

_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _interactive() -> bool:
    """True only when a human is at a terminal (agents run without a TTY)."""
    return sys.stdin.isatty() and sys.stderr.isatty()


def _ask(prompt: str, default: str | None = None, required: bool = True) -> str:
    suffix = f" [{default}]" if default is not None else ""
    while True:
        try:
            value = input(f"{prompt}{suffix}: ").strip()
        except EOFError as e:
            raise DeviError("需要交互式终端；也可以手动复制 profiles.example.yaml 并修改") from e
        if value:
            return value
        if default is not None:
            return default
        if not required:
            return ""
        print("  必填，请重新输入")


def _yesno(prompt: str, default: bool = False) -> bool:
    suffix = " [Y/n]" if default else " [y/N]"
    while True:
        try:
            value = input(f"{prompt}{suffix}: ").strip().lower()
        except EOFError as e:
            raise DeviError("需要交互式终端；也可以手动复制 profiles.example.yaml 并修改") from e
        if not value:
            return default
        if value in {"y", "yes"}:
            return True
        if value in {"n", "no"}:
            return False
        print("  请输入 y 或 n")


def _choose(prompt: str, choices: list[str], default: str) -> str:
    text = "/".join(choices)
    while True:
        value = _ask(f"{prompt} ({text})", default).lower()
        if value in choices:
            return value
        print(f"  只能是 {text}")


def _env_ref(var: str, what: str) -> str:
    var = var.strip()
    if not _VAR_RE.match(var):
        raise DeviError(f"{what} 环境变量名不合法: {var}")
    return "${" + var + "}"


def _ensure_secret(var: str, args: argparse.Namespace) -> bool:
    if os.environ.get(var) or load_secrets().get(var):
        return True
    if getattr(args, "yes", False) or getattr(args, "non_interactive", False):
        return False
    if not _yesno(f"本地 secrets 没有 {var}，现在输入并保存? [Y]", True):
        return False
    value = getpass.getpass(f"{var}: ")
    if not value:
        return False
    secrets = load_secrets()
    secrets[var] = value
    save_secrets(secrets)
    return True


def _container_env(ctx: Context, container: str) -> dict[str, str]:
    fmt = "{{range .Config.Env}}{{println .}}{{end}}"
    rc, out, _ = ctx.run(f"docker inspect {shlex.quote(container)} --format {shlex.quote(fmt)}")
    if rc != 0:
        return {}
    env: dict[str, str] = {}
    for line in out.splitlines():
        key, _, value = line.partition("=")
        if key:
            env[key] = value
    return env


def classify_container(name: str, image: str, ports: str, via: str) -> tuple[str | None, dict[str, Any] | None]:
    """Map a docker container to a profile adapter; read-only heuristics."""
    low = f"{name} {image}".lower()
    if "mysql" in low or "mariadb" in low:
        return "sql", {
            "kind": "mysql",
            "via": via,
            "container": name,
            "database": "app",
            "user": "app",
            "password": "${MYSQL_PASSWORD}",
        }
    if "postgres" in low:
        return "sql", {
            "kind": "postgres",
            "via": via,
            "container": name,
            "database": "postgres",
            "user": "postgres",
            "password": "${POSTGRES_PASSWORD}",
        }
    if "redis" in low:
        return "redis", {
            "via": via,
            "container": name,
            "password": "${REDIS_PASSWORD}",
        }
    if "rabbitmq" in low:
        return "rabbitmq", {"via": via, "container": name}
    if "opensearch" in low or "elasticsearch" in low:
        scheme = "https" if "opensearch" in low else "http"
        return "opensearch", {
            "via": via,
            "url": f"{scheme}://127.0.0.1:9200",
            "verify_tls": False,
            "username": "admin",
            "password": "${OPENSEARCH_PASSWORD}",
        }
    published_8080 = "0.0.0.0:8080->" in ports or ":::8080->" in ports
    if published_8080:
        return "http", {
            "via": via,
            "base_url": "http://127.0.0.1:8080",
            "headers": {"Authorization": "Bearer ${API_TOKEN}"},
        }
    return None, None


def _detect_adapters(profile: dict[str, Any]) -> dict[str, Any]:
    try:
        expanded = expand_env(profile, load_secrets())
        ctx = Context(expanded, make_transport(expanded), timeout=20)
    except Exception as e:
        print(f"[warn] 无法自动检测: {e}")
        return {}
    try:
        rc, out, err = ctx.run("docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}'")
        if rc != 0:
            print(f"[warn] docker ps 失败: {err.strip()[:200]}")
            return {}
        via = "ssh" if expanded["transport"].get("type") in {"ssh", "system_ssh", "ssh_config"} else "local"
        found: dict[str, Any] = {}
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            name, image = parts[0], parts[1]
            ports = parts[2] if len(parts) > 2 else ""
            kind, cfg = classify_container(name, image, ports, via)
            if not kind or not cfg:
                continue
            if kind == "sql":
                env = _container_env(ctx, name)
                if cfg["kind"] == "mysql":
                    cfg["database"] = env.get("MYSQL_DATABASE", cfg["database"])
                    cfg["user"] = env.get("MYSQL_USER", cfg["user"])
                else:
                    cfg["database"] = env.get("POSTGRES_DB", cfg["database"])
                    cfg["user"] = env.get("POSTGRES_USER", cfg["user"])
                if "sql" in found:
                    old = found["sql"]
                    if old["kind"] != "mysql" and cfg["kind"] == "mysql":
                        print(f"[detect] sql: prefer mysql {name} over {old['container']}")
                        found["sql"] = cfg
                    else:
                        print(f"[detect] sql: keep {old['container']} over {name}")
                    continue
            if kind in found:
                continue
            found[kind] = cfg
            print(f"[detect] {kind}: {name}")
        if not found:
            print("[detect] 未识别到已知容器；可用 --advanced 或直接编辑 YAML")
        return found
    finally:
        ctx.close()


def _init_write(profile: dict[str, Any], args: argparse.Namespace) -> int:
    name = str(profile["name"])
    if not _NAME_RE.match(name):
        raise DeviError(f"profile 名称不合法: {name}（只允许字母/数字/._-）")
    text = yaml.safe_dump(profile, sort_keys=False, allow_unicode=True)
    env_vars = sorted(set(re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", text)))
    header = (
        "# dev-env-inspector profile\n"
        "# 密码/Token 只保存 ${ENV_VAR} 引用，不要把真实值写进本文件。\n"
        f"# generated by devi init at {datetime.now().isoformat(timespec='seconds')}\n"
    )
    if getattr(args, "print_only", False):
        print(header + text)
        return 0

    path = CONFIG_DIR / "profiles" / f"{name}.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not getattr(args, "force", False):
        if getattr(args, "non_interactive", False) or getattr(args, "yes", False):
            raise DeviError(f"{path} 已存在；加 --force 覆盖")
        if not _yesno(f"{path} 已存在，覆盖?", False):
            print("已取消。")
            return 1
    path.write_text(header + text, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass

    print(f"\n已创建: {path}")
    if env_vars:
        print("请运行以下命令把密码/Token 保存到本地 600 密钥库（输入不回显，不要写进 profile）：")
        for v in env_vars:
            print(f"  devi secrets set {v}")
        print("也可以继续用 shell 环境变量（export），但本地密钥库更适合和 agent 一起用。")
    print("\n查看已保存的密钥名：devi secrets list")
    print(f"验证：devi doctor --profile {name}")
    return 0


def _init_from_file(args: argparse.Namespace) -> int:
    src = Path(args.from_file).expanduser()
    if not src.exists():
        raise DeviError(f"文件不存在: {src}")
    raw = src.read_text(encoding="utf-8")
    data = yaml.safe_load(raw) or {}
    environment = str(data.get("environment", ""))
    if environment not in {"test", "local"}:
        raise DeviError("profile 的 environment 必须是 test 或 local")
    name = args.name or data.get("name") or src.stem
    if getattr(args, "print_only", False):
        print(raw)
        return 0
    if not _NAME_RE.match(str(name)):
        raise DeviError(f"profile 名称不合法: {name}")
    path = CONFIG_DIR / "profiles" / f"{name}.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not getattr(args, "force", False):
        raise DeviError(f"{path} 已存在；加 --force 覆盖")
    path.write_text(raw, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    print(f"已导入: {path}")
    print(f"验证：devi doctor --profile {name}")
    return 0


def _init_from_env(args: argparse.Namespace) -> int:
    env = os.environ
    name = args.name or env.get("DEVI_NAME") or "default"
    environment = args.environment or env.get("DEVI_ENVIRONMENT", "test")
    if environment not in {"test", "local"}:
        raise DeviError("DEVI_ENVIRONMENT 必须是 test 或 local")
    args.non_interactive = True
    if env.get("DEVI_PRINT", "").lower() in {"1", "true", "yes", "on"}:
        args.print_only = True
    if env.get("DEVI_YES", "").lower() in {"1", "true", "yes", "on"}:
        args.yes = True

    ssh_config = args.ssh_config or env.get("DEVI_SSH_CONFIG")
    if ssh_config:
        transport = transport_from_ssh_config(ssh_config)
    else:
        host = args.host or env.get("DEVI_SSH_HOST") or env.get("DEVI_HOST")
        if not host:
            raise DeviError("--from-env 需要 DEVI_SSH_HOST/DEVI_HOST 或 DEVI_SSH_CONFIG")
        user = args.user or env.get("DEVI_SSH_USER", "root")
        port = args.port or int(env.get("DEVI_SSH_PORT", "22"))
        auth_type = args.auth or env.get("DEVI_SSH_AUTH", "key")
        if auth_type == "password":
            var = args.password_env or env.get("DEVI_SSH_PASSWORD_ENV", "SSH_PASSWORD")
            auth = {"type": "password", "password": _env_ref(var, "SSH 密码")}
        else:
            key_path = args.key_path or env.get("DEVI_SSH_KEY_PATH", "~/.ssh/id_ed25519")
            auth = {"type": "key", "key_path": key_path}
        transport = {"type": "ssh", "host": host, "port": port, "user": user, "auth": auth}

    profile: dict[str, Any] = {"name": name, "environment": environment, "transport": transport}
    discover = args.discover
    if discover is None:
        discover = env.get("DEVI_DISCOVER", "0").lower() in {"1", "true", "yes", "on"}
    if discover:
        profile.update(_detect_adapters(profile))
    return _init_write(profile, args)


def _init_quick(args: argparse.Namespace) -> int:
    print("devi init — 快速模式（--advanced 可配置所有字段）。")
    name = args.name or _ask("profile 名称", "default")
    if not _NAME_RE.match(name):
        raise DeviError(f"profile 名称不合法: {name}（只允许字母/数字/._-）")
    environment = args.environment or _choose("环境类型", ["test", "local"], "test")

    if args.ssh_config:
        transport = transport_from_ssh_config(args.ssh_config)
        print(f"使用 ssh config: {args.ssh_config} -> {transport.get('type')}")
    else:
        if args.host:
            transport_type = "ssh"
        else:
            transport_type = _choose("执行方式", ["ssh", "local"], "ssh" if environment == "test" else "local")
        if transport_type == "local":
            transport = {"type": "local"}
        else:
            host = args.host or _ask("SSH host", "127.0.0.1")
            port = args.port or 22
            user = args.user or _ask("SSH user", "root")
            auth_type = args.auth or _choose("SSH 认证", ["key", "password"], "key")
            if auth_type == "key":
                key_path = args.key_path or _ask("私钥路径", "~/.ssh/id_ed25519")
                auth = {"type": "key", "key_path": key_path}
            else:
                var = args.password_env or "SSH_PASSWORD"
                _ensure_secret(var, args)
                auth = {"type": "password", "password": _env_ref(var, "SSH 密码")}
            transport = {"type": "ssh", "host": host, "port": port, "user": user, "auth": auth}

    profile: dict[str, Any] = {"name": name, "environment": environment, "transport": transport}
    discover = args.discover
    if discover is None:
        discover = True if getattr(args, "yes", False) else _yesno("自动检测 Docker 并生成适配器?", True)
    if discover:
        found = _detect_adapters(profile)
        if found and not getattr(args, "yes", False):
            if not _yesno("使用检测到的配置?", True):
                found = {}
        profile.update(found)
    print("提示：host key、非标准端口、自定义容器名等可用 --advanced 配置。")
    return _init_write(profile, args)


def cmd_init(args: argparse.Namespace) -> int:
    if getattr(args, "from_file", None):
        return _init_from_file(args)
    if getattr(args, "from_env", False):
        return _init_from_env(args)
    if getattr(args, "advanced", False):
        return _cmd_init_advanced(args)
    return _init_quick(args)


def _cmd_init_advanced(args: argparse.Namespace) -> int:
    print("devi init — 创建 profile。")
    print("提示：只输入环境变量名（如 MYSQL_PASSWORD），不要输入密码本身。\n")
    name = args.name or _ask("profile 名称", "default")
    if not _NAME_RE.match(name):
        raise DeviError(f"profile 名称不合法: {name}（只允许字母/数字/._-）")

    env = _choose("环境类型", ["test", "local"], "test")
    transport_type = _choose("执行方式", ["ssh", "local"], "ssh" if env == "test" else "local")
    profile: dict[str, Any] = {"name": name, "environment": env, "transport": {"type": transport_type}}

    if transport_type == "ssh":
        host = _ask("SSH host", "127.0.0.1")
        port = int(_ask("SSH port", "22"))
        user = _ask("SSH user", "root")
        auth_type = _choose("SSH 认证", ["key", "password"], "key")
        if auth_type == "key":
            key_path = _ask("私钥路径", "~/.ssh/id_ed25519")
            auth = {"type": "key", "key_path": key_path}
        else:
            var = _ask("SSH 密码的环境变量名（不是密码）", "SSH_PASSWORD")
            auth = {"type": "password", "password": _env_ref(var, "SSH 密码")}
        profile["transport"].update({"host": host, "port": port, "user": user, "auth": auth})
        if _yesno("固定 SSH host key 指纹?（推荐，可选）", False):
            profile["transport"]["host_key"] = _ask("host key SHA256 指纹", "")

    via = transport_type

    print("\n可选适配器（直接回车使用默认值；不需要的选 n）")
    if _yesno("配置 SQL (MySQL/Postgres)?", True):
        kind = _choose("SQL 类型", ["mysql", "postgres"], "mysql")
        cfg: dict[str, Any] = {
            "kind": kind,
            "via": via,
            "database": _ask("数据库名", "app" if kind == "mysql" else "postgres"),
            "user": _ask("数据库用户", "app" if kind == "mysql" else "postgres"),
            "password": _env_ref(_ask("数据库密码的环境变量名（不是密码）", "MYSQL_PASSWORD"), "数据库密码"),
        }
        container = _ask("SQL 容器名（留空则用 host/port）", "", required=False)
        if container:
            cfg["container"] = container
        else:
            cfg["host"] = _ask("DB host", "127.0.0.1")
            cfg["port"] = int(_ask("DB port", "3306" if kind == "mysql" else "5432"))
        profile["sql"] = cfg

    if _yesno("配置 Redis?", True):
        cfg = {
            "via": via,
            "password": _env_ref(_ask("Redis 密码的环境变量名（不是密码）", "REDIS_PASSWORD"), "Redis 密码"),
        }
        container = _ask("Redis 容器名（留空则用 host/port）", "", required=False)
        if container:
            cfg["container"] = container
        else:
            cfg["host"] = _ask("Redis host", "127.0.0.1")
            cfg["port"] = int(_ask("Redis port", "6379"))
        profile["redis"] = cfg

    if _yesno("配置 RabbitMQ?", True):
        cfg = {"via": via}
        container = _ask("RabbitMQ 容器名（留空则用本机 rabbitmqctl）", "", required=False)
        if container:
            cfg["container"] = container
        profile["rabbitmq"] = cfg

    if _yesno("配置 OpenSearch?", True):
        cfg = {
            "via": via,
            "url": _ask("OpenSearch URL", "https://127.0.0.1:9200"),
            "verify_tls": _yesno("校验证书?（测试环境自签证书通常选 n）", False),
            "username": _ask("OpenSearch 用户名", "admin"),
            "password": _env_ref(_ask("OpenSearch 密码的环境变量名（不是密码）", "OPENSEARCH_PASSWORD"), "OpenSearch 密码"),
        }
        profile["opensearch"] = cfg

    if _yesno("配置 HTTP API?", True):
        cfg = {
            "via": via,
            "base_url": _ask("API base URL", "http://127.0.0.1:8080"),
            "allow_write": _yesno("允许非 GET 请求?（仅限人工在终端确认后执行；默认 n）", False),
        }
        if _yesno("需要 Token 头?", True):
            var = _ask("Token 的环境变量名（不是 Token 本身）", "API_TOKEN")
            cfg["headers"] = {"Authorization": "Bearer " + _env_ref(var, "Token")}
        profile["http"] = cfg

    text = yaml.safe_dump(profile, sort_keys=False, allow_unicode=True)
    env_vars = sorted(set(re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", text)))
    header = (
        "# dev-env-inspector profile\n"
        "# 密码/Token 只保存 ${ENV_VAR} 引用，不要把真实值写进本文件。\n"
        f"# generated by devi init at {datetime.now().isoformat(timespec='seconds')}\n"
    )
    path = CONFIG_DIR / "profiles" / f"{name}.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not args.force:
        if not _yesno(f"{path} 已存在，覆盖?", False):
            print("已取消。")
            return 1
    path.write_text(header + text, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass

    print(f"\n已创建: {path}")
    if env_vars:
        print("请运行以下命令把密码/Token 保存到本地 600 密钥库（输入不回显，不要写进 profile）：")
        for v in env_vars:
            print(f"  devi secrets set {v}")
        print("也可以继续用 shell 环境变量（export），但本地密钥库更适合和 agent 一起用。")
    print(f"\n查看已保存的密钥名：devi secrets list")
    print(f"验证：devi doctor --profile {name}")
    return 0


SKILL_NAME = "dev-env-inspector"
SKILL_FILES = ["SKILL.md", "AGENTS.md", "LICENSE"]
SKILL_DIRS = ["references"]
AGENT_SKILL_DIRS = {
    # generic cross-agent location (Agent Skills convention)
    "agents": Path.home() / ".agents" / "skills",
    "claude": Path.home() / ".claude" / "skills",
}


def skill_source() -> Path:
    """Locate bundled skill files: wheel package data first, then a source checkout."""
    here = Path(__file__).resolve().parent
    candidates = [here / "_skill", here.parents[1], Path.cwd()]
    for p in candidates:
        if (p / "SKILL.md").exists():
            return p
    raise DeviError("找不到 SKILL.md；请重新安装 dev-env-inspector，或在仓库目录运行")


def install_skill(source: Path, target: Path, force: bool = False) -> list[Path]:
    source = source.resolve()
    if target.exists() and target.resolve() == source:
        raise DeviError(f"目标就是 skill 源目录，无需安装: {target}")
    if (target / "src" / "dev_env_inspector").is_dir():
        raise DeviError(f"目标是 dev-env-inspector 源码仓库，拒绝覆盖: {target}")
    names = SKILL_FILES + SKILL_DIRS
    existing = [target / f for f in names if (target / f).exists()]
    if existing and not force:
        raise DeviError(f"目标已存在，使用 --force 覆盖: {target}")
    target.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    for name in SKILL_FILES:
        src = source / name
        if src.exists():
            dst = target / name
            shutil.copy2(src, dst)
            copied.append(dst)
    for name in SKILL_DIRS:
        src = source / name
        if src.is_dir():
            dst = target / name
            shutil.copytree(src, dst, dirs_exist_ok=True)
            copied.append(dst)
    if not any(p.name == "SKILL.md" for p in copied):
        raise DeviError(f"源目录没有 SKILL.md: {source}")
    return copied


def cmd_install_skill(args: argparse.Namespace) -> int:
    source = skill_source()
    if args.target:
        targets = [Path(args.target).expanduser()]
    else:
        agents = list(AGENT_SKILL_DIRS) if args.agent == "all" else [args.agent or "agents"]
        targets = [AGENT_SKILL_DIRS[a] / SKILL_NAME for a in agents]
    rc = 0
    for target in targets:
        try:
            copied = install_skill(source, target, args.force)
        except DeviError as e:
            print(f"[skip] {e}", file=sys.stderr)
            rc = 1
            continue
        for p in copied:
            print(f"copied: {p}")
        print(f"skill installed: {target}")
    return rc


def cmd_profile(args: argparse.Namespace) -> int:
    if args.profile_cmd == "list":
        for p in sorted((CONFIG_DIR / "profiles").glob("*.y*ml")):
            try:
                d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            except Exception:
                d = {}
            name = str(d.get("name") or p.stem)
            state = "disabled" if (is_disabled(name) or is_disabled(p.stem)) else "enabled"
            print(f"{name}\t{d.get('environment', '?')}\t{state}\t{p}")
        return 0

    name = args.name.strip()
    if not _NAME_RE.match(name):
        raise DeviError(f"profile 名称不合法: {name}")
    path = resolve_profile_path(name)
    try:
        d = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception:
        d = {}
    profile_name = str(d.get("name") or path.stem)

    if args.profile_cmd == "disable":
        DISABLED_DIR.mkdir(parents=True, exist_ok=True)
        (DISABLED_DIR / name).write_text(datetime.now().isoformat(timespec="seconds") + "\n", encoding="utf-8")
        print(f"disabled profile: {profile_name} ({path})")
        return 0
    if args.profile_cmd == "enable":
        # The kill switch is lifted by a human only: refuse in non-interactive shells (agents).
        if not _interactive():
            raise DeviError("profile enable 需要在交互式终端由用户运行（防止 agent 解除禁用）")
        if not _yesno(f"启用 profile {profile_name}?", False):
            print("已取消。")
            return 1
        removed = []
        for key in {name, profile_name, path.stem}:
            marker = DISABLED_DIR / key
            if marker.exists():
                marker.unlink()
                removed.append(str(marker))
        if removed:
            print(f"enabled profile: {profile_name}")
        else:
            print(f"profile 未被禁用: {name}")
        return 0
    raise DeviError("未知 profile 子命令")


def read_history(profile: str | None = None, limit: int = 20, failed: bool = False) -> list[dict[str, Any]]:
    d = CONFIG_DIR / "audit"
    if not d.exists():
        return []
    rows: list[dict[str, Any]] = []
    for f in sorted(d.glob("*.jsonl"), reverse=True):
        try:
            lines = f.read_text(encoding="utf-8").splitlines()
        except Exception:
            continue
        for line in lines:
            try:
                item = json.loads(line)
            except Exception:
                continue
            if profile and item.get("profile") != profile:
                continue
            if failed and item.get("rc") in (0, None):
                continue
            rows.append(item)
    rows.sort(key=lambda x: str(x.get("ts", "")), reverse=True)
    return rows[:limit]


def cmd_history(args: argparse.Namespace) -> int:
    rows = read_history(args.profile, args.limit, args.failed)
    if getattr(args, "json", False):
        print(json.dumps({"ok": True, "items": rows}, ensure_ascii=False))
        return 0
    for row in rows:
        print(f"{row.get('ts','')} profile={row.get('profile')} rc={row.get('rc')} {row.get('command')}")
    return 0


# ---------------------------------------------------------------------------
# MCP server (read-only tools)
# ---------------------------------------------------------------------------

_CTX_CACHE: dict[str, Context] = {}
_CTX_IDLE_SECONDS = 300
_CTX_MAX = 8


def get_context(profile: str) -> Context:
    now = time.monotonic()
    for name, ctx in list(_CTX_CACHE.items()):
        if now - ctx.last_used > _CTX_IDLE_SECONDS:
            ctx.close()
            del _CTX_CACHE[name]
    if profile in _CTX_CACHE:
        # re-check disabled/env on every call so the kill switch applies to a running server
        load_profile(profile)
    if profile not in _CTX_CACHE:
        if len(_CTX_CACHE) >= _CTX_MAX:
            oldest = min(_CTX_CACHE, key=lambda k: _CTX_CACHE[k].last_used)
            _CTX_CACHE.pop(oldest).close()
        p = load_profile(profile)
        _CTX_CACHE[profile] = Context(p, make_transport(p))
    return _CTX_CACHE[profile]


def _close_contexts() -> None:
    for ctx in list(_CTX_CACHE.values()):
        try:
            ctx.close()
        except Exception:
            pass


atexit.register(_close_contexts)


def _mcp_result(result: tuple[int, str, str]) -> dict[str, Any]:
    rc, out, err = result
    return {"ok": rc == 0, "rc": rc, "stdout": redact(out), "stderr": redact(err)}


def _mcp_tool(profile: str, fn: Any) -> dict[str, Any]:
    try:
        ctx = get_context(profile)
        return _mcp_result(fn(ctx))
    except Exception as e:
        return {"ok": False, "error": str(e)}


def _mcp_text(fn: Any) -> dict[str, Any]:
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            rc = int(fn() or 0)
        return {"ok": rc == 0, "rc": rc, "text": redact(buf.getvalue())}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def cmd_mcp(_args: argparse.Namespace) -> int:
    try:
        from mcp.server.mcpserver import MCPServer
    except Exception as e:  # pragma: no cover
        raise DeviError("需要 mcp 依赖，请运行: uv sync") from e

    global AUDIT_SOURCE
    AUDIT_SOURCE = "mcp"
    server = MCPServer("dev-env-inspector")

    @server.tool()
    def devi_list_profiles() -> dict:
        """List configured profiles (names/environment/path only; never secrets)."""
        out = []
        for p in sorted((CONFIG_DIR / "profiles").glob("*.y*ml")):
            try:
                d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            except Exception:
                d = {}
            name = str(d.get("name", p.stem))
            out.append({
                "name": name,
                "environment": d.get("environment"),
                "disabled": is_disabled(name) or is_disabled(p.stem),
                "path": str(p),
            })
        return {"ok": True, "profiles": out}

    @server.tool()
    def devi_env(profile: str) -> dict:
        """Read-only environment overview (uname/uptime/disk/containers)."""
        try:
            ctx = get_context(profile)
            return _mcp_text(lambda: EnvAdapter(ctx, ctx.profile.get("docker")).env())
        except Exception as e:
            return {"ok": False, "error": str(e)}

    @server.tool()
    def devi_doctor(profile: str) -> dict:
        """Check SSH/Docker/SQL/Redis/RabbitMQ/OpenSearch/HTTP connectivity."""
        try:
            ctx = get_context(profile)
            return _mcp_text(lambda: cmd_doctor(ctx, argparse.Namespace()))
        except Exception as e:
            return {"ok": False, "error": str(e)}

    @server.tool()
    def devi_db_schema(profile: str, table: str) -> dict:
        """Show table columns (read-only)."""
        return _mcp_tool(profile, lambda ctx: SQLAdapter(ctx, ctx.profile.get("sql")).schema(table))

    @server.tool()
    def devi_db_query(profile: str, sql: str) -> dict:
        """Run one read-only SELECT/SHOW/DESCRIBE/EXPLAIN query."""
        return _mcp_tool(profile, lambda ctx: SQLAdapter(ctx, ctx.profile.get("sql")).query(sql))

    @server.tool()
    def devi_logs(profile: str, container: str, since: str = "10m", tail: int = 200, grep: str | None = None) -> dict:
        """Read docker logs (read-only)."""
        return _mcp_tool(
            profile,
            lambda ctx: DockerAdapter(ctx, ctx.profile.get("docker")).logs(container, since, tail, grep),
        )

    @server.tool()
    def devi_mq_queues(profile: str) -> dict:
        """List RabbitMQ queues with message/consumer counts."""
        return _mcp_tool(
            profile,
            lambda ctx: RabbitMQAdapter(ctx, ctx.profile.get("rabbitmq")).run("list_queues", "name messages consumers"),
        )

    @server.tool()
    def devi_mq_consumers(profile: str) -> dict:
        """List RabbitMQ consumers."""
        return _mcp_tool(
            profile,
            lambda ctx: RabbitMQAdapter(ctx, ctx.profile.get("rabbitmq")).run("list_consumers"),
        )

    @server.tool()
    def devi_redis_get(profile: str, key: str) -> dict:
        """Read a Redis string key."""
        return _mcp_tool(profile, lambda ctx: RedisAdapter(ctx, ctx.profile.get("redis")).run(["get", key]))

    @server.tool()
    def devi_redis_hgetall(profile: str, key: str) -> dict:
        """Read a Redis hash."""
        return _mcp_tool(profile, lambda ctx: RedisAdapter(ctx, ctx.profile.get("redis")).run(["hgetall", key]))

    @server.tool()
    def devi_redis_scan(profile: str, pattern: str) -> dict:
        """Scan Redis keys by pattern (read-only)."""
        return _mcp_tool(profile, lambda ctx: RedisAdapter(ctx, ctx.profile.get("redis")).scan(pattern))

    @server.tool()
    def devi_os_count(profile: str, index: str, query: str = "") -> dict:
        """Count OpenSearch documents. query is a JSON object like {"match_all":{}}."""
        try:
            q = json.loads(query) if query.strip() else None
        except Exception as e:
            return {"ok": False, "error": f"bad query JSON: {e}"}
        return _mcp_tool(profile, lambda ctx: OpenSearchAdapter(ctx, ctx.profile.get("opensearch")).count(index, q))

    @server.tool()
    def devi_os_search(profile: str, index: str, query: str = "") -> dict:
        """Search OpenSearch documents. query is a JSON object."""
        try:
            q = json.loads(query) if query.strip() else None
        except Exception as e:
            return {"ok": False, "error": f"bad query JSON: {e}"}
        return _mcp_tool(profile, lambda ctx: OpenSearchAdapter(ctx, ctx.profile.get("opensearch")).search(index, q))

    @server.tool()
    def devi_os_mapping(profile: str, index: str) -> dict:
        """Read an OpenSearch index mapping."""
        return _mcp_tool(profile, lambda ctx: OpenSearchAdapter(ctx, ctx.profile.get("opensearch")).mapping(index))

    @server.tool()
    def devi_http_get(profile: str, path: str) -> dict:
        """GET a read-only HTTP API path."""
        return _mcp_tool(profile, lambda ctx: HTTPAdapter(ctx, ctx.profile.get("http")).request("GET", path))

    @server.tool()
    def devi_history(profile: str = "", limit: int = 20, failed: bool = False) -> dict:
        """Read the audit history (redacted commands)."""
        return {"ok": True, "items": read_history(profile or None, limit, failed)}

    @server.tool()
    def devi_propose(command: str) -> dict:
        """Return a mutation command for the user to run; never executes it."""
        return {"ok": True, "executed": False, "command": redact(command)}

    server.run("stdio")
    return 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--profile", default=os.environ.get("DEVI_PROFILE"), help="profile 名或 yaml 路径")
    common.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="命令超时秒数")
    common.add_argument("--json", action="store_true", help="输出单个 JSON 对象")

    p = argparse.ArgumentParser(prog="devi", description="Read-only inspector for dev/test environments")
    p.add_argument("--version", action="version", version=f"dev-env-inspector {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("env", parents=[common], help="环境概览").set_defaults(func=cmd_env)
    sub.add_parser("doctor", parents=[common], help="连通性检查").set_defaults(func=cmd_doctor)
    sub.add_parser("discover", parents=[common], help="自动发现容器/客户端/索引").set_defaults(func=cmd_discover)

    init_p = sub.add_parser("init", help="创建 profile（默认快速模式；--advanced 全量向导）")
    init_p.add_argument("--name")
    init_p.add_argument("--force", action="store_true")
    init_p.add_argument("--host")
    init_p.add_argument("--port", type=int)
    init_p.add_argument("--user")
    init_p.add_argument("--auth", choices=["key", "password"])
    init_p.add_argument("--key-path")
    init_p.add_argument("--password-env", default="SSH_PASSWORD")
    init_p.add_argument("--environment", choices=["test", "local"])
    init_p.add_argument("--ssh-config", help="读取 ~/.ssh/config 的 Host 别名")
    init_p.add_argument("--discover", dest="discover", action="store_true", help="自动检测 Docker 并生成适配器")
    init_p.add_argument("--no-discover", dest="discover", action="store_false")
    init_p.add_argument("--from-file", help="从 YAML 文件导入，不交互")
    init_p.add_argument("--from-env", action="store_true", help="从 DEVI_* 环境变量生成，不交互")
    init_p.add_argument("--print", dest="print_only", action="store_true", help="只打印 YAML，不落盘")
    init_p.add_argument("--advanced", action="store_true", help="进入全量交互向导")
    init_p.add_argument("--yes", action="store_true", help="跳过确认（用于脚本）")
    init_p.set_defaults(func=cmd_init, discover=None)

    sec = sub.add_parser("secrets", help="本地 600 密钥库（密码不写入 profile/聊天）")
    secs = sec.add_subparsers(dest="secrets_cmd", required=True)
    ss = secs.add_parser("set", help="交互式保存一个密钥")
    ss.add_argument("key")
    ss.add_argument("--stdin", action="store_true", help="从标准输入读取（CI/脚本；不要用于聊天）")
    ss.set_defaults(func=cmd_secrets)
    secs.add_parser("list", help="列出密钥名（不显示值）").set_defaults(func=cmd_secrets)
    su = secs.add_parser("unset", help="删除一个密钥")
    su.add_argument("key")
    su.set_defaults(func=cmd_secrets)
    secs.add_parser("path", help="显示密钥库路径").set_defaults(func=cmd_secrets)

    prof = sub.add_parser("profile", help="profile 管理（禁用/启用）")
    profs = prof.add_subparsers(dest="profile_cmd", required=True)
    profs.add_parser("list", help="列出 profile 及禁用状态").set_defaults(func=cmd_profile)
    pd = profs.add_parser("disable", help="禁用 profile（所有命令拒绝执行）")
    pd.add_argument("name")
    pd.set_defaults(func=cmd_profile)
    pe = profs.add_parser("enable", help="启用 profile")
    pe.add_argument("name")
    pe.set_defaults(func=cmd_profile)

    hist = sub.add_parser("history", parents=[common], help="审计历史（默认 20 条）")
    hist.add_argument("--limit", type=int, default=20)
    hist.add_argument("--failed", action="store_true")
    hist.set_defaults(func=cmd_history)

    inst = sub.add_parser("install-skill", help="复制 SKILL.md/references 到 agent skills 目录")
    inst.add_argument("--agent", choices=[*AGENT_SKILL_DIRS, "all"], default=None,
                      help="agents=~/.agents/skills（默认），claude=~/.claude/skills，all=全部")
    inst.add_argument("--target", default=None, help="自定义目标目录（覆盖 --agent）")
    inst.add_argument("--force", action="store_true")
    inst.set_defaults(func=cmd_install_skill)

    sub.add_parser("mcp", help="启动 MCP stdio server（只读工具）").set_defaults(func=cmd_mcp)

    d = sub.add_parser("docker", help="Docker 只读命令")
    ds = d.add_subparsers(dest="docker_cmd", required=True)
    ds.add_parser("ps", parents=[common]).set_defaults(func=cmd_docker)
    dl = ds.add_parser("logs", parents=[common])
    dl.add_argument("--container", required=True)
    dl.add_argument("--since", default="10m")
    dl.add_argument("--tail", type=int, default=200)
    dl.add_argument("--grep")
    dl.set_defaults(func=cmd_docker)
    di = ds.add_parser("inspect", parents=[common])
    di.add_argument("--container", required=True)
    di.set_defaults(func=cmd_docker)
    dst = ds.add_parser("stats", parents=[common])
    dst.add_argument("--container", required=True)
    dst.set_defaults(func=cmd_docker)

    db = sub.add_parser("db", help="SQL 只读命令")
    dbs = db.add_subparsers(dest="db_cmd", required=True)
    sch = dbs.add_parser("schema", parents=[common])
    sch.add_argument("table")
    sch.set_defaults(func=cmd_db)
    q = dbs.add_parser("query", parents=[common])
    q.add_argument("sql", nargs="+")
    q.set_defaults(func=cmd_db)

    r = sub.add_parser("redis", help="Redis 只读命令")
    rs = r.add_subparsers(dest="redis_cmd", required=True)
    for name in ("get", "hgetall"):
        rp = rs.add_parser(name, parents=[common])
        rp.add_argument("key")
        rp.set_defaults(func=cmd_redis)
    rp = rs.add_parser("info", parents=[common])
    rp.set_defaults(func=cmd_redis)
    rp = rs.add_parser("scan", parents=[common])
    rp.add_argument("pattern")
    rp.set_defaults(func=cmd_redis)

    mq = sub.add_parser("mq", help="RabbitMQ 只读命令")
    mqs = mq.add_subparsers(dest="mq_cmd", required=True)
    for name in ("queues", "consumers", "bindings", "exchanges"):
        mp = mqs.add_parser(name, parents=[common])
        mp.set_defaults(func=cmd_mq)

    os_p = sub.add_parser("os", help="OpenSearch 只读命令")
    oss = os_p.add_subparsers(dest="os_cmd", required=True)
    for name in ("count", "search", "mapping"):
        op = oss.add_parser(name, parents=[common])
        op.add_argument("index")
        if name in {"count", "search"}:
            op.add_argument("--query", help="JSON query，例如 '{\"match_all\":{}}'")
        op.set_defaults(func=cmd_os)

    h = sub.add_parser("http", help="HTTP 只读请求")
    hs = h.add_subparsers(dest="http_cmd", required=True)
    hg = hs.add_parser("get", parents=[common])
    hg.add_argument("path")
    hg.set_defaults(func=cmd_http)
    hr = hs.add_parser("request", parents=[common])
    hr.add_argument("method")
    hr.add_argument("path")
    hr.add_argument("--body")
    hr.set_defaults(func=cmd_http)

    pr = sub.add_parser("propose", parents=[common], help="打印变更命令，不执行")
    pr.add_argument("command", nargs=argparse.REMAINDER)
    pr.set_defaults(func=cmd_propose)

    return p


def _main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "secrets":
        return cmd_secrets(args)
    if args.cmd == "profile":
        return cmd_profile(args)
    if args.cmd == "install-skill":
        return cmd_install_skill(args)
    if args.cmd == "mcp":
        return cmd_mcp(args)
    if args.cmd == "history":
        return cmd_history(args)
    if args.cmd == "propose":
        return cmd_propose(None, args)

    if not args.profile:
        raise SystemExit(
            "缺少 --profile（或环境变量 DEVI_PROFILE）。\n"
            "已有 profile: devi profile list\n"
            "创建 profile（需在终端由用户运行）: devi init --name <name>\n"
            "然后运行: devi doctor --profile <name>"
        )

    profile = load_profile(args.profile)
    transport = make_transport(profile)
    ctx = Context(profile, transport, args.timeout)
    try:
        return _run_capture(lambda: args.func(ctx, args), args)
    finally:
        ctx.close()


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except DeviError as e:
        print(f"devi: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
