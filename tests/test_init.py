import argparse
import stat

import dev_env_inspector.cli as cli


def test_init_local_minimal(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    answers = iter(["local", "", "n", "n", "n", "n", "n"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

    rc = cli.cmd_init(argparse.Namespace(name="test-local", force=False, advanced=True))
    assert rc == 0
    path = tmp_path / "profiles" / "test-local.yaml"
    assert path.exists()
    text = path.read_text(encoding="utf-8")
    assert "environment: local" in text
    assert "type: local" in text
    # profile must not contain a real password
    assert "password:" not in text
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600


def _ns(**kw):
    base = dict(
        name=None, force=False, host=None, port=None, user=None, auth=None,
        key_path=None, password_env="SSH_PASSWORD", environment=None,
        ssh_config=None, discover=False, from_file=None, from_env=False,
        print_only=False, advanced=False, yes=True,
    )
    base.update(kw)
    return argparse.Namespace(**base)


def test_init_quick_local(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    answers = iter([""])  # choose transport: local
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))
    rc = cli.cmd_init(_ns(name="quick-local", environment="local"))
    assert rc == 0
    text = (tmp_path / "profiles" / "quick-local.yaml").read_text(encoding="utf-8")
    assert "type: local" in text
    assert "password:" not in text


def test_init_from_file(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    src = tmp_path / "import.yaml"
    src.write_text(
        "name: imported\nenvironment: local\ntransport:\n  type: local\n",
        encoding="utf-8",
    )
    rc = cli.cmd_init(_ns(from_file=str(src)))
    assert rc == 0
    assert (tmp_path / "profiles" / "imported.yaml").exists()


def test_init_from_env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    monkeypatch.setenv("DEVI_NAME", "env-test")
    monkeypatch.setenv("DEVI_ENVIRONMENT", "test")
    monkeypatch.setenv("DEVI_SSH_HOST", "127.0.0.1")
    monkeypatch.setenv("DEVI_SSH_USER", "root")
    monkeypatch.setenv("DEVI_SSH_AUTH", "key")
    monkeypatch.setenv("DEVI_SSH_KEY_PATH", "~/.ssh/id_ed25519")
    monkeypatch.setenv("DEVI_DISCOVER", "0")
    rc = cli.cmd_init(_ns(from_env=True))
    assert rc == 0
    text = (tmp_path / "profiles" / "env-test.yaml").read_text(encoding="utf-8")
    assert "host: 127.0.0.1" in text
    assert "type: ssh" in text


def test_classify_container():
    kind, cfg = cli.classify_container("app-mysql-1", "mysql:8", "3306/tcp", "ssh")
    assert kind == "sql" and cfg["kind"] == "mysql"
    kind, cfg = cli.classify_container("cache", "redis:7", "6379/tcp", "ssh")
    assert kind == "redis"
    kind, cfg = cli.classify_container("os", "opensearchproject/opensearch:2", "9200/tcp", "ssh")
    assert kind == "opensearch" and cfg["url"].startswith("https://")
    kind, cfg = cli.classify_container("app-api-1", "acme/api", "0.0.0.0:8080->8080/tcp", "ssh")
    assert kind == "http"
    assert "allow_write" not in cfg
    kind, _ = cli.classify_container("app-worker-1", "acme/worker", "8080/tcp", "ssh")
    assert kind is None
