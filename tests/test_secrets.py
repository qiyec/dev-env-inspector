import argparse
import io
import stat

import dev_env_inspector.cli as cli


def test_secrets_set_and_expand(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(cli, "SECRETS_PATH", tmp_path / "secrets.json")
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO("s3cret\n"))

    rc = cli.cmd_secrets(argparse.Namespace(secrets_cmd="set", key="SSH_PASSWORD", stdin=True))
    assert rc == 0
    assert stat.S_IMODE(cli.SECRETS_PATH.stat().st_mode) == 0o600
    assert cli.load_secrets()["SSH_PASSWORD"] == "s3cret"

    monkeypatch.delenv("SSH_PASSWORD", raising=False)
    assert cli.expand_env("${SSH_PASSWORD}", cli.load_secrets()) == "s3cret"


def test_profile_resolves_from_secrets_file(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(cli, "SECRETS_PATH", tmp_path / "secrets.json")
    cli.save_secrets({"API_TOKEN": "tok"})
    profile = tmp_path / "p.yaml"
    profile.write_text(
        """
name: local
environment: local
transport:
  type: local
http:
  base_url: http://127.0.0.1
  headers:
    Cookie: API_TOKEN=${API_TOKEN}
""",
        encoding="utf-8",
    )
    monkeypatch.delenv("API_TOKEN", raising=False)
    data = cli.load_profile(str(profile))
    assert data["http"]["headers"]["Cookie"] == "API_TOKEN=tok"
