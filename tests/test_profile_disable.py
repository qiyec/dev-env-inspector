import argparse

import pytest

import dev_env_inspector.cli as cli


def _profile(tmp_path):
    (tmp_path / "profiles").mkdir()
    p = tmp_path / "profiles" / "p.yaml"
    p.write_text(
        """
name: p
environment: local
transport:
  type: local
""",
        encoding="utf-8",
    )
    return p


def test_disable_and_enable(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(cli, "DISABLED_DIR", tmp_path / "disabled")
    monkeypatch.setattr(cli, "SECRETS_PATH", tmp_path / "secrets.json")
    p = _profile(tmp_path)

    assert cli.load_profile(str(p))["name"] == "p"
    assert cli.cmd_profile(argparse.Namespace(profile_cmd="disable", name="p")) == 0
    with pytest.raises(cli.DeviError):
        cli.load_profile(str(p))

    # agents (no TTY) cannot lift the kill switch
    monkeypatch.setattr(cli, "_interactive", lambda: False)
    with pytest.raises(cli.DeviError):
        cli.cmd_profile(argparse.Namespace(profile_cmd="enable", name="p"))
    with pytest.raises(cli.DeviError):
        cli.load_profile(str(p))

    # a human at a terminal can, after confirming
    monkeypatch.setattr(cli, "_interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    assert cli.cmd_profile(argparse.Namespace(profile_cmd="enable", name="p")) == 0
    assert cli.load_profile(str(p))["name"] == "p"


def test_install_skill(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "SKILL.md").write_text("skill", encoding="utf-8")
    (src / "AGENTS.md").write_text("agents", encoding="utf-8")
    target = tmp_path / "target"

    copied = cli.install_skill(src, target)
    assert len(copied) == 2
    assert (target / "SKILL.md").read_text() == "skill"

    with pytest.raises(cli.DeviError):
        cli.install_skill(src, target)
    copied = cli.install_skill(src, target, force=True)
    assert len(copied) == 2


def test_install_skill_copies_references(tmp_path):
    src = tmp_path / "src"
    (src / "references").mkdir(parents=True)
    (src / "SKILL.md").write_text("skill", encoding="utf-8")
    (src / "references" / "commands.md").write_text("cmds", encoding="utf-8")
    target = tmp_path / "target"
    cli.install_skill(src, target)
    assert (target / "references" / "commands.md").read_text() == "cmds"


def test_install_skill_refuses_source_dir(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "SKILL.md").write_text("skill", encoding="utf-8")
    with pytest.raises(cli.DeviError):
        cli.install_skill(src, src, force=True)
    assert (src / "SKILL.md").read_text() == "skill"


def test_install_skill_refuses_source_checkout(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "SKILL.md").write_text("new", encoding="utf-8")
    repo = tmp_path / "repo"
    (repo / "src" / "dev_env_inspector").mkdir(parents=True)
    (repo / "SKILL.md").write_text("repo", encoding="utf-8")
    with pytest.raises(cli.DeviError):
        cli.install_skill(src, repo, force=True)
    assert (repo / "SKILL.md").read_text() == "repo"


def test_skill_source_finds_repo():
    assert (cli.skill_source() / "SKILL.md").exists()


def test_fingerprint_format():
    from paramiko import RSAKey

    key = RSAKey.generate(1024)
    fp = cli._sha256_fingerprint(key)
    assert fp.startswith("SHA256:")
    assert "=" not in fp
