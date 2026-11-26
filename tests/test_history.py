import argparse
import json

import dev_env_inspector.cli as cli


def test_history_json_filter_failed(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    d = tmp_path / "audit"
    d.mkdir()
    (d / "2026-11-25.jsonl").write_text(
        "\n".join([
            json.dumps({"ts": "2026-11-25T10:00:00", "profile": "p", "rc": 0, "command": "ok"}),
            json.dumps({"ts": "2026-11-25T10:01:00", "profile": "p", "rc": 1, "command": "bad"}),
            json.dumps({"ts": "2026-11-25T10:02:00", "profile": "other", "rc": 1, "command": "other"}),
        ]) + "\n",
        encoding="utf-8",
    )
    rc = cli.cmd_history(argparse.Namespace(profile="p", limit=10, failed=True, json=True))
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert len(out["items"]) == 1
    assert out["items"][0]["command"] == "bad"
