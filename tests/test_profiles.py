import pytest

from dev_env_inspector.cli import DeviError, load_profile


def write_profile(tmp_path, text):
    p = tmp_path / "p.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_load_local_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("MYSQL_PASSWORD", "pw")
    p = write_profile(
        tmp_path,
        """
name: local
environment: local
transport:
  type: local
sql:
  kind: mysql
  via: local
  database: db
  user: u
  password: ${MYSQL_PASSWORD}
""",
    )
    data = load_profile(str(p))
    assert data["name"] == "local"
    assert data["_environment"] == "local"
    assert data["sql"]["password"] == "pw"


def test_production_rejected(tmp_path):
    p = write_profile(
        tmp_path,
        """
name: prod
environment: production
transport:
  type: local
""",
    )
    with pytest.raises(DeviError):
        load_profile(str(p))


def test_missing_env_var_rejected(tmp_path, monkeypatch):
    monkeypatch.delenv("MISSING_SECRET", raising=False)
    p = write_profile(
        tmp_path,
        """
name: local
environment: local
transport:
  type: local
http:
  base_url: http://127.0.0.1
  headers:
    Cookie: API_TOKEN=${MISSING_SECRET}
""",
    )
    with pytest.raises(DeviError):
        load_profile(str(p))
