"""SKILL.md must follow the Agent Skills spec (https://agentskills.io/specification)."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _frontmatter():
    text = (ROOT / "SKILL.md").read_text(encoding="utf-8")
    m = re.match(r"^---\n(.*?)\n---\n(.*)$", text, re.S)
    assert m, "SKILL.md must start with YAML frontmatter"
    return yaml.safe_load(m.group(1)), m.group(2)


def test_frontmatter_fields():
    fm, body = _frontmatter()
    name = fm["name"]
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name) and len(name) <= 64
    assert name == "dev-env-inspector"
    assert 0 < len(fm["description"]) <= 1024
    assert len(fm.get("compatibility", "")) <= 500
    assert all(isinstance(v, str) for v in (fm.get("metadata") or {}).values())
    assert len(body.splitlines()) < 500


def test_metadata_version_matches_package():
    fm, _ = _frontmatter()
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', pyproject, re.M).group(1)
    assert fm["metadata"]["version"] == version


def test_relative_links_exist():
    for doc in ["SKILL.md", "README.md", "AGENTS.md"]:
        text = (ROOT / doc).read_text(encoding="utf-8")
        for target in re.findall(r"\]\(((?!https?://|#)[^)\s]+)\)", text):
            assert (ROOT / target).exists(), f"{doc}: broken link {target}"


def test_no_environment_specific_leftovers():
    pattern = re.compile(r"ekc|172\.31\.", re.I)
    files = [p for p in ROOT.rglob("*") if p.is_file() and p.suffix in {".py", ".md", ".yaml", ".yml", ".toml", ".sh"}]
    files = [p for p in files if not {".venv", ".pytest_cache", ".git", "node_modules"} & set(p.parts)]
    files = [p for p in files if p.name != "test_skill_md.py"]
    offenders = [str(p.relative_to(ROOT)) for p in files if pattern.search(p.read_text(encoding="utf-8", errors="ignore"))]
    assert offenders == []
