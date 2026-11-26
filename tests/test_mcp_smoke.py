"""Start `devi mcp` as a real stdio subprocess and talk to it with an MCP client."""
import json
import sys

import anyio
import pytest

pytest.importorskip("mcp")

from mcp import Client  # noqa: E402
from mcp.client.stdio import StdioServerParameters  # noqa: E402

EXPECTED_TOOLS = {
    "devi_list_profiles", "devi_env", "devi_doctor", "devi_db_schema", "devi_db_query",
    "devi_logs", "devi_mq_queues", "devi_mq_consumers", "devi_redis_get", "devi_redis_hgetall",
    "devi_redis_scan", "devi_os_count", "devi_os_search", "devi_os_mapping", "devi_http_get",
    "devi_history", "devi_propose",
}


def _payload(result) -> dict:
    if getattr(result, "structured_content", None):
        data = result.structured_content
        return data.get("result", data)
    return json.loads(result.content[0].text)


def _run(config_dir, scenario):
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "dev_env_inspector.cli", "mcp"],
        env={"DEVI_CONFIG_DIR": str(config_dir)},
    )

    async def main():
        async with Client(params, read_timeout_seconds=30) as client:
            return await scenario(client)

    return anyio.run(main)


@pytest.fixture
def config_dir(tmp_path):
    (tmp_path / "profiles").mkdir()
    (tmp_path / "profiles" / "local-test.yaml").write_text(
        "name: local-test\nenvironment: local\ntransport:\n  type: local\n", encoding="utf-8"
    )
    return tmp_path


def test_mcp_lists_only_read_only_tools(config_dir):
    async def scenario(client):
        return {t.name for t in (await client.list_tools()).tools}

    assert _run(config_dir, scenario) == EXPECTED_TOOLS


def test_mcp_tools_reject_writes_and_disabled_profiles(config_dir):
    async def scenario(client):
        out = {}
        out["profiles"] = _payload(await client.call_tool("devi_list_profiles", {}))
        out["write"] = _payload(await client.call_tool(
            "devi_db_query", {"profile": "local-test", "sql": "DELETE FROM t"}))
        out["propose"] = _payload(await client.call_tool("devi_propose", {"command": "rm -rf /tmp/x"}))
        # flip the kill switch while the server is running
        (config_dir / "disabled").mkdir()
        (config_dir / "disabled" / "local-test").write_text("x")
        out["disabled"] = _payload(await client.call_tool(
            "devi_history", {"profile": "local-test"}))
        out["disabled_tool"] = _payload(await client.call_tool(
            "devi_db_schema", {"profile": "local-test", "table": "t"}))
        return out

    out = _run(config_dir, scenario)
    assert out["profiles"]["profiles"][0]["name"] == "local-test"
    assert out["write"]["ok"] is False
    assert out["propose"] == {"ok": True, "executed": False, "command": "rm -rf /tmp/x"}
    assert out["disabled_tool"]["ok"] is False
    assert "禁用" in out["disabled_tool"]["error"]
