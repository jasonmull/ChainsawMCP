"""HTTP transport auth, CORS, Host/Origin checks, and per-session isolation."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient

from chainsawmcp import server
from chainsawmcp.config import (
    get_http_api_token,
    get_http_cors_origins,
    is_loopback_bind_host,
)
from chainsawmcp.evidence import PreparedEvidence


LOOPBACK_BASE = "http://127.0.0.1:8000"
MCP_HEADERS = {
    "Host": "127.0.0.1:8000",
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}

_INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}


def _sse_json(response) -> dict:
    for line in response.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    return json.loads(response.text)


def _open_mcp_session(client: TestClient, extra_headers: dict | None = None) -> dict:
    headers = {**MCP_HEADERS, **(extra_headers or {})}
    init = client.post("/mcp", headers=headers, json=_INITIALIZE)
    assert init.status_code == 200, init.text
    session_id = init.headers.get("mcp-session-id")
    assert session_id
    session_headers = {**headers, "mcp-session-id": session_id}
    note = client.post(
        "/mcp",
        headers=session_headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert note.status_code in (200, 202)
    return session_headers


def _call_tool(client: TestClient, headers: dict, name: str, arguments: dict | None = None) -> dict:
    response = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        },
    )
    assert response.status_code == 200, response.text
    payload = _sse_json(response)
    result = payload["result"]
    text = result["content"][0]["text"]
    return {"is_error": result.get("isError", False), "text": text}


def _write_completed_job(case_dir, job_id: str, rule_name: str) -> None:
    job_dir = case_dir / "analysis" / job_id
    job_dir.mkdir(parents=True)
    (job_dir / "job.json").write_text(json.dumps({
        "job_id": job_id,
        "status": "complete",
        "evidence_path": f"/evidence/{job_id}",
        "completed_at": "2026-06-07T14:30:00Z",
        "rules_triggered": 1,
    }), encoding="utf-8")
    (job_dir / "hunt_results.json").write_text(json.dumps([{
        "name": rule_name,
        "level": "high",
        "hit_id": f"{job_id}-000000",
        "timestamp": "2018-01-01T00:00:00Z",
    }]), encoding="utf-8")


@pytest.fixture(autouse=True)
def _reset_http_sessions():
    server.reset_all_sessions()
    yield
    server.reset_all_sessions()


def _client(monkeypatch, **env) -> TestClient:
    for key in (
        "CHAINSAWMCP_API_TOKEN",
        "CHAINSAWMCP_CORS_ORIGINS",
        "CHAINSAWMCP_HOST",
        "CHAINSAWMCP_PORT",
    ):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    host = env.get("CHAINSAWMCP_HOST", "127.0.0.1")
    app = server.build_http_app(host)
    return TestClient(app, base_url=LOOPBACK_BASE)


# ---------------------------------------------------------------------------
# Config helpers
# ---------------------------------------------------------------------------

def test_api_token_empty_is_unset(monkeypatch):
    monkeypatch.delenv("CHAINSAWMCP_API_TOKEN", raising=False)
    assert get_http_api_token() is None
    monkeypatch.setenv("CHAINSAWMCP_API_TOKEN", "   ")
    assert get_http_api_token() is None
    monkeypatch.setenv("CHAINSAWMCP_API_TOKEN", " secret-token ")
    assert get_http_api_token() == "secret-token"


def test_cors_origins_default_empty_and_parse_csv(monkeypatch):
    monkeypatch.delenv("CHAINSAWMCP_CORS_ORIGINS", raising=False)
    assert get_http_cors_origins() == []
    monkeypatch.setenv(
        "CHAINSAWMCP_CORS_ORIGINS",
        " http://localhost:3000, https://openwebui.example, http://localhost:3000 ",
    )
    assert get_http_cors_origins() == [
        "http://localhost:3000",
        "https://openwebui.example",
    ]


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost", "[::1]", "LOCALHOST"])
def test_loopback_hosts(host):
    assert is_loopback_bind_host(host) is True


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.10", "example.local"])
def test_non_loopback_hosts(host):
    assert is_loopback_bind_host(host) is False


# ---------------------------------------------------------------------------
# Bind safety
# ---------------------------------------------------------------------------

def test_run_http_refuses_non_loopback_without_token(monkeypatch):
    monkeypatch.setenv("CHAINSAWMCP_HOST", "0.0.0.0")
    monkeypatch.delenv("CHAINSAWMCP_API_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="CHAINSAWMCP_API_TOKEN"):
        server._run_http()


def test_run_http_accepts_loopback_without_token(monkeypatch):
    monkeypatch.setenv("CHAINSAWMCP_HOST", "127.0.0.1")
    monkeypatch.delenv("CHAINSAWMCP_API_TOKEN", raising=False)
    with patch("uvicorn.run") as run:
        server._run_http()
    run.assert_called_once()
    assert run.call_args.kwargs["host"] == "127.0.0.1"


def test_run_http_accepts_non_loopback_with_token(monkeypatch):
    monkeypatch.setenv("CHAINSAWMCP_HOST", "0.0.0.0")
    monkeypatch.setenv("CHAINSAWMCP_API_TOKEN", "network-secret")
    with patch("uvicorn.run") as run:
        server._run_http()
    run.assert_called_once()
    printed = " ".join(str(c) for c in run.call_args_list)
    assert "network-secret" not in printed


def test_run_http_does_not_print_token(monkeypatch, capsys):
    monkeypatch.setenv("CHAINSAWMCP_HOST", "127.0.0.1")
    monkeypatch.setenv("CHAINSAWMCP_API_TOKEN", "super-secret-token-value")
    with patch("uvicorn.run"):
        server._run_http()
    captured = capsys.readouterr()
    assert "super-secret-token-value" not in captured.out
    assert "super-secret-token-value" not in captured.err
    assert "CHAINSAWMCP_API_TOKEN" in captured.out


# ---------------------------------------------------------------------------
# Bearer auth
# ---------------------------------------------------------------------------

def test_loopback_without_token_does_not_require_bearer(monkeypatch):
    with _client(monkeypatch) as client:
        response = client.post("/mcp", headers=MCP_HEADERS, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code != 401


def test_missing_bearer_is_401_when_token_set(monkeypatch):
    with _client(monkeypatch, CHAINSAWMCP_API_TOKEN="correct-token") as client:
        response = client.post("/mcp", headers=MCP_HEADERS, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_invalid_bearer_is_401_when_token_set(monkeypatch):
    headers = {**MCP_HEADERS, "Authorization": "Bearer wrong-token"}
    with _client(monkeypatch, CHAINSAWMCP_API_TOKEN="correct-token") as client:
        response = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_valid_bearer_is_accepted_when_token_set(monkeypatch):
    headers = {**MCP_HEADERS, "Authorization": "Bearer correct-token"}
    with _client(monkeypatch, CHAINSAWMCP_API_TOKEN="correct-token") as client:
        response = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code != 401


def test_bearer_compare_is_length_safe():
    assert server.bearer_token_matches("Bearer short", "a-much-longer-token") is False
    assert server.bearer_token_matches("Bearer same-token", "same-token") is True
    assert server.bearer_token_matches("Basic same-token", "same-token") is False
    assert server.bearer_token_matches(None, "same-token") is False


# ---------------------------------------------------------------------------
# CORS and Host / Origin
# ---------------------------------------------------------------------------

def test_default_deny_cors_rejects_browser_origin(monkeypatch):
    headers = {**MCP_HEADERS, "Origin": "http://evil.example"}
    with _client(monkeypatch) as client:
        response = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code == 403
    assert "access-control-allow-origin" not in {k.lower() for k in response.headers}


def test_explicit_cors_allowlist_accepts_configured_origin(monkeypatch):
    headers = {**MCP_HEADERS, "Origin": "http://localhost:3000"}
    with _client(monkeypatch, CHAINSAWMCP_CORS_ORIGINS="http://localhost:3000") as client:
        response = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code != 403
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"


def test_explicit_cors_allowlist_rejects_other_origin(monkeypatch):
    headers = {**MCP_HEADERS, "Origin": "http://evil.example"}
    with _client(monkeypatch, CHAINSAWMCP_CORS_ORIGINS="http://localhost:3000") as client:
        response = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code == 403


def test_options_preflight_allowed_only_for_configured_origin(monkeypatch):
    allowed = {
        "Host": "127.0.0.1:8000",
        "Origin": "http://localhost:3000",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization,content-type",
    }
    denied = {**allowed, "Origin": "http://evil.example"}
    with _client(
        monkeypatch,
        CHAINSAWMCP_API_TOKEN="correct-token",
        CHAINSAWMCP_CORS_ORIGINS="http://localhost:3000",
    ) as client:
        ok = client.options("/mcp", headers=allowed)
        bad = client.options("/mcp", headers=denied)
        bare = client.options(
            "/mcp",
            headers={"Host": "127.0.0.1:8000", "Origin": "http://localhost:3000"},
        )
    assert ok.status_code in (200, 204)
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert bad.status_code == 403
    assert bare.status_code == 401
    assert bare.headers.get("www-authenticate") == "Bearer"


def test_dns_rebinding_host_header_rejected_on_loopback(monkeypatch):
    headers = {**MCP_HEADERS, "Host": "evil.example:8000"}
    with _client(monkeypatch) as client:
        response = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code == 421


def test_loopback_host_header_accepted(monkeypatch):
    with _client(monkeypatch) as client:
        response = client.post("/mcp", headers=MCP_HEADERS, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code != 421


def test_disallowed_origin_rejected(monkeypatch):
    headers = {**MCP_HEADERS, "Origin": "https://attacker.example"}
    with _client(monkeypatch, CHAINSAWMCP_CORS_ORIGINS="http://localhost:3000") as client:
        response = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert response.status_code == 403


# ---------------------------------------------------------------------------
# Per-session isolation
# ---------------------------------------------------------------------------

def test_stdio_default_session_is_preserved():
    assert server.current_session_id() == "stdio"
    server.state.job_id = "stdio-job"
    server.state.hunt_status = "done"
    server.state.hits = [{"hit_id": "stdio-1"}]
    assert server.get_session_state("stdio").job_id == "stdio-job"
    assert server.state.hits[0]["hit_id"] == "stdio-1"


def test_http_sessions_cannot_read_or_overwrite_each_other():
    token_a = server.bind_session_id("session-a")
    try:
        server.state.job_id = "job-a"
        server.state.hunt_status = "done"
        server.state.hits = [{"hit_id": "a-1"}]
        server.state.evidence_path = "/evidence/a"
    finally:
        server.reset_session_id(token_a)

    token_b = server.bind_session_id("session-b")
    try:
        assert server.state.job_id == ""
        assert server.state.hits == []
        assert server.state.hunt_status == "idle"
        server.state.job_id = "job-b"
        server.state.hunt_status = "done"
        server.state.hits = [{"hit_id": "b-1"}]
        server.state.evidence_path = "/evidence/b"
    finally:
        server.reset_session_id(token_b)

    token_a = server.bind_session_id("session-a")
    try:
        assert server.state.job_id == "job-a"
        assert server.state.hits == [{"hit_id": "a-1"}]
        assert server.state.evidence_path == "/evidence/a"
        assert server.state.hunt_status == "done"
    finally:
        server.reset_session_id(token_a)

    # stdio bucket stays independent of HTTP sessions
    assert server.current_session_id() == "stdio"
    assert server.state.job_id == ""


def test_drop_session_cleans_only_that_session(tmp_path):
    stage_a = tmp_path / "a"
    stage_b = tmp_path / "b"
    stage_a.mkdir()
    stage_b.mkdir()

    token_a = server.bind_session_id("session-a")
    try:
        server.state.evidence = PreparedEvidence(evtx_dir=stage_a, _temp_dir=stage_a)
        server.state.job_id = "job-a"
    finally:
        server.reset_session_id(token_a)

    token_b = server.bind_session_id("session-b")
    try:
        server.state.evidence = PreparedEvidence(evtx_dir=stage_b, _temp_dir=stage_b)
        server.state.job_id = "job-b"
    finally:
        server.reset_session_id(token_b)

    server.drop_session("session-a")
    assert not stage_a.exists()
    assert stage_b.exists()

    token_b = server.bind_session_id("session-b")
    try:
        assert server.state.job_id == "job-b"
        assert server.state.evidence is not None
    finally:
        server.reset_session_id(token_b)


async def test_concurrent_tasks_keep_isolated_session_state():
    async def writer(session_id: str, job_id: str) -> str:
        token = server.bind_session_id(session_id)
        try:
            server.state.job_id = job_id
            server.state.hunt_status = "done"
            await asyncio.sleep(0.01)
            return server.state.job_id
        finally:
            server.reset_session_id(token)

    results = await asyncio.gather(
        writer("session-a", "job-a"),
        writer("session-b", "job-b"),
        writer("session-a", "job-a"),
    )
    assert results == ["job-a", "job-b", "job-a"]
    assert server.get_session_state("session-a").job_id == "job-a"
    assert server.get_session_state("session-b").job_id == "job-b"


async def test_stdio_tools_still_use_default_session(tmp_path, monkeypatch):
    """Existing tool entry points keep working against the stdio session."""
    monkeypatch.setenv("CHAINSAWMCP_CASE_DIR", str(tmp_path))
    server.state.hunt_status = "done"
    server.state.hits = [{
        "name": "R",
        "level": "high",
        "hit_id": "j-000001",
        "timestamp": "2018-01-01T00:00:00+00:00",
    }]
    server.state.job_id = ""
    text = await server.get_detections()
    assert "R" in text


def test_http_app_caps_sdk_sessions_to_state_limit(monkeypatch):
    with _client(monkeypatch):
        assert server.mcp.session_manager.max_sessions == server._MAX_HTTP_SESSIONS


def test_http_sessions_isolate_loaded_hunt_results(tmp_path, monkeypatch):
    monkeypatch.setenv("CHAINSAWMCP_CASE_DIR", str(tmp_path))
    _write_completed_job(tmp_path, "aaaaaaaa", "RuleAlpha")
    _write_completed_job(tmp_path, "bbbbbbbb", "RuleBeta")

    with _client(monkeypatch, CHAINSAWMCP_CASE_DIR=str(tmp_path)) as client:
        session_a = _open_mcp_session(client)
        session_b = _open_mcp_session(client)
        assert session_a["mcp-session-id"] != session_b["mcp-session-id"]

        loaded_a = _call_tool(client, session_a, "load_hunt_results", {"job_id": "aaaaaaaa"})
        loaded_b = _call_tool(client, session_b, "load_hunt_results", {"job_id": "bbbbbbbb"})
        assert loaded_a["is_error"] is False, loaded_a
        assert loaded_b["is_error"] is False, loaded_b

        detections_a = _call_tool(client, session_a, "get_detections", {})
        detections_b = _call_tool(client, session_b, "get_detections", {})
        assert "RuleAlpha" in detections_a["text"]
        assert "RuleBeta" not in detections_a["text"]
        assert "RuleBeta" in detections_b["text"]
        assert "RuleAlpha" not in detections_b["text"]

        # Reloading session A must not clobber session B.
        again_b = _call_tool(client, session_b, "get_detections", {})
        assert "RuleBeta" in again_b["text"]
        assert "RuleAlpha" not in again_b["text"]


def test_http_delete_cleans_only_that_session(tmp_path, monkeypatch):
    monkeypatch.setenv("CHAINSAWMCP_CASE_DIR", str(tmp_path))
    _write_completed_job(tmp_path, "aaaaaaaa", "RuleAlpha")
    _write_completed_job(tmp_path, "bbbbbbbb", "RuleBeta")

    with _client(monkeypatch, CHAINSAWMCP_CASE_DIR=str(tmp_path)) as client:
        session_a = _open_mcp_session(client)
        session_b = _open_mcp_session(client)
        _call_tool(client, session_a, "load_hunt_results", {"job_id": "aaaaaaaa"})
        _call_tool(client, session_b, "load_hunt_results", {"job_id": "bbbbbbbb"})

        deleted = client.delete("/mcp", headers=session_a)
        assert deleted.status_code in (200, 202, 204)

        detections_b = _call_tool(client, session_b, "get_detections", {})
        assert "RuleBeta" in detections_b["text"]
        assert session_a["mcp-session-id"] not in server._sessions


def test_rejected_delete_does_not_drop_another_session(tmp_path, monkeypatch):
    monkeypatch.setenv("CHAINSAWMCP_CASE_DIR", str(tmp_path))
    _write_completed_job(tmp_path, "bbbbbbbb", "RuleBeta")

    with _client(monkeypatch, CHAINSAWMCP_CASE_DIR=str(tmp_path)) as client:
        session_b = _open_mcp_session(client)
        _call_tool(client, session_b, "load_hunt_results", {"job_id": "bbbbbbbb"})

        rejected = client.delete(
            "/mcp",
            headers={**MCP_HEADERS, "mcp-session-id": "not-a-real-session"},
        )
        assert rejected.status_code == 404

        detections_b = _call_tool(client, session_b, "get_detections", {})
        assert "RuleBeta" in detections_b["text"]
        assert server.get_session_state(session_b["mcp-session-id"]).hunt_status == "done"
