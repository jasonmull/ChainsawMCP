"""MCP server entry point — exposes Chainsaw tools over the Model Context Protocol."""

import asyncio
import contextvars
import hashlib
import hmac
import threading
import time
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

from mcp.server.mcpserver import MCPServer

from .audit import audited
from .chainsaw import ChainsawError, HuntResult, run_hunt_async, spawn_detached_config, spawn_detached_from_evidence, spawn_hunt_detached
from .config import (
    get_case_dir,
    get_http_api_token,
    get_http_cors_origins,
    get_http_host,
    get_http_port,
    get_jobs_dir,
    get_output_dir,
    is_loopback_bind_host,
    is_windows,
    normalize_bind_host,
)
from .evidence import EvidenceError, PreparedEvidence
from .evidence import prepare_evidence as _stage_evidence
from .jobs import (
    create_job,
    get_latest_completed_job,
    is_pid_alive,
    load_job_results,
    log_path,
    read_job,
    read_provenance,
    results_path,
    update_job,
)
from .report import format_summary, format_summary_json, get_detections_json, resolve_hit_ids, write_full_report
from .report import get_detections as _filter_detections
from .report_markdown import write_incident_report
from .report_spec import MODEL_SECTIONS, render_spec_text
from .report_validate import validate_report_text
from .setup import DEFAULT_CHAINSAW_DIR, DEFAULT_SIGMA_DIR, check_environment, setup_environment as _run_setup

mcp = MCPServer("ChainsawMCP")

# stdio is a single local client; HTTP clients are keyed by MCP session id.
_STDIO_SESSION_ID = "stdio"
_MAX_HTTP_SESSIONS = 256
_session_id_var: contextvars.ContextVar[str] = contextvars.ContextVar(
    "chainsawmcp_session_id", default=_STDIO_SESSION_ID
)
_sessions: dict[str, "_SessionState"] = {}
_session_lru: list[str] = []
_sessions_lock = threading.Lock()


class _SessionState:
    """Per-session analysis state. One instance per stdio process or HTTP MCP session."""

    def __init__(self) -> None:
        self.evidence: PreparedEvidence | None = None
        self.hits: list[dict] = []
        self.job_id: str = ""
        self.output_file: str = ""
        self.report_file: str = ""
        self.evidence_path: str = ""
        self.incident_report_file: str = ""
        self.hunt_status: str = "idle"   # idle | running | done | error
        self.hunt_started_at: float | None = None
        self.hunt_finished_at: float | None = None
        self.hunt_error: str = ""
        self._hunt_task: asyncio.Task | None = None

    def cleanup(self) -> None:
        """Release staged evidence owned by this session."""
        if self.evidence is not None:
            try:
                self.evidence.cleanup()
            except Exception:
                pass
            self.evidence = None


def current_session_id() -> str:
    """Return the MCP session id bound to this task, or the stdio default."""
    return _session_id_var.get() or _STDIO_SESSION_ID


def bind_session_id(session_id: str) -> contextvars.Token[str]:
    """Bind subsequent state access on this task to ``session_id``."""
    return _session_id_var.set(session_id or _STDIO_SESSION_ID)


def reset_session_id(token: contextvars.Token[str]) -> None:
    _session_id_var.reset(token)


def _touch_session_locked(session_id: str) -> None:
    if session_id in _session_lru:
        _session_lru.remove(session_id)
    _session_lru.append(session_id)


def get_session_state(session_id: str | None = None) -> _SessionState:
    """Return the state bucket for ``session_id`` (current session by default)."""
    sid = session_id or current_session_id()
    with _sessions_lock:
        existing = _sessions.get(sid)
        if existing is not None:
            _touch_session_locked(sid)
            return existing
        created = _SessionState()
        _sessions[sid] = created
        _touch_session_locked(sid)
        return created


def drop_session(session_id: str) -> None:
    """Forget an HTTP session and clean up any evidence it staged."""
    if not session_id or session_id == _STDIO_SESSION_ID:
        return
    with _sessions_lock:
        state_obj = _sessions.pop(session_id, None)
        if session_id in _session_lru:
            _session_lru.remove(session_id)
    if state_obj is not None:
        state_obj.cleanup()


def live_http_session_ids() -> set[str] | None:
    """Return SDK session ids currently held by the streamable-http manager."""
    try:
        manager = mcp.session_manager
    except Exception:
        return None
    instances = getattr(manager, "_server_instances", None)
    if not isinstance(instances, dict):
        return None
    return {str(sid) for sid in instances}


def reap_ended_http_sessions() -> None:
    """Drop analysis state for HTTP sessions the SDK has already discarded."""
    live = live_http_session_ids()
    if live is None:
        return
    with _sessions_lock:
        stale = [
            sid for sid in _sessions
            if sid != _STDIO_SESSION_ID and sid not in live
        ]
    for sid in stale:
        drop_session(sid)


def reset_all_sessions() -> None:
    """Drop every session bucket. Used by tests to isolate cases."""
    with _sessions_lock:
        items = list(_sessions.values())
        _sessions.clear()
        _session_lru.clear()
    for state_obj in items:
        state_obj.cleanup()
    _session_id_var.set(_STDIO_SESSION_ID)


class _SessionStateProxy:
    """Attribute proxy so existing ``state.field`` access is per MCP session."""

    def __getattr__(self, name: str) -> Any:
        return getattr(get_session_state(), name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(get_session_state(), name, value)


state = _SessionStateProxy()


def _mcp_session_id_from_ctx(ctx: Any) -> str:
    """Resolve the MCP session identity for an inbound request context."""
    request = getattr(ctx, "request", None)
    if request is not None:
        headers = getattr(request, "headers", None)
        if headers is not None:
            sid = headers.get("mcp-session-id")
            if sid:
                return sid
        session = getattr(ctx, "session", None)
        connection = getattr(session, "_connection", None)
        conn_sid = getattr(connection, "session_id", None)
        if conn_sid:
            return str(conn_sid)
        if connection is not None:
            return f"http-conn:{id(connection)}"
        return f"http-req:{id(request)}"
    return _STDIO_SESSION_ID


class _SessionBindingMiddleware:
    """Bind tool handlers to the MCP session that issued the request."""

    async def __call__(self, ctx: Any, call_next: Any) -> Any:
        token = bind_session_id(_mcp_session_id_from_ctx(ctx))
        try:
            get_session_state()
            return await call_next(ctx)
        finally:
            reset_session_id(token)


mcp.middleware.append(_SessionBindingMiddleware())


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

@mcp.tool()
@audited
async def prepare_evidence(path: str) -> str:
    """Mounts an E01 image and stages EVTXs synchronously.

    WARNING: large E01 images take 3-5 minutes and may hit MCP timeouts —
    prefer start_hunt or start_bulk_hunt which handle preparation in the background.
    Use prepare_evidence only if you need to inspect the staging directory before hunting.
    """
    path = path.strip()
    if not path:
        raise ValueError("'path' argument is required.")

    if state.hunt_status == "running":
        raise ValueError("A hunt is currently running. Wait for it to finish before re-staging evidence.")

    if state.evidence:
        state.evidence.cleanup()

    try:
        ev = _stage_evidence(path)
    except EvidenceError as e:
        raise ValueError(str(e)) from e
    except Exception as e:
        raise ValueError(f"Unexpected error preparing evidence: {type(e).__name__}: {e}") from e

    state.evidence = ev
    state.hits = []
    state.output_file = ""
    state.report_file = ""
    state.evidence_path = path
    state.hunt_status = "idle"
    state.hunt_started_at = None
    state.hunt_finished_at = None
    state.hunt_error = ""

    evtx_count = len(list(ev.evtx_dir.rglob("*.evtx")))
    return (
        f"Evidence prepared.\n"
        f"  Source : {path}\n"
        f"  EVTX files staged: {evtx_count}\n"
        f"  Staging dir: {ev.evtx_dir}\n\n"
        f"Next step: call start_hunt('{ev.evtx_dir}') to begin the hunt."
    )


@mcp.tool()
@audited
async def start_hunt(
    path: str,
    rules_path: str = "",
    sigma_path: str = "",
    mapping_path: str = "",
    extra_args: list[str] | None = None,
) -> str:
    """Start a Chainsaw hunt against an EVTX directory or E01 image.

    Returns immediately — Chainsaw runs as a fully detached process and cannot time out.
    A webhook POST is sent to CHAINSAWMCP_WEBHOOK_URL when the hunt finishes.
    Once notified, call load_hunt_results() then chainsaw_report to begin analysis.
    """
    path = path.strip()
    if not path:
        raise ValueError("'path' argument is required.")

    rules = Path(rules_path) if rules_path else None
    sigma = Path(sigma_path) if sigma_path else None
    mapping = Path(mapping_path) if mapping_path else None
    extra = extra_args or []

    p = Path(path)

    if p.is_dir():
        evtx_files = list(p.rglob("*.evtx"))
        if not evtx_files:
            raise ValueError(f"No .evtx files found under {path}")
        job_id = create_job(path)
        jdir = get_jobs_dir() / job_id
        try:
            runner_pid = spawn_hunt_detached(
                p, job_id, jdir,
                rules_path=rules, sigma_path=sigma,
                mapping_path=mapping, extra_args=extra,
            )
        except ChainsawError as e:
            update_job(job_id, status="error", error=str(e))
            raise ValueError(str(e)) from e
        update_job(job_id, pid=runner_pid, evtx_path=str(p))
        evtx_count: int | None = len(evtx_files)
    else:
        if not p.exists():
            raise ValueError(f"Path does not exist: {path}")
        job_id = create_job(path)
        jdir = get_jobs_dir() / job_id
        config: dict = {"evidence_path": path}
        if rules:
            config["rules"] = str(rules)
        if sigma:
            config["sigma"] = str(sigma)
        if mapping:
            config["mapping"] = str(mapping)
        if extra:
            config["extra_args"] = extra
        runner_pid = spawn_detached_config(job_id, config)
        update_job(job_id, pid=runner_pid)
        evtx_count = None

    from .config import get_case_dir as _get_case_dir, get_webhook_url, webhook_url_rejected
    if get_webhook_url():
        webhook_note = "A webhook POST will be sent to your configured URL when the hunt finishes."
    elif webhook_url_rejected():
        webhook_note = (
            "WARNING: CHAINSAWMCP_WEBHOOK_URL is set but is not an https:// URL — "
            "it will be IGNORED. Webhook payloads contain case data and are only sent over HTTPS."
        )
    else:
        webhook_note = "No webhook configured — set CHAINSAWMCP_WEBHOOK_URL to receive a notification."

    evtx_line = f"  EVTX files: {evtx_count}\n" if evtx_count is not None else ""
    staging_line = f"  EVTXs staging to: {jdir / 'evtx'}\n" if evtx_count is None else ""
    job_state_line = f"  Job state : {jdir / 'job.json'}\n" if evtx_count is None else ""

    if evtx_count is None:
        # E01 hunt — evidence prep + Chainsaw run both happen in the detached monitor.
        # Provide an exact Monitor command: silent while waiting, one line on completion.
        # This ensures Monitor fires exactly once (not on every poll iteration).
        job_json = str(jdir / "job.json")
        monitor_cmd = (
            "python3 -u -c \"import json,time,sys; "
            f"f=r'{job_json}'; "
            "[(None if (s:=json.load(open(f)).get('status','r')) not in ('complete','error') "
            "else (print(s,flush=True),sys.exit())) or time.sleep(15) "
            "for _ in iter(int,1)]\""
        )
        instructions = (
            "IMPORTANT: Chainsaw is running as a fully independent background process — do NOT poll.\n"
            "Use the Monitor tool with this exact command "
            "(no output while running; prints one line when complete or error, then exits):\n"
            f"  {monitor_cmd}\n"
            "When Monitor fires, call load_hunt_results() immediately — do not wait for the user to ask."
        )
    else:
        instructions = (
            "IMPORTANT: Chainsaw is now running as a fully independent background process.\n"
            "Do NOT call hunt_status or load_hunt_results yet — the hunt is not done.\n"
            "Tell the user the hunt is running and that they will be notified when it finishes.\n"
            "When the webhook fires or the user returns to ask for results, call load_hunt_results()."
        )

    return (
        f"Hunt started (job ID: {job_id}).\n"
        f"  Evidence : {path}\n"
        f"{evtx_line}"
        f"{staging_line}"
        f"  Runner PID: {runner_pid}\n"
        f"{job_state_line}"
        f"  Results will be written to: {jdir / 'hunt_results.json'}\n"
        f"  Case directory: {_get_case_dir()}\n"
        f"  {webhook_note}\n\n"
        f"{instructions}"
    )


@mcp.tool()
@audited
async def start_bulk_hunt(
    paths: list[str],
    rules_path: str = "",
    sigma_path: str = "",
    mapping_path: str = "",
    extra_args: list[str] | None = None,
) -> str:
    """Start a Chainsaw hunt against one or more E01 images or EVTX directories.

    For a single path, delegates to start_hunt's code path for identical behavior
    and a clean evidence_path label in job.json.
    For multiple paths, all sources are prepared and analyzed in one background job.
    Returns immediately — Chainsaw runs as a fully detached process and cannot time out.
    A webhook POST is sent to CHAINSAWMCP_WEBHOOK_URL when the hunt finishes.
    Call load_hunt_results(job_id=...) to load results for analysis.
    """
    if not paths:
        raise ValueError("'paths' must be a non-empty list of evidence paths.")

    errors = []
    valid_paths = []
    for path in paths:
        p = Path(path)
        if not p.exists():
            errors.append(f"  SKIP {path} — path does not exist")
        else:
            valid_paths.append(path)

    if not valid_paths:
        lines = ["No valid evidence paths provided."] + errors
        raise ValueError("\n".join(lines))

    rules = Path(rules_path) if rules_path else None
    sigma = Path(sigma_path) if sigma_path else None
    mapping = Path(mapping_path) if mapping_path else None
    extra = extra_args or []

    if len(valid_paths) == 1:
        # Single source: delegate to start_hunt's code paths so job.json gets the
        # actual path (not "bulk:...") and the monitor uses the same single-source flow.
        p_single = Path(valid_paths[0])
        job_id = create_job(valid_paths[0])
        jdir = get_jobs_dir() / job_id
        if p_single.is_dir():
            evtx_files = list(p_single.rglob("*.evtx"))
            if not evtx_files:
                raise ValueError(f"No .evtx files found under {valid_paths[0]}")
            try:
                runner_pid = spawn_hunt_detached(
                    p_single, job_id, jdir,
                    rules_path=rules, sigma_path=sigma,
                    mapping_path=mapping, extra_args=extra,
                )
            except ChainsawError as e:
                update_job(job_id, status="error", error=str(e))
                raise ValueError(str(e)) from e
            update_job(job_id, pid=runner_pid, evtx_path=str(p_single))
        else:
            config: dict = {"evidence_path": valid_paths[0]}
            if rules:
                config["rules"] = str(rules)
            if sigma:
                config["sigma"] = str(sigma)
            if mapping:
                config["mapping"] = str(mapping)
            if extra:
                config["extra_args"] = extra
            runner_pid = spawn_detached_config(job_id, config)
            update_job(job_id, pid=runner_pid)
    else:
        # Multiple sources: one job covering all paths, monitor stages each in turn.
        job_id = create_job(f"bulk:{','.join(valid_paths)}")
        jdir = get_jobs_dir() / job_id
        update_job(job_id, evidence_paths=valid_paths)
        config = {"evidence_paths": valid_paths}
        if rules:
            config["rules"] = str(rules)
        if sigma:
            config["sigma"] = str(sigma)
        if mapping:
            config["mapping"] = str(mapping)
        if extra:
            config["extra_args"] = extra
        runner_pid = spawn_detached_config(job_id, config)
        update_job(job_id, pid=runner_pid)

    from .config import get_webhook_url, webhook_url_rejected
    if get_webhook_url():
        webhook_note = "A webhook POST will be sent to your configured URL when the hunt finishes."
    elif webhook_url_rejected():
        webhook_note = (
            "WARNING: CHAINSAWMCP_WEBHOOK_URL is set but is not an https:// URL — "
            "it will be IGNORED. Webhook payloads contain case data and are only sent over HTTPS."
        )
    else:
        webhook_note = "No webhook configured — set CHAINSAWMCP_WEBHOOK_URL to receive a notification."

    bulk_job_json = str(jdir / "job.json")
    bulk_monitor_cmd = (
        "python3 -u -c \"import json,time,sys; "
        f"f=r'{bulk_job_json}'; "
        "[(None if (s:=json.load(open(f)).get('status','r')) not in ('complete','error') "
        "else (print(s,flush=True),sys.exit())) or time.sleep(15) "
        "for _ in iter(int,1)]\""
    )
    source_lines = "\n".join(f"    {p}" for p in valid_paths)
    lines = [
        f"Bulk hunt started (job ID: {job_id}).",
        f"  Sources ({len(valid_paths)}): \n{source_lines}",
        f"  Runner PID: {runner_pid}",
        f"  Job state : {bulk_job_json}",
        f"  Results will be written to: {jdir / 'hunt_results.json'}",
        f"  {webhook_note}",
        "",
        "All sources will be prepared and analyzed in a single Chainsaw run.",
        "IMPORTANT: This is a fully independent background process — do NOT poll.",
        "Use the Monitor tool with this exact command "
        "(no output while running; prints one line when complete or error, then exits):",
        f"  {bulk_monitor_cmd}",
        "When Monitor fires, call load_hunt_results() immediately — do not wait for the user to ask.",
    ]
    if errors:
        lines += ["", "Skipped (not found):"] + errors

    return "\n".join(lines)


@mcp.tool()
@audited
async def load_hunt_results(job_id: str = "") -> str:
    """Load results from a completed detached hunt into the session for analysis.

    If job_id is omitted, loads the most recently completed hunt automatically.
    Call chainsaw_report and get_detections after this.
    """
    job_id = job_id.strip() or None  # type: ignore[assignment]

    if job_id is None:
        job_id = get_latest_completed_job()
        if job_id is None:
            jobs_dir = get_jobs_dir()
            running = []
            if jobs_dir.exists():
                import json as _json
                for jf in jobs_dir.glob("*/job.json"):
                    try:
                        d = _json.loads(jf.read_text(encoding="utf-8"))
                        if d.get("status") == "running":
                            running.append(d.get("job_id", "?"))
                    except Exception:
                        pass
            if running:
                raise ValueError(
                    f"No completed hunts found. Hunt(s) still running: {', '.join(running)}.\n"
                    "Wait for the webhook notification, then call load_hunt_results() again."
                )
            raise ValueError("No completed hunt results found. Run start_hunt to begin a hunt.")

    try:
        job = read_job(job_id)
    except ValueError as exc:
        # job_id came from the client. _job_dir resolves it against the on-disk
        # listing, so this covers both a traversal attempt and a job that is simply
        # not there — neither reaches the filesystem as a path.
        raise ValueError(str(exc)) from exc
    if job is None:
        raise ValueError(f"Job '{job_id}' not found in {get_jobs_dir()}.")

    status = job.get("status")
    if status == "running":
        pid = job.get("pid")
        if pid and is_pid_alive(pid):
            raise ValueError(
                f"Job {job_id} is still running (PID {pid}). "
                "Wait for the webhook notification, then call load_hunt_results() again."
            )
    elif status == "error":
        import json as _json
        stderr_snippet = ""
        lpath = log_path(job_id)
        if lpath.exists():
            try:
                stderr_snippet = lpath.read_text(encoding="utf-8", errors="replace").strip()[-500:]
            except OSError:
                pass
        error_payload = {
            "status": "error",
            "job_id": job_id,
            "error": job.get("error", "unknown error"),
            "exit_code": job.get("exit_code"),
            "stderr": stderr_snippet,
            "suggested_fix": job.get("suggested_fix") or "Check chainsaw_stderr.log in the job directory",
            "attempt": job.get("attempt", 1),
        }
        raise ValueError(_json.dumps(error_payload, indent=2))

    rpath = results_path(job_id)
    if not rpath.exists() or rpath.stat().st_size == 0:
        raise ValueError(f"Results file for job {job_id} is empty or missing: {rpath}")

    hits = load_job_results(job_id)
    # Legacy fallback: result files written before hit_id injection lack the field.
    # Stamp in memory using the same job_id-index scheme so every detection a
    # client cites can be resolved via get_hit.
    for index, h in enumerate(hits):
        if isinstance(h, dict) and not h.get("hit_id"):
            h["hit_id"] = f"{job_id}-{index:06d}"
    state.hits = hits
    state.job_id = job_id
    state.output_file = str(rpath)
    state.hunt_status = "done"
    state.hunt_started_at = None
    state.hunt_finished_at = None
    state.hunt_error = ""
    state.evidence_path = job.get("evidence_path") or job.get("evtx_path") or ""

    completed_at = job.get("completed_at", "unknown time")
    hit_count = len(hits)
    rules_triggered = job.get("rules_triggered") or len({
        str(h.get("name") or h.get("rule_name") or (h.get("document") or {}).get("name", ""))
        for h in hits if h
    })

    # Include provenance record so it travels with findings into Claude's context.
    # This is the chain-of-custody anchor: proof that hits came from Chainsaw,
    # not from AI inference.
    provenance_lines = ""
    prov = read_provenance(job_id)
    if prov:
        provenance_lines = (
            "\nProvenance (chain of custody):\n"
            f"  Command  : {' '.join(prov.get('command', []))}\n"
            f"  Output   : {prov.get('output_file')}\n"
            f"  SHA-256  : {prov.get('output_sha256')}\n"
        )
        if prov.get("raw_output_sha256"):
            provenance_lines += (
                f"  Raw out  : {prov.get('raw_output_file')}\n"
                f"  Raw SHA  : {prov.get('raw_output_sha256')}  (pristine Chainsaw output)\n"
            )
        provenance_lines += f"  Chainsaw : {prov.get('chainsaw_version')}\n"

    staging_errors = job.get("staging_errors") or []
    staging_warn = ""
    if staging_errors:
        skipped = "\n".join(f"  ⚠  {e}" for e in staging_errors)
        staging_warn = (
            f"\n⚠  WARNING — {len(staging_errors)} source(s) failed to stage and were SKIPPED:\n"
            f"{skipped}\n"
            "Results below reflect only the sources that staged successfully.\n"
        )

    return (
        f"Loaded {hit_count} hit(s) from job {job_id}.\n"
        f"  Rules triggered: {rules_triggered}\n"
        f"  Completed: {completed_at}\n"
        f"{staging_warn}"
        f"{provenance_lines}\n"
        "Call chainsaw_report for a structured summary, or get_detections to drill into specific rules."
    )


@mcp.tool()
@audited
async def chainsaw_report(output_format: str = "text") -> str:
    """Write the full hunt report to disk and return a summary with severity breakdown
    and top detections. Call after load_hunt_results.
    Use get_detections to drill into specific rules.

    output_format: 'text' (default, human-readable) or 'json' (structured, for orchestration).
    JSON output includes severity breakdown and top rules as a machine-readable object.
    """
    if state.hunt_status == "running":
        raise ValueError("Hunt is still running. Call hunt_status to check progress.")

    if state.hunt_status != "done":
        raise ValueError("No completed hunt results. Call load_hunt_results first.")

    report_file = write_full_report(
        state.hits,
        evtx_path=state.evidence_path,
        output_dir=get_output_dir(),
    )
    state.report_file = str(report_file)
    case_dir = get_case_dir()

    if output_format == "json":
        import json
        result = format_summary_json(
            state.hits, evtx_path=state.evidence_path, report_file=report_file
        )
        result["case_dir"] = str(case_dir)
        return json.dumps(result, indent=2)

    summary = format_summary(state.hits, evtx_path=state.evidence_path, report_file=report_file)
    return summary + f"\nCase directory: {case_dir}"


@mcp.tool()
@audited
async def get_detections(
    rule: str = "",
    severity: str = "",
    limit: int = 25,
    output_format: str = "text",
    page: int = 1,
    page_size: int = 25,
) -> str:
    """Return individual events from the completed hunt, optionally filtered by rule name
    (substring match) or severity level. Use this to investigate specific detections
    after chainsaw_report shows the summary.

    output_format: 'text' (default, human-readable) or 'json' (structured, paginated).
    When output_format='json', use page/page_size for pagination instead of limit.
    JSON output is suitable for automated orchestration — each page is a manageable
    token-bounded batch of hits.
    """
    if state.hunt_status != "done":
        raise ValueError("No completed hunt results. Call load_hunt_results first.")

    if output_format == "json":
        import json
        result = get_detections_json(
            state.hits,
            rule=rule or None,
            severity=severity or None,
            page=page,
            page_size=page_size,
        )
        return json.dumps(result, indent=2)

    return _filter_detections(
        state.hits,
        rule=rule or None,
        severity=severity or None,
        limit=limit,
    )


@mcp.tool()
@audited
async def get_hit(hit_ids: list[str]) -> str:
    """Resolve hit_id citations to their full raw Chainsaw records — the citation verifier.

    Given one or more hit_id values (as shown by get_detections, e.g. "job-000123"),
    return the exact underlying records: rule, raw Event block, EventRecordID, and
    source EVTX file, plus the provenance SHA-256 anchoring them to the hash-verified
    hunt output. Use this to confirm any claim made during analysis traces to a real
    detection. A hit_id that does not resolve is, by definition, an unsupported claim.

    Resolve at most 20 ids per call to stay within token budget.
    """
    import json as _json

    if state.hunt_status != "done":
        raise ValueError("No completed hunt results. Call load_hunt_results first.")

    requested = [str(r).strip() for r in (hit_ids or []) if str(r).strip()]
    if not requested:
        raise ValueError("Provide at least one hit_id to resolve.")
    max_ids = 20
    if len(requested) > max_ids:
        raise ValueError(
            f"Too many hit_ids ({len(requested)}); resolve at most {max_ids} per call."
        )

    resolved, unresolved = resolve_hit_ids(state.hits, requested)

    # Provenance anchor: proves the resolved records belong to the hash-verified output.
    provenance = read_provenance(state.job_id)
    output_sha256 = provenance.get("output_sha256") if provenance else None

    return _json.dumps(
        {"resolved": resolved, "unresolved": unresolved, "output_sha256": output_sha256},
        indent=2,
        default=str,
    )


@mcp.tool()
@audited
async def get_report_spec() -> str:
    """Return the canonical incident report specification.

    This is the single source of truth for report structure, shared by every client so
    the report has the same shape regardless of which model or inference provider does
    the analysis. It lists all nine sections in order, marks which ones ChainsawMCP
    renders deterministically, and gives per-section instructions for the rest.

    Stateless — safe to call before a hunt has run, so clients can build their prompt
    up front.
    """
    return render_spec_text()


@mcp.tool()
@audited
async def build_incident_report(
    min_severity: str = "high",
    timeline_max_rows: int = 200,
) -> str:
    """Build the incident report skeleton with all server-rendered sections filled in.

    Writes reports/incident_report.md and reports/incident_report.json. The MITRE ATT&CK
    mapping, timeline, IOCs, accounts/systems inventory, and provenance block are
    rendered in Python from the hash-verified hunt output — do not rewrite them. Write
    the Executive Summary, Attack Narrative, Recommendations, and Gaps sections into the
    marked slots in the .md file, then call validate_report.

    min_severity: severity floor for the timeline ('critical', 'high', 'medium', 'low',
    'info'). Defaults to 'high' — a real hunt is dominated by info-level hits.
    timeline_max_rows: cap on timeline rows; the remainder stay reachable via
    get_detections.
    """
    if state.hunt_status == "running":
        raise ValueError("Hunt is still running. Call hunt_status to check progress.")

    if state.hunt_status != "done":
        raise ValueError("No completed hunt results. Call load_hunt_results first.")

    md_path, json_path = write_incident_report(
        state.hits,
        output_dir=get_output_dir(),
        job_id=state.job_id,
        evidence_path=state.evidence_path,
        min_severity=min_severity,
        timeline_max_rows=timeline_max_rows,
    )
    state.incident_report_file = str(md_path)

    slots = "\n".join(
        f"  {s.number}. {s.title} — {s.instruction}" for s in MODEL_SECTIONS
    )
    return (
        "Incident report skeleton written.\n\n"
        f"  Markdown : {md_path}\n"
        f"  JSON     : {json_path}\n\n"
        "Sections 2, 3, 4, 5, and 9 are already rendered from the hunt output. Do not "
        "rewrite, reorder, or summarise them.\n\n"
        "Write these sections into their slots in the Markdown file, replacing the "
        "placeholder line between each <!-- CHAINSAWMCP:BEGIN --> / <!-- CHAINSAWMCP:END --> "
        "pair:\n\n"
        f"{slots}\n\n"
        "Cite every factual claim as ref=<hit_id>. Use UTC ISO-8601 timestamps ending in Z.\n"
        "When finished, call validate_report() and fix anything it reports."
    )


@mcp.tool()
@audited
async def validate_report(path: str = "") -> str:
    """Check an incident report against the canonical spec and the hunt output.

    Verifies that every required section is present and in order, that no slot was left
    unfilled, that each model-authored section carries at least one citation, that all
    timestamps are UTC ISO-8601, and that every cited hit_id resolves to a real
    detection in the hash-verified hunt output. A hit_id that does not resolve is an
    unsupported claim.

    Returns JSON with 'pass' and a list of specific violations to correct. Fix the
    violations and call this again — the report is not complete until it passes.

    path: report to check. Defaults to reports/incident_report.md in the case directory.
    """
    import json as _json

    if state.hunt_status != "done":
        raise ValueError("No completed hunt results. Call load_hunt_results first.")

    # path arrives from the client, and this tool reflects fragments of what it reads
    # (offending timestamps, unresolved hit_ids) back in its result — so an unconstrained
    # read here would be an arbitrary-file-disclosure primitive reachable by prompt
    # injection from event log content. The only legitimate target is a report the server
    # itself wrote, so the requested name is matched against the reports directory
    # listing and the path is taken from the matching entry. The caller's string is only
    # ever compared, never joined onto a path.
    output_dir = get_output_dir()
    requested = (path or "incident_report.md").strip()
    wanted = PurePosixPath(requested.replace("\\", "/")).name

    report_path = None
    if wanted and output_dir.is_dir():
        for entry in output_dir.iterdir():
            if entry.is_file() and entry.name == wanted:
                report_path = entry
                break

    if report_path is None:
        raise ValueError(
            f"No report named '{wanted or requested}' in the reports directory "
            f"({output_dir}). validate_report only reads reports the server wrote — "
            "call build_incident_report first."
        )

    result = validate_report_text(
        report_path.read_text(encoding="utf-8"), state.hits
    )
    result["report_file"] = str(report_path)
    return _json.dumps(result, indent=2, default=str)


@mcp.prompt()
def incident_report_format() -> str:
    """The canonical ChainsawMCP incident report format.

    The same specification get_report_spec returns, exposed as an MCP prompt for clients
    that support prompts. Clients reaching the server through mcpo see tools only, so
    get_report_spec remains the primary surface.
    """
    return render_spec_text()


@mcp.tool()
@audited
async def setup_environment(
    chainsaw_dir: str = "",
    sigma_dir: str = "",
) -> str:
    """Install Chainsaw and Sigma rules on a SIFT Workstation (or any Linux system).

    Neither Chainsaw nor Sigma rules are pre-installed on SIFT — this tool
    bootstraps the full environment in one call so start_hunt works without
    any manual path configuration.

    Installs to:
      /opt/chainsaw/  — Chainsaw binary, rules/, and mappings/
      /opt/sigma/     — Sigma detection rules (git clone --depth=1)

    If /opt is not writable (requires sudo), returns the exact shell commands
    to run manually rather than escalating privileges silently. After install,
    resolved paths are saved to ~/.chainsawmcp/config.json so start_hunt picks
    them up automatically with no explicit path arguments.

    NOTE: Do NOT add this tool to autoApprove — it downloads and extracts
    binaries and should always require explicit analyst approval.

    chainsaw_dir: override install path (default /opt/chainsaw)
    sigma_dir: override Sigma rules path (default /opt/sigma)
    """
    import json as _json

    cdir = Path(chainsaw_dir) if chainsaw_dir.strip() else DEFAULT_CHAINSAW_DIR
    sdir = Path(sigma_dir) if sigma_dir.strip() else DEFAULT_SIGMA_DIR

    result = await asyncio.to_thread(_run_setup, cdir, sdir)

    lines = ["=== ChainsawMCP Environment Setup ===", ""]
    for component, info in result["results"].items():
        status = info.get("status", "?")
        icon = "✓" if status in ("ok", "installed") else ("⚠" if status == "needs_sudo" else "✗")
        lines.append(f"  {icon} {component}: {status}")
        lines.append(f"      path  : {info.get('path')}")
        lines.append(f"      action: {info.get('action')}")

    if result.get("config_saved"):
        lines += ["", f"Config saved to: {result['config_saved']}",
                  "start_hunt will now use these paths automatically."]

    if result.get("sudo_instructions"):
        lines += ["", "Manual steps required (run these in your terminal):"]
        for block in result["sudo_instructions"]:
            lines += ["", block]

    lines += ["", f"Ready: {'YES — run start_hunt to begin a hunt' if result['ready'] else 'NO — complete the manual steps above first'}"]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Legacy inline-hunt helpers (not registered as MCP tools)
# ---------------------------------------------------------------------------

async def _chainsaw_hunt(args: dict) -> str:
    if not state.evidence:
        raise ValueError("No evidence staged. Call prepare_evidence first.")

    if state.hunt_status == "running":
        elapsed = time.time() - (state.hunt_started_at or time.time())
        raise ValueError(
            f"A hunt is already running ({_fmt_elapsed(elapsed)}). "
            "Call hunt_status to check progress."
        )

    rules = Path(args["rules_path"]) if args.get("rules_path") else None
    sigma = Path(args["sigma_path"]) if args.get("sigma_path") else None
    mapping = Path(args["mapping_path"]) if args.get("mapping_path") else None
    extra = args.get("extra_args") or []

    evtx_dir = state.evidence.evtx_dir
    evtx_count = len(list(evtx_dir.rglob("*.evtx")))

    state.hits = []
    state.output_file = ""
    state.report_file = ""
    state.hunt_status = "running"
    state.hunt_started_at = time.time()
    state.hunt_finished_at = None
    state.hunt_error = ""

    state._hunt_task = asyncio.create_task(
        _run_hunt_background(evtx_dir, rules, sigma, mapping, extra)
    )

    return (
        f"Hunt started against {evtx_count} EVTX file(s).\n"
        "Wait 60 seconds, then call hunt_status once to check progress.\n"
        "Do NOT poll hunt_status more than once per 60 seconds — Chainsaw is "
        "CPU-bound and the status will not change faster than that."
    )


async def _run_hunt_background(
    evtx_dir: Path,
    rules: "Path | None",
    sigma: "Path | None",
    mapping: "Path | None",
    extra: list,
) -> None:
    try:
        result: HuntResult = await run_hunt_async(
            evtx_dir, rules_path=rules, sigma_path=sigma,
            mapping_path=mapping, extra_args=extra,
        )
        state.hits = result.hits
        state.output_file = str(result.output_file) if result.output_file else ""
        state.hunt_status = "done"
    except ChainsawError as exc:
        state.hunt_error = str(exc)
        state.hunt_status = "error"
    finally:
        state.hunt_finished_at = time.time()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fmt_elapsed(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    m, s = divmod(seconds, 60)
    return f"{m}m {s}s"


def _hits_summary(hits: list[dict]) -> str:
    counts: dict[str, int] = {}
    for hit in hits:
        key = str(
            hit.get("name")
            or hit.get("rule_name")
            or hit.get("document", {}).get("name", "Unknown")
        )
        counts[key] = counts.get(key, 0) + 1

    lines = ["Top detections:"]
    for rule, count in sorted(counts.items(), key=lambda x: -x[1])[:10]:
        lines.append(f"  {count:>4}x  {rule}")
    if len(counts) > 10:
        lines.append(f"  ... and {len(counts) - 10} more rule(s)")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(prog="chainsawmcp")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="Transport to use. 'streamable-http' exposes an HTTP endpoint for OpenWebUI. (default: stdio)",
    )
    args = parser.parse_args()

    if args.transport == "streamable-http":
        _run_http()
    else:
        _run_stdio()


def _run_stdio() -> None:
    mcp.run()


def require_http_bind_auth(host: str) -> None:
    """Refuse a non-loopback HTTP bind unless CHAINSAWMCP_API_TOKEN is set."""
    if is_loopback_bind_host(host):
        return
    if get_http_api_token():
        return
    raise RuntimeError(
        "Refusing to bind streamable-http to non-loopback host "
        f"{host!r} without CHAINSAWMCP_API_TOKEN. "
        "Set CHAINSAWMCP_API_TOKEN, or bind to 127.0.0.1, ::1, or localhost."
    )


def _split_host_header(host_header: str) -> tuple[str, str | None]:
    """Split a Host header into hostname and optional port."""
    value = (host_header or "").strip()
    if not value:
        return "", None
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return value.lower(), None
        hostname = value[1:end].lower()
        rest = value[end + 1 :]
        port = rest[1:] if rest.startswith(":") else None
        return hostname, port
    if value.count(":") == 1:
        hostname, port = value.rsplit(":", 1)
        if port.isdigit():
            return hostname.lower(), port
    return value.lower(), None


def _origin_allowed(origin: str, allowed_origins: list[str]) -> bool:
    wanted = origin.strip().lower()
    return any(wanted == allowed.strip().lower() for allowed in allowed_origins)


def allowed_http_hosts(bind_host: str, cors_origins: list[str]) -> set[str] | None:
    """Hostnames accepted in the Host header.

    Returns None when the bind is a wildcard address and Host cannot be
    enumerated; Origin checks still apply.
    """
    normalized = normalize_bind_host(bind_host)
    hosts: set[str] = set()
    if is_loopback_bind_host(normalized):
        hosts.update({"127.0.0.1", "localhost", "::1"})
    elif normalized in {"0.0.0.0", "::"}:
        return None
    else:
        hosts.add(normalized)
        hosts.update({"127.0.0.1", "localhost", "::1"})
    for origin in cors_origins:
        hostname = urlparse(origin).hostname
        if hostname:
            hosts.add(hostname.lower())
    return hosts


def bearer_token_matches(authorization: str | None, expected: str) -> bool:
    """Constant-time check of an Authorization: Bearer header."""
    if not authorization or not expected:
        return False
    scheme, _, remainder = authorization.partition(" ")
    if scheme.lower() != "bearer":
        return False
    provided = remainder.strip()
    if not provided:
        return False
    return hmac.compare_digest(
        hashlib.sha256(provided.encode("utf-8")).digest(),
        hashlib.sha256(expected.encode("utf-8")).digest(),
    )


class HostOriginMiddleware:
    """Reject DNS-rebinding Host headers and disallowed Origin values."""

    def __init__(self, app: Any, bind_host: str, cors_origins: list[str]) -> None:
        self.app = app
        self.bind_host = bind_host
        self.cors_origins = list(cors_origins)
        self.allowed_hosts = allowed_http_hosts(bind_host, cors_origins)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        from starlette.datastructures import Headers
        from starlette.responses import Response

        headers = Headers(scope=scope)
        host_values = headers.getlist("host")
        if len(host_values) != 1:
            response = Response("Invalid Host header", status_code=421)
            await response(scope, receive, send)
            return
        hostname, _port = _split_host_header(host_values[0])
        if not hostname:
            response = Response("Invalid Host header", status_code=421)
            await response(scope, receive, send)
            return
        if self.allowed_hosts is not None and hostname not in self.allowed_hosts:
            response = Response("Invalid Host header", status_code=421)
            await response(scope, receive, send)
            return

        origin_values = headers.getlist("origin")
        if len(origin_values) > 1:
            response = Response("Invalid Origin header", status_code=403)
            await response(scope, receive, send)
            return
        if origin_values:
            origin = origin_values[0]
            if not _origin_allowed(origin, self.cors_origins):
                response = Response("Invalid Origin header", status_code=403)
                await response(scope, receive, send)
                return

        await self.app(scope, receive, send)


class BearerAuthMiddleware:
    """Require Authorization: Bearer when CHAINSAWMCP_API_TOKEN is configured."""

    def __init__(self, app: Any, token: str | None, cors_origins: list[str] | None = None) -> None:
        self.app = app
        self.token = token
        self.cors_origins = list(cors_origins or [])

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or not self.token:
            await self.app(scope, receive, send)
            return

        from starlette.datastructures import Headers
        from starlette.responses import Response

        headers = Headers(scope=scope)
        if not bearer_token_matches(headers.get("authorization"), self.token):
            response = Response(
                "Unauthorized",
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


class SessionCleanupMiddleware:
    """Drop per-session analysis state when the SDK ends an MCP session."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        from starlette.datastructures import Headers

        headers = Headers(scope=scope)
        session_id = headers.get("mcp-session-id")
        status_holder = {"code": None}

        async def send_wrapper(message: Any) -> None:
            if message["type"] == "http.response.start":
                status_holder["code"] = message.get("status")
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            status = status_holder["code"]
            if (
                scope.get("method") == "DELETE"
                and session_id
                and isinstance(status, int)
                and 200 <= status < 300
            ):
                drop_session(session_id)
            reap_ended_http_sessions()


def build_http_app(host: str | None = None) -> Any:
    """Build the streamable-http ASGI app with auth, CORS, and Host/Origin checks."""
    from starlette.middleware.cors import CORSMiddleware
    from mcp.server.transport_security import TransportSecuritySettings

    bind_host = host if host is not None else get_http_host()
    cors_origins = get_http_cors_origins()
    token = get_http_api_token()

    allowed_hosts = allowed_http_hosts(bind_host, cors_origins)
    if allowed_hosts is None:
        # Wildcard bind (0.0.0.0 / ::): Host cannot be enumerated. Our
        # middleware still requires a Host header; the SDK Host check is
        # left off so legitimate clients can present the machine hostname.
        transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[],
            allowed_origins=list(cors_origins),
            validate_host=False,
        )
    else:
        transport_hosts: list[str] = []
        for name in sorted(allowed_hosts):
            transport_hosts.append(name)
            transport_hosts.append(f"{name}:*")
            if ":" in name:
                transport_hosts.append(f"[{name}]")
                transport_hosts.append(f"[{name}]:*")
        transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=transport_hosts,
            allowed_origins=list(cors_origins),
        )

    app: Any = mcp.streamable_http_app(
        host=bind_host,
        json_response=False,
        transport_security=transport_security,
        max_sessions=_MAX_HTTP_SESSIONS,
    )
    app = SessionCleanupMiddleware(app)
    app = BearerAuthMiddleware(app, token, cors_origins)
    app = CORSMiddleware(
        app,
        allow_origins=cors_origins,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "Mcp-Session-Id",
            "MCP-Protocol-Version",
            "Last-Event-ID",
        ],
        expose_headers=["Mcp-Session-Id"],
    )
    app = HostOriginMiddleware(app, bind_host, cors_origins)
    return app


def _run_http() -> None:
    import uvicorn

    host = get_http_host()
    port = get_http_port()
    require_http_bind_auth(host)

    starlette_app = build_http_app(host)
    token_configured = get_http_api_token() is not None
    cors_origins = get_http_cors_origins()

    print(f"ChainsawMCP listening on http://{host}:{port}/mcp")
    print("Add this URL to OpenWebUI: Admin → External Tools → Add Server (MCP Streamable HTTP)")
    if token_configured:
        print("HTTP bearer authentication is enabled (CHAINSAWMCP_API_TOKEN).")
    elif is_loopback_bind_host(host):
        print("HTTP bearer authentication is disabled; bound to loopback only.")
    if cors_origins:
        print(f"CORS allowlist: {len(cors_origins)} origin(s) from CHAINSAWMCP_CORS_ORIGINS.")
    else:
        print("CORS allowlist is empty; cross-origin browser access is denied.")
    if is_windows():
        print("  To change host/port (PowerShell): $env:CHAINSAWMCP_HOST='0.0.0.0'; $env:CHAINSAWMCP_PORT='8000'")
    else:
        print("  To change host/port: CHAINSAWMCP_HOST=0.0.0.0 CHAINSAWMCP_PORT=8000 chainsawmcp --transport streamable-http")

    if is_windows():
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    uvicorn.run(starlette_app, host=host, port=port)


if __name__ == "__main__":
    main()
