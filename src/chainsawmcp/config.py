"""Configuration and environment handling."""

import json
import os
import platform
from pathlib import Path


def get_config_path() -> Path:
    return Path.home() / ".chainsawmcp" / "config.json"


def load_saved_config() -> dict:
    """Load persisted config written by setup_environment."""
    try:
        return json.loads(get_config_path().read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_config(updates: dict) -> None:
    """Merge updates into the persisted config file."""
    p = get_config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    existing = load_saved_config()
    existing.update(updates)
    p.write_text(json.dumps(existing, indent=2), encoding="utf-8")


def get_ollama_base_url() -> str:
    return os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")


def get_ollama_model() -> str:
    return os.environ.get("OLLAMA_MODEL", "foundationsec:8b")


def get_chainsaw_binary() -> Path:
    """Return the Chainsaw binary path. Precedence: env var → saved config → PATH."""
    override = os.environ.get("CHAINSAW_BIN")
    if override:
        return Path(override)
    saved = load_saved_config().get("chainsaw_bin")
    if saved:
        return Path(saved)
    name = "chainsaw.exe" if platform.system() == "Windows" else "chainsaw"
    return Path(name)


def get_rules_path() -> Path | None:
    """Precedence: env var → saved config → None."""
    val = os.environ.get("CHAINSAW_RULES")
    if val:
        return Path(val)
    saved = load_saved_config().get("rules_path")
    return Path(saved) if saved else None


def get_sigma_path() -> Path | None:
    """Precedence: env var → saved config → None."""
    val = os.environ.get("CHAINSAW_SIGMA")
    if val:
        return Path(val)
    saved = load_saved_config().get("sigma_path")
    return Path(saved) if saved else None


def get_mapping_path() -> Path | None:
    """Precedence: env var → saved config → None."""
    val = os.environ.get("CHAINSAW_MAPPING")
    if val:
        return Path(val)
    saved = load_saved_config().get("mapping_path")
    return Path(saved) if saved else None


def get_hunt_timeout() -> int:
    """Seconds before giving up on a chainsaw hunt subprocess. Override with CHAINSAW_TIMEOUT."""
    try:
        return int(os.environ.get("CHAINSAW_TIMEOUT", "1800"))
    except ValueError:
        return 1800


def get_case_dir() -> Path:
    """Case root directory. All generated artifacts are written under this path.

    Protocol SIFT standard: launch Claude Code from within /cases/[CASE_ID]/ — cwd resolves
    correctly with no explicit configuration needed. Set CHAINSAWMCP_CASE_DIR only when
    launching from outside the case directory (e.g. Claude Desktop, OpenWebUI).
    """
    val = os.environ.get("CHAINSAWMCP_CASE_DIR")
    return Path(val) if val else Path.cwd()


def get_analysis_dir() -> Path:
    """Intermediate data: job state, raw hunt results, EVTX staging. Under <case_dir>/analysis/."""
    return get_case_dir() / "analysis"


def get_exports_dir() -> Path:
    """Structured exports: CSVs, extracted registry keys, super-timelines. Under <case_dir>/exports/."""
    return get_case_dir() / "exports"


def get_reports_dir() -> Path:
    """Final forensic reports and audit logs. Under <case_dir>/reports/."""
    return get_case_dir() / "reports"


def get_output_dir() -> Path:
    """Directory where hunt reports are written. Override with CHAINSAW_OUTPUT_DIR."""
    val = os.environ.get("CHAINSAW_OUTPUT_DIR")
    return Path(val) if val else get_reports_dir()


def get_jobs_dir() -> Path:
    """Directory where detached hunt job state and results are stored. Override with CHAINSAWMCP_JOBS_DIR."""
    val = os.environ.get("CHAINSAWMCP_JOBS_DIR")
    return Path(val) if val else get_analysis_dir()


def get_webhook_url() -> str | None:
    """Webhook URL to POST when a detached hunt completes. Set CHAINSAWMCP_WEBHOOK_URL.

    Only https:// URLs are accepted — webhook payloads include hunt summaries
    (case data) and must not travel in plaintext. Non-https values are ignored.
    """
    url = os.environ.get("CHAINSAWMCP_WEBHOOK_URL")
    if not url:
        return None
    if not url.lower().startswith("https://"):
        return None
    return url


def webhook_url_rejected() -> str | None:
    """Return the configured webhook URL if it was set but rejected (non-https), else None."""
    url = os.environ.get("CHAINSAWMCP_WEBHOOK_URL")
    if url and not url.lower().startswith("https://"):
        return url
    return None


def get_batch_size() -> int:
    try:
        return int(os.environ.get("ENRICHMENT_BATCH_SIZE", "20"))
    except ValueError:
        return 20


def get_http_host() -> str:
    return os.environ.get("CHAINSAWMCP_HOST", "127.0.0.1")


def get_http_port() -> int:
    try:
        return int(os.environ.get("CHAINSAWMCP_PORT", "8000"))
    except ValueError:
        return 8000


_LOOPBACK_BIND_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def normalize_bind_host(host: str) -> str:
    """Return a lowercase bind host with IPv6 brackets stripped."""
    value = (host or "").strip().lower()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    return value


def is_loopback_bind_host(host: str) -> bool:
    """True only for 127.0.0.1, ::1, or localhost."""
    return normalize_bind_host(host) in _LOOPBACK_BIND_HOSTS


def get_http_api_token() -> str | None:
    """Bearer token for streamable-http. Empty or unset means auth is off.

    The token value is never logged by callers.
    """
    val = os.environ.get("CHAINSAWMCP_API_TOKEN")
    if val is None:
        return None
    token = val.strip()
    return token or None


def get_http_cors_origins() -> list[str]:
    """Explicit CORS origin allowlist from CHAINSAWMCP_CORS_ORIGINS.

    Comma-separated. Empty or unset denies cross-origin browser access.
    """
    raw = os.environ.get("CHAINSAWMCP_CORS_ORIGINS", "")
    origins: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        origin = part.strip()
        if not origin:
            continue
        key = origin.lower()
        if key in seen:
            continue
        seen.add(key)
        origins.append(origin)
    return origins


def is_windows() -> bool:
    return platform.system() == "Windows"
