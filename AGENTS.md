# ChainsawMCP — Agent Guide

Vendor-agnostic instructions for any coding agent working in this repository.
This file is the single canonical project context. Do not add a `CLAUDE.md` shim.

## What this is

ChainsawMCP is an MCP server that wraps [Chainsaw](https://github.com/WithSecureLabs/chainsaw)
for Windows Event Log hunting. The server stages evidence, runs Chainsaw, and
returns structured findings. The MCP client supplies all reasoning.

**The server makes no LLM calls.** Do not add server-side model calls under any
framing (enrichment, summarisation, confidence scoring, auto-report). The client
is the LLM. That is a deliberate design choice, not a gap to fill.

Detection logic belongs to the Chainsaw binary. Do not reimplement Chainsaw in
Python, and do not substitute model inference for Chainsaw output.

## Stack

- Python 3.11+, MCP SDK, stdio (default) or streamable-http transport
- Chainsaw invoked as a subprocess (`chainsaw` on Linux, `chainsaw.exe` on Windows)
- Optional: `pytsk3` / Sleuth Kit CLI for Linux E01 extraction; Arsenal Image
  Mounter (`aim_cli.exe`) on Windows
- Tests: `pytest` with mocked subprocesses; a Chainsaw binary is not required

## Evidence handling (Protocol SIFT)

Evidence is strictly read-only. Never write to `/cases/` evidence trees, `/mnt/`,
`/media/`, or any `evidence/` directory. Original images and EVTX files must
remain immutable for chain of custody.

Two input types:

1. **EVTX directory** — a folder of `.evtx` files ready for Chainsaw
2. **E01 / Ex01 disk image** — extract EVTXs first; multi-segment images
   (`.E01`, `.E02`, …) are opened from the first segment

Linux E01 staging is rootless: `pytsk3` first, then Sleuth Kit CLI (`fls` /
`icat` / `mmls`) as fallback. Do not use `ewfmount` or `ntfs-3g`. Windows uses
Arsenal Image Mounter read-only. Always clean up mounts.

Background hunts stage EVTXs to `<jobs_dir>/<job_id>/evtx/<source_stem>/`, not
system temp. The detached `chainsawmcp.monitor` process performs E01 extraction
so MCP tool calls are not blocked on large images.

## Case directory and artifacts

`CHAINSAWMCP_CASE_DIR` defaults to the process cwd. Protocol SIFT launches from
`/cases/[CASE_ID]/`. Generated artifacts stay under that root:

- `./analysis/` — job state, raw Chainsaw output, EVTX staging,
  `chainsaw_provenance.json`, `forensic_audit.log`, `agent_execution.jsonl`
- `./exports/` — structured exports
- `./reports/` — hunt reports and incident reports

## Cross-platform rules

- Use `pathlib.Path`. Never hardcode path separators or binary names.
- Detect Windows vs Linux with `platform.system()`.
- Arsenal Image Mounter is Windows-only; `pytsk3` / Sleuth Kit CLI are the Linux
  E01 path.

## MCP surface

`src/chainsawmcp/server.py` registers **11 tools** and **1 prompt**.

| Tool | Purpose |
|---|---|
| `prepare_evidence` | Synchronous E01/EVTX staging for inspection (prefer `start_hunt` for large images) |
| `start_hunt` | Detached hunt against one EVTX dir or E01; returns a job id immediately |
| `start_bulk_hunt` | Detached hunt against multiple sources under one job id |
| `load_hunt_results` | Load a completed job into the session; includes provenance |
| `chainsaw_report` | Severity summary; `output_format` `text` or `json` |
| `get_detections` | Drill-down by rule/severity; JSON mode is paginated |
| `get_hit` | Resolve cited `hit_id`s to raw records and the output SHA-256 |
| `get_report_spec` | Canonical nine-section incident report spec (stateless) |
| `build_incident_report` | Write `reports/incident_report.md` + `.json` with server sections filled |
| `validate_report` | Check a finished report against the spec and resolve every cited `hit_id` |
| `setup_environment` | Install Chainsaw and Sigma rules; persist paths to `~/.chainsawmcp/config.json` |

Prompt: `incident_report_format` — same spec as `get_report_spec`, for clients
that support MCP prompts.

`chainsaw_hunt` and `hunt_status` are not registered. Hunts run detached via
`python -m chainsawmcp.monitor`.

## Design invariants

### No server-side LLM calls
The MCP client performs all analysis. The server only mounts, extracts, hunts,
formats, and validates.

### Subprocess isolation
Invoke Chainsaw, Sleuth Kit, git, cargo, and Arsenal Image Mounter with **argv
lists**. Never pass `shell=True`. Never interpolate untrusted strings into a
shell command. Keep timeouts on long-running subprocesses (`CHAINSAW_TIMEOUT`,
default 1800s). `--skip-errors` is always passed to Chainsaw.

Chainsaw CLI flags change across versions. Before adding a flag, verify it
against the installed binary's `--help`. Sigma rules require `--mapping`; a
Sigma hunt without a mapping must fail loudly rather than return zero hits.

### Path confinement
Never join a value that arrived over MCP onto a filesystem path. Match it
against the on-disk listing and build the path from the matching entry, so the
caller's string is only ever compared. `jobs._job_dir()` and `validate_report`
do this.

A containment check (`resolve()` + `is_relative_to()`) is weaker: it can still
leave a tainted value in the path expression, and CodeQL treats `Path.resolve()`
as a sink. `prepare_evidence`, `start_hunt`, and `start_bulk_hunt` take
arbitrary evidence paths by design (they must reach the evidence). Every other
MCP path argument must be confined.

The server feeds adversary-authored event-log text to a client that can call
these tools, so a path argument is reachable by prompt injection, not only by
the analyst.

### Server-owned report format and `hit_id` integrity
The incident report structure lives in `report_spec.py` and is served to every
client. Do not add a report template to a client, skill, or prompt. If the
format changes, change `report_spec.py`.

Sections 2 (MITRE ATT&CK), 3 (Timeline), 4 (IOCs), 5 (Accounts and Systems),
and 9 (Evidence & Provenance) are rendered deterministically in Python from
hunt output. Never ask a model to write or rewrite them. Only sections 1, 6, 7,
and 8 are model-authored, and they go in the marked slots.

Every detection carries a unique `hit_id`. A claim that cannot resolve through
`get_hit` is unsupported. `validate_report` must keep checking structure, filled
slots, UTC timestamps, citation coverage, and that every cited `hit_id` exists
in the hash-verified hunt output.

### Provenance and timestamps
Every hunt writes `chainsaw_provenance.json` beside `hunt_results.json`. The
record includes the exact command, Chainsaw version, SHA-256 of the output, and
a UTC completion time. Raw Chainsaw output is snapshotted to
`hunt_results.raw.json` before `hit_id` annotation; both files are hashed.

All timestamps in generated reports, provenance, job state, and audit logs must
be ISO-8601 UTC (e.g. `2026-06-07T14:30:00Z`). Never use local time.

`load_hunt_results` surfaces provenance into the session so it travels with
findings. Every MCP tool call appends one JSON line to
`analysis/agent_execution.jsonl`.

### Async handlers
MCP tool handlers are async. Do not call blocking I/O (`subprocess.run`, large
walks, E01 extraction) directly in a handler. Use `asyncio.to_thread()` or the
detached monitor.

### JSON parsing
`_parse_output()` accepts a JSON array or newline-delimited JSON and silently
drops non-JSON lines (Chainsaw progress output). Preserve that resilience.

## Tests

Run `pytest` from the repo root. The suite mocks Chainsaw and TSK subprocesses;
do not require a real Chainsaw binary, E01 image, or network install in unit
tests. Add or update mocked tests for any behaviour change.

## What not to do

- Do not make server-side LLM calls
- Do not invoke subprocesses through a shell
- Do not join an MCP-supplied value onto a path; resolve it through the listing
- Do not rewrite Chainsaw detection logic
- Do not hardcode paths or binary names
- Do not write to original evidence
- Do not use local time in reports or audit logs
- Do not add Chainsaw flags without checking `--help`

## Project structure

```
ChainsawMCP/
├── AGENTS.md
├── SECURITY_AUDIT.md
├── README.md
├── pyproject.toml
├── src/chainsawmcp/
│   ├── server.py           # MCP entry point, tools, prompt, transports
│   ├── evidence.py         # EVTX staging and E01 extraction
│   ├── chainsaw.py         # Chainsaw argv builder and detached spawn
│   ├── monitor.py          # Detached hunt runner
│   ├── jobs.py             # Disk-persisted job state and listing-match paths
│   ├── setup.py            # Chainsaw / Sigma installer
│   ├── report.py           # Hunt summary and detection formatting
│   ├── report_spec.py      # Canonical incident report spec
│   ├── report_markdown.py  # Deterministic Markdown for server sections
│   ├── report_validate.py  # Report conformance and hit_id checks
│   ├── audit.py            # Per-tool JSONL execution log
│   └── config.py           # Env/config handling
├── tests/
├── skills/evtx-analysis/   # On-demand analysis skill
└── extras/                 # Optional OpenWebUI filter and pipe
```

## Session startup

1. Confirm Windows or Linux (binary names and E01 tooling differ).
2. Identify whether the change is a feature, bug fix, or refactor.
3. Run `pytest` before and after the change.
