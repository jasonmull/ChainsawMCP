# ChainsawMCP — Security Audit Baseline

Neutral threat model, trust-boundary map, and PR review rubric for ChainsawMCP.
Share this document with every auditor. It describes what to inspect and how to
report. It is not a list of known defects.

Auditors discover issues independently from the code under review. Do not treat
this file as a findings catalogue, and do not assume a control is present or
absent without reading the current tree.

## 1. Architecture and entry points

ChainsawMCP is a Python MCP server that stages forensic evidence, runs the
Chainsaw binary as a subprocess, and returns structured hunt results. The
server makes no LLM calls. The connected MCP client performs analysis.

### Transports

| Entry | Module | Notes |
|---|---|---|
| `stdio` | `src/chainsawmcp/server.py` (`_run_stdio`) | Default. Local MCP client speaks JSON-RPC on stdin/stdout. |
| `streamable-http` | `src/chainsawmcp/server.py` (`_run_http`) | HTTP MCP endpoint mounted for remote or OpenWebUI-style clients. Bind host/port come from `CHAINSAWMCP_HOST` / `CHAINSAWMCP_PORT`. |

CLI: `chainsawmcp` or `python -m chainsawmcp.server`, with `--transport stdio|streamable-http`.

### Detached hunt runner

`start_hunt` and `start_bulk_hunt` spawn `python -m chainsawmcp.monitor` as a
detached process (`src/chainsawmcp/chainsaw.py`, `src/chainsawmcp/monitor.py`).
The monitor stages evidence, runs Chainsaw, writes job state under the jobs
directory, and may POST a completion webhook. The monitor outlives the MCP
session.

### Evidence staging

`src/chainsawmcp/evidence.py` accepts an EVTX directory or an E01/Ex01 image.

- Linux: rootless extraction via `pytsk3`, with Sleuth Kit CLI (`fls`, `icat`,
  `mmls`) as fallback. No FUSE mount.
- Windows: Arsenal Image Mounter (`aim_cli.exe`) mounted read-only.

Background jobs write staged EVTXs under `<jobs_dir>/<job_id>/evtx/`.

### Environment installer

`src/chainsawmcp/setup.py` (`setup_environment` tool) installs Chainsaw and
Sigma rules. It may clone GitHub repositories, download a GitHub release
tarball, invoke `cargo`, and write `~/.chainsawmcp/config.json`. Install
directories can be supplied as tool arguments.

### MCP tool and prompt surface

Registered in `src/chainsawmcp/server.py`:

- Tools: `prepare_evidence`, `start_hunt`, `start_bulk_hunt`,
  `load_hunt_results`, `chainsaw_report`, `get_detections`, `get_hit`,
  `get_report_spec`, `build_incident_report`, `validate_report`,
  `setup_environment`
- Prompt: `incident_report_format`

Supporting modules auditors should read when a PR touches them:
`jobs.py`, `chainsaw.py`, `config.py`, `report.py`, `report_spec.py`,
`report_markdown.py`, `report_validate.py`, `audit.py`.

Optional client adapters live in `extras/` (OpenWebUI filter and pipe). They
call the MCP/mcpo surface; they are not the server process.

## 2. Trust boundaries and untrusted inputs

Treat the following as untrusted unless a PR proves otherwise.

### Adversary-controlled forensic artifacts

- E01/Ex01 disk images and the filesystems inside them
- EVTX payloads, including command lines, script blocks, and other EventData
- Filenames, directory names, and metadata recovered from inside an image
- Split-image segment files presented as a set

The server later feeds event-log text to an MCP client that can invoke tools.
A path or argument that looks analyst-supplied may have been influenced by
prompt injection from evidence content.

### MCP tool arguments

Any value that arrives over MCP, including:

- Evidence paths (`path`, `paths`)
- Rule, Sigma, and mapping paths
- `extra_args` passed through to Chainsaw
- `job_id`, `hit_ids`, report `path`, pagination and filter fields
- `setup_environment` install directories (`chainsaw_dir`, `sigma_dir`)
- `output_format` and other free-form strings

### HTTP callers and headers

On `streamable-http`, every request, header, origin, and session identifier is
untrusted. CORS configuration, bind address, authentication, and session
isolation are in scope.

### Local process environment and config

Environment variables and `~/.chainsawmcp/config.json` select binaries, rule
paths, case/jobs/output directories, webhook URL, and HTTP bind settings.
A PR that newly trusts these values, or that writes them from MCP input, needs
review.

### External network endpoints

- GitHub Releases API and release asset downloads (`setup.py`)
- `git clone` of Chainsaw and SigmaHQ repositories
- Optional hunt-completion webhook (`CHAINSAWMCP_WEBHOOK_URL`)
- Any other outbound HTTP a PR introduces

### On-disk job and report artifacts

Job JSON, hunt results, provenance files, staged EVTXs, and generated reports
are written by this server but can be tampered with on disk between hunt and
load. Integrity checks and citation resolution are in scope when those paths
change.

## 3. Security invariants and audit focus areas

Verify these on every PR that touches the relevant code. A finding requires
evidence from the diff or the surrounding code, not from this checklist alone.

### Subprocess safety

- External programs are invoked with argv lists, never `shell=True` or
  `os.system`
- Untrusted strings are not interpolated into a shell command
- Flag injection via `extra_args`, paths, or other MCP arguments is considered
- Timeouts exist for hunts, clones, downloads, and builds
- Detached spawn does not inherit unnecessary file handles or a shell
- Binary paths come from configuration, not from unvalidated MCP strings used
  as executables

### Path confinement and symlink safety

- MCP-supplied identifiers (`job_id`, report names, similar keys) are matched
  against an on-disk listing; the path is taken from the matching entry
- Caller strings are compared, not joined onto a directory
- Evidence extraction uses basenames (or equivalent) so image-internal names
  cannot escape the staging directory
- Archive extraction (release tarballs) cannot write outside the install dir
- Symlinks, `..`, absolute paths, and Windows path variants are considered
- Tools that read a caller-specified file and reflect content back are treated
  as disclosure primitives if confinement fails

`prepare_evidence`, `start_hunt`, and `start_bulk_hunt` accepting arbitrary
local evidence paths is a product requirement in local analyst use. Other path
arguments are expected to be confined. See section 4.

### Bounded resources and staging limits

- Per-file and aggregate extraction sizes are bounded
- Directory walk depth and file counts cannot grow without limit
- Hunt, download, and clone operations have timeouts
- Pagination and `get_hit` batch sizes remain bounded
- Staging writes stay inside the job or case directory

### HTTP transport security

When a PR touches `streamable-http` or related config, verify:

- Bind address (loopback vs all interfaces)
- Authentication or an explicit, documented absence of authentication
- CORS origins, methods, and exposed headers
- Session isolation between HTTP clients
- TLS termination assumptions if the server is reachable off-host

### Forensic integrity

- Original evidence is opened read-only; the server does not modify images or
  source EVTX files
- Provenance records the command, versions, and SHA-256 of hunt output
- `hit_id` annotation remains a reproducible derivation from raw output
- Server-rendered report sections (2, 3, 4, 5, 9) stay deterministic and are
  not silently replaceable by model text
- `validate_report` still resolves citations against hash-verified hunt output
- Timestamps in reports, provenance, and audit logs remain ISO-8601 UTC

### Supply-chain hygiene

When a PR touches downloads, clones, or installs:

- Release and clone URLs are the intended upstreams
- Redirects, asset selection, and architecture matching are reviewed
- Extracted archives are confined and skip non-regular members
- Checksums or equivalent integrity checks are considered for downloaded
  binaries
- The installer does not escalate privileges silently
- Persisted config cannot redirect later hunts to an unexpected binary without
  operator intent

### Webhooks and outbound requests

- Webhook URLs are constrained (scheme, destination) before case data is sent
- Failures are recorded rather than silently dropped
- New outbound calls do not leak evidence to unintended hosts

## 4. Intentional design choices and out-of-scope noise

Do not file these as findings unless a PR changes the behaviour or a concrete
exploit crosses a trust boundary the design does not accept.

- **Arbitrary local evidence paths in stdio mode.** DFIR analysts point
  `prepare_evidence` / `start_hunt` / `start_bulk_hunt` at images and EVTX
  trees anywhere on the analyst workstation. That is required product
  behaviour for local use, not path traversal by itself.
- **Mocked unit tests.** `pytest` mocks Chainsaw, TSK, and related
  subprocesses. Tests are not required to ship a Chainsaw binary, E01 image,
  or live GitHub install.
- **No server-side LLM.** Absence of model calls, API keys, or enrichment is
  intentional.
- **Detached monitor.** Hunts run outside the MCP request lifetime so large
  evidence sets do not hit client timeouts.
- **`--skip-errors` always on.** Corrupt EVTXs are skipped so one bad file
  does not abort a hunt; skipped files are expected to be observable in logs.
- **Read-only evidence, writable case dir.** Staging copies and reports are
  written under the case/jobs directories. Writes to original evidence paths
  are not acceptable.
- **`setup_environment` network access.** First-run install clones or
  downloads Chainsaw and Sigma from their public upstreams. That network use
  is intentional; integrity and confinement of those operations are still in
  scope.
- **Optional webhook.** Completion notification is opt-in via environment
  configuration.
- **OpenWebUI extras.** `extras/` adapters are optional client-side helpers,
  not additional server listeners, unless a PR changes that.
- **Informational Chainsaw hits.** High volumes of low-severity detections are
  a property of the ruleset, not a server defect.
- **Coverage limited to EVTX.** Registry, MFT, prefetch, and similar artifacts
  are out of scope for this server.

Style nits, missing comments, and speculative issues without a concrete
failure path are out of scope.

## 5. Standardized review output contract

Use this contract so results from different auditors can be compared.

### Severity rubric

| Severity | Meaning |
|---|---|
| **Critical** | Unauthenticated or evidence-driven remote code execution, arbitrary file write/read across the host, or silent evidence tampering that breaks chain of custody, with a concrete path. |
| **High** | Reliable compromise of a trust boundary: command injection, path escape, auth bypass on HTTP, supply-chain substitution of the Chainsaw binary, or report/provenance forgery that validation would accept. |
| **Medium** | Exploitable weakness with constraints (local attacker, authenticated HTTP, specific config) such as flag injection, unbounded resource use, or webhook/SSRF with case-data exposure. |
| **Low** | Defense-in-depth gap with limited impact, or a hardening miss that does not by itself cross a trust boundary. |
| **Info** | Observation, intentional behaviour worth recording, or a question that needs operator context. Not a defect unless paired with a higher finding. |

### Required evidence per finding

Every finding must include all of the following:

1. **Severity** — one of Critical, High, Medium, Low, Info
2. **Title** — short, specific
3. **File path** — exact path in the repository
4. **Symbol and line** — function, method, or constant, and line number(s)
5. **Failure path** — concrete exploit or failure sequence: untrusted input →
   missing or broken check → impact
6. **Minimal fix** — the smallest change that would close the issue
7. **Confidence** — High / Medium / Low, based on whether the path was traced
   in the current tree

### No-speculation rule

- Report only issues supported by the code under review.
- Do not invent CVEs, assume missing controls without reading the file, or
  treat this document's checklist items as confirmed bugs.
- Do not file "might be vulnerable if…" without a traced path.
- If a control cannot be verified, say so as Info with the files inspected,
  rather than guessing a severity.
- Do not copy findings from memory of other projects or from earlier reviews
  unless the current tree still contains the same code path.

### Suggested report shape

```text
## Summary
<one paragraph: scope reviewed, counts by severity>

## Findings
### [Severity] Title
- File: path/to/file.py
- Symbol: function_name (lines N–M)
- Failure path: ...
- Minimal fix: ...
- Confidence: High|Medium|Low

## Out of scope / intentional
<items from section 4 that were considered and dismissed>

## Not verified
<areas the auditor could not inspect>
```

If there are no findings, say so explicitly and list the files and invariants
that were checked.
