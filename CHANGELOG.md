# Changelog

## 2026-12-30

### Fixed
- **An advisory database outage was reported as "no known advisories".** Those dependencies are now marked not checked, at low risk or above.
- `--fail-on-critical` exits 3 when anything could not be checked.
- The fixed version could be a git commit hash, or belong to a different release line.
- Two versions of the same package were collapsed into one, which could hide the vulnerable one.
- Repositories that could not be read were left out without a word. They are listed as errors.

### Changed
- Withdrawn model names removed from the README.

### Security
- GitHub Actions are pinned to commit hashes, and workflows run with read-only tokens unless a job needs more.
- The dependency lock file is committed, checked in CI and refreshed.

## [0.1.0] - 2026-07-26

### Added
- Transport-agnostic triage engine: parse, enrich, assess, score
- Python (requirements.txt, pyproject.toml) and Node (package.json) parsers
- PyPI and npm registry clients for version currency
- OSV.dev client for deterministic vulnerability advisories
- Deterministic risk engine with a security floor and independent staleness signal
- Optional LLM migration narrative with fallback chain and graceful degradation
- Delta state store: reports what changed since the last run
- JSON event payload and markdown report emitters
- GitHub org/user and local directory manifest discovery
- Two schedulers: GitHub Actions cron and APScheduler daemon
- Config/posture layer with auditable egress surface
- 51 tests, all offline
