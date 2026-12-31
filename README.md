# FORGE: Autonomous Open-Source Contribution Engine

[![Release](https://img.shields.io/badge/release-v0.2.0--beta.1-orange)](https://github.com/thisisanimesh01/FORGE/releases/tag/v0.2.0-beta.1)
[![CI](https://github.com/thisisanimesh01/FORGE/actions/workflows/ci.yml/badge.svg)](https://github.com/thisisanimesh01/FORGE/actions/workflows/ci.yml)
[![Python 3.11–3.13](https://img.shields.io/badge/python-3.11%20%E2%80%93%203.13-blue)](https://www.python.org/)
[![Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

FORGE is a supervised beta CLI for inspecting repositories, investigating defects, and preparing verified fixes for GitHub. It automates discovery, reproduction, and repair while the operator selects the defect and explicitly authorizes publication.

## Core capabilities

- **Repository intelligence** maps files, symbols, and architecture.
- **Evidence-grounded discovery** checks candidate defects against repository evidence and rejects unsupported claims.
- **Interactive selection** presents a numbered list with confirmed defects ranked ahead of speculative findings.
- **Automated reproduction and repair** uses a reproducible failure and root-cause evidence to generate a targeted patch.
- **Docker-isolated regression verification** compares pre-patch reproduction with post-patch checks.
- **GitHub contribution workflow** creates authorized pull requests and monitors CI, maintainer feedback, and readiness.

## Quick start

Install Python 3.11–3.13, pipx, Git, GitHub CLI (`gh`), Docker, and Ollama. Start Docker and Ollama. The pinned install below uses Python 3.13 and installs package version `0.2.0b1` globally for your user.

```bash
pipx install --python python3.13 \
  "git+https://github.com/thisisanimesh01/FORGE.git@v0.2.0-beta.1"
```

Build the Python 3.11 runner with pytest and check it with networking disabled.

```bash
docker build -t forge-runner:py311 - <<'DOCKERFILE'
FROM python:3.11-slim
RUN python -m pip install --no-cache-dir pytest==9.2.0
DOCKERFILE
docker run --rm --network none forge-runner:py311 python -m pytest --version
ollama pull qwen2.5:3b
```

Create the configuration directory and merge these settings into `~/.forge/.env`, preserving any other entries.

```bash
mkdir -p ~/.forge
```

```dotenv
FORGE_LLM_PROVIDER=ollama
FORGE_LLM_MODEL=qwen2.5:3b
FORGE_PROVIDER_MODELS='{"ollama":"qwen2.5:3b"}'
FORGE_DOCKER_IMAGE=forge-runner:py311
```

```bash
chmod 600 ~/.forge/.env
forge doctor
gh auth login
```

FORGE stores state in `~/.forge/forge.sqlite3` by default. To migrate a legacy database, finish any active runs and back up the source first. The migration copies the legacy database, preserves the source, and refuses to overwrite an existing destination. If a state database already exists, keep it and use `--destination` with a separate, unused path to preserve both databases.

```bash
forge db migrate-state /path/to/legacy/forge.sqlite3
```

## Usage

```bash
forge ~/Desktop/repository-name
forge ~/Desktop/repository-name --dry-run
```

Select a defect by number. FORGE attempts reproduction and shows the proposed patch and verification results when it can verify a repair. Review the repository's contribution policy and the exact patch before approving its digest-bound publication plan. If publication succeeds, FORGE displays the PR URL. Use `--dry-run` to prepare the contribution without writing to GitHub. Use `forge contribution-monitor --help` for follow-up monitoring.

## Architecture

```mermaid
flowchart TD
    A[Acquire and index repository] --> B[Discover and rank candidates]
    B --> C{Grounded evidence?}
    C -->|No| X[Reject or record unresolved outcome]
    C -->|Yes| D[Operator selects numbered defect]
    D --> E{Docker reproduction confirms failure?}
    E -->|No| X
    E -->|Yes| F[Analyze root cause and generate patch]
    F --> G{Isolated regression verification passes?}
    G -->|No| X
    G -->|Yes| H[Review patch and contribution policy]
    H --> I{Eligible and digest approved?}
    I -->|No or dry run| J[Keep report local]
    I -->|Yes| K[Publish GitHub PR and show URL]
    K --> L[Monitor CI and maintainer feedback]
```

## Verified engineering evidence

| Check | Observed result |
| --- | --- |
| Offline release regression suite | 2,386 passed, 15 skipped, 0 failed |
| Dedicated security suite | 27 passed |
| Genuine Docker acceptance | 6/6 passed with `forge-runner:py311` |
| Release CI | Python 3.11, 3.12, and 3.13 passed |
| Installed-release inspection of pytest | 274 Python files analyzed in 26.75 seconds. The run accepted 0 findings and rejected 1 unsupported claim. |
| [Deterministic Docker fixture benchmark](docs/benchmarks/repair_docker_offline.json) | 11/11 expected outcomes matched in 60.01 seconds. The benchmark uses deterministic fixture patches and real Docker checks. |

The orchestration demo in `scripts/demo_e2e.py` uses simulated adapters to exercise the workflow state machine. The Docker acceptance suite and Docker fixture benchmark execute real container checks. The fixture score measures expected outcomes across the benchmark, including cases where a repair should be withheld.

The supervised live acceptance run published an [unmerged textops PR in a public fixture repository](https://github.com/thisisanimesh01/forge-textops-acceptance/pull/1). The repository was subsequently archived. GitHub currently returns 404 for this historical link.

## Security and limitations

- Inference defaults to local Ollama. Cloud inference through Gemini, Groq, or DeepSeek requires explicit authorization.
- FORGE treats repository content as untrusted. Repository-controlled tests execute inside Docker with network isolation, while host credentials stay outside the runner. If Docker is unavailable, runtime verification is skipped and the workflow cannot publish a verified repair.
- Findings and repairs require evidence. PR publication requires explicit approval tied to the reviewed plan digest. FORGE never merges contributions automatically.
- Deep semantic analysis focuses on Python. Repair depends on reproducible evidence, supported tooling, and repository policy. Arbitrary repositories may yield no verified repair. The published acceptance evidence covers a controlled fixture, with no claim of accepted third-party contributions.

## Technology stack

Python, Pydantic, Typer, Rich, SQLite, Docker, Ollama, GitHub API, and GitHub Actions.

## Release status and documentation

The v0.2 development scope is complete. [v0.2.0-beta.1](https://github.com/thisisanimesh01/FORGE/releases/tag/v0.2.0-beta.1) is a supervised beta intended for operator-reviewed contributions.

- [Operator guide](docs/OPERATOR_GUIDE.md)
- [Security threat model](docs/SECURITY_THREAT_MODEL.md)
- [Benchmark results](docs/benchmarks)
- [Apache 2.0 license](LICENSE)
