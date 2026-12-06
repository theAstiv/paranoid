![Paranoid: threat modeling that iterates, with receipts. Self-hosted STRIDE + MAESTRO threat models with a deterministic fallback and a dependency capability engine for npm.](https://raw.githubusercontent.com/theAstiv/paranoid/main/docs/assets/social-preview.png)

# Paranoid

**Open-source, self-hosted, iterative threat modeling powered by LLMs.**

Paranoid takes system descriptions (text, diagrams, or code via context-link) and produces comprehensive STRIDE + MAESTRO threat models through an LLM-powered pipeline with deterministic fallback. Configure 1–15 automated iteration passes, then review threats in a human-in-the-loop approve/reject cycle.

## Features

- **Zero Infrastructure**: SQLite + sqlite-vec. One command: `docker compose up`
- **Multi-Provider LLM**: Anthropic, OpenAI, Ollama (fully local/air-gapped), or AWS Bedrock
- **Dependency Capability Engine**: static-analysis visibility into what an npm dependency can do (network, filesystem, process, dynamic code, native addons), diffed against its own GitHub source — see [below](#dependency-capability-engine)
- **Dual Framework**: STRIDE (traditional) + MAESTRO (AI/ML) — auto-detected or run in parallel
- **DREAD + CVSS Risk Scoring**: automatic 5-dimension DREAD (0–10) and/or a standalone CVSS v3.1 base-score calculator, selectable per run
- **ATT&CK / ATLAS Enrichment**: every threat — LLM-generated, rule-engine, or dependency — is mapped to MITRE ATT&CK/ATLAS techniques (deterministic rule table, pattern-ID regex, or embedding similarity depending on origin), never self-attributed by the LLM
- **Iterative Refinement**: 1–15 configurable iteration passes with gap analysis
- **Pre-flight Gap Check**: before a run, the wizard flags missing authentication, trust-boundary, data-flow and external-system details in the description and assumptions; deterministic checks first, then an optional LLM pass, with a strict mode that blocks the run on error-severity gaps
- **Editable Context**: add, edit or delete assets, flows and trust boundaries on the Results page; edits relink threats and appear in exports. Re-run generates threats from the context as you left it, and Re-extract regenerates it while keeping your edits; to fix the context a CLI run uses, pass `--seeded-assets` / `--seeded-flows`
- **Model Diff**: compare two models by embedding similarity (new / removed / unchanged threats)
- **Model Routing**: per-pipeline-step fast/main model selection (e.g. Haiku for extraction, Sonnet for threat generation); the routed extraction steps cost about two-thirds less ([measured](docs/benchmarks.md#2-model-routing)), and the steps that write the threat text never leave the main model
- **Code-as-Input**: HTTP routes and the most relevant code, extracted by [context-link](https://github.com/context-link-mcp/context-link) 1.5.0+ (`--code /path/to/repo`, or a code source in the web UI)
- **Image-as-Input**: Multiple architecture diagrams per run — up to 5 named views (deployment, data flow, etc.) via a repeatable `-d` on the CLI (`-d arch.png -d flow.mmd`) or the API's `diagrams[]` field, rendered with a proper ELK layout
- **Deterministic Rule Engine**: 362 curated patterns (STRIDE, MAESTRO, OWASP, MITRE ATT&CK/ATLAS, CAPEC, cloud misconfigs) across 16 seed files
- **Export Formats**: JSON, SARIF (GitHub Security), Markdown, PDF
- **Multi-User Collaboration**: Projects with owner/editor/viewer RBAC, threaded comments, assignments, activity log
- **CI/CD Ready**: CLI + GitHub Action with SARIF upload

## Quick Start

```bash
# Install
pip install paranoid-cli

# Configure
paranoid config init

# Run (the examples are in the repo, not the package: clone it, or fetch one)
curl -fsSLO https://raw.githubusercontent.com/theAstiv/paranoid/main/examples/stride-example-api-gateway.md
paranoid run stride-example-api-gateway.md   # saved to the database; add -o threats.json for a file
```

**Docker (web UI + API):**
```bash
git clone https://github.com/theAstiv/paranoid && cd paranoid
cp .env.example .env        # add your API key
mkdir -p data               # must be writable by uid 1000: `sudo chown 1000:1000 data` if yours differs
docker compose up --build   # web UI at http://localhost:8000/app
```

> **Note:** the dependency capability engine, Bedrock, model routing, multiple diagrams, CVSS and ATT&CK/ATLAS mapping need v1.6.0 or later (`pip install "paranoid-cli>=1.6.0"`). The dependency engine also needs [Semgrep](https://semgrep.dev) on `PATH` (`pip install semgrep`); the Docker image includes it.

## Try the full demo (Black Hat India Arsenal 2026)

[`examples/arsenal-deps/`](examples/arsenal-deps/) is "MediaDrop", a fictional image-upload service with 8 real npm dependencies and three diagrams of the same system. Every command below runs against it.

```bash
# 1. Dependency capabilities inside a threat model (heatmap + drift in the web UI)
paranoid run examples/arsenal-deps/description.md \
  --manifest examples/arsenal-deps/package.json \
  --lockfile examples/arsenal-deps/package-lock.json --deps-source both

#    A reconstructed (inert) event-stream-style incident: capability delta + drift, no LLM call
python examples/arsenal-deps/inject_incident.py --source both --no-llm

# 2. Three diagrams, ATT&CK/ATLAS techniques, CVSS next to DREAD
paranoid run examples/arsenal-deps/description.md -n 2 \
  -d examples/arsenal-deps/diagrams/architecture.mmd \
  -d examples/arsenal-deps/diagrams/upload-flow.mmd \
  -d examples/arsenal-deps/diagrams/deployment.png \
  --step-model extract_assets=main --step-model extract_flows=main \
  --scoring-method both

# 3. Iterations + model routing, SARIF for GitHub code scanning
paranoid run examples/arsenal-deps/description.md -n 3 -v \
  --manifest examples/arsenal-deps/package.json \
  --lockfile examples/arsenal-deps/package-lock.json \
  --format sarif -o mediadrop.sarif
```

CLI runs are saved to the local database (`paranoid models list`); start the web UI against the same `DB_PATH` to open them at `http://localhost:8000/app`. Set `ANTHROPIC_EFFORT=medium` for Claude: at the default effort a run takes about three times as long. Measured costs, timings and their sample sizes are in [Benchmarks](docs/benchmarks.md).

**What the dependency engine claims:** capability visibility plus change and discrepancy triage: what a dependency can do, what changed in a release, and what ships in the npm tarball that isn't in the repo. It doesn't claim to catch supply-chain attacks; see [what it does not catch](#dependency-capability-engine).

## Hand off to a coding agent

Export a model as the Markdown report and give it to Claude Code, Cursor or another coding agent as security requirements:

```bash
paranoid models export <model-id> --format markdown -o threats.md
```

This is the ordinary Markdown report, not an agent-specific format: assets, flows and trust boundaries, then each threat with its target, description, DREAD/CVSS score and mitigations. It includes every threat whatever its review status, so remove rejected ones from the file before handing it over. A dedicated format is on the [roadmap](#roadmap).

## Documentation

| Guide | Description |
|-------|-------------|
| [Getting Started](docs/getting-started.md) | Install, configure, and run your first threat model |
| [CLI Reference](docs/cli-reference.md) | All flags, subcommands, and output formats |
| [Configuration](docs/configuration.md) | All environment variables and config options |
| [Web UI Guide](docs/web-ui-guide.md) | Browser interface walkthrough |
| [Authentication](docs/authentication.md) | Multi-user setup, JWT, PATs, RBAC |
| [API Reference](docs/api-reference.md) | REST API — 86 route handlers across 13 route modules, plus `/health` and `/` in `main.py` |
| [GitHub Action](docs/github-action.md) | Automated threat modeling in CI/CD |
| [Architecture](docs/architecture.md) | System design, pipeline, data model |
| [Benchmarks](docs/benchmarks.md) | An 11-model comparison on AWS Bedrock, routing savings per step, multi-diagram extraction, iterations, wall time, reliability and dependency-engine gates — dated, with sample sizes and caveats |
| [Deployment](docs/deployment.md) | Docker, PyPI, binary, production hardening |

**Other docs:**
- [CHANGELOG.md](CHANGELOG.md) — Release history
- [CONTRIBUTING.md](CONTRIBUTING.md) — How to contribute
- [SECURITY.md](SECURITY.md) — Vulnerability reporting policy
- [TESTING.md](TESTING.md) — Testing and CI guide
- [Input-template.md](Input-template.md) — Structured input template reference
- [examples/](examples/) — Working STRIDE and MAESTRO examples

## Dependency capability engine

Static-analysis visibility into what an npm dependency can actually *do* —
network access, filesystem, process spawning, dynamic code, native addons,
and more — compared against its declared GitHub source, so a version bump
that quietly adds a capability shows up before you install it.

```bash
# What can this package do? Fetches npm tarball + GitHub source, runs Semgrep.
paranoid deps scan chalk@5.3.0 --source both

# Did capabilities change between two versions? (this is the *shape* of
# checks that would have caught the real ua-parser-js/event-stream
# supply-chain compromises: a patch release quietly adding a capability
# nothing in the diff would obviously explain. These two specific versions
# are both clean — the actual malicious 0.7.29 was unpublished — this just
# shows the delta computing cleanly against real registry data.)
paranoid deps diff ua-parser-js 0.7.28 0.7.30 --source both

# Sweep every direct dependency in your project's package.json
paranoid deps scan-manifest path/to/your-project/package.json
```

Requires [Semgrep](https://semgrep.dev) on `PATH` (`pip install semgrep`) —
see `SEMGREP_BINARY`, `DEPS_CACHE_DIR`, `DEPS_MAX_TARBALL_MB` in
[Configuration](docs/configuration.md#dependency-capability-engine). Source is
always fetched read-only; nothing scanned is ever executed or installed.

**What `deps scan` reports:** a `CapabilityProfile` per source — categories
(`network`, `filesystem`, `process`, `dynamic_code`, `native_ffi`,
`persistence`, `authentication`, `environment`, `crypto`, `deserialization`,
`build_install`), each backed by file:line evidence and a real source
snippet, plus any `postinstall`/`preinstall` lifecycle hooks.

**What drift signals mean:** with `--source both`, `paranoid deps scan`
compares the npm tarball against the package's own GitHub source for *one*
version, per file. `paranoid deps diff` is a separate comparison — did this
package's capabilities change between two releases — computed from two
tarball scans; with `--source both` it *additionally* reports drift for the
newer version alone, using the same per-file logic described here:

- **matched / explained_by_sourcemap / explained_by_build** — the tarball
  file's capabilities are all accounted for by the corresponding GitHub file,
  a valid source map, or a declared build step. No signal.
- **relocated** (weak, informational) — a capability new to *that* file but
  already present elsewhere in the package. Worth a look, not proof of
  anything.
- **signal** (strong) — a capability novel to the *entire* GitHub-side scan.
  This is the actionable finding: shipped code does something the published
  source doesn't explain anywhere.
- **generated_unverifiable** (informational) — a file declared by the
  package's own **GitHub** manifest (never the tarball's — the tarball is
  attacker-controlled, so trusting its self-declaration would let an
  attacker excuse any file just by listing it) that a non-npm build
  toolchain (e.g. esbuild's Go build, `cargo build.rs`) produces outside of
  `npm run build`. Can't be verified against source either way; never
  contributes a strong signal.
- **unverifiable** — the tarball file's GitHub counterpart couldn't be
  fetched (a skipped symlink, an over-long path). Excused only against the
  package-wide GitHub category set, so a genuinely novel category still
  signals.
- Added `postinstall`/`preinstall` hooks are graded separately: a
  non-allowlisted addition is a strong signal on its own (the
  `ua-parser-js`-shaped compromise, caught without needing a previous
  version to diff against).

**What it does not catch:**

- **Runtime-fetched payloads.** A package that `fetch()`s and `eval()`s a
  remote payload at runtime shows up as a `network`/`dynamic_code`
  capability — the engine flags that the capability exists, not what the
  fetched code will do.
- **Obfuscation beyond the flagged shapes.** The scanner recognizes specific,
  deliberate evasion patterns (aliased `require`/`Function`, concatenated or
  computed property calls, low-level `process.binding`, etc. — see
  `backend/deps/rules/js/dynamic_code.yaml`), not every possible way to hide
  a call. A sufficiently determined, hand-crafted obfuscation can still slip
  past static analysis; this is capability visibility and drift triage, not
  a guarantee of detection.
- **Generated files with no declared build step**, or generated outside a
  recognized non-npm toolchain marker, still count as ordinary shipped code
  and can trip a signal even when they're legitimately build output.
- **Non-JS/TS package ecosystems.** Layer 1 is npm/JS+TS only; PyPI and
  other ecosystems aren't covered yet.

Read this as "here's what changed and what looks unexplained," not
"this dependency is safe" or "this dependency is malicious" — every signal
is meant to be triaged by a person, not acted on automatically.

## Supported platforms

| Platform | PyPI | Docker | Binary |
|----------|------|--------|--------|
| Ubuntu 20.04+ | ✓ | ✓ | ✓¹ |
| macOS 11+ ARM64 | ✓ | ✓ | ✓ |
| Windows 10+ | ✓ | ✓ | ✓ |
| WSL2 | ✓ | ✓ | ✓¹ |

¹ From v1.6.0 (`paranoid-linux-x64`). The v1.5.0 release has no Linux binary: its macOS build overwrote it, as both were named `paranoid`.

Full platform matrix: [docs/deployment.md](docs/deployment.md)

## Development Status

**v1.7.0** — one model, iterated well: every run saves a version you can browse and diff, a Re-run keeps your review decisions and only pays for the steps whose inputs changed, a run survives a reload or a closed tab (and is marked failed, not left running, if the server stops), code context comes from `context-link extract`, the wizard flags inputs that contradict each other, and the generated context diagram can be edited. See the [CHANGELOG](CHANGELOG.md).

**v1.6.3** — the default Anthropic model is `claude-sonnet-5-5` (the old default was retired, so unconfigured runs went rules-only), and the GitHub Action works end to end (`uses: theAstiv/paranoid/action@v1.6.3`).

**v1.6.2** — the GitHub Action runs; every earlier release's Action failed on every run.

**v1.6.1** — security, data-loss and correctness fixes from a full code review: context edits survive Re-extract and Re-run, archived projects are read-only, invite-only registration, PATs kept off git's command line, valid SARIF, direct Anthropic runs working on `anthropic` 2.x, and pinned dependencies for Docker and CI. No new features.

**v1.6.0** — dependency capability engine, multi-user collaboration (accounts, projects, roles), AWS Bedrock, per-step model routing, multiple diagrams with ELK rendering, ATT&CK/ATLAS mapping and CVSS v3.1 scoring. See the [CHANGELOG](CHANGELOG.md).

**v1.5.0** — Non-technical users can open the web app, paste an API key, link a Git repo, and get a threat model — no terminal required.

## Roadmap

**Next: evidence from code.** Threats grounded in what the code does, not only in what the LLM read.

- **SAST on the code source**: run Semgrep (already used by the dependency engine) with open-source rule packs over a linked repository, and attach its findings to threats as evidence.
- **Code on threats**: show the code behind a threat as a snippet with `file:line`.
- **Reachability v2**: which of a dependency's risky capabilities your own code can actually reach, so the heatmap shows what matters.
- **Entry points as attack surface**: the HTTP routes read from code feed asset and flow extraction and the coverage check, not only the code summary.
- **Re-apply review decisions**: a Re-run carries a decision when it regenerates the same threat. A decision it couldn't carry gets listed under "What changed", to apply again in one click.
- **Coding-agent export**: threats written as security requirements and acceptance criteria.

**Later: whole products and organisations.**

- **Product-scope models**: break a product into components, model each one, then combine them, remove duplicates and flag contradictions between components.
- **Technique matrix and kill chains** across a product's components.
- **Org knowledge base**: internal standards, policies and past models as retrieval context.
- **Design documents as input**: PRDs, BRDs and PDFs alongside descriptions, diagrams and code.
- **PyPI ecosystem**: the same capability, drift and delta analysis for Python dependencies.
- **OIDC/SSO federation**, and a CLI and GitHub Action that report to a server.

**Research, alongside.** Each result goes into [docs/benchmarks.md](docs/benchmarks.md) with its date, models and sample size. Real-malware recall is measured: the static engine flags 12 of 20 real malicious npm packages, and every miss is named ([§7.4](docs/benchmarks.md#74-real-malware-recall-2026-10-15)). Next: a larger sample set, and recall again after reachability v2.

**Not planned:** a malware scanner of our own (deobfuscation, a dynamic sandbox); an existing open-source scanner can add signal instead. Also not planned: scaling past one server process with SQLite.

## License

Apache 2.0
