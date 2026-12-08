# repo-security-review

A Claude Code **skill** that runs a full, multi-phase security review of a code repository — secret scanning, architecture and threat analysis, dependency CVEs, OWASP code review, and independent validation — then writes a single markdown report. Each phase runs as an isolated subagent, and findings pass through a finder → judgment trust boundary before they reach the report.

Built primarily for **pre-release reviews and periodic security audits** — the kind of deep, full-repo pass you run before a major release or on a recurring schedule. It also has a lightweight `--pr` mode, which makes it practical to wire into a **CI pipeline** for per-PR checks without paying the cost of a full scan on every push.

Works on a single repo or across multiple microservices, has a dedicated mode for auditing third-party/open-source tools before adopting them, and a fast diff-scoped mode for reviewing a single pull request without scanning the whole repo first.

> Full specification: [SKILL.md](SKILL.md). For a detailed walkthrough of the design, see [docs/how-it-works.md](docs/how-it-works.md).

---

## Installation

**Requirements:** [Claude Code](https://claude.com/claude-code), `git`, `bash` (macOS or Linux; on Windows use WSL), and `python3`/`pip3`. `npm` is used for `npm audit` on Node repos when present.

Skills live under `~/.claude/skills/`. Clone the repo there so updates are a `git pull` away:

```bash
mkdir -p ~/.claude/skills
git clone https://github.com/Consensys/repo-security-review ~/.claude/skills/repo-security-review
```

Install the external scanners the phases use (`gitleaks`, `osv-scanner`, `semgrep`, `jq`, `curl` for `--verify-deployment`, and optionally `docker` for `--runtime`):

```bash
bash ~/.claude/skills/repo-security-review/scripts/setup.sh
```

The script installs the scanners it can via `brew`, `go`, `pip3` or a release download (also the optional `pip-audit`, `grype` and `poetry` for Python/Java repos). On Debian/Ubuntu it uses `sudo apt-get` for `jq`. Anything the script installs itself is pinned to a reviewed version (`go install`, `pip3`) and release downloads (`gitleaks`, `osv-scanner`, `grype`, `jq`) are checked against SHA-256 values stored in the script and installed to `~/.local/bin`, so a tampered download is refused. `brew`/`apt`/`yum` install their own latest versions. Semgrep rule packs are fetched from the Semgrep registry unpinned. `docker` and `playwright`+Chromium are check-only — it reports whether they're present but never installs them. A missing tool just degrades the matching phase; a failing phase never aborts the pipeline.

**Optional browser checks.** XSS/CSRF/clickjacking verification (`--runtime`) and the browser recheck for `--verify-deployment` use headless Chromium automatically, no separate flag. To enable it:

```bash
pip3 install playwright --break-system-packages && playwright install chromium
```

**Verify the install.** Start a new Claude Code session and run:

```text
/repo-security-review --help
```

**Update.** `cd ~/.claude/skills/repo-security-review && git pull`, then re-run `setup.sh` in case new tools were added.

**CI.** `--pr` mode works in CI (see the sample command below). The job needs the Claude Code CLI installed and `ANTHROPIC_API_KEY` set in its environment.

**Alternative.** `scripts/repo-security-review-command.md` can be saved as `.claude/commands/repo-security-review.md` in a project to use it as a slash command instead. It still needs the rest of this directory (`references/`) reachable from that project.

---

## Usage

In any Claude Code session (CLI or Desktop), point the skill at a local repo path:

```text
/repo-security-review /path/to/repo
```

### Sample commands

```text
# Skip phases you don't need, copy the report somewhere
/repo-security-review /path/to/repo --skip secrets,dependencies --output ~/reports/myapp

# Generate and keep a PoC script for confirmed findings (not executed)
/repo-security-review /path/to/repo --poc

# Dynamically verify eligible findings against Docker — strengthens/softens
# verdicts; tool (curl vs. headless browser) chosen automatically per finding
# type. Exploit is discarded after use — add --poc to also keep it in pocs/
/repo-security-review /path/to/repo --runtime

# CI / headless — PR-diff review, no full-repo scan needed first
/repo-security-review . --pr origin/main --output ./pr-security-report --yes

# Threat-model interview (writes threat-model.md with a diagram, calibrates severity),
# and verify the real deployment is auth-gated
/repo-security-review /path/to/repo --threat-model --verify-deployment https://app.example.com

# Reuse a saved threat model without prompts (CI / --pr)
/repo-security-review . --threat-model docs/threat-model.md --yes

# Dynamically verify AND keep the PoC scripts (including any XSS/CSRF/
# clickjacking findings, browser-driven automatically)
/repo-security-review /path/to/repo --runtime --poc

# Multi-repo — analyze several services, get a system-level report
/repo-security-review --repos ~/svcs/auth,~/svcs/gateway,~/svcs/users --output ~/reports/my-system

# Vendor audit — is this third-party/open-source tool safe to adopt internally?
/repo-security-review /path/to/vendor-tool --vendor --output ~/reports/vendor-tool

# PR review — diff-scoped, no full-repo scan required first
/repo-security-review /path/to/repo --pr main...feature/add-export
```

### Flags

| Flag | Default | Effect |
|------|---------|--------|
| `--repos <paths>` | none | Comma-separated repo paths → multi-repo mode (adds cross-service topology + synthesis). |
| `--skip <phases>` | none | Comma-separated: `secrets`, `architecture`, `dependencies`, `owasp`, `skill-security`, `validation`. |
| `--output <dir>` | none | Copy the report and PoC scripts into this directory after the run (created if needed). |
| `--poc` | off | Opt-in: persist the constructed exploit for each finding Phase 5 confirms (including reduced-confidence ones) as a durable script under `pocs/`. Independent of `--runtime` — doesn't execute anything by itself. Without it, no files are written under `pocs/`. No effect in `--pr` mode; forced off in `--vendor` mode. |
| `--runtime` | off | Opt-in: dynamically verify eligible findings against the app stood up in Docker (curl or headless browser, chosen automatically per finding type). A clean result can strengthen or soften the verdict. No longer implies `--poc` — the exploit is discarded after use unless `--poc` is also set. No effect in `--pr` mode; ignored in `--vendor` mode. |
| `--vendor` | off | Third-party adoption audit. Skips secrets/dependencies, forces PoC generation off, ignores `--runtime`, pins every phase to the Standard tier (Sonnet family, never Opus), auto-runs Phase 4b (LLM/AI skill security) when skill/agent files are present, and produces an adoption-risk report (verdict + conditions + "what it does" + adopter-side controls). Validation still runs. |
| `--pr <base>...<head>` | none | PR review mode. Reviews only a pull request's diff — no full-repo scan needed first. `--pr <base>` is shorthand for `<base>...HEAD`. Pins to the Standard tier (Sonnet family), writes `pr-report.md`. `--poc`, `--runtime` and `--verify-deployment` have no effect here. Mutually exclusive with `--repos` and `--vendor`. Needs the base branch's history available locally to compute the diff — a shallow/single-branch checkout (GitHub Actions' default) isn't enough; fetch full history (`fetch-depth: 0`) plus the base ref explicitly (`git fetch origin <base>`) before running in CI. |
| `--threat-model [path]` | none | Opt-in threat-modeling interview. Asks four questions (who can reach the system, which adversaries matter, what it trusts, what to protect), then writes `.security-review/threat-model.md` — system overview, a Mermaid diagram of components, entry points and trust boundaries, adversaries, assets, and threat paths linked to findings — plus `threat-model.json` with your answers. The Reach answer also calibrates severity: answering only "this machine" softens severity by −2 tiers for findings with a genuine network entry point (code-level findings like a hardcoded secret are not softened); any other answer keeps the pessimistic default, and the skill overrides a "local" claim if the code shows the service is published. Adversaries/Trust/Assets only steer the analysis — they never lower a severity. `--threat-model <path>` reloads a saved `threat-model.md`/`.json` without asking (required with `--yes`; in `--pr` mode only this form applies). Replaces the old `--local` flag. |
| `--verify-deployment <url>` | none | Opt-in: send one live, passive HTTP check to a real deployment URL so Phase 5 derives `auth_required_to_reach` from an actual observation (login/SSO redirect, WAF challenge) instead of a declared claim. Also collects a few cheap TLS/security-header posture checks (HSTS/CSP/cookie flags, negotiated TLS version+cipher, weak-protocol acceptance) that corroborate matching Phase 4 findings — not a Qualys-style grading pass, just ground truth for existing findings. If the gating check is inconclusive, automatically escalates to a headless-browser recheck (no separate flag). Gated behind confirmation prompt(s) (`--yes` auto-confirms). Writes `deployment-verification.json`. No effect in `--pr` mode or when `validation` is skipped. |
| `--yes` | off | Non-interactive / CI mode — auto-confirms every gate: the `--output` copy, the `--runtime` Docker gate, the `--verify-deployment` gate (including its browser-escalation prompt), and the pure-skill-repo auto-skip. Path-safety checks on `--output` still apply. Aborts if no repo path or `--repos` is given. |
| `--cost` | off | Write `.security-review/cost-report.md` — duration and estimated token consumption for every phase that ran (and named subphases, e.g. 3b, Phase 5's Exploit Construction/Dynamic Verification parts).|
| `--phase2-model <family>` | `opus` | Model family for Phase 2, the architecture analysis: `opus` (default), `sonnet`, `haiku`, `fable` or `mythos`. Family aliases only — no version pinning or exact model IDs. An explicit choice is never silently substituted; the run aborts if that family is unavailable. `fable` and `mythos` are never defaults or fallbacks — only used when you pick them. No effect in `--vendor` or `--pr` mode. |
| `--skill-security` | off | Opt-in: run Phase 4b (LLM/AI skill security) on a mixed repo that also contains a `SKILL.md`/`.claude/commands/`. Without it, a mixed repo never runs Phase 4b by default — just having those files present isn't reason enough, since ordinary `CLAUDE.md`/`AGENTS.md` docs are common in AI-assisted projects. Redundant on a repo that's *entirely* skill/agent content (Phase 4b auto-runs there regardless) and in `--vendor` mode (already auto-runs it). |
| `--help` | — | Show usage. |

**Skip cascades** (applied silently): `--skip owasp` also skips `validation` (nothing left to validate); `--skip validation` means `--poc` and `--runtime` both have no effect (no findings to construct an exploit for); `--skip architecture` also skips `skill-security`. On a repo that is entirely skill/agent content, Phases 3, 4 and 5 are auto-skipped and Phase 4b runs instead (after a confirmation, or automatically with `--yes`). `--vendor` forces skip of `secrets` and `dependencies`, and forces PoC generation off regardless of `--poc`. In `--pr` mode the same skip names apply but target its own steps instead of numbered phases, and `architecture` cannot be skipped (its diff-scoped context is load-bearing for every other step); `--poc`/`--runtime` have no effect in `--pr` mode.

### Output

Working artifacts go to `<repo>/.security-review/` (per-phase JSON, `final-report.md`, plus `threat-model.md`/`threat-model.json` with `--threat-model`, `pocs/` only when `--poc` is set, `cost-report.md` with `--cost`, `deployment-verification.json` with `--verify-deployment`); `--output` copies the report + PoCs out. In multi-repo mode, start from `system-report.md` in the output directory. In `--pr` mode, artifacts use `pr-`-prefixed filenames (`pr-findings.json`, `pr-validated.json`, `pr-report.md`) so they never collide with a prior or later full scan's output in the same repo.

---

## Phase flow

```mermaid
flowchart TD
    Start([/repo-security-review &lt;repo&gt;/]) --> P1

    subgraph FINDER["FINDER LAYER (sequential subagents)"]
        P1[Phase 1 · Secret Scanning<br/>gitleaks + grep]
        P2a[Phase 2a · Tech Stack Detection<br/>standard-tier model<br/>manifest/grep extraction, not judgment]
        TS[(tech-stack.json)]
        P2[Phase 2 · Architectural Analysis<br/>deep-tier model · extended thinking<br/>reads tech-stack.json from Phase 2a]
        P3[Phase 3 · Dependency CVEs<br/>osv-scanner]
        P3b[Phase 3b · Reachability Validation]
        P4[Phase 4 · OWASP Code Scan<br/>semgrep + LLM]
        P4b[Phase 4b · LLM / AI Skill Security<br/>standard-tier model<br/>auto-activated for pure skill repos<br/>opt-in via --skill-security for mixed repos]

        P1 --> P2a
        P2a --> TS
        TS --> P2
        P2 --> P3
        TS -. also read by .-> P3
        P3 --> P3b
        P3b --> P4
        TS -. also read by .-> P4
        TS -. skill_files .-> P4b
        P4 --> P4b
    end

    P4b -. file path only .-> P5
    P2 -. file path only .-> P5

    subgraph JUDGMENT["JUDGMENT LAYER (isolated context)"]
        P5[Phase 5 · Validate + PoC<br/>merges + validates Phase 4 findings<br/>and standalone Phase 2 findings<br/>verdict: Confirmed / Needs Review / Rejected<br/>PoCs persisted only with --poc<br/>optional Docker runtime via --runtime]
    end

    P1 --> R[Phase 6 · Report Builder]
    P2 --> R
    P3b --> R
    P4b --> R
    P5 --> R
    R --> Out([final-report.md: Findings + Needs Review + False Positives, plus pocs/])

    classDef finder fill:#eef6ff,stroke:#5b8def,color:#1a1a1a
    classDef judgment fill:#fff4e6,stroke:#e0883a,color:#1a1a1a
    classDef report fill:#e8f5e9,stroke:#5a9a5a,color:#1a1a1a
    classDef store fill:#f5f5f5,stroke:#888,color:#1a1a1a,stroke-dasharray: 3 3
    class P1,P2a,P2,P3,P3b,P4,P4b finder
    class P5 judgment
    class R report
    class TS store
```

> The diagram shows the single-repo pipeline. `--repos` adds Phase 0 (topology) before it and Phase 7 (cross-repo synthesis) after it; `--pr` replaces Phases 1–6 with a single diff-scoped review step.
