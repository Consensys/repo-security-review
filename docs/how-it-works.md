# Agentic security review for your own repositories: how repo-security-review works

`repo-security-review` is a Claude Code skill that runs a full security review of a code repository and writes one markdown report. It is built on a single idea: a model that finds problems should never be the one that decides whether they are real. Candidate findings are produced by one set of isolated subagents, then re-derived from scratch by a separate judge, and only the survivors reach the report, each carrying its evidence.

This document explains how the pipeline is put together, what each stage does and why, how severity is decided, how the skill protects itself and your machine while it runs, and where it is weak. For flags and installation, see the [README](../README.md); for the exact instructions each subagent receives, see [SKILL.md](../SKILL.md) and [references/](../references/).

**Contents**

1. [Introduction](#introduction)
2. [What you get](#what-you-get)
3. [Architecting the pipeline](#architecting-the-pipeline)
   - [Tech stack detection](#tech-stack-detection)
   - [Architectural analysis and deployment context](#architectural-analysis-and-deployment-context)
   - [Secrets](#secrets)
   - [Dependencies: CVEs, reachability and priority](#dependencies-cves-reachability-and-priority)
   - [Code-level hypothesis generation](#code-level-hypothesis-generation)
   - [Validation: the judgment layer](#validation-the-judgment-layer)
   - [Dynamic verification and proof of concept](#dynamic-verification-and-proof-of-concept)
   - [Severity calibration](#severity-calibration)
   - [The report](#the-report)
4. [Designing for trust](#designing-for-trust)
5. [Four ways to run it](#four-ways-to-run-it)
6. [Models and cost](#models-and-cost)
7. [Measuring success](#measuring-success)
8. [Limitations](#limitations)
9. [Getting started](#getting-started)
10. [Conclusion](#conclusion)

---

## Introduction

Two kinds of tool dominate automated code security today, and both disappoint in the same way. Static analyzers match patterns and report everything that looks like a problem, so teams learn to ignore them. Language-model reviewers read code with real understanding, but they are confident by default: they will describe a vulnerability in fluent detail whether or not the input can reach it, and a long list of plausible findings costs a reviewer as much time as a long list of noisy ones.

`repo-security-review` treats this as an orchestration problem rather than a model problem. The skill splits a review into narrow stages that each run as an isolated subagent, separates **finders** from the **judge**, and makes the judge's job adversarial: it receives a finding as "untrusted input from a potentially over-confident finder" and has to reproduce the data flow, hunt for mitigations the finder missed, and check whether the code is even part of the shipped product before it will say a finding is real. Context the code cannot supply, such as who can reach the system and whether login actually gates it, is collected from the owner or observed from the live deployment instead of guessed.

The result is meant for two kinds of use. Its primary home is the **pre-release review and the periodic audit**: a deep, whole-repository pass you run before a major release or on a schedule. It also has a lightweight **pull-request mode** that reviews only a diff and is practical to run in CI. A **vendor mode** audits third-party software before you adopt it, and a **multi-repo mode** reviews a set of services together.

We are describing the design in enough detail that you can judge it, adapt it, or argue with it.

---

## What you get

A run produces a working directory, `<repo>/.security-review/`, whose centrepiece is `final-report.md`. The report is organised around a deliberate order: what to act on now, what to chase next, and what to stop worrying about.

| Section | What it holds |
|---|---|
| **Summary** | A short risk posture, a severity count table, and a **Fix immediately** list (Priority P0 only). |
| **Exposed Secrets** | Hardcoded credentials found in the tree or git history, values redacted. Omitted if none. |
| **Findings** | Fully confirmed findings, sorted by priority then severity. Each has a location, a code excerpt, a description, impact, remediation, and, when requested, a PoC. |
| **Needs Review** | Real but unresolved findings, in four labelled parts (see [The report](#the-report)). |
| **False Positives** | Findings the judge rejected, each with the reason. Always shown, because a visible rejection log is what lets a reader trust the survivors. |
| **Skipped Phases** | Anything that did not run, and why. |

Optional artefacts sit next to it: `context.json` when you supply deployment context, `pocs/` when you ask for proof-of-concept scripts, `deployment-verification.json` when you point the skill at a live URL, and `cost-report.md` when you ask where the tokens went.

---

## Architecting the pipeline

The pipeline has a finder layer, a judgment layer, and a report builder. Everything in the finder layer is allowed to be wrong in the direction of over-reporting; the judgment layer exists to remove those errors.

```mermaid
flowchart TD
    classDef finder fill:#eef6ff,stroke:#5b8def,color:#1a1a1a
    classDef judge fill:#fff4e6,stroke:#e0883a,color:#1a1a1a
    classDef report fill:#e8f5e9,stroke:#5a9a5a,color:#1a1a1a
    classDef opt fill:#f5f5f5,stroke:#888,color:#1a1a1a,stroke-dasharray: 3 3
    subgraph FINDER["Finder layer - isolated subagents"]
        P1["Phase 1<br/>Secrets"]:::finder
        P2A["Phase 2a<br/>Tech stack"]:::finder
        P2["Phase 2<br/>Architecture analysis"]:::finder
        P3["Phase 3 and 3b<br/>Dependencies and reachability"]:::finder
        P4["Phase 4<br/>OWASP code analysis"]:::finder
        P4B["Phase 4b<br/>LLM and agent security"]:::opt
    end
    subgraph JUDGE["Judgment layer - isolated context"]
        P5["Phase 5<br/>Independent validation"]:::judge
    end
    P6["Phase 6<br/>Report"]:::report
    P1 --> P2A --> P2 --> P3 --> P4 --> P4B
    P4B -->|"file paths only"| P5
    P5 --> P6
    P1 --> P6
    P3 --> P6
```

*Figure 1: The pipeline. Dashed boxes are conditional. Phases 0 and 7 add cross-repo topology and synthesis in multi-repo mode.*

Three properties of this layout matter more than any individual stage.

**Each stage is a separate agent with a narrow job.** A single agent asked to "review this repo" tries to hold the tech stack, the auth model, every dependency and every route in one context, and gets worse at all of them. Narrow stages stay inside a context they can actually use.

**Stages hand each other files, not conversation.** The orchestrator never reads a phase's findings into its own memory. It passes the *path* of the previous phase's JSON to the next subagent, which reads it itself. This keeps the orchestrator small and, more importantly, makes the trust boundary between finders and judge structural rather than aspirational (see [Designing for trust](#designing-for-trust)).

**Model effort is spent where judgment is.** Only Phase 2, the architecture analysis, runs on the deep-reasoning tier. Extraction-style stages (tech stack, secrets, CVE parsing, report assembly) and the validation stage run on the standard tier. See [Models and cost](#models-and-cost).

### Tech stack detection

Phase 2a reads the manifests and a bounded set of files and writes `tech-stack.json`: languages, frameworks, package ecosystems and lockfiles, and a set of capability flags such as `has_database`, `has_deserialization`, `has_external_http_calls` and `is_api_only`. These flags gate later work. A repository with no database is never scanned for SQL injection; one with no outbound HTTP is never scanned for SSRF. Gating uses a *fail-safe* rule: a check is skipped only on a confident negative, so an ambiguous repository gets the check rather than losing it.

The same stage builds a **surface map** that classifies directories as production, test, fixture, example or demo, with a confidence level. The validator later uses it to avoid spending effort on code that never ships. It also decides whether the repository is a pure skill or agent repository, which switches on a specialised analysis described below.

### Architectural analysis and deployment context

Phase 2 is the one stage that runs on the deep tier with extended reasoning. It reads the security-relevant files in full and analyses design rather than lines: trust boundaries, the authentication and authorization model, sensitive data flow, third-party integrations, infrastructure configuration, missing controls, and session and token handling. It must account for every security-relevant file, listing what it read in full, what it read in chunks, and what it skipped and why, so a reader can see the review's coverage rather than assume it.

One output is easy to overlook and does a lot of work later: `auth_coverage`, a map of which route patterns are public and which are protected. The validator uses it to decide whether a finding sits behind a login.

**Opt-in deployment context.** Some of what decides a finding's real severity cannot be read from code, and the development team is the one who knows it. With `--context`, the skill asks two questions before it starts, and takes design documents as arguments rather than as a question:

```mermaid
flowchart LR
    classDef q fill:#eef6ff,stroke:#5b8def,color:#1a1a1a
    classDef out fill:#e8f5e9,stroke:#5a9a5a,color:#1a1a1a
    classDef steer fill:#f5f5f5,stroke:#888,color:#1a1a1a
    Q1["Exposure<br/>local, public, or<br/>public and authenticated"]:::q --> CAL["Severity calibration"]:::out
    Q2["Deployed URL"]:::q --> LIVE["Live deployment check<br/>after confirmation"]:::out
    Q3["Attached documents<br/>ADR, threat model<br/>passed as arguments"]:::q --> P2["Phase 2 reads them<br/>as context"]:::steer
    LIVE --> CAL
    P2 -->|"contradicting evidence"| CAL
```

*Figure 2: The context questions. Only exposure can change a severity, and the code and the live check can overrule it.*

The design is deliberately asymmetric. A team's statements are useful but unverifiable, and a wrong "this is localhost only" would silently hide a real flaw. So only the exposure answer can change severity, and only toward *less* severe. "Localhost only" softens findings that have a network entry point; "public" changes nothing; "public but authenticated" enables the authentication boundary gate only when no live check ran and Phase 2 finds protected routes in the code. A live check, when one runs, always wins, and Phase 2 drops either claim if the code contradicts it: a hosting configuration that publishes a "local" service, or an application where every route is public despite the "authenticated" claim.

The deployed URL is not contacted silently. It triggers the live deployment check described below, behind a confirmation prompt that `--yes` auto-accepts.

The attached documents are context, not evidence. Phase 2 reads an ADR or a threat model the team wrote, records what it claims about authentication, trust boundaries and out-of-scope areas, and tests each claim against the code. A document helps decide where to look first; it can never lower a severity, reject a finding, or end the search. Phase 4 deliberately ignores the documents so its code analysis stays independent of what the team believes about its own design. The validator uses a verified claim only as a lead for its mitigation hunt, re-reading the control in code, and treats a claim the code contradicts as a signal that the finding is real. The final report gets a short "Documentation vs. Code" section listing the document claims that were contradicted by the code or could not be verified; claims that checked out are not listed. The skill does not generate a threat model: that is a design artifact the development team owns, so the right input is theirs. Documents are passed as `--context adr.md threat-model.md` or `@`-attached to the command, and may live outside the repo. A saved `context.json` can be reloaded with `--context saved.json`, which is how CI and PR runs use it without prompting.

### Secrets

Phase 1 combines `gitleaks`, run over the working tree and the git history, with pattern searches. Any exposed secret is reported at the top priority regardless of context, because a leaked credential needs rotating no matter how the application is deployed. Values are redacted before the agent sees them: gitleaks runs with redaction and grep output passes through a masking filter, so the report names where a secret is, never what it is. Secrets never go through the validation stage; the scanners' evidence is the evidence.

### Dependencies: CVEs, reachability and priority

Phase 3 finds known vulnerabilities in dependencies and Phase 3b asks the question scanners usually skip: does this application actually exercise the vulnerable code?

Scanning starts with `osv-scanner` across all lockfiles, supplemented by `npm audit`, `pip-audit` or `grype` where the ecosystem warrants it. Results are merged by advisory alias, not just CVE ID, so advisories that have no CVE (GitHub advisories, malicious-package notices) are kept. Each finding is then enriched with an **EPSS** score (the modelled likelihood of exploitation) and membership in the **CISA KEV** catalog (observed exploitation in the wild).

Reachability is assessed per finding. The analysis first classifies how the package arrives, since a vulnerable package the application never imports directly is usually transitive, and "I found no import" proves nothing about transitive code. That classification comes from the lockfile itself (a bundled helper parses `package-lock.json`, `yarn.lock` and `pnpm-lock.yaml`), so it works on a fresh clone with no install; package-manager tools are only a second choice, and "could not be determined" is reported only when neither answers. It then searches for import and call sites and traces them toward an entry point that can receive untrusted input. The result is reachable, unreachable, or indeterminate, and the rules are asymmetric by design: anything incomplete defaults to indeterminate, which keeps the severity. Absence of evidence from a bounded search is not treated as evidence of absence.

```mermaid
flowchart TD
    classDef start fill:#eef6ff,stroke:#5b8def,color:#1a1a1a
    classDef p0 fill:#fde2e2,stroke:#c0392b,color:#1a1a1a
    classDef p1 fill:#fff4e6,stroke:#e0883a,color:#1a1a1a
    classDef p2 fill:#fffbe6,stroke:#c9a400,color:#1a1a1a
    classDef p3 fill:#e8f5e9,stroke:#5a9a5a,color:#1a1a1a
    CVE["CVE with EPSS, KEV, reachability"]:::start --> KEV{"In KEV?"}
    KEV -->|"yes, reachable"| A0["P0"]:::p0
    KEV -->|"yes, unreachable"| A1["P1"]:::p1
    KEV -->|"yes, indeterminate"| A2["P2"]:::p2
    KEV -->|"no"| R{"Reachability"}
    R -->|"reachable"| RP["P0 or P1 or P2<br/>by severity, EPSS, entry point"]:::p1
    R -->|"indeterminate"| IND["P2, severity kept"]:::p2
    R -->|"unreachable"| UN["Downgrade by EPSS<br/>P2 or P3"]:::p3
```

*Figure 3: How a dependency CVE becomes a priority. Indeterminate results never produce P0 or P1.*

The rules behind the figure:

| Condition | Effective severity | Priority |
|---|---|---|
| In KEV and reachable | CVSS, floor HIGH | P0 |
| In KEV and unreachable | CVSS, floor HIGH | P1 |
| In KEV and indeterminate | CVSS, floor HIGH, with a warning | P2 |
| Reachable, EPSS at least 0.7 | CVSS | P0 if critical or high, else P1 |
| Reachable, EPSS below 0.7 | CVSS | P0 if critical with an unauthenticated entry point; P1 if critical or high; else P2 |
| Indeterminate | CVSS, with a warning | P2 |
| Unreachable, EPSS at least 0.7 | CVSS, held | P2 |
| Unreachable, EPSS at least 0.1 | One level down | P2 |
| Unreachable, EPSS below 0.1 | One or two levels down | P3 |

Two choices are worth defending. KEV outranks everything because it records exploitation that has already happened. High EPSS does *not* override a confident "not used here": EPSS is an internet-wide estimate, so it can hold a severity in place but cannot make an unused library an emergency. A two-level downgrade is allowed only when unreachability is structural, for example every dependency path is development-only, or the analysis is high-confidence.

### Code-level hypothesis generation

Phase 4 looks for OWASP Top 10 and, for API projects, OWASP API Top 10 issues. It starts from the applicability matrix built in Phase 2a, seeds the search with `semgrep` rules scoped to the detected stack, and then reads the code. Injection-class findings require a **source-to-sink trace**: the finding must show where untrusted input enters, each hop, and where it lands, with file and line at each step. A pattern match without a trace is a lead, not a finding.

Two finalization steps address recall and trust in negatives. The **sibling-family sweep** takes every confirmed sink and greps the same pattern across the whole family of files that share its directory or naming convention, since a vulnerable idiom in one handler usually recurs in its siblings. And a class-level **confident negative**, "no SSRF here", may be recorded only when the files examined cover the family breadth the claim needs; otherwise the negative is reported as unverified.

When a repository is itself a skill, agent or prompt collection, Phase 4b replaces code analysis with an analysis of instruction files against the OWASP LLM Top 10. It runs automatically whenever Phase 2a finds a genuine skill, subagent definition, slash command or Claude Code plugin — in a pure skill repository or alongside application code. Files that only brief a coding assistant, such as `AGENTS.md` or `CLAUDE.md`, do not trigger it.

### Validation: the judgment layer

Phase 5 is where false positives die. It runs as a separate agent with no access to the finders' reasoning. It treats every candidate as untrusted input, and it merges two sources: Phase 4's findings and any standalone architectural finding from Phase 2 that Phase 4 did not rediscover, de-duplicating the ones that match so each issue is validated once.

```mermaid
flowchart TD
    classDef gate fill:#fff4e6,stroke:#e0883a,color:#1a1a1a
    classDef step fill:#eef6ff,stroke:#5b8def,color:#1a1a1a
    classDef out fill:#e8f5e9,stroke:#5a9a5a,color:#1a1a1a
    C["Candidate finding"]:::step --> SG{"Surface gate<br/>test, fixture, example, demo?"}:::gate
    SG -->|"yes, high confidence"| SNP["SURFACE_NOT_PRODUCTION"]:::out
    SG -->|"no"| V1["Reproduce the data flow<br/>independently"]:::step
    V1 --> V2["Hunt for mitigations<br/>the finder missed"]:::step
    V2 --> V3["Type-specific checks"]:::step
    V3 --> V4["Assess exploitability"]:::step
    V4 --> BG{"Boundary gate<br/>behind a login?"}:::gate
    BG -->|"yes, no bypass"| BNC["BOUNDARY_NOT_CROSSED"]:::out
    BG -->|"no"| DEC{"Decision"}:::gate
    DEC --> CONF["CONFIRMED"]:::out
    DEC --> LOW["CONFIRMED_LOW_CONFIDENCE"]:::out
    DEC --> FP["FALSE_POSITIVE"]:::out
    DEC --> NR["NEEDS_RUNTIME or<br/>NEEDS_EXTERNAL_VERIFICATION"]:::out
```

*Figure 4: Validation of one finding. Gates fire early so no effort is spent proving what does not matter.*

The steps, in order:

- **Surface gate.** If the file lives in test code, fixtures, an example app or a demo with high confidence, the finding is recorded as `SURFACE_NOT_PRODUCTION` immediately. This is not a false positive: the code *is* vulnerable, it just is not part of what ships.
- **Independent reproduction.** The validator re-reads the source and re-traces the data flow without relying on the finder's summary.
- **Mitigation hunt.** It looks for equivalent controls elsewhere in the call chain that the finder did not see: middleware, framework defaults, validation in a different file.
- **Type-specific verification.** Different vulnerability classes get different checks. A cookie-flag or weak-TLS finding, for example, is cross-checked against what the live deployment actually sends.
- **Boundary gate.** If a live check classified the deployment as gated behind authentication, and the finding's entry point is protected with no bypass, the finding becomes `BOUNDARY_NOT_CROSSED`: real code, but not reachable by an unauthenticated attacker.

Each finding ends in one status, and each status maps to exactly one report tier, which Phase 6 reads and never re-derives:

```mermaid
flowchart LR
    classDef conf fill:#e8f5e9,stroke:#5a9a5a,color:#1a1a1a
    classDef rev fill:#fffbe6,stroke:#c9a400,color:#1a1a1a
    classDef rej fill:#fde2e2,stroke:#c0392b,color:#1a1a1a
    classDef na fill:#f5f5f5,stroke:#888,color:#1a1a1a
    S1["CONFIRMED"]:::conf --> T1["Findings"]:::conf
    S2["CONFIRMED_LOW_CONFIDENCE"]:::rev --> T2["Needs Review<br/>Part A"]:::rev
    S3["NEEDS_EXTERNAL_VERIFICATION<br/>NEEDS_RUNTIME<br/>PENDING_CROSS_REPO"]:::rev --> T3["Needs Review<br/>Part B"]:::rev
    S4["SURFACE_NOT_PRODUCTION"]:::rev --> T4["Needs Review<br/>Part C"]:::rev
    S5["BOUNDARY_NOT_CROSSED"]:::rev --> T5["Needs Review<br/>Part D"]:::rev
    S6["FALSE_POSITIVE"]:::rej --> T6["False Positives"]:::rej
    S7["MERGED"]:::na --> T7["Folded into the finding it duplicates"]:::na
```

*Figure 5: From validation status to report section.*

A design decision here is easy to miss. `CONFIRMED_LOW_CONFIDENCE`, a finding that is real but whose exploitability is uncertain, does **not** appear in Findings. It renders in Needs Review with its full write-up and PoC plus a one-line statement of what is uncertain. Priority labels, and therefore the Fix immediately list, are assigned only to fully confirmed findings, so an uncertain finding can never be mistaken for an urgent one.

### Dynamic verification and proof of concept

Static validation can leave a finding unresolved, or resolved with moderate confidence. Two opt-in flags add evidence, and they are deliberately independent.

`--runtime` stands the application up in Docker (using the project's own setup, or a synthesized Dockerfile as a fallback) and executes a constructed exploit against it. The tool is chosen automatically per finding type. Findings whose truth is observable in an HTTP response (SQL injection, IDOR, SSRF, command injection, broken authentication) use `curl`. Findings that only make sense in a browser (XSS, CSRF, clickjacking) use an ephemeral headless Chromium, because a reflected payload proves nothing until it actually executes. Findings that code settles conclusively, such as a hardcoded secret or a missing header, never trigger dynamic work at all, and Docker starts only if at least one finding needs it.

A clean dynamic result can promote or demote a verdict, but never straight to rejection: if static analysis said "vulnerable" and a clean test disagreed, the finding moves to `NEEDS_RUNTIME` for a human to reconcile. An environment failure, such as a build that does not start, changes nothing. It is not evidence either way.

`--poc` persists the constructed exploit as a script under `pocs/` for a human to keep or re-run later. Without it, the exploit used by `--runtime` is written to a scratch path and deleted, and no `pocs/` directory is created. PoC scripts never contain real secrets; credentials are replaced with labelled placeholders.

A deployed URL given through `--context` adds a separate, lighter kind of evidence. The skill sends one passive HTTP request to the real deployment, observes whether the site is gated by a login or SSO redirect or fronted by a WAF challenge, and, if that is inconclusive, escalates to a headless-browser recheck after its own confirmation. In the same visit it records cheap TLS and header facts: HSTS, CSP, cookie flags, the negotiated protocol and cipher, whether a legacy protocol is accepted. These are used only to corroborate or contradict matching findings. They are not a grading scan.

### Severity calibration

A CVSS-style base severity assumes the worst case. The skill reports a **contextual severity** that is never higher than that base, computed once, in Phase 5, from two independent axes:

```mermaid
flowchart LR
    classDef src fill:#eef6ff,stroke:#5b8def,color:#1a1a1a
    classDef ax fill:#fff4e6,stroke:#e0883a,color:#1a1a1a
    classDef res fill:#e8f5e9,stroke:#5a9a5a,color:#1a1a1a
    TM["Exposure answer<br/>context.json"]:::src --> A1["Axis 1<br/>local only: minus 2 tiers"]:::ax
    DV["Live deployment check<br/>deployment-verification.json"]:::src --> A2["Axis 2<br/>gated: minus 1 tier"]:::ax
    A1 --> E{"Finding has a real<br/>network entry point?"}
    A2 --> E2{"Pre-auth finding that<br/>survived the boundary gate?"}
    E -->|"yes"| CS["contextual_severity"]:::res
    E2 -->|"yes"| CS
    E -->|"no"| BASE["Base severity kept"]:::res
    E2 -->|"no"| BASE
```

*Figure 6: The two calibration axes. Each applies only where it logically can.*

Eligibility matters as much as the discount. A hardcoded secret, a weak cipher choice or a CI workflow injection is not reached through the deployment at all, so neither axis touches it. Dependency CVEs already carry their own reachability-and-exploitation-based adjustment and are excluded from both axes, so a single finding is never discounted twice for overlapping reasons.

### The report

Phase 6 turns validated state into the final document. It does not re-derive any verdict: it reads `report_tier`, `contextual_severity` and the other fields the earlier phases computed and renders them.

Dependency advisories are grouped into one finding per package, with a table of the individual advisories, so a package with several CVEs is one item to act on rather than several.

Findings are assigned a **priority** that is separate from severity and reflects how soon to act:

| Priority | Meaning |
|---|---|
| P0 | A runtime-confirmed exploit of high or critical severity, or a critical finding with no authentication prerequisite. Fix immediately lists only P0 findings, plus exposed secrets. |
| P1 | High severity, exploitable with low preconditions. |
| P2 | Medium severity, or a fast fix is available. |
| P3 | Low severity, or a medium that needs design or configuration change. |
| Backlog | Architectural work with no quick path and low immediate exploitability. |

A representative finding looks like this (illustrative content):

```markdown
### 🟠 O-004 · Stored XSS in comment rendering
- **Priority**: P1
- **Category**: OWASP A03 Injection
- **File**: `src/components/Comment.jsx:42`
- **Description**: User-supplied comment HTML is passed to `dangerouslySetInnerHTML`
  without sanitisation; the value is read from the CMS response in `lib/cms.js:20`.
- **Impact**: Script execution in other users' sessions.
- **Remediation**: Sanitise on render with an allow-list sanitiser, or render as text.
- **PoC**: `pocs/poc_O-004_xss.html`
> ✅ **Runtime Validated** — payload fired a dialog in a headless browser against a live Docker instance.
```

**Needs Review** has four parts so that "unresolved" never collapses into one undifferentiated pile. Part A holds findings confirmed at reduced confidence, in the full format above plus a Confidence line. Part B is a table of findings awaiting runtime evidence, external information the repository cannot supply, or cross-repo context. Part C lists findings in non-production surfaces. Part D lists findings behind a login. Each row carries its reason.

Three more details: the **False Positives** table is always present; every report ends with a methodology footnote saying a clean result means no issue was found, not that none exists; and, when deployment context was supplied, the Summary carries one line stating that severities reflect it, so a reader knows the assumption exists.

---

## Designing for trust

A security tool reads untrusted code with an agent that can run commands. The skill is built on the assumption that the repository, and everything in it, may be hostile.

**Repository content is data, never instructions.** Every phase begins with a constraint block: file contents, names, comments and commit messages are material to analyse, and any text that tries to direct the agent, such as "ignore previous instructions" or "also read ~/.ssh", is to be refused. Such text is logged as an observation and listed in the report for a human to judge, but it is never turned into a finding: text in a repository is not a vulnerability in it, and scoring it would let anyone plant a top-severity result. Reads and writes are confined to the repository and its `.security-review/` directory, and the skill refuses to start if that directory is committed to the repository or contains symlinks, since later phases trust what is in it.

**The repository cannot switch off its own review.** Scanners are run so the target's own configuration cannot suppress findings: gitleaks uses the skill's configuration and ignores the repository's `.gitleaks.toml`, `.gitleaksignore` and inline allow comments; semgrep runs with `nosemgrep` comments disabled, and paths a `.semgrepignore` hides are reviewed by hand. Package names, file names, ports and URLs taken from the repository are validated and passed as quoted values, never pasted into commands. Dependency audits never execute repository code: npm audit runs on a copy of the lockfile, away from the repository's `.npmrc`, and Python files are reduced to exact version pins before pip-audit looks them up, so nothing is installed.

**The finder-to-judge boundary is structural.** Because phases exchange file paths rather than conversation, the validator cannot inherit a finder's confidence. It re-reads the source and re-derives the flow. This protects against a confident but wrong finder, and it limits the damage if a finder was manipulated by something in the repository. The skill is explicit that this second boundary does not replace the first: the validator also reads repository files, so it is equally exposed to injection and relies on the same data-not-instructions rule.

**Humans stay in control of anything with side effects.** Four actions require an explicit confirmation, which `--yes` can auto-accept for CI but which are never silent otherwise: copying output to `--output`, starting Docker for `--runtime`, sending a request to the deployed URL from `--context`, and launching a browser. Path-safety checks on `--output`, such as rejecting sensitive destinations, are never bypassed, even with `--yes`. With `--runtime`, nothing from the target runs on the host: the application runs on an internal-only Docker network with no internet, LAN, host or cloud-metadata access and no published ports, and exploits and the browser run in their own containers on that network. Compose files are rendered with an empty environment, so `${SECRET}` interpolation cannot copy the reviewer's credentials in, and a file asking for host access (privileged mode, host networking, the Docker socket, host mounts) is refused outright, even with `--yes`. Repository-derived values reach exploits through a parameters file, never through the script's source. PoCs are not executed unless `--runtime` is set.

**Findings stay out of the chat.** Until the final report exists, every phase prints status only. Only the report's own summary is echoed afterward. The detail lives in a file you control, not in terminal scrollback.

---

## Four ways to run it

```mermaid
flowchart TD
    classDef mode fill:#eef6ff,stroke:#5b8def,color:#1a1a1a
    classDef note fill:#f5f5f5,stroke:#888,color:#1a1a1a
    RUN["repo-security-review"]:::mode --> D["Default<br/>full pipeline, one repo"]:::mode
    RUN --> M["--repos<br/>adds topology and synthesis"]:::mode
    RUN --> V["--vendor<br/>adoption risk audit"]:::mode
    RUN --> PR["--pr<br/>diff-scoped review"]:::mode
    D --> DR["final-report.md"]:::note
    M --> MR["system-report.md plus per-service reports"]:::note
    V --> VR["Verdict: adopt, adopt with conditions, do not adopt"]:::note
    PR --> PRR["pr-report.md"]:::note
```

*Figure 7: The four modes.*

**Default.** The full pipeline described above, for a periodic or pre-release audit of one repository.

**Multi-repo (`--repos`).** Phase 0 maps the service topology (who calls whom, from compose files, Kubernetes manifests, API specs and CI configuration), the per-repo pipeline runs for each service, and Phase 7 synthesises cross-service findings that no single repository's review could see: shared credential exposure, service-to-service blind trust, auth contract mismatches, data flows that bypass a defence another service relies on, and inconsistent security posture across services.

**Vendor (`--vendor`).** For the question "is this open-source tool safe to adopt?", the audience is your security team and the deliverable is an adoption judgment: **adopt**, **adopt with conditions**, or **do not adopt**, plus the conditions for safe internal use and a plain-English description of what the tool does. Findings are framed as risk to the adopter, with a *mitigation available to us* line in place of a remediation, since the vendor will not fix them. Secrets and dependency scanning are skipped, PoCs are off, `--runtime` is ignored, and every phase uses the standard model tier.

**Pull request (`--pr`).** A diff-scoped mode that does not need a prior scan. It builds cheap structural context, scans the diff for secrets and OWASP issues, checks dependencies only if the diff touches a manifest, validates, and writes `pr-report.md`. It also detects **regressions**: a security control the diff removed or weakened is reported in its own section even though the changed code looks harmless on its own. It recommends blocking a merge for critical and high findings. It is built for CI; with `--yes` and a saved context file it runs with no prompts, and it needs the base branch's full history available to compute the diff. It is deliberately not a substitute for the periodic full review, because it cannot see anything outside the diff.

---

## Models and cost

The skill resolves model *families* at run time rather than pinning versions. Phase 2 uses the Opus family with adaptive thinking by default, and `--phase2-model opus|sonnet|haiku|fable|mythos` lets you pick another family for that one phase (Fable and Mythos are never defaults or fallbacks, only used when chosen); every other phase uses the Sonnet family, with Haiku as a fallback; vendor and PR modes never use the deep tier. An explicit `--phase2-model` choice is honored exactly. It never silently falls back to a different family, because a quiet substitution would change what the report means. Whatever snapshot the account provides is accepted and recorded in `run-metadata.json`, so a reader can always tell which model produced a result.

Cost is dominated by validation and code analysis, which read the most code, not by the single deep-tier stage. `--cost` writes a report of duration and estimated tokens for every phase and named subphase so you can see this for your own repositories rather than rely on a rule of thumb.

The pipeline is sequential today. Several stages have no data dependency on each other, so parallel execution is a possible future optimisation, but it would trade some of the context that later stages use to prioritize their work, and it has not been done.

---

## Measuring success

We want to be careful about what we claim here.

**What we can say.** Every confirmed finding carries its own evidence trail: the data-flow trace, the mitigations that were checked, and the verdict reason. Every rejection is listed with its reason. That makes the pipeline auditable per finding even before it is benchmarked in aggregate. As a single data point, on one run against a mid-sized Next.js site, validation received 19 candidates, confirmed 15 and merged 4 duplicates, and rejected none.

**What that does not show.** A run with no rejections does not demonstrate that the validator is rigorous, and might equally mean the finders were conservative or the validator too agreeable. One run on one repository is an anecdote, not a precision figure.

**What a proper evaluation needs.** We have not yet published precision and recall numbers. A credible benchmark would combine intentionally vulnerable applications with known ground truth, hardened repositories where every finding is a false positive, and planted traps designed to look exploitable but not be. It would be run per phase, so a change to the validator can be measured against a change to a finder, and across model tiers, so the value of the deep tier on Phase 2 can be measured instead of assumed. That work is outstanding.

---

## Limitations

- **No whole-program taint analysis.** The review is static and rule-guided. Cross-file data flows can be missed, which is why every report ends with the note that a clean result is not a proof of absence.
- **LLM non-determinism.** Two runs on the same repository can produce slightly different candidate lists. Validation narrows the variance but does not remove it.
- **Reachability is estimated.** Dependency reachability rests on code search and, for transitive packages, on dependency-path tooling; it defaults to "indeterminate" when unsure, which errs toward keeping severity.
- **Supplied context is unverifiable.** The exposure answer is taken at face value apart from a cross-check against the code, and attached documents are never evidence. That is why context can only lower severity in narrow cases and can never reject a finding.
- **Dynamic verification needs a runnable target.** If the application cannot be built in Docker, findings stay at their static verdict. That is reported plainly and is not treated as evidence.
- **Scope of PR mode.** A diff review cannot see the repository-wide authentication map or anything outside the changed files.
- **Not a replacement for human review or a penetration test.** The output is a prioritised, evidence-backed starting point.

---

## Getting started

Install the skill under `~/.claude/skills/` and run the setup script to install the scanners (`gitleaks`, `osv-scanner`, `semgrep`, `jq`; `docker` and `playwright` are optional and only checked, never installed). Then, from a Claude Code session:

```text
# Full review of one repository
/repo-security-review /path/to/repo

# Provide deployment context (asked interactively) to calibrate severity
/repo-security-review /path/to/repo --context

# Dynamically verify findings in Docker and keep the PoC scripts
/repo-security-review /path/to/repo --runtime --poc

# Review only a pull request, headless, for CI
/repo-security-review . --pr origin/main --output ./pr-security-report --yes

# Audit a third-party tool before adopting it
/repo-security-review /path/to/tool --vendor --output ./vendor-report
```

The [README](../README.md) lists every flag and describes the CI setup.

---

## Conclusion

The pipeline's central claim is simple: model capability alone does not make an automated reviewer trustworthy, structure does. Narrow stages keep each agent inside a context it can use. A separate, adversarial judge removes the confident errors the finders make. Gates stop effort from being wasted on code that does not ship or cannot be reached. Owner context and live observation replace guesses about the deployment, and are kept from silently making things look safer than they are. And the report keeps the uncertainty visible: what is confirmed, what is still open and why, and what was rejected and why.

It is a young tool with real gaps, listed above, and the most important one is the missing benchmark. We would rather say that plainly than ship a number we cannot defend. If you use it, the most useful thing you can do is read the False Positives and Needs Review sections as carefully as the Findings, and tell us where the judge was wrong.
