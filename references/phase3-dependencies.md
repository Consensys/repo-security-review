# Phase 3 + 3b: Dependency CVE Scanning & Reachability Validation

## Phase 3: CVE Scanning

### Goal
Find known CVEs in the project's dependencies. Scope the scan to only the
package ecosystems actually present in the project — don't run npm audit on a
pure Python project.

### Step 0: Load Tech Stack Profile

Read `{repo_path}/.security-review/tech-stack.json`.

If that file doesn't exist (Phase 2a was skipped), run lightweight detection
and **write a minimal substitute** before continuing. Step 2's bash scripts
open `tech-stack.json` directly and will throw `FileNotFoundError` if it
is absent.

```bash
find {repo_path} -maxdepth 4 \( \
  -name "package-lock.json" -o -name "npm-shrinkwrap.json" \
  -o -name "yarn.lock" -o -name "pnpm-lock.yaml" \
  -o -name "requirements*.txt" -o -name "Pipfile.lock" -o -name "poetry.lock" \
  -o -name "go.sum" -o -name "Cargo.lock" \
  -o -name "pom.xml" -o -name "build.gradle" -o -name "build.gradle.kts" \
  -o -name "Gemfile.lock" \
\) -not -path "*/node_modules/*" -not -path "*/.git/*"
```

Map each found file to an ecosystem:

| Found file | `package_ecosystems` entry | `package_files` group |
|-----------|--------------------------|----------------------|
| `package-lock.json` / `npm-shrinkwrap.json` / `yarn.lock` / `pnpm-lock.yaml` | `npm` | `npm` |
| `requirements*.txt` / `Pipfile.lock` / `poetry.lock` | `pypi` | `pypi` |
| `pom.xml` / `build.gradle` / `build.gradle.kts` | `maven` | `maven` |
| `go.sum` | `go` | `go` |
| `Cargo.lock` | `cargo` | `cargo` |
| `Gemfile.lock` | `rubygems` | `rubygems` |

Write the result to `{repo_path}/.security-review/tech-stack.json` (store
paths relative to `{repo_path}`). All other tech-stack fields may be
omitted — Phase 3 only reads `package_ecosystems` and `package_files`.

Example for a repo with `requirements.txt` at root and `package-lock.json`
under `frontend/`:
```json
{
  "package_ecosystems": ["pypi", "npm"],
  "package_files": {
    "pypi": ["requirements.txt"],
    "npm": ["frontend/package-lock.json"]
  }
}
```

### Step 1: Run OSV-Scanner (always — handles all ecosystems)

OSV-Scanner auto-detects ecosystems from lockfiles. Run it across the entire repo:
```bash
osv-scanner --format json -r {repo_path} > {repo_path}/.security-review/osv-raw.json 2>/dev/null
```

### Step 2: Ecosystem-Specific Tools (only if ecosystem is confirmed present)

Use `package_ecosystems` from tech-stack.json to decide which to run:

**npm / Node.js** — only if `"npm"` in `package_ecosystems`. `npm audit` only
understands `package-lock.json` / `npm-shrinkwrap.json`; on a `pnpm-lock.yaml`
or `yarn.lock` it fails (no lockfile it can read) and the empty output would
look like "no vulnerabilities". Run it for npm lockfiles only, and log the
rest as covered by osv-scanner alone:
**Never run `npm` inside the scanned repo.** A repo-level `.npmrc` can point the
registry at an attacker's host and pick up auth tokens from the reviewer's
environment (`//evil/:_authToken=${NPM_TOKEN}`). Copy only the lockfile and its
`package.json` into a clean directory under the working directory and run there,
with the user config disabled and the public registry forced:
```bash
WD={repo_path}/.security-review
REPO_REAL=$(cd "{repo_path}" && pwd -P)
i=0
while IFS= read -r lockfile; do
  src="{repo_path}/$lockfile"
  # Containment: the path comes from tech-stack.json (repo-derived); refuse
  # anything outside the repo or reached through a symlink.
  src_real=$(cd "$(dirname "$src")" 2>/dev/null && pwd -P)/$(basename "$src")
  case "$src_real" in "$REPO_REAL"/*) ;; *) echo "⚠️  skipping $lockfile — outside the repo"; continue ;; esac
  [ -L "$src" ] && { echo "⚠️  skipping $lockfile — symlink"; continue; }
  case "$(basename "$lockfile")" in
    package-lock.json|npm-shrinkwrap.json)
      clean="$WD/npm-audit-src-$i"
      mkdir -p "$clean"
      cp "$src" "$clean/" && cp "$(dirname "$src")/package.json" "$clean/" 2>/dev/null
      (cd "$clean" && npm audit --json --userconfig=/dev/null \
          --registry=https://registry.npmjs.org/) \
        > "$WD/npm-audit-raw-${i}.json" 2>/dev/null
      i=$((i+1))
      ;;
    *)
      echo "ℹ️  Skipping npm audit for $lockfile — not an npm lockfile; osv-scanner (Step 1) covers it"
      ;;
  esac
done < <(jq -r '.package_files.npm[]? // empty' "$WD/tech-stack.json")
```

Each npm lockfile produces its own `npm-audit-raw-{n}.json`. Step 3 reads all
`npm-audit-raw-*.json` files individually — never concatenate them. An empty
or unparseable `npm-audit-raw-*.json` is a tool failure, not a clean result —
note it in the output's `ecosystems_skipped`/`notes`, never count it as zero
findings.

**Python / pip** — only if `"pypi"` in `package_ecosystems`.

**Never let pip-audit resolve or install, and never run `poetry` in the repo.**
`pip-audit -r <file>` normally resolves dependencies through pip, so a hostile
requirements file (`-e .`, `git+…`, `--index-url`, an sdist) would run its own
code on the reviewer's machine; Poetry 2 can install plugins a project declares
and has no `export` command anyway. Instead, the bundled helper reads the file
and prints exact `name==version` pins only, and pip-audit audits those with
`--no-deps --disable-pip` (database lookup only, nothing installed):
```bash
WD={repo_path}/.security-review
REPO_REAL=$(cd "{repo_path}" && pwd -P)
i=0
while IFS= read -r pypi_file; do
  src="{repo_path}/$pypi_file"
  src_real=$(cd "$(dirname "$src")" 2>/dev/null && pwd -P)/$(basename "$src")
  case "$src_real" in "$REPO_REAL"/*) ;; *) echo "⚠️  skipping $pypi_file — outside the repo"; continue ;; esac
  [ -L "$src" ] && { echo "⚠️  skipping $pypi_file — symlink"; continue; }
  # requirements*.txt, Pipfile.lock and poetry.lock are all handled by the helper
  python3 -I {skill_dir}/scripts/py_pins.py "$src" > "$WD/pip-pins-${i}.txt" 2>>"$WD/pip-pins.log"
  if [ -s "$WD/pip-pins-${i}.txt" ]; then
    pip-audit --no-deps --disable-pip --format json -r "$WD/pip-pins-${i}.txt" \
      > "$WD/pip-audit-raw-${i}.json" 2>/dev/null
  fi
  i=$((i+1))
done < <(jq -r '.package_files.pypi[]? // empty' "$WD/tech-stack.json")
```

**Scratch files.** When Step 3 has read them, delete the `npm-audit-src-*`
copies and the `pip-pins-*.txt` files (keep the `*-raw-*.json` outputs and
`pip-pins.log`); the orchestrator sweeps anything left over.

Entries that are not exact pins (ranges, URLs, editable installs) cannot be
audited this way; `pip-pins.log` counts them — record that count in `notes`.
osv-scanner (Step 1) still covers `Pipfile.lock` and `poetry.lock` directly.

Each file produces its own `pip-audit-raw-{n}.json`. Step 3 reads all
`pip-audit-raw-*.json` files individually — never concatenate them.

**Java / Maven or Gradle** — only if `"maven"` in `package_ecosystems`:
```bash
# grype works on compiled JARs or source
grype dir:{repo_path} --output json > {repo_path}/.security-review/grype-raw.json 2>/dev/null
```

**Skip entirely** for ecosystems not in `package_ecosystems`. Log the reason:
```
ℹ️  Skipping npm audit — no npm ecosystem detected in tech-stack.json
ℹ️  Skipping pip-audit — no pypi ecosystem detected
```

### Step 3: Parse, Deduplicate, and Write Initial Output

Read whichever of these files exist (each only present if the corresponding tool ran):
- `osv-raw.json` — primary source, all ecosystems
- `npm-audit-raw-*.json` — one file per npm lockfile
- `pip-audit-raw-*.json` — one file per Python package file
- `grype-raw.json` — Java/Maven/Gradle

Then:
- Merge findings across all files
- Deduplicate by advisory alias set, not by CVE ID alone. Scanners emit GHSA-,
  OSV- and `MAL-` (malicious-package) IDs, and many advisories have no CVE
  alias at all. Two entries are the same finding when their ID/alias sets
  intersect (same package + same installed version). Keep highest CVSS score
  when the same advisory appears in multiple sources. A finding with no CVE
  alias keeps `cve_id: null` and records its identifier in `advisory_id`;
  never drop it for lacking a CVE ID. `MAL-*` entries are always HIGH
  severity or above regardless of score.
- Give every finding a unique `id` (`C-001`, `C-002`, …). Deduplication is per
  package + installed version, so the same CVE can legitimately appear in
  several findings (e.g. two installed versions, or two packages sharing an
  advisory). `id` — not `cve_id` / `advisory_id` — is the join key Phase 3b and
  Phase 6 use.
- Write `phase3-cves.json` now with enrichment fields set to `null` as placeholders —
  Step 4 reads CVE IDs from this file and updates it in place

### Step 4: EPSS + KEV Enrichment

Read CVE IDs from the file written in Step 3, fetch both external signals, then
update each finding in `phase3-cves.json` with the results.

**EPSS scores** — batch fetch from FIRST.org (one HTTP call for all CVEs):
```bash
# Extract and validate CVE IDs — only ^CVE-\d{4}-\d+$ patterns are safe to
# interpolate into a URL. Package names, versions, and other lockfile values
# are attacker-controlled and must never reach the URL string.
CVE_LIST=$(jq -r '[.findings[].cve_id] | join(",")' \
  {repo_path}/.security-review/phase3-cves.json \
  | tr ',' '\n' \
  | grep -E '^CVE-[0-9]{4}-[0-9]+$' \
  | tr '\n' ',' \
  | sed 's/,$//')

# Query in chunks of at most 50 CVEs — one giant list overruns URL length
# limits on large repos and fails the whole call. Merge the chunk results.
echo '{"data":[]}' > {repo_path}/.security-review/epss-raw.json
EPSS_OK=0; EPSS_FAIL=0
for chunk in $(echo "$CVE_LIST" | tr ',' '\n' | xargs -n50 | tr ' ' ','); do
  # Pass as a query parameter via --data-urlencode to avoid shell injection
  if curl -sf --max-time 20 -G "https://api.first.org/data/v1/epss" \
       --data-urlencode "cve=${chunk}" -o {repo_path}/.security-review/epss-chunk.json; then
    # A chunk counts as OK only if the merge also succeeded (a 200 with an
    # HTML error page or truncated JSON makes jq fail).
    if jq -s '{data: (.[0].data + .[1].data)}' {repo_path}/.security-review/epss-raw.json \
         {repo_path}/.security-review/epss-chunk.json > {repo_path}/.security-review/epss-merged.json \
       && mv {repo_path}/.security-review/epss-merged.json {repo_path}/.security-review/epss-raw.json; then
      EPSS_OK=$((EPSS_OK+1))
    else
      rm -f {repo_path}/.security-review/epss-merged.json
      EPSS_FAIL=$((EPSS_FAIL+1))
    fi
  else
    EPSS_FAIL=$((EPSS_FAIL+1))
  fi
done
rm -f {repo_path}/.security-review/epss-chunk.json
```

Response shape per CVE: `{ "cve": "CVE-...", "epss": "0.975", "percentile": "0.999" }`

If there were CVEs to query and every chunk failed (`EPSS_OK=0`), leave `epss_score: null` and
`epss_percentile: null` on all findings and set `enrichment.epss_fetched: false`.
If only some chunks failed, enrich what returned, leave the rest `null`, and set
`enrichment.epss_fetched: "partial"` with the failed count in `epss_fetch_error`.
CVEs absent from the response (EPSS has no score yet) also stay `null`. Never
abort the phase.

**CISA KEV catalog** — download the full list (one HTTP call):
```bash
# KEV_OK=1 only when the download succeeded AND the file parses with a
# non-empty vulnerabilities array. On failure no catalog file is left behind,
# so an empty catalog can never be mistaken for "no CVE is in KEV".
KEV_OK=0
if curl -sf --max-time 30 "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" \
     -o {repo_path}/.security-review/kev-catalog.json \
   && jq -e '(.vulnerabilities | type == "array") and (.vulnerabilities | length > 0)' \
     {repo_path}/.security-review/kev-catalog.json > /dev/null; then
  KEV_OK=1
else
  rm -f {repo_path}/.security-review/kev-catalog.json
fi
echo "KEV_OK=$KEV_OK"
```

Set `enrichment.kev_fetched` from `KEV_OK`: `true` when `KEV_OK=1`, otherwise
`false` with the reason in `kev_fetch_error`. Only when `KEV_OK=1`,
cross-reference each CVE against the `vulnerabilities[].cveID` field and set
`in_kev: true`/`false`. Findings with `cve_id: null` cannot be matched and stay
`in_kev: null`. When `KEV_OK=0`, leave `in_kev: null` on **all** findings —
never `false`, which would claim a confident negative the fetch did not earn.

After both fetches, update `phase3-cves.json` in place: write the enriched values into
each finding and set the `enrichment` block fields to reflect fetch success/failure.

### Output: phase3-cves.json
```json
{
  "phase": "cve_scanning",
  "ecosystems_scanned": ["pypi"],
  "ecosystems_skipped": [
    {"ecosystem": "npm", "reason": "not present in tech-stack.json"}
  ],
  "enrichment": {
    "epss_fetched": true,
    "kev_fetched": true,
    "epss_fetch_error": null,
    "kev_fetch_error": null
  },
  "summary": {
    "total_dependencies_scanned": 0,
    "total_cves_found": 0,
    "in_kev": 0,
    "_note": "severity counts below are by CVSS only — Phase 3b's summary_effective is the post-adjustment view",
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0
  },
  "findings": [
    {
      "id": "C-001",
      "cve_id": "CVE-2023-XXXXX",
      "advisory_id": "GHSA-xxxx-xxxx-xxxx  (set whenever cve_id is null; otherwise optional)",
      "package": "package-name",
      "installed_version": "1.2.3",
      "fixed_version": "1.2.4",
      "cvss_score": 9.8,
      "severity": "CRITICAL",
      "description": "Remote code execution via malformed input in X",
      "affected_function": "packageName.vulnerableFunction()",
      "ecosystem": "pypi",
      "epss_score": 0.97548,
      "epss_percentile": 0.99977,
      "in_kev": true,
      "kev_date_added": "2021-12-10",
      "reachable": null
    }
  ]
}
```

Set `reachable: null` — Phase 3b fills this in (with `"yes"`, `"no"` or
`"indeterminate"`; see Phase 3b's output).

---

## Phase 3b: Reachability Validation

### Goal
For each CVE, determine whether the vulnerable code path is actually exercised.
Unreachable CVEs are still reported but at lower effective severity.

### Reachability Criteria

**REACHABLE** — ALL true:
1. The vulnerable package is imported in application code (not just test/dev)
2. The specific vulnerable function/class is called
3. The call site can receive untrusted/external input

**UNREACHABLE** — ANY true:
- Every dependency path to the package is dev-only (`devDependencies`, test
  or build tooling that never runs against untrusted input) — see "Dependency
  path" below
- Package is imported but vulnerable API is never called
- Vulnerable function called only with hardcoded/trusted data
- Vulnerable version feature unused (e.g. CVE is in parser but app uses different parser)

**INDETERMINATE**:
- **Transitive dependency with a runtime path** — the app never imports the
  vulnerable package itself, so "no import found" proves nothing: it is
  exercised (or not) through whichever direct dependency pulls it in. Default
  to INDETERMINATE unless the direct parent is itself unused or the vulnerable
  feature is clearly never reached through it.
- **Dev-only package that processes untrusted input** — e.g. a build tool, linter
  or CI action that parses PR content or fetched assets. Dev-only normally means
  UNREACHABLE for runtime exposure, but these are a supply-chain surface;
  keep severity.
- Call graph too complex to trace confidently
- Package used dynamically (`eval`, `require(variable)`)
- **Import/call-site search was incomplete** — output hit a display cap, a file
  type was not searched, or dynamic dispatch obscures the call. A search that did
  not confidently cover the whole codebase cannot yield `UNREACHABLE`; default to
  `INDETERMINATE` and keep CVSS severity. Absence of evidence from a bounded
  search is not evidence of unreachability.

> **Do not downgrade on a bounded negative.** `UNREACHABLE` requires a *complete*
> search that found zero call sites — not a `head`-capped or filetype-limited one.
> When in doubt, use `INDETERMINATE` (keeps severity) rather than `UNREACHABLE`
> (downgrades it). If any enumeration was capped, note it in the finding's
> `notes` field.

### Dependency path (do this before the import search)

Classify each affected package so the import search below isn't misread.
Work through these methods in order and stop at the first that answers:

1. **Lockfile graph (preferred — needs no install).** Run the bundled helper
   once per lockfile for all affected package names at once; the skill
   directory path is given to you by the orchestrator as `skill_dir`:

```bash
# Package names are untrusted: pass each one as its own quoted argument after
# `--`, so a name such as `--lockfile=…` can never be read as an option.
python3 -I {skill_dir}/scripts/dep_paths.py \
  --lockfile "{repo_path}/<lockfile>" [--package-json "{repo_path}/<dir>/package.json"] \
  -- '<pkg1>' '<pkg2>' ...
```

   It reads `package-lock.json` (v2/v3), `yarn.lock` (v1, needs the adjacent
   `package.json`) and `pnpm-lock.yaml` (v5–v9), and prints JSON: for every
   installed version of each package, `direct`, `scope` (`runtime` if ANY
   runtime root reaches it, else `dev` if a dev root does, else `unknown`) and `via` (the top-level dependencies
   that pull it in). `"confidence": "none"` with an `error` means it could not
   parse that lockfile — go to method 2. A package listed under `not_found` is
   not in that lockfile. **`scope: "unknown"`** means the helper could not tie
   the package to any root: treat it exactly like the conservative default
   (method 3) — transitive + runtime, never dev-only — and record
   `scope: "unknown"` with a note.
2. **Package-manager tools** — only if method 1 could not answer and the
   dependencies are actually installed: `npm ls <pkg> --all --json`,
   `pnpm why <pkg> --json`, or for Python `pipdeptree -r -p <pkg> --json`
   (also parse `poetry.lock` / `Pipfile.lock` for `category`/group). These fail
   on a repo with no `node_modules`, which is common in a fresh clone.
3. **Conservative default.** If neither answered, say so in `notes` and treat
   the package as transitive + runtime — never as dev-only.

Record `dependency_path`: `direct` (true/false), `scope` (`runtime` | `dev` |
`unknown` — `unknown` is handled as transitive + runtime),
`via` (the direct dependency/dependencies pulling it in) and `source`
(`lockfile` | `tool` | `default`). Then:
- **direct + runtime** → run the import/call-site search below as written.
- **transitive + runtime** → search for imports of the *direct parent(s)* in
  `via`, not the vulnerable package; result is `INDETERMINATE` unless the
  parent is unused (then `UNREACHABLE`) or the call can be traced (then
  `REACHABLE`).
- **dev-only (all paths)** → `UNREACHABLE`, except the untrusted-input case
  under INDETERMINATE above.
A result from the conservative default (`source: "default"`) is the only case
where "reachability could not be determined" is the honest summary; with
`source: "lockfile"` or `"tool"` you know the scope, so report it.

### How to Assess Reachability

For each CVE:

1. **Find import sites** (adapt pattern to detected language).

   **Package names come from the lockfile and are untrusted.** Never paste one
   into a command line. Validate it first, then pass it through a quoted
   variable and `grep -F` (fixed string, so regex characters stay literal):
```bash
PKG='<package name from phase3-cves.json>'   # single-quoted literal, never "…"
# allowed: scoped/unscoped npm, PyPI, Go module paths — nothing else
printf '%s' "$PKG" | grep -Eq '^[@A-Za-z0-9][A-Za-z0-9._/@-]*$' \
  || { echo "refusing unusual package name"; exit 1; }

# Python (the import name may differ from the distribution name, e.g.
# PyYAML → yaml, Pillow → PIL; search for both when you know the mapping)
grep -rnF -e "import $PKG" -e "from $PKG" -- {repo_path} \
  --include="*.py" --exclude-dir=".git" --exclude-dir="test*" --exclude-dir="spec*"

# JavaScript / TypeScript
grep -rnF -e "'$PKG" -e "\"$PKG" -- {repo_path} \
  --include="*.js" --include="*.ts" --include="*.jsx" --include="*.tsx" \
  --include="*.mjs" --include="*.cjs" \
  --exclude-dir="node_modules" --exclude-dir=".git" --exclude-dir="__tests__"

# Go
grep -rnF -e "\"$PKG\"" -- {repo_path} --include="*.go" --exclude-dir=".git"
```

2. **Check if vulnerable function is called** — search for the specific
   function name from `affected_function` in the CVE

3. **Trace to entry point** — does the call chain reach an HTTP handler,
   queue consumer, or external-input-receiving code?

### Output: phase3b-reachability.json
```json
{
  "phase": "reachability",
  "findings": [
    {
      "id": "C-001",
      "cve_id": "CVE-2023-XXXXX",
      "advisory_id": null,
      "reachable": "yes | no | indeterminate",
      "confidence": "HIGH | MEDIUM | LOW",
      "entry_point_unauthenticated": true,
      "dependency_path": {
        "direct": false,
        "scope": "runtime | dev | unknown",
        "via": ["express"],
        "source": "lockfile | tool | default"
      },
      "evidence": {
        "import_sites": ["src/parser.py:L5"],
        "call_sites": ["src/parser.py:L42"],
        "entry_point": "routes/upload.py:L18 (POST /api/upload)"
      },
      "effective_severity": "CRITICAL",
      "priority": "P0",
      "priority_rationale": "In KEV + reachable",
      "notes": "Used in file upload handler with user-controlled input"
    }
  ],
  "summary_effective": {
    "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
    "by_priority": {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
  }
}
```

Every `findings[]` entry is keyed by `id` — the `C-NNN` id of the
`phase3-cves.json` finding it assesses — with exactly one entry per Phase 3
finding. `cve_id` and `advisory_id` are copied through as informational fields
only; never use them to join, because one CVE can appear in several Phase 3
findings (different packages or installed versions) with different
reachability.

`reachable` is a string with three values, mapping to the criteria above:
`"yes"` (REACHABLE), `"no"` (UNREACHABLE) and `"indeterminate"`
(INDETERMINATE). Never use a boolean or `null` here — `null` would be read as
"not assessed", and a boolean cannot express the third outcome.

`summary_effective` counts findings by `effective_severity` and `priority` after
the rules below — Phase 6 uses it instead of `phase3-cves.json`'s CVSS-only
`summary`. A `confidence: LOW` result of `reachable: "no"` is treated as
`reachable: "indeterminate"` (apply that row of the table), not as a downgrade.

### Severity Adjustment Rules

Apply in order — the first matching rule wins.

| Condition | Effective Severity | Priority |
|---|---|---|
| `in_kev: true` AND `reachable: "yes"` | Keep CVSS severity (floor: HIGH) | **P0** |
| `in_kev: true` AND `reachable: "no"` | Keep CVSS severity (floor: HIGH) | **P1** — KEV overrides reachability |
| `in_kev: true` AND `reachable: "indeterminate"` | Keep CVSS severity (floor: HIGH), with warning | **P2** — never P1 while reachability is unknown |
| `reachable: "yes"` AND `epss_score >= 0.7` | Keep CVSS severity | **P0** if CRITICAL/HIGH, else **P1** — likely to be exploited and the code is exposed |
| `reachable: "yes"` AND `epss_score < 0.7` (or null) | Keep CVSS severity | **P0** if CRITICAL AND `entry_point_unauthenticated: true`; else **P1** if CRITICAL/HIGH; else **P2** |
| `reachable: "indeterminate"` (any EPSS) | Keep CVSS severity with warning | **P2** — indeterminate never produces P0 or P1 |
| `reachable: "no"` AND `epss_score >= 0.7` | Keep CVSS severity (no downgrade) | **P2** — EPSS is an internet-wide estimate; a confident "not used here" caps priority but severity is held |
| `reachable: "no"` AND `epss_score >= 0.1` | Downgrade one level | **P2** |
| `reachable: "no"` AND `epss_score < 0.1` (or null) | Downgrade two levels if unreachability is *structural* (every dependency path is dev-only) or `confidence: HIGH`; otherwise one level | **P3** |

"First matching rule wins" — read top to bottom. When `epss_score: null` or
`in_kev: null` (fetch failed), treat that signal as absent, apply the rest of
the table, and note the missing enrichment in `notes`.

`entry_point_unauthenticated` is `true` only when `evidence.entry_point` is a
network-facing route/handler that `phase2-architecture.json` → `auth_coverage`
lists as public/unauthenticated. If Phase 2 didn't run or the route isn't in
`auth_coverage`, set it `null` and the CRITICAL-P0 condition does not apply.

**Downgrade floor**: a downgrade never goes below `LOW`; a `LOW` CVE stays `LOW`
(P3) however unreachable.

**KEV floor rule**: a CVE in KEV is never reported below HIGH effective severity, regardless of CVSS base score or reachability. Active exploitation in the wild makes it a real threat independent of local code paths.

**EPSS interpretation**:
- `>= 0.7` — heavily targeted across the internet; raises priority when the code is reachable. It does **not** override a confident "unreachable" result — it only stops the severity from being downgraded and caps the priority at P2
- `0.1–0.7` — moderate exploitation interest; reachability drives the call
- `< 0.1` — rarely exploited; unreachable paths can be deprioritised (two levels only when structurally unreachable or high-confidence — see the table)

## Cost Report (only if `--cost` was passed)

If `--cost` is set, append a `## Phase 3` section to
`{repo_path}/.security-review/cost-report.md` following the canonical
multi-row format in SKILL.md → Cost Report — one row for CVE Scanning, one
row for Reachability Validation (3b), plus a bolded **Phase 3 Total** row:

| Subphase | Duration | Input tokens (est.) | Output tokens (est.) | Total tokens (est.) |
|---|---|---|---|---|
| CVE Scanning | ... | ... | ... | ... |
| Reachability Validation (3b) | ... | ... | ... | ... |
| **Phase 3 Total** | ... | ... | ... | ... |

Duration is measured per SKILL.md → Duration Methodology (timestamp each
subphase separately). Tokens are estimated per SKILL.md → Token Consumption
Methodology. Skip entirely if `--cost` is not set.

## Final Response (chat output)

Your own closing message — separate from the orchestrator's one-line progress
update — is a channel that can leak findings into the chat if you're not
careful. Do not restate CVEs, packages, versions, or reachability analysis in
your final response. Everything belongs in `phase3-cves.json` and
`phase3b-reachability.json`. Your final message is one line: confirm
completion and the output paths, nothing else — e.g. `Phase 3 complete —
wrote phase3-cves.json, phase3b-reachability.json`.
