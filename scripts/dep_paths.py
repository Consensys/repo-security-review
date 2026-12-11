#!/usr/bin/env python3
"""Dependency-path lookup from a lockfile — no node_modules or install needed.

Usage:
  dep_paths.py --lockfile <path> [--package-json <path>] <package> [<package> ...]

Reads package-lock.json (v2/v3), yarn.lock (v1) or pnpm-lock.yaml (v5-v9),
builds the dependency graph, and for every installed version of each requested
package prints whether it is a direct dependency, whether any runtime path
reaches it ("runtime") or only dev-only paths do ("dev"), and which top-level
dependencies pull it in ("via"). Output is JSON on stdout. Standard library only.

Scope rules: roots are the manifest's dependencies/optionalDependencies
(runtime) and devDependencies (dev). A package is "runtime" if ANY runtime root
reaches it, else "dev" if a dev root does, else "unknown".
"""
import argparse
import json
import os
import re
import sys
from collections import deque


def strip_peer(version):
    return re.sub(r"\(.*$", "", str(version)).strip()


# ── graph container ──────────────────────────────────────────────────────────
class Graph:
    def __init__(self):
        self.edges = {}          # node -> set(node)
        self.runtime_roots = {}  # root dep name -> node
        self.dev_roots = {}

    def add_node(self, n):
        self.edges.setdefault(n, set())

    def add_edge(self, a, b):
        self.add_node(a)
        self.add_node(b)
        self.edges[a].add(b)


def node_name(node):
    return node.rsplit("@", 1)[0] if "@" in node[1:] else node


def node_version(node):
    return node.rsplit("@", 1)[1] if "@" in node[1:] else ""


# ── npm package-lock.json (v2/v3) ────────────────────────────────────────────
def load_npm(path):
    with open(path) as f:
        lock = json.load(f)
    pk = lock.get("packages")
    if not isinstance(pk, dict):
        raise ValueError("package-lock.json has no 'packages' map (lockfileVersion 1 unsupported)")
    g = Graph()

    def resolve(frm, dep):
        # nearest node_modules/<dep> walking up from the requiring package
        base = frm
        while True:
            cand = (base + "/" if base else "") + "node_modules/" + dep
            if cand in pk:
                return cand
            if not base:
                return None
            idx = base.rfind("/node_modules/")
            base = base[:idx] if idx >= 0 else ""

    def nid(key):
        meta = pk[key]
        name = meta.get("name") or key.split("node_modules/")[-1]
        return f"{name}@{meta.get('version', '')}"

    for key, meta in pk.items():
        if key == "":
            continue
        n = nid(key)
        g.add_node(n)
        for dep in list(meta.get("dependencies", {})) + list(meta.get("optionalDependencies", {})):
            tgt = resolve(key, dep)
            if tgt:
                g.add_edge(n, nid(tgt))
    root = pk.get("", {})
    for dep in list(root.get("dependencies", {})) + list(root.get("optionalDependencies", {})):
        t = resolve("", dep)
        if t:
            g.runtime_roots[dep] = nid(t)
    for dep in root.get("devDependencies", {}):
        t = resolve("", dep)
        if t:
            g.dev_roots[dep] = nid(t)
    return g, "npm-lock"


# ── yarn.lock v1 ─────────────────────────────────────────────────────────────
def load_yarn(path, package_json):
    if not package_json or not os.path.exists(package_json):
        raise ValueError("yarn.lock needs the adjacent package.json to find the roots")
    entries = {}   # "name@range" -> node
    deps_of = {}   # node -> [(name, range)]
    cur_keys, cur_node, in_deps = [], None, False
    with open(path) as f:
        for raw in f:
            line = raw.rstrip("\n")
            if not line or line.lstrip().startswith("#"):
                continue
            if not line.startswith(" "):
                keys = [k.strip().strip('"') for k in line.rstrip(":").split(",")]
                cur_keys, cur_node, in_deps = keys, None, False
                continue
            s = line.strip()
            if line.startswith("  ") and not line.startswith("    "):
                in_deps = s in ("dependencies:", "optionalDependencies:")
                m = re.match(r'version\s+"?([^"]+)"?', s)
                if m:
                    name = cur_keys[0].rsplit("@", 1)[0]
                    cur_node = f"{name}@{m.group(1)}"
                    for k in cur_keys:
                        entries[k] = cur_node
                    deps_of.setdefault(cur_node, [])
                continue
            if in_deps and cur_node:
                m = re.match(r'"?([^"\s]+)"?\s+"?([^"]+)"?', s)
                if m:
                    deps_of[cur_node].append((m.group(1), m.group(2)))
    g = Graph()
    for node, deps in deps_of.items():
        g.add_node(node)
        for name, rng in deps:
            tgt = entries.get(f"{name}@{rng}")
            if tgt:
                g.add_edge(node, tgt)
    with open(package_json) as f:
        pj = json.load(f)
    for sect, target in (("dependencies", g.runtime_roots), ("optionalDependencies", g.runtime_roots),
                         ("devDependencies", g.dev_roots)):
        for name, rng in pj.get(sect, {}).items():
            tgt = entries.get(f"{name}@{rng}")
            if tgt:
                target[name] = tgt
    return g, "yarn-v1"


# ── pnpm-lock.yaml (v5–v9): minimal indentation parser for the subset used ──
def parse_yaml_tree(path):
    root = {}
    stack = [(-1, root)]
    with open(path) as f:
        for raw in f:
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            s = raw.strip()
            if s.startswith("- "):
                continue
            m = re.match(r"""^(['"]?)(.+?)\1:\s*(.*)$""", s)
            if not m:
                continue
            key, val = m.group(2), m.group(3).strip().strip("'\"")
            while stack and stack[-1][0] >= indent:
                stack.pop()
            parent = stack[-1][1]
            if val == "":
                node = {}
                parent[key] = node
                stack.append((indent, node))
            else:
                parent[key] = val
    return root


def load_pnpm(path):
    t = parse_yaml_tree(path)
    g = Graph()

    def nid(name, ver):
        return f"{name}@{strip_peer(ver)}"

    pkgs = t.get("snapshots") or t.get("packages") or {}
    for key, meta in pkgs.items():
        key = key.lstrip("/")
        base = strip_peer(key)
        if "@" not in base[1:]:
            continue
        name, ver = base.rsplit("@", 1)
        # v5/v6 keys look like "/name/1.2.3" or "/name@1.2.3"
        n = nid(name, ver)
        g.add_node(n)
        if isinstance(meta, dict):
            for sect in ("dependencies", "optionalDependencies"):
                for dn, dv in (meta.get(sect) or {}).items():
                    if isinstance(dv, str):
                        g.add_edge(n, nid(dn, dv))
    importers = t.get("importers")
    sources = list(importers.values()) if isinstance(importers, dict) else [t]
    for imp in sources:
        if not isinstance(imp, dict):
            continue
        for sect, target in (("dependencies", g.runtime_roots), ("optionalDependencies", g.runtime_roots),
                             ("devDependencies", g.dev_roots)):
            for dn, spec in (imp.get(sect) or {}).items():
                ver = spec.get("version") if isinstance(spec, dict) else spec
                if ver and not str(ver).startswith(("link:", "file:", "workspace:")):
                    target.setdefault(dn, nid(dn, ver))
    return g, "pnpm"


# ── analysis ─────────────────────────────────────────────────────────────────
def reach(g, start):
    seen, q = {start}, deque([start])
    while q:
        for nxt in g.edges.get(q.popleft(), ()):
            if nxt not in seen:
                seen.add(nxt)
                q.append(nxt)
    return seen


def analyse(g, wanted):
    runtime_by_root = {r: reach(g, n) for r, n in g.runtime_roots.items()}
    dev_by_root = {r: reach(g, n) for r, n in g.dev_roots.items()}
    out = {}
    for node in g.edges:
        name = node_name(node)
        if name not in wanted:
            continue
        rt = sorted(r for r, s in runtime_by_root.items() if node in s)
        dv = sorted(r for r, s in dev_by_root.items() if node in s)
        scope = "runtime" if rt else ("dev" if dv else "unknown")
        via = rt if rt else dv
        direct = node in g.runtime_roots.values() or node in g.dev_roots.values()
        out.setdefault(name, {})[node_version(node)] = {
            "direct": direct, "scope": scope, "via": via[:8], "via_count": len(via)}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lockfile", required=True)
    ap.add_argument("--package-json")
    ap.add_argument("packages", nargs="+")
    a = ap.parse_args()
    base = os.path.basename(a.lockfile)
    pj = a.package_json or os.path.join(os.path.dirname(a.lockfile) or ".", "package.json")
    try:
        if base in ("package-lock.json", "npm-shrinkwrap.json"):
            g, fmt = load_npm(a.lockfile)
        elif base == "yarn.lock":
            g, fmt = load_yarn(a.lockfile, pj)
        elif base == "pnpm-lock.yaml":
            g, fmt = load_pnpm(a.lockfile)
        else:
            raise ValueError(f"unsupported lockfile: {base}")
        if not g.runtime_roots and not g.dev_roots:
            raise ValueError("no root dependencies found — cannot compute scope")
    except Exception as e:  # report, never crash the phase
        print(json.dumps({"lockfile": a.lockfile, "confidence": "none", "error": str(e)}))
        return 0
    res = analyse(g, set(a.packages))
    missing = sorted(set(a.packages) - set(res))
    print(json.dumps({"lockfile": a.lockfile, "format": fmt, "confidence": "high",
                      "packages": res, "not_found": missing}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
