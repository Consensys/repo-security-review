#!/usr/bin/env python3
"""Dependency-path lookup from a lockfile — no node_modules or install needed.

Usage:
  dep_paths.py --lockfile <path> [--package-json <path>] [--] <package> [<package> ...]

Reads package-lock.json (v2/v3), yarn.lock (v1) or pnpm-lock.yaml (v5-v9),
builds the dependency graph, and for every installed version of each requested
package prints whether it is a direct dependency, whether any runtime path
reaches it ("runtime") or only dev-only paths do ("dev"), and which top-level
dependencies pull it in ("via"). Output is JSON on stdout. Standard library only.

Scope rules: roots are the dependencies/optionalDependencies (runtime) and
devDependencies (dev) of the manifest and of every workspace package / pnpm
importer. Edges follow dependencies, optionalDependencies and peerDependencies.
A package is "runtime" if ANY runtime root reaches it, else "dev" if a dev root
does, else "unknown". For package-lock.json, an entry npm itself did not flag
"dev"/"devOptional" is "runtime" whenever it is reachable at all.
"""
import argparse
import json
import os
import posixpath
import re
import sys
from collections import deque

EDGE_SECTIONS = ("dependencies", "optionalDependencies", "peerDependencies")
ROOT_SECTIONS = (("dependencies", "runtime"), ("optionalDependencies", "runtime"),
                 ("devDependencies", "dev"))


def strip_peer(version):
    return re.sub(r"\(.*$", "", str(version)).strip()


def as_dict(v):
    return v if isinstance(v, dict) else {}


# ── graph container ──────────────────────────────────────────────────────────
class Graph:
    def __init__(self):
        self.edges = {}            # node -> set(node)
        self.runtime_roots = {}    # root dep name -> set(node)
        self.dev_roots = {}
        self.runtime_flagged = set()  # nodes the lockfile itself marks non-dev
        self.loose = []            # (from_node, dep_name): edge to every version

    def add_node(self, n):
        self.edges.setdefault(n, set())

    def add_edge(self, a, b):
        self.add_node(a)
        self.add_node(b)
        self.edges[a].add(b)

    def add_root(self, kind, name, node):
        self.add_node(node)
        target = self.runtime_roots if kind == "runtime" else self.dev_roots
        target.setdefault(name, set()).add(node)

    def resolve_loose(self):
        # Edges known only by name (unresolved peer ranges): link to every
        # installed version — errs towards "runtime", never towards "dev".
        by_name = {}
        for n in self.edges:
            by_name.setdefault(node_name(n), []).append(n)
        for frm, name in self.loose:
            for tgt in by_name.get(name, ()):
                if tgt != frm:
                    self.add_edge(frm, tgt)


def node_name(node):
    return node.rsplit("@", 1)[0] if "@" in node[1:] else node


def node_version(node):
    return node.rsplit("@", 1)[1] if "@" in node[1:] else ""


def split_spec(spec):
    """'name@range' -> (name, range); handles scoped names."""
    idx = spec.find("@", 1)
    return (spec[:idx], spec[idx + 1:]) if idx > 0 else (spec, "")


# ── npm package-lock.json (v2/v3) ────────────────────────────────────────────
def load_npm(path):
    with open(path, encoding="utf-8") as f:
        lock = json.load(f)
    pk = lock.get("packages") if isinstance(lock, dict) else None
    if not isinstance(pk, dict):
        raise ValueError("package-lock.json has no 'packages' map (lockfileVersion 1 unsupported)")
    pk = {k: v for k, v in pk.items() if isinstance(v, dict)}
    g = Graph()

    def canon(key):
        # follow workspace / file: links ("link": true, "resolved": "<path>")
        for _ in range(16):
            meta = pk.get(key)
            if not meta or not meta.get("link"):
                break
            tgt = meta.get("resolved")
            if not isinstance(tgt, str):
                break
            tgt = posixpath.normpath(tgt)
            tgt = "" if tgt == "." else tgt
            if tgt not in pk or tgt == key:
                break
            key = tgt
        return key

    def resolve(frm, dep):
        # nearest node_modules/<dep> walking up from the requiring package
        base = frm
        while True:
            cand = (base + "/" if base else "") + "node_modules/" + dep
            if cand in pk:
                return canon(cand)
            if not base:
                return None
            idx = base.rfind("/node_modules/")
            base = base[:idx] if idx >= 0 else ""

    def nid(key):
        meta = pk[key]
        name = meta.get("name")
        if not name:
            name = key.split("node_modules/")[-1] if "node_modules/" in key else posixpath.basename(key)
        return f"{name}@{meta.get('version', '')}"

    def is_workspace(key):
        return key != "" and not key.startswith("node_modules/") and "/node_modules/" not in key

    for key, meta in pk.items():
        if key == "" or meta.get("link"):
            continue
        n = nid(key)
        g.add_node(n)
        if not (meta.get("dev") or meta.get("devOptional") or meta.get("extraneous")):
            g.runtime_flagged.add(n)
        for sect in EDGE_SECTIONS:
            for dep in as_dict(meta.get(sect)):
                tgt = resolve(key, dep)
                if tgt is not None and tgt != "":
                    g.add_edge(n, nid(tgt))

    root_keys = [""] + [k for k in pk if is_workspace(k) and not pk[k].get("link")]
    for rk in root_keys:
        meta = pk.get(rk, {})
        for sect, kind in ROOT_SECTIONS:
            for dep in as_dict(meta.get(sect)):
                t = resolve(rk, dep)
                if t is not None and t != "":
                    g.add_root(kind, dep, nid(t))
    return g, "npm-lock"


# ── yarn.lock v1 ─────────────────────────────────────────────────────────────
def yarn_real_name(key):
    """'alias@npm:real@^1' -> 'real'; 'name@^1' -> 'name'."""
    name, rng = split_spec(key)
    if rng.startswith("npm:"):
        real = rng[4:]
        rname, _ = split_spec(real)
        return rname or name
    return name


def load_yarn(path, package_json):
    if not package_json or not os.path.exists(package_json):
        raise ValueError("yarn.lock needs the adjacent package.json to find the roots")
    entries = {}   # "name@range" -> node
    deps_of = {}   # node -> [(name, range, section)]
    cur_keys, cur_node, section = [], None, None
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if not line.startswith(" "):
                keys = [k.strip().strip('"') for k in line.rstrip().rstrip(":").split(",")]
                cur_keys, cur_node, section = [k for k in keys if k], None, None
                continue
            s = line.strip()
            if line.startswith("  ") and not line.startswith("    "):
                section = s[:-1] if s.endswith(":") and s[:-1] in EDGE_SECTIONS else None
                m = re.match(r'version\s+"?([^"]+)"?', s)
                if m and cur_keys:
                    cur_node = f"{yarn_real_name(cur_keys[0])}@{m.group(1)}"
                    for k in cur_keys:
                        entries[k] = cur_node
                    deps_of.setdefault(cur_node, [])
                continue
            if section and cur_node:
                m = re.match(r'"?([^"\s]+)"?\s+"?([^"]+)"?', s)
                if m:
                    deps_of[cur_node].append((m.group(1), m.group(2), section))
    if not deps_of:
        raise ValueError("no package entries parsed from yarn.lock")
    g = Graph()
    for node, deps in deps_of.items():
        g.add_node(node)
        for name, rng, sect in deps:
            tgt = entries.get(f"{name}@{rng}")
            if tgt:
                g.add_edge(node, tgt)
            elif sect == "peerDependencies":
                g.loose.append((node, yarn_real_name(f"{name}@{rng}")))
    g.resolve_loose()
    with open(package_json, encoding="utf-8") as f:
        pj = json.load(f)
    for sect, kind in ROOT_SECTIONS:
        for name, rng in as_dict(as_dict(pj).get(sect)).items():
            tgt = entries.get(f"{name}@{rng}")
            if tgt:
                g.add_root(kind, name, tgt)
    return g, "yarn-v1"


# ── pnpm-lock.yaml (v5–v9): minimal indentation parser for the subset used ──
def parse_yaml_tree(path):
    root = {}
    stack = [(-1, root)]
    with open(path, encoding="utf-8") as f:
        for raw in f:
            raw = raw.rstrip("\r\n")
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            s = raw.strip()
            if s.startswith("- "):
                continue
            m = re.match(r"""^(['"]?)(.+?)\1:(?:\s+(.*))?$""", s)
            if not m:
                continue
            key, val = m.group(2), (m.group(3) or "").strip().strip("'\"")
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


_PEER_TOKEN = re.compile(r"(@[^@+/()\s]+[+/][^@+/()\s]+|[^@+/()\s_]+)@([^@+()\s_]+)")


def pnpm_peers(suffix):
    """Peer pairs from a v5 '_a@1+@s+b@2' or v6+ '(a@1)(@s/b@2(c@3))' suffix."""
    out = []
    for m in _PEER_TOKEN.finditer(suffix or ""):
        name = m.group(1)
        if name.startswith("@"):
            name = name.replace("+", "/", 1)
        out.append((name, m.group(2)))
    return out


def parse_pnpm_key(key):
    """Package key (any lockfile version) -> (name, version, peers) or None."""
    k = str(key).strip().lstrip("/")
    paren = k.find("(")
    core, suffix = (k[:paren], k[paren:]) if paren >= 0 else (k, "")
    m = re.match(r"^(@[^/]+/[^/@]+|[^/@]+)/(\d[^/]*)$", core)   # v5: name/1.2.3[_peers]
    if m:
        name, ver = m.group(1), m.group(2)
        if "_" in ver:
            ver, rest = ver.split("_", 1)
            suffix = rest + suffix
    else:                                                       # v6+: name@1.2.3
        if "@" not in core[1:]:
            return None
        name, ver = core.rsplit("@", 1)
    if not name or not ver or name.count("/") != (1 if name.startswith("@") else 0):
        return None
    return name, ver, pnpm_peers(suffix)


def pnpm_target(dep_name, spec):
    """A dependency value -> (real_name, version), resolving npm: aliases."""
    v = str(spec).strip()
    if not v or v.startswith(("link:", "file:", "workspace:", "portal:")):
        return None
    if v.startswith("npm:"):
        v = v[4:]
    if v.startswith("/"):
        p = parse_pnpm_key(v)
        return (p[0], p[1]) if p else None
    core = strip_peer(v)
    if "@" in core[1:] and not core[0].isdigit():               # v9 alias: real@1.2.3
        p = parse_pnpm_key(v)
        return (p[0], p[1]) if p else None
    return dep_name, core.split("_", 1)[0]                      # plain (v5 '_peer' suffix)


def load_pnpm(path):
    t = parse_yaml_tree(path)
    g = Graph()
    parsed = 0
    sections = [as_dict(t.get("snapshots")), as_dict(t.get("packages"))]
    for pkgs in sections:
        for key, meta in pkgs.items():
            p = parse_pnpm_key(key)
            if not p:
                continue
            parsed += 1
            name, ver, peers = p
            n = f"{name}@{ver}"
            g.add_node(n)
            for pn, pv in peers:
                tgt = pnpm_target(pn, pv)
                if tgt:
                    g.add_edge(n, f"{tgt[0]}@{tgt[1]}")
            meta = as_dict(meta)
            for sect in ("dependencies", "optionalDependencies"):
                for dn, dv in as_dict(meta.get(sect)).items():
                    tgt = pnpm_target(dn, dv)
                    if tgt:
                        g.add_edge(n, f"{tgt[0]}@{tgt[1]}")
            for dn in as_dict(meta.get("peerDependencies")):
                g.loose.append((n, dn))
    if not parsed:
        raise ValueError("no package keys could be parsed from pnpm-lock.yaml")
    g.resolve_loose()
    importers = t.get("importers")
    sources = list(importers.values()) if isinstance(importers, dict) else [t]
    for imp in sources:
        imp = as_dict(imp)
        for sect, kind in ROOT_SECTIONS:
            for dn, spec in as_dict(imp.get(sect)).items():
                ver = spec.get("version") if isinstance(spec, dict) else spec
                tgt = pnpm_target(dn, ver) if ver else None
                if tgt:
                    g.add_root(kind, dn, f"{tgt[0]}@{tgt[1]}")
    return g, "pnpm"


# ── analysis ─────────────────────────────────────────────────────────────────
def reach(g, starts):
    seen, q = set(starts), deque(starts)
    while q:
        for nxt in g.edges.get(q.popleft(), ()):
            if nxt not in seen:
                seen.add(nxt)
                q.append(nxt)
    return seen


def analyse(g, wanted):
    runtime_by_root = {r: reach(g, ns) for r, ns in g.runtime_roots.items()}
    dev_by_root = {r: reach(g, ns) for r, ns in g.dev_roots.items()}
    direct_nodes = set().union(*g.runtime_roots.values(), *g.dev_roots.values())
    out = {}
    for node in g.edges:
        name = node_name(node)
        if name not in wanted:
            continue
        rt = sorted(r for r, s in runtime_by_root.items() if node in s)
        dv = sorted(r for r, s in dev_by_root.items() if node in s)
        scope = "runtime" if rt else ("dev" if dv else "unknown")
        via = rt if rt else dv
        rec = {"direct": node in direct_nodes, "scope": scope}
        if scope == "dev" and node in g.runtime_flagged:
            rec["scope"] = "runtime"
            rec["scope_source"] = "lockfile-flag"
        rec.update({"via": via[:8], "via_count": len(via)})
        out.setdefault(name, {})[node_version(node)] = rec
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lockfile", required=True)
    ap.add_argument("--package-json")
    ap.add_argument("packages", nargs="+")
    a = ap.parse_args()
    try:
        base = os.path.basename(a.lockfile)
        pj = a.package_json or os.path.join(os.path.dirname(a.lockfile) or ".", "package.json")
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
        res = analyse(g, set(a.packages))
    except Exception as e:  # report, never crash the phase
        print(json.dumps({"lockfile": a.lockfile, "confidence": "none", "error": str(e)}))
        return 0
    missing = sorted(set(a.packages) - set(res))
    print(json.dumps({"lockfile": a.lockfile, "format": fmt, "confidence": "high",
                      "packages": res, "not_found": missing}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
