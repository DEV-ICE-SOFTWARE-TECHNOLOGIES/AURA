#!/usr/bin/env python3
"""Discover, validate & prune AURA-powered GitHub projects for the AURA Online Hub.

Generates:
  - registry/registry.json (full structured metadata for site/hub.html & API clients)
  - registry/registry.tsv  (pipe-delimited compact index for AURA's native Rust Online Hub)
  - registry/REGISTRY.md   (human-readable Markdown catalog)
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

AURA_OWNER_REPO = "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA"
AURA_SU_REPO = "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA-SU"
SEED_REPOS = [
    AURA_OWNER_REPO,
    AURA_SU_REPO,
]
DISCOVERY_TOPICS = [
    "aura-installer",
    "aura-runtime",
    "aura-module",
]


def is_excluded_legacy_project(
    repo: str,
    name: str,
    zip_name: str,
    topics: list[str] | None = None,
) -> bool:
    """Strictly exclude AROMA / ANI projects so the Online Hub contains only AURA ZIPs."""
    haystack = " ".join([repo, name, zip_name, *(topics or [])]).lower()
    if "aroma" in haystack:
        return True
    for field in (repo, name, zip_name, *(topics or [])):
        for seg in field.lower().replace("/", " ").replace(".", " ").split():
            if seg == "ani" or seg.startswith("ani-") or seg.startswith("ani_"):
                return True
    return False


def gh_get(url: str) -> dict | list | None:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "aura-registry-sync/1.0",
    }
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        print(f"[registry] HTTP {e.code} for {url}", file=sys.stderr)
        return None
    except Exception as e:
        print(f"[registry] Error fetching {url}: {e}", file=sys.stderr)
        return None


def discover_repos(existing_repos: list[str], extra_repo: str) -> list[str]:
    found: list[str] = []

    def add(r: str) -> None:
        r = r.strip().strip("/")
        if "/" in r and r not in found:
            found.append(r)

    for s in SEED_REPOS:
        add(s)
    if extra_repo:
        add(extra_repo)
    for ex in existing_repos:
        add(ex)

    for topic in DISCOVERY_TOPICS:
        q = urllib.parse.quote(f"topic:{topic} archived:false")
        res = gh_get(f"https://api.github.com/search/repositories?q={q}&sort=updated&per_page=50")
        if isinstance(res, dict):
            for item in res.get("items") or []:
                fn = item.get("full_name")
                if fn:
                    add(fn)
    return found


def infer_template(repo_meta: dict, zip_name: str) -> str:
    topics = {t.lower() for t in (repo_meta.get("topics") or [])}
    desc = (repo_meta.get("description") or "").lower()
    zn = zip_name.lower()
    full_name = repo_meta.get("full_name")
    if full_name == AURA_OWNER_REPO:
        return "runtime"
    if full_name == AURA_SU_REPO or "aura-su" in topics or "root" in topics:
        return "system-tool"
    if "custom-rom" in topics or "rom" in topics or "custom rom" in desc:
        return "rom"
    if "system-tool" in topics or "recovery-tool" in topics or "tool" in zn:
        return "system-tool"
    return "module"


def inspect_repo(full_name: str) -> dict | None:
    meta = gh_get(f"https://api.github.com/repos/{full_name}")
    if not isinstance(meta, dict) or meta.get("archived") or meta.get("disabled"):
        return None

    rel = gh_get(f"https://api.github.com/repos/{full_name}/releases/latest")
    if not isinstance(rel, dict):
        return None

    assets = rel.get("assets") or []
    zip_asset = next(
        (a for a in assets if str(a.get("name", "")).lower().endswith(".zip")),
        None,
    )
    if not zip_asset:
        return None

    sha_asset = next(
        (
            a
            for a in assets
            if "sha256" in str(a.get("name", "")).lower()
        ),
        None,
    )

    size_bytes = int(zip_asset.get("size") or 0)
    size_mb = f"{size_bytes / (1024 * 1024):.1f}"
    zip_name = str(zip_asset.get("name") or "")
    topics = sorted(meta.get("topics") or [])
    if is_excluded_legacy_project(meta["full_name"], meta["name"], zip_name, topics):
        print(f"[registry] Excluded non-AURA (AROMA/ANI) project: {meta['full_name']}")
        return None
    desc = (meta.get("description") or "AURA-powered universal Android package").strip()
    desc = desc.replace("|", "/").replace("\n", " ").replace("\r", "")

    return {
        "repo": meta["full_name"],
        "name": meta["name"],
        "owner": (meta.get("owner") or {}).get("login", full_name.split("/")[0]),
        "description": desc,
        "template": infer_template(meta, zip_name),
        "tag": str(rel.get("tag_name") or "latest"),
        "release_name": str(rel.get("name") or rel.get("tag_name") or "Latest"),
        "zip_name": zip_name,
        "download_url": str(zip_asset.get("browser_download_url") or ""),
        "sha256_url": str(sha_asset.get("browser_download_url") or "") if sha_asset else "",
        "size_bytes": size_bytes,
        "size_mb": size_mb,
        "stars": int(meta.get("stargazers_count") or 0),
        "topics": topics,
        "updated_at": str(rel.get("published_at") or meta.get("pushed_at") or ""),
        "homepage": str(meta.get("homepage") or meta.get("html_url") or f"https://github.com/{full_name}"),
    }


def write_outputs(projects: list[dict], out_json: Path, out_tsv: Path, out_md: Path) -> None:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    projects.sort(key=lambda p: (0 if p["repo"] == AURA_OWNER_REPO else 1, -p["stars"], p["repo"].lower()))

    out_json.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "generated_at": now,
        "count": len(projects),
        "projects": projects,
    }
    out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    tsv_lines = [
        "# AURA Registry v1 — repo|name|template|tag|size_mb|zip_name|download_url|sha256_url|description"
    ]
    for p in projects:
        desc_short = p["description"][:140]
        tsv_lines.append(
            "|".join(
                [
                    p["repo"],
                    p["name"],
                    p["template"],
                    p["tag"],
                    p["size_mb"],
                    p["zip_name"],
                    p["download_url"],
                    p["sha256_url"],
                    desc_short,
                ]
            )
        )
    out_tsv.write_text("\n".join(tsv_lines) + "\n", encoding="utf-8")

    md = [
        "# AURA Online Hub Registry",
        "",
        f"Auto-synced at `{now}` · **{len(projects)}** active project(s).",
        "",
        "| Project | Template | Release | Size | Package |",
        "| :--- | :--- | :--- | ---: | :--- |",
    ]
    for p in projects:
        md.append(
            f"| [{p['repo']}](https://github.com/{p['repo']}) | `{p['template']}` | `{p['tag']}` | {p['size_mb']} MB | [{p['zip_name']}]({p['download_url']}) |"
        )
    md.append("")
    md.append("## Register Your AURA Project")
    md.append("")
    md.append("Add topic `aura-installer` (or `aura-module`) to your public GitHub repo and package your release with `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA@main`.")
    out_md.write_text("\n".join(md) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-json", default="registry/registry.json")
    ap.add_argument("--out-tsv", default="registry/registry.tsv")
    ap.add_argument("--out-md", default="registry/REGISTRY.md")
    ap.add_argument("--extra-repo", default="")
    args = ap.parse_args()

    out_json = Path(args.out_json)
    out_tsv = Path(args.out_tsv)
    out_md = Path(args.out_md)

    existing: list[str] = []
    if out_json.is_file():
        try:
            old = json.loads(out_json.read_text(encoding="utf-8"))
            existing = [p["repo"] for p in (old.get("projects") or []) if "repo" in p]
        except Exception:
            existing = []

    candidates = discover_repos(existing, args.extra_repo)
    projects: list[dict] = []
    for full_name in candidates:
        info = inspect_repo(full_name)
        if info:
            projects.append(info)
        else:
            print(f"[registry] Skipped/pruned {full_name}")

    if not projects and out_json.is_file():
        print("[registry] No live repos reachable (e.g. private/offline); preserving existing registry.")
        return 0

    write_outputs(projects, out_json, out_tsv, out_md)
    print(f"[registry] Wrote {len(projects)} project(s) to {out_json}, {out_tsv}, {out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
