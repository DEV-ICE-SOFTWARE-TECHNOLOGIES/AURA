#!/usr/bin/env python3
"""Discover, validate & prune AURA-powered GitHub projects for the AURA Online Hub.

Generates:
  - REGISTRY/registry.json (full structured metadata for SITE/hub.html & API clients)
  - REGISTRY/registry.tsv  (pipe-delimited compact index for AURA's native Rust Online Hub)
  - REGISTRY/REGISTRY.md   (human-readable Markdown catalog)

Only installable user packages are indexed (modules, mods, Custom ROMs, AURA GApps,
ITTK automations, AURA Linux profiles, kernels, system tools). The AURA runtime itself
is strictly excluded and updates via its built-in Self-Updater.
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
SEED_REPOS: list[str] = []
DISCOVERY_TOPICS = [
    "aura-installer",
    "aura-module",
    "aura-rom",
    "aura-gapps",
    "aura-ittk",
    "aura-linux",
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


def is_excluded_runtime_self_entry(repo: str, template: str, zip_name: str) -> bool:
    """Exclude the AURA runtime itself (uses built-in Self-Updater, never Online Hub)."""
    if repo.strip().lower() == AURA_OWNER_REPO.lower():
        return True
    if template.strip().lower() == "runtime":
        return True
    zn = zip_name.strip().lower()
    return zn.startswith("aura-v") and zn.endswith(".zip")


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


def discover_repos(existing_repos: list[str], extra_repo: str) -> tuple[list[str], bool]:
    found: list[str] = []
    api_ok = False

    def add(r: str) -> None:
        r = r.strip().strip("/")
        if "/" not in r or r in found:
            return
        if is_excluded_runtime_self_entry(r, "", ""):
            print(f"[registry] Excluded AURA runtime self-repo: {r}")
            return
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
            api_ok = True
            for item in res.get("items") or []:
                fn = item.get("full_name")
                if fn:
                    add(fn)
    return found, api_ok


def infer_template(repo_meta: dict, zip_name: str) -> str:
    topics = {t.lower() for t in (repo_meta.get("topics") or [])}
    desc = (repo_meta.get("description") or "").lower()
    zn = zip_name.lower()
    if "aura-gapps" in topics or "gapps" in topics or "gapps" in zn:
        return "gapps"
    if "aura-ittk" in topics or "ittk" in topics or "ittk" in zn:
        return "ittk"
    if "aura-linux" in topics or "linux-profile" in topics:
        return "linux"
    if "aura-rom" in topics or "custom-rom" in topics or "rom" in topics or "custom rom" in desc:
        return "rom"
    if "kernel" in topics or "kernel" in zn:
        return "kernel"
    if "aura-mod" in topics:
        return "mod"
    if "system-tool" in topics or "recovery-tool" in topics or "tool" in zn:
        return "system-tool"
    return "module"


def inspect_repo(full_name: str) -> dict | None:
    if is_excluded_runtime_self_entry(full_name, "", ""):
        print(f"[registry] Excluded AURA runtime self-repo: {full_name}")
        return None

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
    template = infer_template(meta, zip_name)
    if is_excluded_runtime_self_entry(meta["full_name"], template, zip_name):
        print(f"[registry] Excluded AURA runtime entry: {meta['full_name']}")
        return None
    desc = (meta.get("description") or "AURA-powered universal Android package").strip()
    desc = desc.replace("|", "/").replace("\n", " ").replace("\r", "")

    return {
        "repo": meta["full_name"],
        "name": meta["name"],
        "owner": (meta.get("owner") or {}).get("login", full_name.split("/")[0]),
        "description": desc,
        "template": template,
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
    projects.sort(key=lambda p: (-p["stars"], p["repo"].lower()))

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
        f"Auto-synced at `{now}` · **{len(projects)}** active community project(s).",
        "",
    ]
    if not projects:
        md.append(
            "*No community packages registered yet.* AURA itself updates exclusively via its built-in Self-Updater (not listed in the Online Hub). Browse the curated starters in `REGISTRY/starter-catalog.json` while waiting for community submissions."
        )
        md.append("")
    md.extend(
        [
            "| Project | Template | Release | Size | Package |",
            "| :--- | :--- | :--- | ---: | :--- |",
        ]
    )
    for p in projects:
        md.append(
            f"| [{p['repo']}](https://github.com/{p['repo']}) | `{p['template']}` | `{p['tag']}` | {p['size_mb']} MB | [{p['zip_name']}]({p['download_url']}) |"
        )
    md.append("")
    md.append("## Register Your AURA Project")
    md.append("")
    md.append(
        "The Online Hub indexes installable user packages only: **modules** (Schema v3/v2), **mods**, **Custom ROMs**, **AURA GApps**, **ITTK automations**, **AURA Linux profiles**, **kernels**, and **system tools**. Add topic `aura-installer`, `aura-module`, `aura-rom`, `aura-gapps`, `aura-ittk`, or `aura-linux` to your public GitHub repo and package your release with `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/ACTION@main`."
    )
    out_md.write_text("\n".join(md) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-json", default="REGISTRY/registry.json")
    ap.add_argument("--out-tsv", default="REGISTRY/registry.tsv")
    ap.add_argument("--out-md", default="REGISTRY/REGISTRY.md")
    ap.add_argument("--extra-repo", default="")
    args = ap.parse_args()

    out_json = Path(args.out_json)
    out_tsv = Path(args.out_tsv)
    out_md = Path(args.out_md)

    existing_entries: list[dict] = []
    if out_json.is_file():
        try:
            old = json.loads(out_json.read_text(encoding="utf-8"))
            existing_entries = [p for p in (old.get("projects") or []) if isinstance(p, dict) and "repo" in p]
        except Exception:
            existing_entries = []

    had_stale_entries = any(
        is_excluded_runtime_self_entry(str(p.get("repo", "")), str(p.get("template", "")), str(p.get("zip_name", "")))
        or is_excluded_legacy_project(str(p.get("repo", "")), str(p.get("name", "")), str(p.get("zip_name", "")), p.get("topics"))
        for p in existing_entries
    )
    existing_valid_repos = [
        str(p["repo"])
        for p in existing_entries
        if not is_excluded_runtime_self_entry(str(p.get("repo", "")), str(p.get("template", "")), str(p.get("zip_name", "")))
        and not is_excluded_legacy_project(str(p.get("repo", "")), str(p.get("name", "")), str(p.get("zip_name", "")), p.get("topics"))
    ]

    candidates, api_ok = discover_repos(existing_valid_repos, args.extra_repo)
    projects: list[dict] = []
    for full_name in candidates:
        info = inspect_repo(full_name)
        if info:
            projects.append(info)
        else:
            print(f"[registry] Skipped/pruned {full_name}")

    if not projects and not api_ok and not had_stale_entries and existing_valid_repos and out_json.is_file():
        print("[registry] No live repos reachable (offline); preserving existing valid registry.")
        return 0

    write_outputs(projects, out_json, out_tsv, out_md)
    print(f"[registry] Wrote {len(projects)} project(s) to {out_json}, {out_tsv}, {out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
