#!/usr/bin/env python3
"""AURA Universal Installer Packager (used by action.yml and local CI).

Fetches the latest AURA ARM64 runtime (or uses a local binary), validates the
project's aura-manifest.toml / aura-manifest.json (Schema v2), merges the
dual-mode Recovery + Magisk/KernelSU/APatch wrapper, and emits a flashable ZIP.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import sys
import urllib.request
import zipfile
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

AURA_REPO = "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA"
LF_NAMES = {
    "update-binary",
    "updater-script",
    "customize.sh",
    "action.sh",
    "module.prop",
    "service.sh",
    "post-fs-data.sh",
    "99-aura-daemon.sh",
    "sepolicy.rule",
    "trigger.cert.sha256",
    "aura-manifest.toml",
    "aura-manifest.json",
}
EXEC_NAMES = {
    "update-binary",
    "customize.sh",
    "action.sh",
    "service.sh",
    "post-fs-data.sh",
    "99-aura-daemon.sh",
    "aura",
}
DEFAULT_EXCLUDES = {
    ".git",
    ".git/*",
    ".github",
    ".github/*",
    "dist",
    "dist/*",
    "target",
    "target/*",
    "__pycache__",
    "*.pyc",
    ".DS_Store",
    "Thumbs.db",
}


def gh_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "aura-packager/1.0",
    }
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    return headers


def _parse_sha256sum(sums_text: str, asset_name: str) -> str:
    target = asset_name.strip().lower()
    for raw_line in sums_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        digest = parts[0].strip().lower()
        name = parts[1].strip().lstrip("*").replace("\\", "/").rsplit("/", 1)[-1].lower()
        if name == target and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
            return digest
    raise RuntimeError(f"SHA256SUMS.txt does not contain a valid SHA-256 entry for '{asset_name}'")


def fetch_aura_binary(aura_version: str, cache_dir: Path) -> tuple[bytes, str]:
    api_url = (
        f"https://api.github.com/repos/{AURA_REPO}/releases/latest"
        if aura_version == "latest"
        else f"https://api.github.com/repos/{AURA_REPO}/releases/tags/{aura_version}"
    )
    req = urllib.request.Request(api_url, headers=gh_headers())
    with urllib.request.urlopen(req, timeout=30) as resp:
        rel = json.loads(resp.read().decode("utf-8"))

    tag = rel.get("tag_name") or aura_version
    assets = rel.get("assets") or []
    bin_asset = next((a for a in assets if a.get("name") == "aura-arm64"), None)
    if not bin_asset:
        raise RuntimeError(f"Release {tag} of {AURA_REPO} has no 'aura-arm64' asset")
    sums_asset = next((a for a in assets if a.get("name") == "SHA256SUMS.txt"), None)
    if not sums_asset:
        raise RuntimeError(f"Release {tag} of {AURA_REPO} has no 'SHA256SUMS.txt' asset")

    sums_url = sums_asset["browser_download_url"]
    sums_req = urllib.request.Request(sums_url, headers={"User-Agent": "aura-packager/1.0"})
    with urllib.request.urlopen(sums_req, timeout=30) as resp:
        sums_text = resp.read().decode("utf-8", errors="replace")
    expected_sha256 = _parse_sha256sum(sums_text, "aura-arm64")

    dl_url = bin_asset["browser_download_url"]
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / f"aura-arm64-{tag}"
    if cached.is_file() and cached.stat().st_size > 100_000:
        cached_bytes = cached.read_bytes()
        cached_sha256 = hashlib.sha256(cached_bytes).hexdigest()
        if cached_sha256 == expected_sha256:
            return cached_bytes, tag
        print(
            f"[aura-pack] Cached aura-arm64 ({tag}) failed SHA-256 check "
            f"(got {cached_sha256}, expected {expected_sha256}); re-downloading"
        )

    print(f"[aura-pack] Downloading aura-arm64 ({tag}) from {dl_url}")
    dl_req = urllib.request.Request(dl_url, headers={"User-Agent": "aura-packager/1.0"})
    with urllib.request.urlopen(dl_req, timeout=60) as resp:
        data = resp.read()
    actual_sha256 = hashlib.sha256(data).hexdigest()
    if actual_sha256 != expected_sha256:
        raise RuntimeError(
            f"SHA-256 mismatch for aura-arm64 ({tag}): "
            f"expected {expected_sha256}, got {actual_sha256}"
        )
    cached.write_bytes(data)
    return data, tag


def validate_manifest_file(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        doc = json.loads(raw)
    else:
        if tomllib is None:
            raise RuntimeError("Python 3.11+ tomllib is required to validate TOML manifests")
        doc = tomllib.loads(raw)

    schema = doc.get("schema_version")
    if schema != 2:
        raise ValueError(f"{path}: expected schema_version = 2, got {schema!r}")
    pkg = doc.get("package") or doc
    for field in ("id", "name", "version"):
        if not str(pkg.get(field, "")).strip():
            raise ValueError(f"{path}: missing required .{field}")
    print(
        f"[aura-pack] Manifest OK: {pkg['name']} ({pkg['id']}) v{pkg['version']} [schema v2]"
    )
    return doc


def is_excluded(rel_posix: str, patterns: list[str]) -> bool:
    parts = rel_posix.split("/")
    for pat in patterns:
        if fnmatch.fnmatch(rel_posix, pat) or any(fnmatch.fnmatch(p, pat) for p in parts):
            return True
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description="Package an AURA flashable ZIP")
    ap.add_argument("--action-root", required=True)
    ap.add_argument("--source-dir", default=".")
    ap.add_argument("--manifest", default="aura-manifest.toml")
    ap.add_argument("--template", default="module")
    ap.add_argument("--aura-version", default="latest")
    ap.add_argument("--output-zip", default="dist/aura-package.zip")
    ap.add_argument("--normalize-lf", default="true")
    ap.add_argument("--validate-manifest", default="true")
    ap.add_argument("--universal-root-bridge", default="true")
    ap.add_argument("--local-binary", default="")
    args = ap.parse_args()

    action_root = Path(args.action_root).resolve()
    source_dir = Path(args.source_dir).resolve()
    out_zip = Path(args.output_zip).resolve()
    normalize_lf = args.normalize_lf.lower() == "true"
    validate_mf = args.validate_manifest.lower() == "true"
    inject_bridge = args.universal_root_bridge.lower() == "true"

    if not source_dir.is_dir():
        raise SystemExit(f"source_dir does not exist: {source_dir}")

    # Resolve manifest (TOML or JSON)
    manifest_path = source_dir / args.manifest
    if not manifest_path.is_file() and (source_dir / "aura-manifest.json").is_file():
        manifest_path = source_dir / "aura-manifest.json"
    if validate_mf and manifest_path.is_file():
        validate_manifest_file(manifest_path)
    elif validate_mf:
        print(f"[aura-pack] Warning: no {args.manifest} found in {source_dir}; continuing with template={args.template}")

    # Obtain aura-arm64 binary
    if args.local_binary and Path(args.local_binary).is_file():
        aura_bin = Path(args.local_binary).read_bytes()
        resolved_tag = args.aura_version
    else:
        cache_dir = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "aura-cache"
        aura_bin, resolved_tag = fetch_aura_binary(args.aura_version, cache_dir)

    extra_excludes = [
        line.strip()
        for line in os.environ.get("INPUT_EXCLUDE", "").splitlines()
        if line.strip()
    ]
    excludes = sorted(DEFAULT_EXCLUDES | set(extra_excludes))

    files: dict[str, tuple[bytes, int]] = {}

    # 1. Inject AURA dual-mode Recovery + Magisk/KSU/APatch wrapper base
    if inject_bridge and args.template != "none":
        bridge_dir = action_root / "PACKAGING" / "flashable-zip"
        if bridge_dir.is_dir():
            for p in sorted(bridge_dir.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(bridge_dir).as_posix()
                data = p.read_bytes()
                if normalize_lf and (p.name in LF_NAMES or p.suffix in {".sh", ".prop", ".toml"}):
                    data = data.replace(b"\r\n", b"\n")
                mode = 0o755 if (p.name in EXEC_NAMES or p.suffix == ".sh") else 0o644
                files[rel] = (data, mode)

    # 2. Overlay caller's project files (caller files win over template defaults)
    for p in sorted(source_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(source_dir).as_posix()
        if is_excluded(rel, excludes):
            continue
        if p.resolve() == out_zip:
            continue
        data = p.read_bytes()
        if normalize_lf and (p.name in LF_NAMES or p.suffix in {".sh", ".prop", ".toml"}):
            data = data.replace(b"\r\n", b"\n")
        mode = 0o755 if (p.name in EXEC_NAMES or p.suffix == ".sh") else 0o644
        files[rel] = (data, mode)

    # 3. Always bundle fresh static AURA ARM64 runtime at system/bin/aura
    files["system/bin/aura"] = (aura_bin, 0o755)

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel, (data, mode) in sorted(files.items()):
            zi = zipfile.ZipInfo(rel)
            zi.external_attr = mode << 16
            zf.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED)

    zip_bytes = out_zip.read_bytes()
    digest = hashlib.sha256(zip_bytes).hexdigest()
    print(f"[aura-pack] Built {out_zip} ({len(zip_bytes):,} bytes, sha256={digest[:16]}...)")

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"zip_path={out_zip}\n")
            fh.write(f"zip_size={len(zip_bytes)}\n")
            fh.write(f"aura_release={resolved_tag}\n")
            fh.write(f"sha256={digest}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
