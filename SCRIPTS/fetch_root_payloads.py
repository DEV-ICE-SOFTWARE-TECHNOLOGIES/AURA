#!/usr/bin/env python3
"""Fetch & verify upstream root payloads declared in REGISTRY/sources.json.

Used exclusively at release time inside GitHub Actions to assemble
`AURA-OFFLINE-SETUP-VXXXXXX.zip` (Zero-Blob repo invariant: no binaries are ever
committed to Git).

Verification rules mirror `CRATES/aura-su/src/sources.rs` and
`CRATES/aura-pkg/src/lazy_payload.rs`:
  - Magisk APKs: >= 100 KiB, valid ZIP containing `AndroidManifest.xml` and
    `META-INF/com/google/android/update-binary`.
  - AArch64 ELFs (`ksud`, `kptools`, `magiskboot`, `*_kernelsu.ko`):
    >= 4 KiB, `\\x7fELF`, EI_CLASS == 2 (64-bit), EI_DATA == 1 (LE),
    e_machine == 183 (`EM_AARCH64`).
  - Extracts `lib/arm64-v8a/libmagiskboot.so` -> `tools/magiskboot` from Magisk APK.
  - Emits `<out>/manifest.json` (`OfflinePayloadManifest`, schema_version = 1)
    consumed by `aura_pkg::lazy_payload` for streaming SHA-256 verification.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import struct
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any


MIN_APK_BYTES = 100 * 1024
MIN_ELF_BYTES = 4 * 1024
EM_AARCH64 = 183


def gh_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "AURA-Offline-Setup-Builder/1.0",
    }
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    return headers


def http_get_bytes(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers=gh_headers())
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def http_get_json(url: str, timeout: int = 30) -> Any:
    return json.loads(http_get_bytes(url, timeout=timeout).decode("utf-8"))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_magisk_apk(data: bytes, label: str) -> None:
    if len(data) < MIN_APK_BYTES:
        raise ValueError(f"{label}: APK too small ({len(data)} bytes < {MIN_APK_BYTES})")
    import io

    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        names = set(zf.namelist())
        if "AndroidManifest.xml" not in names:
            raise ValueError(f"{label}: missing AndroidManifest.xml")
        if "META-INF/com/google/android/update-binary" not in names:
            raise ValueError(f"{label}: missing META-INF/com/google/android/update-binary")


def verify_aarch64_elf(data: bytes, label: str) -> None:
    if len(data) < MIN_ELF_BYTES:
        raise ValueError(f"{label}: ELF too small ({len(data)} bytes < {MIN_ELF_BYTES})")
    if data[:4] != b"\x7fELF":
        raise ValueError(f"{label}: invalid ELF magic")
    if data[4] != 2:
        raise ValueError(f"{label}: expected 64-bit ELF (EI_CLASS=2), got {data[4]}")
    if data[5] != 1:
        raise ValueError(f"{label}: expected little-endian ELF (EI_DATA=1), got {data[5]}")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != EM_AARCH64:
        raise ValueError(f"{label}: expected EM_AARCH64 (183), got {e_machine}")


def fetch_latest_release(repo: str, allow_prerelease: bool) -> dict[str, Any]:
    if not allow_prerelease:
        try:
            rel = http_get_json(f"https://api.github.com/repos/{repo}/releases/latest")
            if isinstance(rel, dict) and rel.get("assets"):
                return rel
        except urllib.error.HTTPError:
            pass
    releases = http_get_json(f"https://api.github.com/repos/{repo}/releases?per_page=10")
    if not isinstance(releases, list):
        raise RuntimeError(f"Unexpected releases payload for {repo}")
    for rel in releases:
        if rel.get("draft"):
            continue
        if not allow_prerelease and rel.get("prerelease"):
            continue
        if rel.get("assets"):
            return rel
    for rel in releases:
        if not rel.get("draft") and rel.get("assets"):
            return rel
    raise RuntimeError(f"No release with assets found for {repo}")


def fetch_release_with_fallbacks(method: dict[str, Any]) -> dict[str, Any]:
    repos = [method["repo"], *(method.get("fallback_sources") or [])]
    allow_pre = bool(method.get("prerelease", False))
    last_err: Exception | None = None
    for repo in repos:
        try:
            return fetch_latest_release(repo, allow_pre)
        except Exception as exc:
            last_err = exc
            print(f"[warn] {method['id']}: repo {repo} failed ({exc}); trying next...")
    raise RuntimeError(f"All repos failed for {method['id']}: {last_err}")


def write_verified_entry(
    out_dir: Path,
    method_id: str,
    rel_subpath: str,
    data: bytes,
    kind: str,
) -> dict[str, Any]:
    dest = out_dir / rel_subpath
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    digest = sha256_hex(data)
    return {
        "id": method_id,
        "rel_path": f"payloads/{rel_subpath.replace(os.sep, '/')}",
        "sha256": digest,
        "size_bytes": len(data),
        "kind": kind,
    }


def extract_magiskboot_from_apk(apk_bytes: bytes) -> bytes | None:
    import io

    with zipfile.ZipFile(io.BytesIO(apk_bytes), "r") as zf:
        for cand in ("lib/arm64-v8a/libmagiskboot.so", "lib/arm64-v8a/magiskboot"):
            if cand in zf.namelist():
                raw = zf.read(cand)
                verify_aarch64_elf(raw, cand)
                return raw
    return None


def fetch_magisk_apk(method: dict[str, Any], out_dir: Path) -> tuple[list[dict[str, Any]], bytes | None]:
    mid = method["id"]
    env_override = method.get("env_override")
    direct_url = os.environ.get(env_override, "").strip() if env_override else ""
    apk_bytes: bytes | None = None
    asset_name = f"{mid}.apk"

    if direct_url:
        apk_bytes = http_get_bytes(direct_url)
        asset_name = direct_url.rsplit("/", 1)[-1] or asset_name
    elif method.get("channel_json_url"):
        try:
            chan = http_get_json(method["channel_json_url"])
            link = (chan.get("magisk") or {}).get("link", "")
            if link:
                apk_bytes = http_get_bytes(link)
                asset_name = link.rsplit("/", 1)[-1] or asset_name
        except Exception as exc:
            print(f"[warn] {mid}: channel_json_url failed ({exc}), falling back to GitHub releases")

    if apk_bytes is None:
        rel = fetch_release_with_fallbacks(method)
        pattern = method.get("asset_pattern", "*.apk")
        for asset in rel.get("assets", []):
            name = asset.get("name", "")
            if fnmatch.fnmatch(name, pattern) and not name.endswith(".sha256"):
                apk_bytes = http_get_bytes(asset["browser_download_url"])
                asset_name = name
                break
        if apk_bytes is None:
            raise RuntimeError(f"{mid}: no asset matching {pattern}")

    verify_magisk_apk(apk_bytes, f"{mid}/{asset_name}")
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", asset_name)
    entry = write_verified_entry(out_dir, mid, f"{mid}/{safe_name}", apk_bytes, "magisk_apk")
    print(f"[ok] {mid}: {safe_name} ({len(apk_bytes):,} bytes, sha256={entry['sha256'][:16]}...)")
    return [entry], apk_bytes


def fetch_ksu_lkm(method: dict[str, Any], out_dir: Path) -> list[dict[str, Any]]:
    mid = method["id"]
    rel = fetch_release_with_fallbacks(method)
    ksud_pat = method.get("ksud_pattern", "ksud-aarch64-linux-android")
    lkm_re = re.compile(
        method.get("lkm_pattern", r"(?:lkm-)?aarch64[-_](android[0-9]+-[0-9]+\.[0-9]+)_kernelsu\.ko")
    )
    entries: list[dict[str, Any]] = []
    have_ksud = False
    lkm_count = 0

    for asset in rel.get("assets", []):
        name = asset.get("name", "")
        url = asset.get("browser_download_url", "")
        if not url:
            continue
        if name == ksud_pat or (not have_ksud and "ksud" in name and "aarch64" in name and "android" in name):
            data = http_get_bytes(url)
            verify_aarch64_elf(data, f"{mid}/{name}")
            entries.append(
                write_verified_entry(out_dir, mid, f"{mid}/ksud-aarch64-linux-android", data, "aarch64_elf")
            )
            have_ksud = True
        elif lkm_re.search(name):
            data = http_get_bytes(url)
            verify_aarch64_elf(data, f"{mid}/{name}")
            safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
            entries.append(write_verified_entry(out_dir, mid, f"{mid}/{safe_name}", data, "ksu_lkm"))
            lkm_count += 1

    if not entries:
        raise RuntimeError(f"{mid}: no ksud or GKI 2.0 LKM assets matched")
    print(f"[ok] {mid}: ksud={have_ksud}, lkms={lkm_count} ({len(entries)} files verified)")
    return entries


def fetch_apatch_kp(method: dict[str, Any], out_dir: Path) -> list[dict[str, Any]]:
    mid = method["id"]
    rel = fetch_release_with_fallbacks(method)
    wanted = set(method.get("asset_names") or ["kptools-android", "kpimg-android"])
    entries: list[dict[str, Any]] = []

    for asset in rel.get("assets", []):
        name = asset.get("name", "")
        if name not in wanted:
            continue
        data = http_get_bytes(asset["browser_download_url"])
        if "kptools" in name:
            verify_aarch64_elf(data, f"{mid}/{name}")
            kind = "aarch64_elf"
        else:
            if len(data) < MIN_ELF_BYTES:
                raise ValueError(f"{mid}/{name}: kpimg too small ({len(data)} bytes)")
            kind = "kpimg"
        entries.append(write_verified_entry(out_dir, mid, f"{mid}/{name}", data, kind))

    if len(entries) < len(wanted):
        missing = wanted - {Path(e["rel_path"]).name for e in entries}
        raise RuntimeError(f"{mid}: missing assets {sorted(missing)}")
    print(f"[ok] {mid}: {len(entries)} KernelPatch assets verified")
    return entries


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch & verify upstream root payloads for AURA-OFFLINE-SETUP")
    parser.add_argument("--sources", default="REGISTRY/sources.json", help="Path to REGISTRY/sources.json")
    parser.add_argument("--out", required=True, help="Output directory for verified payloads/")
    parser.add_argument("--tag", default="V000000", help="Release tag embedded in payloads/manifest.json")
    args = parser.parse_args()

    sources = json.loads(Path(args.sources).read_text(encoding="utf-8"))
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    all_entries: list[dict[str, Any]] = []
    magiskboot_added = False

    for method in sources.get("methods", []):
        mid = method["id"]
        kind = method["kind"]
        required = bool(method.get("required", False))
        try:
            if kind == "magisk_apk":
                entries, apk_bytes = fetch_magisk_apk(method, out_dir)
                all_entries.extend(entries)
                if not magiskboot_added and apk_bytes is not None:
                    mb = extract_magiskboot_from_apk(apk_bytes)
                    if mb is not None:
                        mb_entry = write_verified_entry(
                            out_dir, "magiskboot", "tools/magiskboot", mb, "aarch64_elf"
                        )
                        all_entries.append(mb_entry)
                        magiskboot_added = True
                        print(f"[ok] extracted tools/magiskboot ({len(mb):,} bytes, EM_AARCH64 verified)")
            elif kind == "ksu_lkm":
                all_entries.extend(fetch_ksu_lkm(method, out_dir))
            elif kind == "apatch_kp":
                all_entries.extend(fetch_apatch_kp(method, out_dir))
            else:
                print(f"[warn] unknown method kind '{kind}' for '{mid}'; skipping")
        except Exception as exc:
            if required:
                print(f"[ERROR] required root method '{mid}' failed: {exc}", file=sys.stderr)
                return 1
            print(f"[warn] optional root method '{mid}' skipped: {exc}")

    if not magiskboot_added:
        print("[ERROR] failed to extract EM_AARCH64 tools/magiskboot from Magisk APK", file=sys.stderr)
        return 1

    all_entries.sort(key=lambda e: (e["id"], e["rel_path"]))
    manifest = {
        "schema_version": 1,
        "release_tag": args.tag,
        "entries": all_entries,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[DONE] Wrote {manifest_path} with {len(all_entries)} SHA-256 verified payload entries.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
