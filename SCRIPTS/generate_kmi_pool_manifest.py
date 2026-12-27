#!/usr/bin/env python3
"""Generate kmi-pool-manifest.json and SHA256SUMS.txt for ephemeral aura_su.ko KMI pools.

Strictly Zero-Blob: runs in CI or against an external staging directory outside Git.
Verifies every `<kmi>_aura_su.ko` artifact is:
  - >= 4 KiB
  - Valid ELF64 little-endian with e_machine == 183 (EM_AARCH64)
  - Contains a `.modinfo` `vermagic=` string matching the declared KMI
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

MIN_ELF_BYTES = 4 * 1024
EM_AARCH64 = 183

KMI_RELEASE_PATTERNS = {
    "android14-6.1": "6.1.*-android14-*",
    "android15-6.6": "6.6.*-android15-*",
    "android16-6.12": "6.12.*-android16-*",
}

KMI_RE = re.compile(r"^(android\d+-\d+\.\d+)(?:-(4k|16k))?_aura_su\.ko$")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_and_inspect_ko(data: bytes, label: str) -> dict[str, Any]:
    if len(data) < MIN_ELF_BYTES:
        raise ValueError(f"{label}: ELF too small ({len(data)} bytes < {MIN_ELF_BYTES})")
    if data[:4] != b"\x7fELF":
        raise ValueError(f"{label}: missing \\x7fELF magic")
    if data[4] != 2 or data[5] != 1:
        raise ValueError(f"{label}: expected ELF64 little-endian (class={data[4]}, data={data[5]})")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != EM_AARCH64:
        raise ValueError(f"{label}: expected EM_AARCH64 ({EM_AARCH64}), got {e_machine}")

    # Parse section headers to inspect .modinfo vermagic=
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    vermagic = ""
    if e_shoff > 0 and e_shnum > 0 and e_shstrndx < e_shnum:
        def read_shdr(idx: int) -> tuple[int, ...]:
            off = e_shoff + idx * e_shentsize
            if off + 64 > len(data):
                raise ValueError(f"{label}: truncated section header {idx}")
            return struct.unpack_from("<IIQQQQIIQQ", data, off)

        shstr_off = read_shdr(e_shstrndx)[4]
        for i in range(e_shnum):
            sh = read_shdr(i)
            name_start = shstr_off + sh[0]
            if name_start >= len(data):
                continue
            name_end = data.find(b"\x00", name_start)
            if name_end < 0:
                continue
            name = data[name_start:name_end].decode("utf-8", "replace")
            if name == ".modinfo":
                modinfo = data[sh[4] : sh[4] + sh[5]]
                for raw in modinfo.split(b"\x00"):
                    if raw.startswith(b"vermagic="):
                        vermagic = raw[len(b"vermagic=") :].decode("utf-8", "replace")
                        break
                break

    return {
        "vermagic": vermagic,
        "elf_machine": "EM_AARCH64",
    }


def derive_release_pattern(kmi: str) -> str:
    if kmi in KMI_RELEASE_PATTERNS:
        return KMI_RELEASE_PATTERNS[kmi]
    m = re.match(r"^android(\d+)-(\d+\.\d+)$", kmi)
    if m:
        return f"{m.group(2)}.*-android{m.group(1)}-*"
    return f"*-{kmi}-*"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate kmi-pool-manifest.json and SHA256SUMS.txt for aura_su.ko KMI pools"
    )
    parser.add_argument("--pool-dir", required=True, help="Directory containing <kmi>_aura_su.ko files")
    parser.add_argument("--out-manifest", required=True, help="Output path for kmi-pool-manifest.json")
    parser.add_argument("--out-sums", required=True, help="Output path for SHA256SUMS.txt")
    parser.add_argument("--tag", default="dev", help="Release tag (e.g. V261246)")
    parser.add_argument(
        "--repo",
        default="DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA",
        help="GitHub repository owner/name",
    )
    parser.add_argument(
        "--meta-json",
        default="",
        help="Optional JSON file mapping kmi -> build metadata (e.g. build_id)",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Allow writing an empty manifest when no .ko files exist",
    )
    args = parser.parse_args()

    pool_dir = Path(args.pool_dir)
    if not pool_dir.is_dir():
        if args.allow_empty:
            pool_dir.mkdir(parents=True, exist_ok=True)
        else:
            print(f"ERROR: pool directory does not exist: {pool_dir}", file=sys.stderr)
            return 1

    meta_by_kmi: dict[str, dict[str, Any]] = {}
    if args.meta_json and Path(args.meta_json).is_file():
        meta_by_kmi = json.loads(Path(args.meta_json).read_text(encoding="utf-8"))

    # Also read optional per-module sidecar `<kmi>_aura_su.meta.json` emitted by CI
    for sidecar in sorted(pool_dir.rglob("*_aura_su.meta.json")):
        try:
            sm = json.loads(sidecar.read_text(encoding="utf-8"))
            if isinstance(sm, dict) and sm.get("kmi"):
                meta_by_kmi.setdefault(sm["kmi"], {}).update(sm)
        except Exception as exc:
            print(f"[warn] ignoring malformed metadata sidecar {sidecar}: {exc}", file=sys.stderr)

    entries: list[dict[str, Any]] = []
    seen_assets: set[str] = set()
    for ko_path in sorted(pool_dir.rglob("*_aura_su.ko")):
        if not ko_path.is_file():
            continue
        asset_name = ko_path.name
        if asset_name in seen_assets:
            continue
        seen_assets.add(asset_name)
        m = KMI_RE.match(asset_name)
        if not m:
            print(f"[warn] skipping unrecognized .ko filename: {asset_name}", file=sys.stderr)
            continue
        kmi = m.group(1)
        page_size = m.group(2) or "4k"
        data = ko_path.read_bytes()
        info = verify_and_inspect_ko(data, asset_name)
        vermagic = info["vermagic"]
        if not vermagic:
            raise ValueError(f"{asset_name}: missing vermagic= in .modinfo section")
        # Ensure vermagic carries matching KMI token (e.g. "6.1.172-android14-11 ...")
        k_ver_m = re.match(r"^android(\d+)-(\d+\.\d+)$", kmi)
        if k_ver_m:
            expected_android = f"-android{k_ver_m.group(1)}"
            expected_kver = f"{k_ver_m.group(2)}."
            if expected_android not in vermagic or not vermagic.startswith(expected_kver):
                raise ValueError(
                    f"{asset_name}: vermagic '{vermagic}' does not match KMI '{kmi}'"
                )

        meta = meta_by_kmi.get(kmi, {})
        build_id = str(meta.get("build_id", "")).strip()
        if not build_id:
            ab_m = re.search(r"-ab(\d+)", vermagic)
            if ab_m:
                build_id = ab_m.group(1)

        digest = sha256_hex(data)
        entries.append(
            {
                "kmi": kmi,
                "kernel_release_pattern": derive_release_pattern(kmi),
                "asset_name": asset_name,
                "zip_entry": f"aura-assets/kmi-pool/{asset_name}",
                "size_bytes": len(data),
                "sha256": digest,
                "build_id": build_id,
                "vermagic": vermagic,
                "page_size": page_size,
                "elf_machine": info["elf_machine"],
            }
        )

    if not entries and not args.allow_empty:
        print(f"ERROR: no valid <kmi>_aura_su.ko artifacts found in {pool_dir}", file=sys.stderr)
        return 1

    entries.sort(key=lambda e: e["asset_name"])
    manifest = {
        "schema_version": 1,
        "release_tag": args.tag,
        "repo": args.repo,
        "entries": entries,
    }

    out_manifest = Path(args.out_manifest)
    out_manifest.parent.mkdir(parents=True, exist_ok=True)
    out_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    out_sums = Path(args.out_sums)
    out_sums.parent.mkdir(parents=True, exist_ok=True)
    sums_lines = [f"{e['sha256']}  {e['asset_name']}" for e in entries]
    out_sums.write_text(("\n".join(sums_lines) + "\n") if sums_lines else "", encoding="utf-8")

    print(
        f"[OK] Wrote {out_manifest} ({len(entries)} KMI entries) and {out_sums} for tag {args.tag}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
