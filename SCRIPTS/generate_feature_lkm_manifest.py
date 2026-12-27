#!/usr/bin/env python3
"""Assemble feature-lkms-manifest.json and FEATURE_LKMS_SHA256SUMS.txt from ephemeral CI builds."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool-dir", required=True)
    ap.add_argument("--out-manifest", required=True)
    ap.add_argument("--out-sums", required=True)
    ap.add_argument("--tag", default="dev")
    ap.add_argument("--repo", default="DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA")
    args = ap.parse_args()

    pool = Path(args.pool_dir)
    entries = []
    sums = []
    for ko in sorted(pool.glob("*.ko")):
        meta_path = ko.with_suffix(".meta.json")
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
        digest = sha256_file(ko)
        size = ko.stat().st_size
        stem = ko.stem
        kmi, mod = (stem.split("_", 1) + ["unknown"])[:2]
        entries.append(
            {
                "kmi": meta.get("kmi", kmi),
                "module": meta.get("module", mod),
                "kconfig": meta.get("kconfig", ""),
                "asset_name": ko.name,
                "size_bytes": size,
                "sha256": digest,
                "build_id": meta.get("build_id", ""),
                "vermagic": meta.get("vermagic", ""),
                "elf_machine": meta.get("elf_machine", "EM_AARCH64"),
            }
        )
        sums.append(f"{digest}  {ko.name}")

    manifest = {
        "schema_version": 1,
        "release_tag": args.tag,
        "repo": args.repo,
        "entries": entries,
    }
    Path(args.out_manifest).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    Path(args.out_sums).write_text("\n".join(sums) + ("\n" if sums else ""), encoding="utf-8")
    print(f"[OK] Wrote {len(entries)} feature LKM entry(ies) -> {args.out_manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
