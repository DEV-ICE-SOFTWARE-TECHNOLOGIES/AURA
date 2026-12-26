#!/usr/bin/env bash
# Ephemeral GKI 2.0 aura_su.ko builder & static ELF/vermagic/CRC/KCFI verifier.
# All kernel sources, headers, and build artifacts stay strictly outside the Git repo.
set -euo pipefail

BUILD_ID=""
BRANCH=""
FALLBACK_BUILD_ID=""
KMI=""
UNAME_REL=""
CONFIG_PATH=""
OUT_KO=""
BOOT_IMG=""
WORKDIR="/tmp/aura-gki-build"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LKM_DIR="${REPO_ROOT}/KERNEL/aura-su-lkm"

usage() {
  cat <<'EOF'
Usage: build-aura-su-lkm.sh \
  --build-id <ab_build_id|auto> \
  [--branch <aosp_kernel-common-androidNN-X.Y>] \
  [--fallback-build-id <ab_build_id>] \
  --kmi <androidNN-X.Y> \
  --uname <full_uname_r|auto> \
  --config <path_to_config_or_config.gz|auto> \
  --out <output_aura_su.ko> \
  [--boot-img <stock_boot.img>] \
  [--workdir </tmp/aura-gki-build>]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build-id) BUILD_ID="$2"; shift 2 ;;
    --branch) BRANCH="$2"; shift 2 ;;
    --fallback-build-id) FALLBACK_BUILD_ID="$2"; shift 2 ;;
    --kmi) KMI="$2"; shift 2 ;;
    --uname) UNAME_REL="$2"; shift 2 ;;
    --config) CONFIG_PATH="$2"; shift 2 ;;
    --out) OUT_KO="$2"; shift 2 ;;
    --boot-img) BOOT_IMG="$2"; shift 2 ;;
    --workdir) WORKDIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ -z "$BUILD_ID" || -z "$KMI" || -z "$UNAME_REL" || -z "$CONFIG_PATH" || -z "$OUT_KO" ]]; then
  echo "ERROR: missing required argument(s)" >&2
  usage
  exit 1
fi

case "$OUT_KO" in
  "${REPO_ROOT}"/*)
    echo "ERROR: refusing to write .ko inside repository (${OUT_KO})" >&2
    exit 1
    ;;
esac

mkdir -p "$WORKDIR" "$(dirname "$OUT_KO")"

if [[ "$BUILD_ID" == "auto" ]]; then
  if [[ -z "$BRANCH" ]]; then
    echo "ERROR: --build-id auto requires --branch <aosp_kernel-common-...>" >&2
    exit 1
  fi
  echo "[0/5] Resolving latest submitted Android CI build_id for branch ${BRANCH}..."
  RESOLVED_ID="$(python3 - "$BRANCH" <<'PY'
import json, re, sys, urllib.error, urllib.request

branch = sys.argv[1]
headers = {"User-Agent": "AURA-LKM-KMI-CI/1.0"}

# Primary: ci.android.com branch status.json -> kernel_aarch64 last_known_good_build
status_url = f"https://ci.android.com/builds/branches/{branch}/status.json"
try:
    req = urllib.request.Request(status_url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    for t in data.get("targets") or []:
        if t.get("name") == "kernel_aarch64" or t.get("ID") == f"{branch}.kernel_aarch64":
            val = str(t.get("last_known_good_build") or "").strip()
            if re.fullmatch(r"\d+", val):
                print(val)
                raise SystemExit(0)
    print(f"[warn] status.json for {branch} had no valid kernel_aarch64 last_known_good_build", file=sys.stderr)
except Exception as exc:
    print(f"[warn] status.json lookup failed for {branch}: {exc}", file=sys.stderr)

# Secondary: follow ci.android.com latest redirect Location header without downloading body
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None

latest_url = f"https://ci.android.com/builds/latest/branches/{branch}/targets/kernel_aarch64/view/BUILD_INFO"
opener = urllib.request.build_opener(NoRedirect)
try:
    req = urllib.request.Request(latest_url, headers=headers)
    with opener.open(req, timeout=20) as resp:
        loc = resp.headers.get("Location", "")
        m = re.search(r"/builds/submitted/(\d+)/", loc)
        if m:
            print(m.group(1))
            raise SystemExit(0)
except urllib.error.HTTPError as exc:
    if 300 <= exc.code < 400:
        loc = exc.headers.get("Location", "")
        m = re.search(r"/builds/submitted/(\d+)/", loc)
        if m:
            print(m.group(1))
            raise SystemExit(0)
    print(f"[warn] latest redirect lookup failed for {branch}: HTTP {exc.code}", file=sys.stderr)
except Exception as exc:
    print(f"[warn] latest redirect lookup failed for {branch}: {exc}", file=sys.stderr)
PY
)"
  if [[ -n "$RESOLVED_ID" ]]; then
    BUILD_ID="$RESOLVED_ID"
    echo "[0/5] Resolved build_id=${BUILD_ID}"
  elif [[ -n "$FALLBACK_BUILD_ID" ]]; then
    BUILD_ID="$FALLBACK_BUILD_ID"
    echo "[0/5] WARN: Android CI lookup unavailable; using fallback build_id=${BUILD_ID}"
  else
    echo "ERROR: failed to resolve latest build_id for branch ${BRANCH} (and no --fallback-build-id provided)" >&2
    exit 1
  fi
fi

SRC_DIR="${WORKDIR}/src"
SYMVERS_URL="https://ci.android.com/builds/submitted/${BUILD_ID}/kernel_aarch64/latest/raw/vmlinux.symvers"
SYSMAP_URL="https://ci.android.com/builds/submitted/${BUILD_ID}/kernel_aarch64/latest/raw/System.map"
REF_KO_URL="https://ci.android.com/builds/submitted/${BUILD_ID}/kernel_aarch64/latest/raw/zram.ko"
SYMVERS_FILE="${WORKDIR}/vmlinux.symvers"
SYSMAP_FILE="${WORKDIR}/System.map"
REF_KO_FILE="${WORKDIR}/ref_zram.ko"

echo "[1/5] Downloading vmlinux.symvers, System.map & ref zram.ko for build ${BUILD_ID}..."
if [[ ! -s "$SYMVERS_FILE" ]]; then
  curl -fsSL "$SYMVERS_URL" -o "$SYMVERS_FILE"
fi
if [[ ! -s "$SYSMAP_FILE" ]]; then
  curl -fsSL "$SYSMAP_URL" -o "$SYSMAP_FILE"
fi
if [[ ! -s "$REF_KO_FILE" ]]; then
  curl -fsSL "$REF_KO_URL" -o "$REF_KO_FILE"
fi

if [[ "$UNAME_REL" == "auto" ]]; then
  UNAME_REL="$(python3 - "$REF_KO_FILE" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read()
e_shoff = struct.unpack_from("<Q", data, 40)[0]
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
def read_shdr(idx):
    return struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + idx * e_shentsize)
shstr_off = read_shdr(e_shstrndx)[4]
for i in range(e_shnum):
    sh = read_shdr(i)
    ns = shstr_off + sh[0]
    ne = data.index(b"\x00", ns)
    if data[ns:ne] == b".modinfo":
        for raw in data[sh[4]:sh[4]+sh[5]].split(b"\x00"):
            if raw.startswith(b"vermagic="):
                val = raw[9:].decode("utf-8", "replace")
                print(val.split()[0])
                raise SystemExit(0)
raise SystemExit("ERROR: failed to extract vermagic from ref_zram.ko")
PY
)"
  echo "[1/5] Auto-detected uname release from ref_zram.ko: ${UNAME_REL}"
fi

COMMIT_SHA=""
MANIFEST_URL="https://ci.android.com/builds/submitted/${BUILD_ID}/kernel_aarch64/latest/raw/manifest_${BUILD_ID}.xml"
if MANIFEST_SHA="$(curl -fsSL "$MANIFEST_URL" 2>/dev/null | sed -n 's/.*name="kernel\/common" revision="\([0-9a-f]\{40\}\)".*/\1/p' | head -n1)" && [[ -n "$MANIFEST_SHA" ]]; then
  COMMIT_SHA="$MANIFEST_SHA"
elif [[ "$UNAME_REL" =~ -g([0-9a-f]{7,40}) ]]; then
  COMMIT_SHA="${BASH_REMATCH[1]}"
fi

echo "[2/5] Fetching GKI common kernel headers (${KMI}, commit=${COMMIT_SHA:-HEAD})..."
if [[ ! -f "${SRC_DIR}/Makefile" ]] || { [[ -n "$COMMIT_SHA" && ${#COMMIT_SHA} -eq 40 ]] && [[ "$(git -C "$SRC_DIR" rev-parse HEAD 2>/dev/null || true)" != "$COMMIT_SHA" ]]; }; then
  rm -rf "$SRC_DIR"
  mkdir -p "$SRC_DIR"
  git -C "$SRC_DIR" init -q
  git -C "$SRC_DIR" remote add origin https://android.googlesource.com/kernel/common 2>/dev/null || true
  if [[ -n "$COMMIT_SHA" ]] && git -C "$SRC_DIR" fetch --depth 1 origin "$COMMIT_SHA" 2>/dev/null; then
    git -C "$SRC_DIR" checkout -q FETCH_HEAD
  else
    echo "WARN: exact SHA unavailable over shallow fetch; falling back to refs/heads/${KMI}"
    git -C "$SRC_DIR" fetch --depth 1 origin "refs/heads/${KMI}"
    git -C "$SRC_DIR" checkout -q FETCH_HEAD
  fi
fi

echo "[3/5] Preparing kernel config & modules_prepare..."
if [[ "$CONFIG_PATH" == "auto" ]]; then
  if [[ -f "${SRC_DIR}/arch/arm64/configs/gki_defconfig" ]]; then
    cp "${SRC_DIR}/arch/arm64/configs/gki_defconfig" "${SRC_DIR}/.config"
  else
    echo "ERROR: --config auto could not find arch/arm64/configs/gki_defconfig in ${SRC_DIR}" >&2
    exit 1
  fi
elif [[ "$CONFIG_PATH" == *.gz ]]; then
  zcat "$CONFIG_PATH" > "${SRC_DIR}/.config"
else
  cp "$CONFIG_PATH" "${SRC_DIR}/.config"
fi
# Adjust host-build-only signing options without altering runtime ABI/KCFI/MODVERSIONS/BTF struct module layout.
sed -i \
  -e 's/^CONFIG_LOCALVERSION_AUTO=y/# CONFIG_LOCALVERSION_AUTO is not set/' \
  -e 's/^CONFIG_MODULE_SIG_ALL=y/# CONFIG_MODULE_SIG_ALL is not set/' \
  -e 's/^CONFIG_MODULE_SIG_KEY=.*/CONFIG_MODULE_SIG_KEY=""/' \
  -e 's/^CONFIG_SYSTEM_TRUSTED_KEYS=.*/CONFIG_SYSTEM_TRUSTED_KEYS=""/' \
  -e 's/^CONFIG_SYSTEM_REVOCATION_KEYS=.*/CONFIG_SYSTEM_REVOCATION_KEYS=""/' \
  -e 's/^CONFIG_RUST=y/# CONFIG_RUST is not set/' \
  -e 's/^CONFIG_RUST_INLINE_HELPERS=y/# CONFIG_RUST_INLINE_HELPERS is not set/' \
  "${SRC_DIR}/.config"

# Fix Clang 23 C23 const-qualified strchr() in resolve_btfids's libbpf.c (scratch checkout only).
if [[ -f "${SRC_DIR}/tools/lib/bpf/libbpf.c" ]]; then
  sed -i 's/next_path = strchr(s,/next_path = (char *)strchr(s,/' "${SRC_DIR}/tools/lib/bpf/libbpf.c"
fi

cp "$SYMVERS_FILE" "${SRC_DIR}/Module.symvers"
awk '{print $2}' "$SYMVERS_FILE" > "${SRC_DIR}/abi_symbollist.raw"

LLVM_FLAGS=(ARCH=arm64 LLVM=1 LLVM_IAS=1 HOSTCFLAGS="-Wno-error")
make -C "$SRC_DIR" "${LLVM_FLAGS[@]}" olddefconfig
make -C "$SRC_DIR" "${LLVM_FLAGS[@]}" \
  KERNELRELEASE="$UNAME_REL" \
  KCFLAGS="-Wno-error" \
  modules_prepare

if [[ -x "${SRC_DIR}/scripts/selinux/genheaders/genheaders" ]]; then
  "${SRC_DIR}/scripts/selinux/genheaders/genheaders" \
    "${SRC_DIR}/security/selinux/flask.h" \
    "${SRC_DIR}/security/selinux/av_permissions.h"
fi

echo "[4/5] Building aura_su.ko..."
cleanup_lkm() {
  rm -f "${LKM_DIR}"/*.o "${LKM_DIR}"/*.ko "${LKM_DIR}"/*.mod "${LKM_DIR}"/*.mod.c \
        "${LKM_DIR}"/*.mod.o "${LKM_DIR}"/.*.cmd "${LKM_DIR}"/Module.symvers \
        "${LKM_DIR}"/modules.order "${LKM_DIR}"/*.usyms "${LKM_DIR}"/src/*.o "${LKM_DIR}"/src/.*.cmd
  rm -rf "${LKM_DIR}/.tmp_versions"
}
trap cleanup_lkm EXIT

make -C "$SRC_DIR" M="$LKM_DIR" "${LLVM_FLAGS[@]}" \
  KERNELRELEASE="$UNAME_REL" \
  KCFLAGS="-Wno-error" \
  modules

cp "${LKM_DIR}/aura_su.ko" "$OUT_KO"
cleanup_lkm
trap - EXIT

echo "[5/5] Running static ELF / EM_AARCH64 / vermagic / __versions CRC / KCFI / struct module ABI verification..."
python3 - "$OUT_KO" "$SYMVERS_FILE" "$UNAME_REL" "$BOOT_IMG" "$SYSMAP_FILE" "$REF_KO_FILE" "${SRC_DIR}/.config" <<'PY'
import re, struct, subprocess, sys

ko_path, symvers_path, expected_uname, boot_img, sysmap_path, ref_ko_path, config_path = sys.argv[1:8]
ko = open(ko_path, "rb").read()
print(f"aura_su.ko size: {len(ko)} bytes")

def verify_elf64_aarch64(data, label):
    if len(data) < 4096:
        raise SystemExit(f"ERROR: {label} too small ({len(data)} bytes)")
    if data[:4] != b"\x7fELF":
        raise SystemExit(f"ERROR: {label} missing ELF magic")
    if data[4] != 2 or data[5] != 1:
        raise SystemExit(f"ERROR: {label} not ELF64 little-endian (class={data[4]}, data={data[5]})")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 183:
        raise SystemExit(f"ERROR: {label} e_machine={e_machine}, expected 183 (EM_AARCH64)")

verify_elf64_aarch64(ko, "aura_su.ko")

def parse_elf64_sections_and_this_module(data):
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    def read_shdr(idx):
        off = e_shoff + idx * e_shentsize
        return struct.unpack_from("<IIQQQQIIQQ", data, off)
    shstr_off = read_shdr(e_shstrndx)[4]
    shdrs = {}
    sh_list = []
    for i in range(e_shnum):
        sh = read_shdr(i)
        name_end = data.index(b"\x00", shstr_off + sh[0])
        name = data[shstr_off + sh[0]:name_end].decode("utf-8", "replace")
        shdrs[name] = sh
        sh_list.append((name, sh))
    sections = {name: data[sh[4]:sh[4] + sh[5]] for name, sh in sh_list}
    # Parse .rela.gnu.linkonce.this_module relocations (init_module, cleanup_module offsets)
    rela_map = {}
    rela_sh = shdrs.get(".rela.gnu.linkonce.this_module")
    if rela_sh:
        symtab_sh = sh_list[rela_sh[6]][1]
        strtab_sh = sh_list[symtab_sh[6]][1]
        rela_off, rela_size, rela_entsize = rela_sh[4], rela_sh[5], rela_sh[9] or 24
        sym_off, sym_entsize = symtab_sh[4], symtab_sh[9] or 24
        str_off = strtab_sh[4]
        for off in range(rela_off, rela_off + rela_size, rela_entsize):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
            sym_idx = r_info >> 32
            st_name = struct.unpack_from("<I", data, sym_off + sym_idx * sym_entsize)[0]
            end = data.index(b"\x00", str_off + st_name)
            sym_name = data[str_off + st_name:end].decode("utf-8", "replace")
            rela_map[sym_name] = r_offset
    this_mod_size = shdrs[".gnu.linkonce.this_module"][5] if ".gnu.linkonce.this_module" in shdrs else 0
    return sections, this_mod_size, rela_map

sections, ko_mod_size, ko_mod_relas = parse_elf64_sections_and_this_module(ko)

# 0. Verify struct module ABI against reference GKI zram.ko
ref_ko = open(ref_ko_path, "rb").read()
verify_elf64_aarch64(ref_ko, "ref_zram.ko")
_, ref_mod_size, ref_mod_relas = parse_elf64_sections_and_this_module(ref_ko)
print(
    f"struct module ABI: ko=0x{ko_mod_size:x} {ko_mod_relas} | "
    f"ref_zram=0x{ref_mod_size:x} {ref_mod_relas}"
)
if ko_mod_size != ref_mod_size:
    raise SystemExit(
        f"ERROR: struct module size mismatch: ko=0x{ko_mod_size:x} != ref_zram=0x{ref_mod_size:x}"
    )
for sym in ("init_module", "cleanup_module"):
    if sym not in ref_mod_relas:
        raise SystemExit(f"ERROR: reference zram.ko missing {sym} in .rela.gnu.linkonce.this_module")
    if ko_mod_relas.get(sym) != ref_mod_relas[sym]:
        raise SystemExit(
            f"ERROR: struct module {sym} offset mismatch: "
            f"ko={hex(ko_mod_relas.get(sym, -1))} != ref_zram={hex(ref_mod_relas[sym])}"
        )

# 1. Verify vermagic
modinfo = sections.get(".modinfo", b"")
entries = [e.decode("utf-8", "replace") for e in modinfo.split(b"\x00") if e]
vermagic = next((e.split("=", 1)[1] for e in entries if e.startswith("vermagic=")), "")
print(f"vermagic: {vermagic}")
if not vermagic.startswith(expected_uname + " "):
    raise SystemExit(f"ERROR: vermagic mismatch: expected prefix '{expected_uname} ', got '{vermagic}'")

# 2. Verify every __versions symbol CRC against vmlinux.symvers
symvers = {}
with open(symvers_path, "r", encoding="utf-8") as fh:
    for line in fh:
        parts = line.strip().split("\t")
        if len(parts) >= 2:
            symvers[parts[1]] = int(parts[0], 16)

versions = sections.get("__versions", b"")
if not versions:
    raise SystemExit("ERROR: __versions section missing (CONFIG_MODVERSIONS=y required)")
if len(versions) % 64 != 0:
    raise SystemExit(f"ERROR: invalid __versions size {len(versions)}")

mismatches = []
checked = 0
for off in range(0, len(versions), 64):
    crc = struct.unpack_from("<I", versions, off)[0]
    raw_name = versions[off + 8:off + 64].split(b"\x00", 1)[0].decode("utf-8", "replace")
    if not raw_name:
        continue
    checked += 1
    expected_crc = symvers.get(raw_name)
    if expected_crc is None:
        mismatches.append(f"MISSING {raw_name} (ko crc=0x{crc:08x})")
    elif expected_crc != crc:
        mismatches.append(f"CRC {raw_name}: ko=0x{crc:08x} != vmlinux=0x{expected_crc:08x}")

print(f"__versions verified: {checked} symbols, {len(mismatches)} mismatches")
if mismatches:
    for m in mismatches:
        print("  ", m)
    raise SystemExit("ERROR: __versions verification failed")

# 3. Check KCFI emission when CONFIG_CFI_CLANG=y, plus stock boot.img match when supplied
cfg_text = open(config_path, "r", encoding="utf-8", errors="replace").read() if config_path else ""
cfi_enabled = re.search(r"^CONFIG_CFI_CLANG=y$", cfg_text, re.MULTILINE) is not None
dis = subprocess.check_output(["llvm-objdump", "-d", ko_path]).decode("utf-8", "replace")
found_hashes = set()
prev_lo = None
for line in dis.splitlines():
    m_lo = re.search(r"(?:mov|movz|movk)\s+w17,\s*#0x([0-9a-f]+)\s*$", line)
    m_hi = re.search(r"movk\s+w17,\s*#0x([0-9a-f]+),\s*lsl #16", line)
    if m_lo:
        prev_lo = int(m_lo.group(1), 16)
    elif m_hi and prev_lo is not None:
        found_hashes.add((int(m_hi.group(1), 16) << 16) | prev_lo)
        prev_lo = None

print(f"KCFI config={cfi_enabled}, emitted type-hash checks={len(found_hashes)}")
if cfi_enabled and not found_hashes:
    raise SystemExit("ERROR: CONFIG_CFI_CLANG=y but no KCFI w17 type-hash checks emitted in aura_su.ko")

if boot_img:
    bdata = open(boot_img, "rb").read()
    ksize = struct.unpack_from("<I", bdata, 8)[0]
    kcomp = bdata[4096:4096 + ksize]
    if kcomp[:4] == b"\x02\x21\x4c\x18":
        # Decode LZ4 legacy using lz4 CLI
        kimg = subprocess.check_output(["lz4", "-d", "-c"], input=kcomp)
        symap = {}
        kcfi_fns = (
            "commit_creds",
            "call_usermodehelper_setup",
            "call_usermodehelper_exec",
            "kallsyms_lookup_name",
            "symtab_search",
            "ebitmap_set_bit",
            "security_secctx_to_secid",
            "avc_ss_reset",
            "avtab_search_node",
            "avtab_insert_nonunique",
        )
        with open(sysmap_path, "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.strip().split()
                if len(parts) == 3 and (parts[2] == "_text" or parts[2] in kcfi_fns):
                    symap[parts[2]] = int(parts[0], 16)
        base = symap.get("_text", 0)
        for fn in kcfi_fns:
            if fn in symap and base:
                off = symap[fn] - base
                if 4 <= off < len(kimg):
                    kcfi_word = struct.unpack_from("<I", kimg, off - 4)[0]
                    matched = kcfi_word in found_hashes
                    print(f"KCFI {fn}: stock=0x{kcfi_word:08x} ko_match={matched}")
                    if not matched:
                        raise SystemExit(f"ERROR: KCFI mismatch for {fn} (stock=0x{kcfi_word:08x})")

print("[OK] Static ELF, EM_AARCH64, vermagic, KCFI & __versions CRC verification PASSED")
PY

META_PATH="${OUT_KO%.ko}.meta.json"
python3 - "$META_PATH" "$KMI" "$BUILD_ID" "$UNAME_REL" <<'PY'
import json, sys
out, kmi, build_id, uname_rel = sys.argv[1:5]
with open(out, "w", encoding="utf-8") as fh:
    json.dump({"kmi": kmi, "build_id": build_id, "uname": uname_rel}, fh, indent=2)
    fh.write("\n")
PY
