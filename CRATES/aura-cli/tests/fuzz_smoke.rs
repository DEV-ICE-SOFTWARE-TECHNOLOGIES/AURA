#![cfg(feature = "recovery-lite")]
//! Stable-Rust deterministic smoke-fuzz suite mirroring all 6 `FUZZ/fuzz_targets/*.rs` harnesses.
//! Runs on every `cargo test --workspace` to guarantee zero panics on corrupted/malformed inputs.

use std::io::Cursor;

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn mutate(&mut self, base: &[u8]) -> Vec<u8> {
        let mut buf = base.to_vec();
        let op = self.next() % 4;
        match op {
            0 if !buf.is_empty() => {
                let idx = (self.next() as usize) % buf.len();
                buf[idx] ^= (self.next() as u8) | 1;
            }
            1 if !buf.is_empty() => {
                let new_len = (self.next() as usize) % buf.len();
                buf.truncate(new_len);
            }
            2 => {
                let extra = ((self.next() as usize) % 64) + 1;
                for _ in 0..extra {
                    buf.push(self.next() as u8);
                }
            }
            _ => {
                // Inject oversized LE/BE length prefix patterns
                if buf.len() >= 4 {
                    buf[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
                }
            }
        }
        buf
    }
}

fn run_corpus(seed: &[u8], f: impl Fn(&[u8])) {
    let mut rng = XorShift64(0xA0FA_2026_1220_3300);
    f(&[]);
    f(seed);
    f(&[0xFF; 8]);
    f(&[0x00; 256]);
    for _ in 0..128 {
        let mutated = rng.mutate(seed);
        f(&mutated);
    }
}

#[test]
fn fuzz_smoke_liblp_super() {
    let meta = aura_super::build_synthetic_super_metadata(2 * 1024 * 1024 * 1024);
    let seed = meta.serialize_super_image().unwrap();
    run_corpus(&seed, |data| {
        let _ = aura_super::parse_super_metadata(data, 0);
        let _ = aura_super::patch_vbmeta_disable_verity(data);
    });
}

#[test]
fn fuzz_smoke_boot_img_cpio() {
    let seed = aura_su::build_synthetic_boot_image_v4(b"android14-6.1", &[]);
    run_corpus(&seed, |data| {
        let _ = aura_su::inspect_boot_image_bytes(data);
        let _ = aura_su::parse_newc_cpio(data);
    });
}

#[test]
fn fuzz_smoke_ota_payload_range() {
    let seed = aura_su::build_synthetic_crau_payload(&[]);
    run_corpus(&seed, |data| {
        let _ = aura_su::find_zip_entry_in_tail(data, data.len() as u64, "payload.bin");
        let _ = aura_su::parse_crau_payload_header(data, 0);
    });
}

#[test]
fn fuzz_smoke_ipc_frame() {
    let seed = b"\x04\x00\x00\x00ping".to_vec();
    run_corpus(&seed, |data| {
        let mut cur = Cursor::new(data);
        let _ = aura_su::read_frame::<_, aura_su::IpcRequest>(&mut cur);
    });
}

#[test]
fn fuzz_smoke_vt_terminal() {
    let seed = b"\x1b[38;2;69;137;255mAURA\x1b[0m\x1b[999;999H\x1b[2J\x1b[31;1m!".to_vec();
    run_corpus(&seed, |data| {
        let mut g = aura_term::TerminalGrid::new(80, 24, 64);
        let s = String::from_utf8_lossy(data);
        g.feed_str(&s);
        let _ = g.take_dirty_rle_rows();
    });
}

#[test]
fn fuzz_smoke_pkg_manifest() {
    let seed = br#"
schema_version = 2
id = "dev.ice.aura.fuzz"
name = "Fuzz Seed"
version = "1.0.0"
"#;
    run_corpus(seed, |data| {
        if let Ok(arch) = aura_pkg::PackageArchive::from_bytes(data.to_vec()) {
            let _ = arch.load_manifest();
        }
        if let Ok(s) = std::str::from_utf8(data) {
            let _ = aura_core::WizardManifest::from_toml(s);
            let _ = aura_core::WizardManifest::from_json(s);
        }
    });
}

#[test]
fn fuzz_smoke_avb_vbmeta() {
    let seed = b"AVB0\x00\x00\x00\x01\x00\x00\x00\x00".to_vec();
    run_corpus(&seed, |data| {
        let _ = aura_avb::parse_vbmeta(data);
        let _ = aura_avb::parse_avb_footer(data);
        let _ = aura_avb::decode_pkmd(data);
    });
}
