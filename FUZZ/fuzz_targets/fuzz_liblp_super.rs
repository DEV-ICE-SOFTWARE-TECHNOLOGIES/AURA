#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = aura_super::parse_super_metadata(data, 0);
    let _ = aura_super::patch_vbmeta_disable_verity(data);
});
