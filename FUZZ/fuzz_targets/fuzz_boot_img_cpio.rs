#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = aura_su::inspect_boot_image_bytes(data);
    let _ = aura_su::parse_newc_cpio(data);
});
