#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = aura_avb::parse_vbmeta(data);
    let _ = aura_avb::parse_avb_footer(data);
    let _ = aura_avb::decode_pkmd(data);
});
