#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = aura_su::find_zip_entry_in_tail(data, data.len() as u64, "payload.bin");
    let _ = aura_su::parse_crau_payload_header(data, 0);
});
