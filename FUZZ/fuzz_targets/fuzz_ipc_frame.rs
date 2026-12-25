#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cur = std::io::Cursor::new(data);
    let _ = aura_su::read_frame::<_, aura_su::IpcRequest>(&mut cur);
});
