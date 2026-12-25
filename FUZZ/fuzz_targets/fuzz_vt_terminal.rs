#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut g = aura_term::TerminalGrid::new(80, 24, 64);
    let text = String::from_utf8_lossy(data);
    g.feed_str(&text);
    let _ = g.take_dirty_rle_rows();
});
