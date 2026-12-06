use std::env;
use std::fs;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=assets/aura_bridge.dex");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR");
    let dex_src = Path::new("assets/aura_bridge.dex");
    let out_rs = Path::new(&out_dir).join("embedded_dex.rs");

    if dex_src.exists() {
        let abs = fs::canonicalize(dex_src).expect("canonicalize aura_bridge.dex");
        let code = format!(
            "pub const AURA_BRIDGE_DEX: &[u8] = include_bytes!({:?});\n",
            abs.to_string_lossy()
        );
        fs::write(&out_rs, code).expect("write embedded_dex.rs");
    } else {
        fs::write(&out_rs, "pub const AURA_BRIDGE_DEX: &[u8] = &[];\n")
            .expect("write empty embedded_dex.rs");
    }
}
