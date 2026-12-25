use std::env;
use std::fs;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=assets");
    println!("cargo:rerun-if-changed=assets/aura_bridge.dex");
    println!("cargo:rerun-if-env-changed=AURA_REQUIRE_EMBEDDED_DEX");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR");
    let dex_src = Path::new("assets/aura_bridge.dex");
    let out_rs = Path::new(&out_dir).join("embedded_dex.rs");
    let require_dex = env::var("AURA_REQUIRE_EMBEDDED_DEX").as_deref() == Ok("1");

    let dex_len = fs::metadata(dex_src).map(|m| m.len()).unwrap_or(0);
    if dex_len >= 1024 {
        let abs = fs::canonicalize(dex_src).expect("canonicalize aura_bridge.dex");
        let code = format!(
            "pub const AURA_BRIDGE_DEX: &[u8] = include_bytes!({:?});\n",
            abs.to_string_lossy()
        );
        fs::write(&out_rs, code).expect("write embedded_dex.rs");
    } else if require_dex {
        panic!(
            "AURA_REQUIRE_EMBEDDED_DEX=1 but assets/aura_bridge.dex is missing or empty ({dex_len} bytes). Run `bash ANDROID/bridge/build_dex.sh` first!"
        );
    } else {
        fs::write(&out_rs, "pub const AURA_BRIDGE_DEX: &[u8] = &[];\n")
            .expect("write empty embedded_dex.rs");
    }
}
