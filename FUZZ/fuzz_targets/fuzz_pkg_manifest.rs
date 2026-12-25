#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(arch) = aura_pkg::PackageArchive::from_bytes(data.to_vec()) {
        let _ = arch.load_manifest();
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = aura_core::WizardManifest::from_toml(s);
        let _ = aura_core::WizardManifest::from_json(s);
    }
});
