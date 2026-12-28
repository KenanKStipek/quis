//! Computes aam-core's build id (`src/build_id.rs`, `aam_core::BUILD_ID`): a digest of the client
//! code that decides an outcome (the engine adapter, the hosted merge, the circuit runner, quis's
//! reading of the gate's answers, the crates they compile in, the compiler that built them), so
//! judgment memory judges again what an older quis remembered. The script runs again whenever any
//! input changes (cargo reruns it for a new compiler too).

#[allow(dead_code)]
#[path = "src/build_id.rs"]
mod build_id;

fn main() {
    // At run time, not `env!`: a target shared by two checkouts reuses one compiled build script.
    let manifest_dir = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let apps = manifest_dir.join("../..");
    for input in build_id::INPUTS.iter().chain([&build_id::LOCK]) {
        println!("cargo:rerun-if-changed={}", apps.join(input).display());
    }
    println!("cargo:rerun-if-env-changed=RUSTC");
    let toolchain = build_id::toolchain_text(&std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    let id = build_id::build_id(&apps, &toolchain).unwrap_or_else(|e| panic!("aam-core's build id: {e}"));
    println!("cargo:rustc-env=AAM_CORE_BUILD_ID={id}");
    println!("cargo:rustc-env=AAM_CORE_TOOLCHAIN={toolchain}");
}
