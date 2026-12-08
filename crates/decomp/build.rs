//! Compiles the Ghidra decompiler in `third_party/ghidra` and the C
//! interface to it in `src/decomp.cc`.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ghidra = manifest.join("../../third_party/ghidra/cpp");
    let wrapper = manifest.join("src/decomp.cc");

    let mut sources: Vec<PathBuf> = fs::read_dir(&ghidra)
        .expect("third_party/ghidra/cpp is missing")
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "cc"))
        .collect();
    sources.sort();

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .std("c++11")
        .warnings(false)
        .include(&ghidra)
        // Bionic's PAGE_SIZE macro collides with a constant of the same name.
        .define("__BIONIC_NO_PAGE_SIZE_MACRO", None)
        .files(&sources)
        .file(&wrapper);
    if let Some(zlib) = env::var_os("DEP_Z_INCLUDE") {
        build.include(zlib);
    }
    let android = env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "android");
    if android {
        // The daemon is one file dropped on a device: nothing to load beside it.
        build.cpp_link_stdlib("c++_static");
    }
    build.compile("ghidradecomp");
    if android {
        // Left to the linker to find: it is in the NDK, not on rustc's path.
        println!("cargo:rustc-link-lib=c++abi");
    }

    println!("cargo:rerun-if-changed={}", ghidra.display());
    println!("cargo:rerun-if-changed={}", wrapper.display());
}
