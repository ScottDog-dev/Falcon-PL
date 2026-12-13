fn main() {
    println!("cargo:rerun-if-env-changed=FPL_GPU_LIB");
    println!("cargo::rustc-check-cfg=cfg(gpu)");
    if let Ok(d) = std::env::var("FPL_GPU_LIB") {
        println!("cargo:rustc-link-search=native={d}");
        println!("cargo:rustc-link-lib=dylib=fplgpu");
        println!("cargo:rustc-cfg=gpu");
    }
}
