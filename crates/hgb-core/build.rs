use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=native/zig/hgb_accelerate.zig");
    println!("cargo:rerun-if-changed=native/zig/hgb_mcp.zig");
    println!("cargo:rerun-if-changed=../../mojo/include/hagibis_mojo_ffi.h");

    let Ok(out_dir_raw) = env::var("OUT_DIR") else {
        println!("cargo:warning=OUT_DIR unset; skipping Zig native acceleration build.");
        return;
    };
    let Ok(manifest_dir_raw) = env::var("CARGO_MANIFEST_DIR") else {
        println!("cargo:warning=CARGO_MANIFEST_DIR unset; skipping Zig native acceleration build.");
        return;
    };

    let out_dir = PathBuf::from(out_dir_raw);
    let manifest_dir = PathBuf::from(manifest_dir_raw);
    let zig_src = manifest_dir.join("native/zig/hgb_accelerate.zig");
    let out_lib = out_dir.join("libhgb_accelerate.a");

    if !zig_src.is_file() {
        println!(
            "cargo:warning=Zig source missing at {}; skipping native acceleration.",
            zig_src.display()
        );
        return;
    }

    let status = Command::new("zig")
        .current_dir(&manifest_dir)
        .arg("build-lib")
        .arg("-O")
        .arg("ReleaseFast")
        .arg("-static")
        .arg("-fPIC")
        .arg(&zig_src)
        .arg(format!("-femit-bin={}", out_lib.display()))
        .status();

    match status {
        Ok(s) if s.success() => {
            let valid_artifact = fs::metadata(&out_lib)
                .map(|m| m.is_file() && m.len() > 0)
                .unwrap_or(false);
            if valid_artifact {
                println!("cargo:rustc-link-search=native={}", out_dir.display());
                println!("cargo:rustc-link-lib=static=hgb_accelerate");
                println!("cargo:rustc-cfg=has_zig_accelerate");
            } else {
                println!(
                    "cargo:warning=Zig reported success but {} is missing or empty; falling back.",
                    out_lib.display()
                );
            }
        }
        Ok(s) => {
            println!(
                "cargo:warning=Zig build exited with status {s}; falling back to pure Rust."
            );
        }
        Err(err) => {
            println!(
                "cargo:warning=Zig compiler unavailable ({err}); falling back to pure Rust."
            );
        }
    }
}
