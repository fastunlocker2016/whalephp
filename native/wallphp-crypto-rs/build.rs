use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=OPENSSL_LIB_DIR");
    println!("cargo:rerun-if-env-changed=OPENSSL_DIR");
    println!("cargo:rerun-if-env-changed=WALLPHP_OPENSSL_LIB");

    if let Ok(lib_dir) = env::var("OPENSSL_LIB_DIR") {
        println!("cargo:rustc-link-search=native={}", lib_dir);
    } else if let Ok(openssl_dir) = env::var("OPENSSL_DIR") {
        let base = PathBuf::from(openssl_dir);
        for candidate in [
            base.join("lib").join("VC").join("x64").join("MD"),
            base.join("lib").join("VC").join("x64").join("MT"),
            base.join("lib64"),
            base.join("lib"),
        ] {
            if candidate.is_dir() {
                println!("cargo:rustc-link-search=native={}", candidate.display());
            }
        }
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        for candidate in [
            r"C:\Program Files\OpenSSL\lib\VC\x64\MD",
            r"C:\Program Files\OpenSSL\lib\VC\x64\MT",
            r"C:\Program Files\OpenSSL\lib",
            r"C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD",
            r"C:\Program Files\OpenSSL-Win64\lib\VC\x64\MT",
            r"C:\Program Files\OpenSSL-Win64\lib",
            r"C:\vcpkg\installed\x64-windows\lib",
            r"C:\OpenSSL-Win64\lib",
        ] {
            let p = PathBuf::from(candidate);
            if p.is_dir() {
                println!("cargo:rustc-link-search=native={}", p.display());
            }
        }
        let lib_name = env::var("WALLPHP_OPENSSL_LIB").unwrap_or_else(|_| "libcrypto".to_string());
        println!("cargo:rustc-link-lib={}", lib_name);
        return;
    }

    if let Ok(output) = Command::new("pkg-config")
        .args(["--libs-only-L", "--libs-only-l", "libcrypto"])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for token in stdout.split_whitespace() {
                if let Some(dir) = token.strip_prefix("-L") {
                    println!("cargo:rustc-link-search=native={}", dir);
                } else if let Some(lib) = token.strip_prefix("-l") {
                    println!("cargo:rustc-link-lib={}", lib);
                }
            }
            return;
        }
    }

    // Standard Unix fallback
    println!("cargo:rustc-link-lib=crypto");
}
