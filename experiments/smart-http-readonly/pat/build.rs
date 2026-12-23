// SPDX-License-Identifier: MIT
fn main() {
    for (var, name) in [("RV_SQLITE_LIB","sqlite3"),("RV_OPENSSL_CRYPTO_LIB","crypto")] {
        println!("cargo:rerun-if-env-changed={var}");
        if let Some(path) = std::env::var_os(var) {
            let dir = std::path::Path::new(&path);
            assert!(dir.is_absolute() && dir.is_file(), "select a vetted library by absolute local path");
            println!("cargo:rustc-link-arg={}",dir.display());
        } else {
            println!("cargo:rustc-link-lib={name}");
        }
    }
}
