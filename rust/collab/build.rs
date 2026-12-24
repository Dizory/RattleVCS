// SPDX-License-Identifier: MIT
// Link standard system libraries, preserving link metadata for downstream
// Rust fixture hosts using this package as a library dependency.
fn main(){
    for (var,name) in [("RV_SQLITE_LIB","sqlite3"),("RV_OPENSSL_CRYPTO_LIB","crypto")]{
        println!("cargo:rerun-if-env-changed={var}");
        if let Some(file)=std::env::var_os(var){
            let p=std::path::Path::new(&file);
            assert!(p.is_absolute()&&p.is_file(),"select vetted library by absolute path");
            let c=p.file_name().and_then(|s|s.to_str()).expect("library basename");
            assert!(!c.contains(['\n','\r',':']),"invalid library basename");
            println!("cargo:rustc-link-search=native={}",p.parent().expect("library parent").display());
            println!("cargo:rustc-link-lib=dylib:+verbatim={c}");
        }else{
            println!("cargo:rustc-link-lib={name}");
        }
    }
}
