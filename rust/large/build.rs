fn main(){
 println!("cargo:rustc-link-lib=crypto");
 println!("cargo:rustc-link-lib=dylib:+verbatim=libz.so.1");
}
