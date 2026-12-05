// Android expects every shared library to carry DT_SONAME; rustc does not set one for a cdylib.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libtuf_bridge.so");
    }
}
