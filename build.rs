//! 把 Cargo 版本号转换成日期格式的显示版本：2026.12.7 → 2026.12.07；
//! 同一天的第二版在 Cargo.toml 中写作 2026.12.7-2，显示为 2026.12.07.2。

fn main() {
    let major = std::env::var("CARGO_PKG_VERSION_MAJOR").unwrap_or_default();
    let minor: u32 = std::env::var("CARGO_PKG_VERSION_MINOR")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let patch: u32 = std::env::var("CARGO_PKG_VERSION_PATCH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let pre = std::env::var("CARGO_PKG_VERSION_PRE").unwrap_or_default();
    let mut v = format!("{major}.{minor:02}.{patch:02}");
    if !pre.is_empty() {
        v.push('.');
        v.push_str(&pre);
    }
    println!("cargo:rustc-env=YUJU_VERSION={v}");
    println!("cargo:rerun-if-changed=Cargo.toml");
}
