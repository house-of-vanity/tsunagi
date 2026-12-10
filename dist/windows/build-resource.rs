//! Embed the product icon in both Windows binaries, including portable builds.
use std::{env, io};

fn main() -> io::Result<()> {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }

    let icon = "../../dist/windows/tsunagi.ico";
    println!("cargo:rerun-if-changed={icon}");
    let package = env!("CARGO_PKG_NAME");
    let binary = if package == "tsunagi" {
        "tsng"
    } else {
        package
    };
    winresource::WindowsResource::new()
        .set_icon(icon)
        .set("ProductName", "Tsunagi")
        .compile_for(binary)
}
