//! Extract public dependency coordinates from the workspace lockfile at build time.
use std::{env, fs, path::PathBuf};
fn main() -> std::io::Result<()> {
    // Only the two public package coordinates enter the binary. Cargo also stores
    // dependency URLs and checksums here, which have no role in the status view.
    let lock = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock.display());
    let lock = fs::read_to_string(lock)?;
    let mut packages = Vec::new();
    for package in lock.split("[[package]]").skip(1) {
        let field = |prefix: &str| {
            package
                .lines()
                .find_map(|line| line.strip_prefix(prefix)?.strip_suffix('"'))
        };
        if let (Some(name), Some(version)) = (field("name = \""), field("version = \"")) {
            packages.push(format!("{name} {version}"));
        }
    }
    packages.sort_unstable();
    let out = PathBuf::from(
        env::var_os("OUT_DIR").ok_or_else(|| std::io::Error::other("Missing OUT_DIR"))?,
    );
    fs::write(out.join("dependencies.txt"), packages.join("\n"))
}
