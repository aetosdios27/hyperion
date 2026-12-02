#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;

const FALLBACK_INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Hyperion Control Plane</title>
</head>
<body>
  <main>
    <h1>Hyperion Control Plane</h1>
    <p>Embedded UI assets were not built before compiling <code>hyperion-cli</code>.</p>
    <p>Build the frontend in <code>ui/</code> and rebuild to embed the full dashboard.</p>
  </main>
</body>
</html>
"#;

fn main() {
    println!("cargo:rerun-if-env-changed=TARGET");
    if let Ok(target) = env::var("TARGET") {
        println!("cargo:rustc-env=HYPERION_BUILD_TARGET={target}");
    }

    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let ui_dist = manifest_dir.join("../../ui/dist");

    println!("cargo:rerun-if-changed=../../ui/dist");
    println!("cargo:rerun-if-changed=../../ui/dist/index.html");

    if ui_dist.join("index.html").is_file() {
        let canonical = fs::canonicalize(&ui_dist).expect("failed to canonicalize ui/dist");
        println!("cargo:rustc-env=HYPERION_UI_DIST={}", canonical.display());
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let fallback_dir = out_dir.join("ui-dist-fallback");
    fs::create_dir_all(&fallback_dir).expect("failed to create ui-dist-fallback directory");
    fs::write(fallback_dir.join("index.html"), FALLBACK_INDEX_HTML)
        .expect("failed to write fallback index.html");

    println!(
        "cargo:rustc-env=HYPERION_UI_DIST={}",
        fallback_dir.display()
    );
}
