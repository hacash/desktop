#![forbid(unsafe_code)]

//! Desktop smoke test: open mainnet offline once on a unique
//! throwaway data directory and print the one-line result.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir: PathBuf =
        std::env::temp_dir().join(format!("desktop-demo-{}-{}", std::process::id(), nanos));
    match desktop::launch(&dir) {
        Ok(()) => println!(
            "desktop: mainnet opened offline and stopped at {}",
            dir.display()
        ),
        Err(e) => {
            println!("desktop: launch failed: {}", e.msg);
            std::process::exit(1);
        }
    }
}
