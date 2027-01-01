#![forbid(unsafe_code)]

pub fn settings(dir: &std::path::Path) -> fullnode::FullnodeSettings {
    let mut settings = fullnode::FullnodeSettings::new(fullnode::StoragePlan::Persistent {
        data_dir: dir.to_owned(),
        backend: fullnode::Backend::Redb,
        small_machine: false,
        sync: false,
        receipts: None,
    });
    // The embedded wallet requests HACD names and sampled fee estimates.
    settings.chain.diamond_form = true;
    settings.chain.options.average_fee_purity = true;
    settings.chain.options.recent_blocks = true;
    settings
}

/// Open and close a real persistent mainnet node without networking.
pub fn launch(dir: &std::path::Path) -> sys::Rerr {
    let mut config = settings(dir);
    config.p2p.enable = false;
    let config = fullnode::FullnodeConfig::new(config)?;
    let app = fullnode::tokio_host::app(config.runtime_config())?;
    let running = config.open(app)?.start()?;
    running.shutdown_handle().request_stop();
    running.wait()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unique throwaway directory under the OS temp dir (std only).
    pub(super) fn temp_data_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "desktop-test-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn reopen_offline_mainnet() {
        let dir = temp_data_dir("mainnet");
        launch(&dir).unwrap();
        launch(&dir).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
