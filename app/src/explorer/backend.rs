use explorernext::Host;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExplorerRuntime {
    #[default]
    Tokio,
    Async,
}

impl ExplorerRuntime {
    /// Only the Tokio backend borrows the desktop's executor. The alternate
    /// backend owns its worker, network reactor and blocking HTTP client.
    pub(super) fn host(
        self,
        desktop: impl FnOnce() -> tokio::runtime::Handle,
    ) -> Result<Host, String> {
        match self {
            Self::Tokio => explorer_tokio::host(desktop()).map_err(|error| error.to_string()),
            Self::Async => Ok(explorer_http::host(runtime_async::runtime())),
        }
    }
}
