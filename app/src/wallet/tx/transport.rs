//! The wallet accepts explicit Next or read-only legacy HTTP endpoints.
use super::*;

pub(crate) const SPONSORED: bool = false;
pub(super) type Connection = HttpSource;

pub(super) fn entries(stored: &StoredRegistry) -> Vec<SourceEntryDto> {
    source_entry_dtos(stored)
}

pub(super) fn select(
    stored: &mut StoredRegistry,
    config: &SourceSaveConfig,
) -> Result<StoredSource> {
    stored.select(config)
}

pub(super) fn connect(_: &Path, selected: &StoredSource) -> Result<Connection> {
    HttpSource::new(
        selected.id.clone(),
        selected.url.as_deref().ok_or(Error::UnsupportedFormat)?,
        selected.kind == KIND_NEXT,
    )
}

impl HttpSource {
    pub(super) fn status(&self) -> Result<Option<SourceStatusDto>> {
        Ok(self.snapshot().ok())
    }

    pub(super) fn read_balance(
        &mut self,
        address: String,
        now: u64,
        explicit: bool,
        observed_account: bool,
    ) -> Result<BalanceReportDto> {
        if !observed_account {
            return Err(Error::NotFound);
        }
        Ok(self.balance(&address, now, explicit))
    }

    pub(super) fn supports_sponsorship(&self) -> bool {
        SPONSORED
    }

    pub(super) fn gateway(
        &self,
        _: &StoredRegistry,
        requested: Option<&str>,
    ) -> Result<Arc<dyn submit::TxGateway>> {
        if !self.can_pay() || requested.is_some_and(|id| id != self.source_id) {
            return Err(Error::SourceUnavailable);
        }
        Ok(Arc::new(next_gateway::Gateway(self.clone())))
    }
}
