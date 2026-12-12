//! Scheduled snapshots of shared folders. Owned by the security package.
use crate::dsm::Dsm;
use crate::error::{Error, Result};
use serde::Serialize;

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ShareSnapshots {
    pub share: String,
    /// `None`: no schedule exists.
    pub schedule_enabled: Option<bool>,
    /// Age of the newest snapshot a schedule took; `None` when there is none.
    pub newest_scheduled_hours: Option<f64>,
    /// The immutable-snapshot lock is on.
    pub locked: bool,
    /// The model supports that lock. Without support a lock silently stops scheduled snapshots.
    pub lock_supported: bool,
    /// Why this share could not be read. The other fields mean nothing then.
    pub unreadable: Option<String>,
}

/// The state of `shares`, or of every shared folder when it is empty. `Err` only when nothing can
/// be read at all, e.g. because Snapshot Replication is not installed (`Error::is_unsupported`).
pub fn load(_dsm: &dyn Dsm, _shares: &[String]) -> Result<Vec<ShareSnapshots>> {
    Err(Error::failed("not implemented yet"))
}
