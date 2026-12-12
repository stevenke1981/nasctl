//! Pools, volumes and disks, all from one DSM call.
use super::{list, number, text};
use crate::dsm::{Call, Dsm};
use crate::error::Result;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Storage {
    pub pools: Vec<Pool>,
    pub volumes: Vec<Volume>,
    pub disks: Vec<Disk>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Pool {
    pub id: String,
    pub status: String,
    /// `raid_5`, `shr_with_1_disk_protect`, ...; empty when DSM does not say.
    pub kind: String,
    pub size: Option<u64>,
    pub raids: Vec<Raid>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Raid {
    pub path: String,
    pub designed: u64,
    pub normal: u64,
    pub parity: bool,
    pub members: Vec<Member>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Member {
    pub disk: String,
    pub slot: Option<u64>,
    pub status: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Volume {
    pub id: String,
    pub status: String,
    pub path: String,
    pub pool: String,
    pub fs: String,
    pub total: Option<u64>,
    pub used: Option<u64>,
    pub atime: String,
    pub description: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Disk {
    pub id: String,
    /// `Drive N`, the number on the bay. It need not match the number in `id`.
    pub name: String,
    pub model: String,
    pub status: String,
    pub smart: String,
    pub celsius: Option<u64>,
    pub size: Option<u64>,
    pub bad_sectors: Option<u64>,
    /// Pool this disk belongs to; empty when unused.
    pub pool: String,
    /// Device path for SMART queries.
    #[serde(skip)]
    pub device: String,
    /// Identifies the hardware, so it is never part of the output.
    #[serde(skip)]
    pub serial: String,
}

/// Whether a pool, volume or disk state needs no attention.
pub fn is_normal(status: &str) -> bool {
    status == "normal"
}

impl Storage {
    pub fn load(dsm: &dyn Dsm) -> Result<Self> {
        let call = Call::read("SYNO.Storage.CGI.Storage", "load_info").version(1);
        Ok(Self::parse(&dsm.call(&call)?))
    }

    pub fn parse(v: &Value) -> Self {
        Storage {
            pools: list(v, "storagePools").iter().map(pool).collect(),
            volumes: list(v, "volumes").iter().map(volume).collect(),
            disks: list(v, "disks").iter().map(disk).collect(),
        }
    }
}

fn pool(v: &Value) -> Pool {
    Pool {
        id: text(v, "id"),
        status: text(v, "status"),
        kind: text(v, "device_type"),
        size: number(&v["size"], "total"),
        raids: list(v, "raids").iter().map(raid).collect(),
    }
}

fn raid(v: &Value) -> Raid {
    Raid {
        path: text(v, "raidPath"),
        designed: number(v, "designedDiskCount").unwrap_or(0),
        normal: number(v, "normalDevCount").unwrap_or(0),
        parity: v["hasParity"] == true,
        members: list(v, "devices")
            .iter()
            .map(|d| Member {
                disk: text(d, "id"),
                slot: number(d, "slot"),
                status: text(d, "status"),
            })
            .collect(),
    }
}

fn volume(v: &Value) -> Volume {
    Volume {
        id: text(v, "id"),
        status: text(v, "status"),
        path: text(v, "vol_path"),
        pool: text(v, "pool_path"),
        fs: text(v, "fs_type"),
        total: number(&v["size"], "total"),
        used: number(&v["size"], "used"),
        atime: text(v, "atime_opt"),
        description: text(v, "desc"),
    }
}

fn disk(v: &Value) -> Disk {
    let or = |value: String, other: String| if value.is_empty() { other } else { value };
    let id = text(v, "id");
    Disk {
        name: or(text(v, "longName"), id.clone()),
        model: text(v, "model"),
        status: text(v, "status"),
        smart: text(v, "smart_status"),
        celsius: number(v, "temp"),
        size: number(v, "size_total"),
        bad_sectors: number(v, "unc"),
        pool: text(v, "used_by"),
        device: or(text(v, "device"), format!("/dev/{id}")),
        serial: text(v, "serial"),
        id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_crashed_volume_with_missing_fields_is_still_listed() {
        let s = Storage::parse(&json!({
            "storagePools": [{"id": "reuse_2", "status": "crashed", "raids": [{
                "raidPath": "/dev/md3", "designedDiskCount": 3, "normalDevCount": 1,
                "hasParity": true, "devices": [{"id": "sata2", "slot": 1, "status": "normal"}],
            }]}],
            "volumes": [{"id": "volume_2", "status": "crashed", "fs_type": null,
                         "size": {"total": "0"}}],
            "disks": [{"id": "sata2", "longName": "Drive 1", "model": "X  ", "temp": 34,
                       "serial": "SN123"}],
        }));
        assert_eq!(s.pools[0].raids[0].members[0].slot, Some(1));
        assert_eq!(s.volumes[0].fs, "");
        assert_eq!(s.volumes[0].total, Some(0));
        assert_eq!(s.disks[0].model, "X");
        assert_eq!(s.disks[0].device, "/dev/sata2");
        assert!(!serde_json::to_string(&s).unwrap().contains("SN123"));
        assert_eq!(Storage::parse(&Value::Null), Storage::default());
    }
}
