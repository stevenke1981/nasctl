//! `SYNO.Core.System info` and `SYNO.Core.System.Utilization get`.
use super::version::DsmVersion;
use super::{number, text};
use crate::dsm::{Call, Dsm};
use crate::error::Result;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SystemInfo {
    pub model: String,
    /// As DSM shows it, e.g. `DSM 7.2.1-69057 Update 5`.
    pub firmware: String,
    /// `None` when `firmware` cannot be read.
    pub version: Option<DsmVersion>,
    pub uptime_secs: Option<u64>,
    pub ram_mb: Option<u64>,
    pub cpu: String,
    pub cpu_cores: Option<u64>,
    /// The NAS's own clock, as DSM sends it.
    pub time: String,
}

impl SystemInfo {
    pub fn load(dsm: &dyn Dsm) -> Result<Self> {
        Ok(Self::parse(&dsm.call(
            &Call::read("SYNO.Core.System", "info").version(1),
        )?))
    }

    pub fn parse(v: &Value) -> Self {
        let firmware = text(v, "firmware_ver");
        let cpu = [text(v, "cpu_vendor"), text(v, "cpu_series")]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        SystemInfo {
            model: text(v, "model"),
            version: DsmVersion::parse(&firmware),
            firmware,
            uptime_secs: uptime(&v["up_time"]),
            ram_mb: number(v, "ram_size"),
            cpu,
            cpu_cores: number(v, "cpu_cores"),
            time: text(v, "time"),
        }
    }
}

/// DSM sends `up_time` as seconds or as `hours:minutes:seconds`, depending on the release.
fn uptime(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) if s.contains(':') => {
            let parts: Vec<u64> = s
                .split(':')
                .map(|p| p.trim().parse().ok())
                .collect::<Option<_>>()?;
            match parts[..] {
                [h, m, s] => Some(h * 3600 + m * 60 + s),
                _ => None,
            }
        }
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Utilization {
    pub cpu: Option<Cpu>,
    pub memory: Option<Memory>,
}

/// Percentages are 0 to 100. Load averages are DSM's value divided by 100.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Cpu {
    pub user: Option<u64>,
    pub system: Option<u64>,
    pub other: Option<u64>,
    pub load_1: Option<f64>,
    pub load_5: Option<f64>,
    pub load_15: Option<f64>,
}

impl Cpu {
    /// Busy share in percent; `None` unless all three parts were sent.
    pub fn busy(&self) -> Option<u64> {
        Some(self.user? + self.system? + self.other?)
    }
}

/// All sizes in KB, as DSM sends them.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Memory {
    pub installed: Option<u64>,
    pub total: Option<u64>,
    pub avail: Option<u64>,
    pub cached: Option<u64>,
    pub buffer: Option<u64>,
    pub swap_total: Option<u64>,
    pub swap_avail: Option<u64>,
}

impl Memory {
    /// Memory that is free or can be given back, at most: cache and buffers are counted as
    /// available although part of them cannot be released. `None` unless all parts were sent.
    pub fn available_at_most(&self) -> Option<u64> {
        let total = self.total?;
        Some((self.avail? + self.cached? + self.buffer?).min(total))
    }
    /// Share of the memory in use, in percent, at least.
    pub fn used_at_least_percent(&self) -> Option<u64> {
        let total = self.total.filter(|t| *t > 0)?;
        Some(100 - self.available_at_most()? * 100 / total)
    }
    pub fn swap_used(&self) -> Option<u64> {
        Some(self.swap_total?.saturating_sub(self.swap_avail?))
    }
}

impl Utilization {
    pub fn load(dsm: &dyn Dsm) -> Result<Self> {
        let call = Call::read("SYNO.Core.System.Utilization", "get")
            .version(1)
            .arg("type", "current");
        Ok(Self::parse(&dsm.call(&call)?))
    }

    pub fn parse(v: &Value) -> Self {
        let load = |c: &Value, k: &str| number(c, k).map(|n| n as f64 / 100.0);
        let cpu = v["cpu"].is_object().then(|| {
            let c = &v["cpu"];
            Cpu {
                user: number(c, "user_load"),
                system: number(c, "system_load"),
                other: number(c, "other_load"),
                load_1: load(c, "1min_load"),
                load_5: load(c, "5min_load"),
                load_15: load(c, "15min_load"),
            }
        });
        let memory = v["memory"].is_object().then(|| {
            let m = &v["memory"];
            Memory {
                installed: number(m, "memory_size"),
                total: number(m, "total_real"),
                avail: number(m, "avail_real"),
                cached: number(m, "cached"),
                buffer: number(m, "buffer"),
                swap_total: number(m, "total_swap"),
                swap_avail: number(m, "avail_swap"),
            }
        });
        Utilization { cpu, memory }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn system_info_survives_odd_fields() {
        let s = SystemInfo::parse(&json!({
            "model": "DS920+", "firmware_ver": "DSM 7.2.1-69057 Update 5",
            "up_time": "49:30:15", "ram_size": "4096", "cpu_vendor": "Intel",
            "cpu_series": null, "cpu_cores": 4,
        }));
        assert_eq!(s.uptime_secs, Some(49 * 3600 + 30 * 60 + 15));
        assert_eq!(s.ram_mb, Some(4096));
        assert_eq!(s.cpu, "Intel");
        assert_eq!(s.version.unwrap().update, 5);
        let s = SystemInfo::parse(&json!({"up_time": 90, "firmware_ver": "weird"}));
        assert_eq!((s.uptime_secs, s.version), (Some(90), None));
        assert_eq!(uptime(&json!("1:2")), None);
    }

    #[test]
    fn available_memory_is_an_upper_bound_and_missing_parts_give_nothing() {
        let u = Utilization::parse(&json!({
            "cpu": {"user_load": 10, "system_load": "5", "other_load": 1, "1min_load": 55},
            "memory": {"total_real": 1000, "avail_real": 100, "cached": 300, "buffer": 50,
                       "total_swap": "200", "avail_swap": 150},
        }));
        let m = u.memory.unwrap();
        assert_eq!(m.available_at_most(), Some(450));
        assert_eq!(m.used_at_least_percent(), Some(55));
        assert_eq!(m.swap_used(), Some(50));
        let c = u.cpu.unwrap();
        assert_eq!((c.busy(), c.load_1, c.load_5), (Some(16), Some(0.55), None));
        let m = Utilization::parse(&json!({"memory": {"total_real": 1000, "avail_real": 5}}))
            .memory
            .unwrap();
        assert_eq!(m.used_at_least_percent(), None);
        assert_eq!(Utilization::parse(&Value::Null), Utilization::default());
    }
}
