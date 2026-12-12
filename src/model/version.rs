use crate::dsm::{Call, Dsm};
use crate::error::{Error, Result};

/// A DSM release such as `7.3.2-86009 Update 4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct DsmVersion {
    pub major: u32,
    pub minor: u32,
    pub micro: u32,
    pub build: u32,
    pub update: u32,
}

impl DsmVersion {
    /// Accepts `7.4-90075`, `7.3.2-86009-4` and `DSM 7.3.2-86009 Update 4`.
    pub fn parse(text: &str) -> Option<Self> {
        let t = text.trim();
        let t = t.strip_prefix("DSM").unwrap_or(t).trim();
        let (release, rest) = t.split_once('-')?;
        let numbers: Vec<u32> = release
            .split('.')
            .map(|p| p.parse().ok())
            .collect::<Option<_>>()?;
        let (major, minor, micro) = match numbers[..] {
            [major, minor] => (major, minor, 0),
            [major, minor, micro] => (major, minor, micro),
            _ => return None,
        };
        let (build, update) = match rest.split_once(" Update ").or_else(|| rest.split_once('-')) {
            Some((b, u)) => (b, u.trim().parse().ok()?),
            None => (rest, 0),
        };
        Some(DsmVersion {
            major,
            minor,
            micro,
            build: build.trim().parse().ok()?,
            update,
        })
    }
    pub fn load(dsm: &dyn Dsm) -> Result<Self> {
        let info = dsm.call(&Call::read("SYNO.Core.System", "info").version(1))?;
        let shown = super::text(&info, "firmware_ver");
        Self::parse(&shown)
            .ok_or_else(|| Error::failed(format!("cannot read the DSM version from {shown:?}")))
    }
}

impl std::fmt::Display for DsmVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)?;
        if self.micro > 0 {
            write!(f, ".{}", self.micro)?;
        }
        write!(f, "-{}", self.build)?;
        if self.update > 0 {
            write!(f, " Update {}", self.update)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_usual_spellings() {
        let v = DsmVersion::parse("DSM 7.3.2-86009 Update 4").unwrap();
        assert_eq!(DsmVersion::parse("7.3.2-86009-4"), Some(v));
        assert_eq!(v.to_string(), "7.3.2-86009 Update 4");
        let v = DsmVersion::parse("7.4-90075").unwrap();
        assert_eq!(v.to_string(), "7.4-90075");
        for bad in [
            "",
            "7.4",
            "7-90075",
            "7.4.x-1",
            "7.4.1.2-3",
            "7.4-9 Update x",
        ] {
            assert_eq!(DsmVersion::parse(bad), None, "{bad}");
        }
    }
}
