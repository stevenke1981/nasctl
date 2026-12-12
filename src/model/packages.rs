//! Installed packages, from `SYNO.Core.Package list`.
use super::{list, text};
use crate::dsm::{Call, Dsm};
use crate::error::Result;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub version: String,
    /// `running`, `stop`, ... as DSM says; empty when it does not.
    pub status: String,
    /// `Some(false)`: part of DSM, cannot be stopped. `None`: DSM did not say.
    pub startable: Option<bool>,
    pub install_type: String,
}

impl Package {
    pub fn running(&self) -> bool {
        self.status == "running"
    }
}

/// DSM puts the `additional` fields inside the package or, on some releases, in `additional`.
fn field<'a>(v: &'a Value, key: &str) -> &'a Value {
    if v[key].is_null() {
        &v["additional"][key]
    } else {
        &v[key]
    }
}

pub fn load(dsm: &dyn Dsm) -> Result<Vec<Package>> {
    let call = Call::read("SYNO.Core.Package", "list").version(2).arg(
        "additional",
        serde_json::json!(["status", "installed_info", "startable", "install_type"]),
    );
    Ok(parse(&dsm.call(&call)?))
}

pub fn parse(v: &Value) -> Vec<Package> {
    list(v, "packages")
        .iter()
        .map(|p| {
            let status = match field(p, "status") {
                Value::String(s) => s.trim().to_string(),
                _ => String::new(),
            };
            let id = text(p, "id");
            Package {
                name: Some(text(p, "name"))
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| id.clone()),
                version: text(p, "version"),
                startable: field(p, "startable").as_bool(),
                install_type: match field(p, "install_type") {
                    Value::String(s) => s.trim().to_string(),
                    _ => String::new(),
                },
                status,
                id,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn additional_fields_are_found_in_both_places() {
        let p = parse(&json!({"packages": [
            {"id": "Docker", "name": "Container Manager", "version": "1.0",
             "additional": {"status": "running", "startable": true}},
            {"id": "SynoFinder", "version": 3, "status": "stop", "startable": false},
            {"id": "Odd", "additional": {"status": null}},
        ]}));
        assert_eq!(p.len(), 3);
        assert!(p[0].running());
        assert_eq!(p[0].startable, Some(true));
        assert_eq!(
            (p[1].name.as_str(), p[1].version.as_str()),
            ("SynoFinder", "3")
        );
        assert_eq!(p[1].startable, Some(false));
        assert_eq!((p[2].status.as_str(), p[2].startable), ("", None));
        assert!(parse(&Value::Null).is_empty());
    }
}
