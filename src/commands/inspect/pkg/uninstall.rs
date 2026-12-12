//! Uninstalling a package. Data is kept unless `--remove-data` is given.
use super::{find, wait_for};
use crate::context::Ctx;
use crate::dsm::Call;
use crate::error::{Error, Result};
use crate::model::packages;
use crate::outcome::{Outcome, safe};
use serde_json::{Map, Value, json};

/// One choice DSM offers on a package's uninstall page. The page layout is not documented, so
/// options are recognized by shape: an object with a `key` (or a `name` and a `type`).
#[derive(Debug, Clone, PartialEq)]
pub(super) struct UninstallOption {
    pub key: String,
    pub label: String,
    /// The option is about deleting the package's data.
    pub data: bool,
    pub default: bool,
}

fn first_text(v: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|k| v[*k].as_str().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("")
        .to_string()
}

pub(super) fn options(v: &Value) -> Vec<UninstallOption> {
    fn walk(v: &Value, out: &mut Vec<UninstallOption>) {
        match v {
            Value::Array(items) => items.iter().for_each(|i| walk(i, out)),
            Value::Object(map) => {
                let key = first_text(v, &["key"]);
                let key = if key.is_empty() && v["type"].is_string() {
                    first_text(v, &["name"])
                } else {
                    key
                };
                if !key.is_empty() && !out.iter().any(|o| o.key == key) {
                    let label = first_text(v, &["desc", "label", "title", "text", "name"]);
                    let hay = format!("{key} {label}").to_lowercase();
                    out.push(UninstallOption {
                        data: ["data", "remove", "delete", "erase"]
                            .iter()
                            .any(|w| hay.contains(w)),
                        default: v["default"]
                            .as_bool()
                            .or(v["value"].as_bool())
                            .unwrap_or(false),
                        label: if label.is_empty() { key.clone() } else { label },
                        key,
                    });
                }
                map.values().for_each(|c| walk(c, out));
            }
            _ => {}
        }
    }
    /// Only the uninstall pages count: the rest of the package record has `name` and `type` too.
    fn pages(v: &Value) -> Option<&Value> {
        match v {
            Value::Object(m) => m
                .get("uninstall_pages")
                .or_else(|| m.values().find_map(pages)),
            Value::Array(a) => a.iter().find_map(pages),
            _ => None,
        }
    }
    let mut out = Vec::new();
    if let Some(p) = pages(v) {
        walk(p, &mut out);
    }
    out
}

pub(super) fn uninstall(ctx: &Ctx, id: &str, remove_data: bool) -> Result<Outcome> {
    let installed = packages::load(ctx.dsm.as_ref())?;
    let p = find(&installed, id)?;
    if p.startable == Some(false) {
        return Err(Error::failed(format!(
            "{} is part of DSM and cannot be uninstalled",
            safe(&p.id)
        )));
    }
    let id = p.id.clone();

    // What the package offers on its uninstall page; this only reads.
    let info = ctx.dsm.call(
        &Call::read("SYNO.Core.Package", "get")
            .version(1)
            .arg("id", id.clone())
            .arg("additional", json!(["uninstall_pages"])),
    )?;
    let opts = options(&info);
    let delete: Vec<&UninstallOption> = opts.iter().filter(|o| o.data).collect();
    if remove_data && delete.is_empty() {
        return Err(Error::failed(format!(
            "{} shows no option for deleting its data that nasctl can recognize, so nothing was changed. Remove its data in Package Center if you want that.",
            safe(&id)
        )));
    }
    let mut extra = Map::new();
    for o in &opts {
        extra.insert(
            o.key.clone(),
            Value::Bool(if o.data { remove_data } else { o.default }),
        );
    }
    let question = if remove_data {
        format!(
            "Uninstall {} AND DELETE its data ({})? This cannot be undone.",
            safe(&id),
            safe(
                &delete
                    .iter()
                    .map(|o| o.label.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        )
    } else {
        format!("Uninstall {}? Its data is kept.", safe(&id))
    };
    ctx.confirm(&question)?;

    let call = Call::write("SYNO.Core.Package.Uninstallation", "uninstall")
        .version(1)
        .arg("id", id.clone())
        .arg("dsm_apps", "")
        // DSM wants a string that contains JSON here.
        .arg(
            "extra_values",
            serde_json::to_string(&Value::Object(extra)).unwrap_or_else(|_| "{}".into()),
        );
    ctx.dsm.call(&call)?;

    let (gone, now) = wait_for(ctx, &id, |p| p.is_none())?;
    if !gone {
        return Err(Error::failed(format!(
            "DSM accepted the request, but {} is still installed (status {:?})",
            safe(&id),
            now.map_or(String::new(), |p| p.status)
        )));
    }
    Ok(Outcome::new(
        json!({"id": id, "uninstalled": true, "data_removed": remove_data}),
        format!(
            "{} is uninstalled (it is gone from the package list). {}\n",
            safe(&id),
            if remove_data {
                "nasctl asked DSM to delete its data."
            } else {
                "nasctl asked DSM to keep its data."
            }
        ),
    ))
}
