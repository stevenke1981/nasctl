//! Synology's download service. Its format is not documented; this follows the answers of
//! December 2026. No account, serial number or other detail of the NAS is sent, only the model.
use crate::error::{Error, Result};
use crate::model::version::DsmVersion;
use crate::model::{list, number, text};
use crate::outcome::safe;
use reqwest::Url;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const SERVICE: &str = "https://www.synology.com/api/support/findDownloadInfo";
/// The service names this host, which serves the same files as the one below.
const OTHER_HOST: &str = "global.synologydownload.com";
const DOWNLOAD_HOST: &str = "global.download.synology.com";

/// An answer to a download that starts at `from`, which is 0 when the server sends everything.
pub struct Part {
    pub from: u64,
    pub total: Option<u64>,
    pub body: Box<dyn Read>,
}

/// HTTP access, so that tests need no network.
pub trait Web {
    fn text(&self, url: &Url) -> Result<String>;
    fn part(&self, url: &Url, from: u64) -> Result<Part>;
}

/// Only Synology's own hosts, only over HTTPS.
fn official(url: &str) -> Result<Url> {
    let bad = || Error::failed(format!("{} is not a Synology address", safe(url)));
    let mut parsed = Url::parse(url).map_err(|_| bad())?;
    if parsed.host_str() == Some(OTHER_HOST) {
        parsed.set_host(Some(DOWNLOAD_HOST)).map_err(|_| bad())?;
    }
    let ours = parsed
        .host_str()
        .is_some_and(|h| h.ends_with(".synology.com"));
    let plain =
        parsed.port().is_none() && parsed.username().is_empty() && parsed.password().is_none();
    if parsed.scheme() == "https" && ours && plain {
        Ok(parsed)
    } else {
        Err(bad())
    }
}

pub struct Internet(reqwest::blocking::Client);

impl Internet {
    pub fn new() -> Result<Self> {
        reqwest::blocking::Client::builder()
            .https_only(true)
            // A redirect could lead anywhere, so it is an error.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .user_agent("nasctl")
            .build()
            .map(Internet)
            .map_err(|e| Error::failed(format!("cannot set up HTTPS: {e}")))
    }
    fn get(&self, url: &Url, from: u64) -> Result<reqwest::blocking::Response> {
        let mut request = self.0.get(url.clone());
        if from > 0 {
            request = request.header("Range", format!("bytes={from}-"));
        }
        let host = url.host_str().unwrap_or_default();
        request
            .send()
            .map_err(|e| Error::failed(format!("{host} does not answer: {e}")))
    }
}

impl Web for Internet {
    fn text(&self, url: &Url) -> Result<String> {
        let response = self.get(url, 0)?;
        if response.status() != 200 {
            return Err(Error::failed(format!("{url}: {}", response.status())));
        }
        let mut text = String::new();
        response.take(8 * 1024 * 1024).read_to_string(&mut text)?;
        Ok(text)
    }
    fn part(&self, url: &Url, from: u64) -> Result<Part> {
        let response = self.get(url, from)?;
        let range = response
            .headers()
            .get("content-range")
            .and_then(|r| r.to_str().ok())
            .and_then(|r| r.strip_prefix("bytes "))
            .and_then(|r| r.split_once('/'))
            .map(|(range, total)| (range.to_string(), total.parse().ok()));
        match (response.status().as_u16(), range) {
            (200, _) => Ok(Part {
                from: 0,
                total: response.content_length(),
                body: Box::new(response),
            }),
            (206, Some((range, total))) if range.starts_with(&format!("{from}-")) => Ok(Part {
                from,
                total,
                body: Box::new(response),
            }),
            // Nothing after `from`: the file may be complete.
            (416, Some((_, total))) => Ok(Part {
                from,
                total,
                body: Box::new(std::io::empty()),
            }),
            (status, _) => Err(Error::failed(format!("{url}: unexpected answer {status}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    /// Without the number of the newest small update, which is not part of the file.
    pub version: DsmVersion,
    /// Number of the newest small update for this build.
    pub update: u32,
    pub url: Url,
    pub sha256: Option<String>,
    pub file_name: String,
}

fn query(web: &dyn Web, model: &str, major: u32, minor: u32) -> Result<Value> {
    let mut url = official(SERVICE)?;
    url.query_pairs_mut()
        .append_pair("lang", "en-global")
        .append_pair("product", model)
        .append_pair("major", &major.to_string())
        .append_pair("minor", &minor.to_string());
    let answer: Value = serde_json::from_str(&web.text(&url)?)
        .map_err(|_| Error::failed("Synology's download service did not answer with JSON"))?;
    if answer["success"] != true || !answer["info"].is_object() {
        return Err(Error::failed(format!(
            "Synology's download service does not know the model {}",
            safe(model)
        )));
    }
    Ok(answer["info"].clone())
}

/// The newest public release of the same major version.
pub fn newest(web: &dyn Web, model: &str, now: &DsmVersion) -> Result<Release> {
    let odd = |what: &str| {
        Error::failed(format!(
            "Synology's download service changed its answers: {what}"
        ))
    };
    if model.is_empty() || !model.chars().all(|c| c.is_ascii_alphanumeric() || c == '+') {
        return Err(Error::failed(format!("unusual model name {}", safe(model))));
    }
    let mut info = query(web, model, now.major, now.minor)?;
    let small = |v: &Value, key: &str| number(v, key).and_then(|n| u32::try_from(n).ok());
    let version = list(&info, "pubVers")
        .iter()
        .filter(|v| v["rc"] == false && v["cannot_download"] == false)
        .filter_map(|v| {
            Some(DsmVersion {
                major: small(v, "major")?,
                minor: small(v, "minor")?,
                micro: small(v, "micro")?,
                build: small(v, "build")?,
                update: 0,
            })
        })
        .filter(|v| v.major == now.major)
        .max()
        .ok_or_else(|| odd("no versions"))?;
    if version.minor != now.minor {
        info = query(web, model, version.major, version.minor)?;
    }
    let item = list(&info["system"], "detail")
        .iter()
        .flat_map(|d| list(d, "items"))
        .find(|i| text(i, "key") == "DSM" && small(i, "build_num") == Some(version.build))
        .ok_or_else(|| odd("no entry for the newest build"))?;
    let name_end = format!("_{}.pat", version.build);
    for file in list(item, "files") {
        let url = official(&text(file, "url"))?;
        if url.path().ends_with(&name_end) {
            let sha256 = text(file, "sha256").to_lowercase();
            return Ok(Release {
                version,
                update: small(item, "latest_nano").unwrap_or(0),
                url,
                sha256: (sha256.len() == 64).then_some(sha256),
                file_name: format!("DSM_{model}{name_end}"),
            });
        }
    }
    Err(odd("no file for the newest build"))
}

/// Downloads into `folder`, continuing an earlier attempt, and returns the file.
pub fn download(web: &dyn Web, release: &Release, folder: &Path) -> Result<PathBuf> {
    let target = folder.join(&release.file_name);
    if let Ok(meta) = target.metadata() {
        let total = web.part(&release.url, meta.len())?.total;
        if meta.is_file() && total == Some(meta.len()) {
            check(&target, release)?;
            return Ok(target);
        }
        return Err(Error::failed(format!(
            "{} exists, but is not the complete download; move it away",
            target.display()
        )));
    }
    let partial = folder.join(format!("{}.part", release.file_name));
    let cannot = |e: std::io::Error| Error::failed(format!("{}: {e}", partial.display()));
    let mut file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&partial)
        .map_err(cannot)?;
    if file.try_lock().is_err() {
        return Err(Error::failed(format!(
            "{} is being written by another download",
            partial.display()
        )));
    }
    let present = file.metadata().map_err(cannot)?.len();
    let mut part = web.part(&release.url, present)?;
    if part.from > 0 && part.total.is_none_or(|t| t < part.from) {
        // Longer than the file it should be a part of.
        part = web.part(&release.url, 0)?;
    }
    file.set_len(part.from).map_err(cannot)?;
    file.seek(SeekFrom::End(0)).map_err(cannot)?;
    let total = part.total;
    let length = copy(&mut part.body, &mut file, part.from, total).map_err(|e| {
        Error::failed(format!(
            "the download stopped: {e}; the same command continues it"
        ))
    })?;
    file.sync_all().map_err(cannot)?;
    if let Some(total) = total.filter(|t| *t != length) {
        return Err(Error::failed(format!(
            "got {length} of {total} bytes; the same command continues the download"
        )));
    }
    if length == 0 {
        return Err(Error::failed("the download is empty"));
    }
    drop(file);
    if let Err(e) = check(&partial, release) {
        std::fs::remove_file(&partial)?;
        return Err(e);
    }
    std::fs::rename(&partial, &target)?;
    Ok(target)
}

fn copy(
    from: &mut dyn Read,
    to: &mut dyn Write,
    mut length: u64,
    total: Option<u64>,
) -> std::io::Result<u64> {
    let mut buffer = vec![0; 256 * 1024];
    let mut shown = 0;
    loop {
        let n = from.read(&mut buffer)?;
        if n == 0 {
            return Ok(length);
        }
        to.write_all(&buffer[..n])?;
        length += n as u64;
        if let Some(total) = total.filter(|t| *t > 0) {
            let tenths = length * 10 / total;
            if tenths > shown {
                shown = tenths;
                eprintln!("nasctl: {}0 % downloaded", tenths);
            }
        }
    }
}

/// Compares the checksum, if Synology named one. DSM checks the signature of the file itself.
fn check(file: &Path, release: &Release) -> Result<()> {
    let Some(wanted) = &release.sha256 else {
        return Ok(());
    };
    let mut hash = Sha256::new();
    let mut reader = File::open(file)?;
    let mut buffer = vec![0; 256 * 1024];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    let actual: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if actual == *wanted {
        Ok(())
    } else {
        Err(Error::failed(format!(
            "{} does not have the checksum Synology names",
            file.display()
        )))
    }
}
