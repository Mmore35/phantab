//! Optional release selection. Keep one server clock for the entire scan.
use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail, ensure};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use serde_json::Value;

use super::release::{Gh, Release, version};

type Version = (u64, u64, u64);

#[derive(Deserialize)]
struct Row {
    id: u64,
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<DateTime<Utc>>,
    assets: Vec<Value>,
}

#[derive(Deserialize, PartialEq)]
struct Asset {
    id: u64,
    name: String,
    created_at: DateTime<Utc>,
    digest: String,
    state: String,
}

#[derive(PartialEq)]
pub(super) struct Candidate {
    id: u64,
    tag: String,
    published: DateTime<Utc>,
    files: [Asset; 2],
}

impl Row {
    fn candidate(&self, bundle: &str) -> Result<Candidate> {
        ensure!(!self.draft && !self.prerelease, "Release is no longer stable");
        let file = |name: &str| -> Result<Asset> {
            let mut found = self.assets.iter().filter(|a| a["name"] == name);
            let value = found.next().with_context(|| format!("{} lacks {name}", self.tag_name))?;
            let asset: Asset = serde_json::from_value(value.clone()).context("Incomplete release asset")?;
            ensure!(
                found.next().is_none() && asset.state == "uploaded" && asset.digest.starts_with("sha256:"),
                "Invalid or duplicate {name}"
            );
            Ok(asset)
        };
        Ok(Candidate {
            id: self.id,
            tag: self.tag_name.clone(),
            published: self.published_at.context("Missing GitHub publication time")?,
            files: [file(bundle)?, file(&format!("{bundle}.sha256"))?],
        })
    }
}

impl Candidate {
    fn eligible_at(&self, age: TimeDelta) -> Result<DateTime<Utc>> {
        self.files
            .iter()
            .fold(self.published, |t, a| t.max(a.created_at))
            .checked_add_signed(age)
            .context("Release age exceeds supported dates")
    }

    pub(super) fn release(&self) -> Release {
        Release {
            tag: self.tag.clone(),
            digests: self.files.iter().map(|a| (a.name.clone(), a.digest.clone())).collect(),
        }
    }

    pub(super) fn recheck(&self, gh: &Gh) -> Result<()> {
        let (_, _, value) = page(gh, &format!("/{}", self.id))?;
        let row: Row = serde_json::from_value(value)?;
        ensure!(row.candidate(&self.files[0].name)? == *self, "Selected release changed during download");
        Ok(())
    }
}

pub(super) struct Selection {
    pub latest: Option<String>,
    pub selected: Option<Candidate>,
    pub next: Option<DateTime<Utc>>,
}

fn page(gh: &Gh, suffix: &str) -> Result<(DateTime<Utc>, bool, Value)> {
    let endpoint = format!("repos/{}/releases{suffix}", gh.repo);
    let args = ["api", "--include", &endpoint];
    let out = String::from_utf8(gh.run("read published releases", &args.map(std::ffi::OsStr::new))?)?;
    let (headers, body) =
        out.split_once("\r\n\r\n").or_else(|| out.split_once("\n\n")).context("Missing GitHub headers")?;
    ensure!(headers.split_whitespace().nth(1) == Some("200"), "Unexpected GitHub response");
    let header = |key: &str| {
        headers
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.trim())
    };
    let now = DateTime::parse_from_rfc2822(header("date").context("Missing GitHub date")?)?.to_utc();
    Ok((now, header("link").is_some_and(|v| v.contains("rel=\"next\"")), serde_json::from_str(body)?))
}

pub(super) fn select(gh: &Gh, bundle: &str, ours: Version, age: TimeDelta) -> Result<Selection> {
    let mut rows = BTreeMap::new();
    let mut clock = None;
    // Construct page URLs locally. Never follow a URL supplied by release metadata.
    for index in 1..=1000 {
        let (date, more, value) = page(gh, &format!("?per_page=100&page={index}"))?;
        let now = *clock.get_or_insert(date);
        for row in serde_json::from_value::<Vec<Row>>(value)? {
            if row.draft || row.prerelease {
                continue;
            }
            let Some(v) = version(&row.tag_name) else { continue };
            ensure!(rows.insert(v, row).is_none(), "Ambiguous release version or changing pagination");
        }
        if !more {
            return choose(&rows, ours, bundle, now, age);
        }
    }
    bail!("Incomplete GitHub release listing")
}

fn choose(
    rows: &BTreeMap<Version, Row>,
    ours: Version,
    bundle: &str,
    now: DateTime<Utc>,
    age: TimeDelta,
) -> Result<Selection> {
    let latest = rows.last_key_value().map(|(_, r)| r.tag_name.clone());
    let mut next = None;
    for (&v, row) in rows.iter().rev() {
        if v <= ours {
            break;
        }
        let candidate = row.candidate(bundle)?;
        let at = candidate.eligible_at(age)?;
        if at <= now {
            return Ok(Selection { latest, selected: Some(candidate), next: None });
        }
        next = Some(next.map_or(at, |t: DateTime<Utc>| t.min(at)));
    }
    Ok(Selection { latest, selected: None, next })
}
