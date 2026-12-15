//! The agent (MCP) processes the service hears from, for `status`'s `mcp` list and so for
//! `phantab update --health`: which build each one runs (THREAT-MODEL SR-98).
//!
//! Each MCP process sends its build, pid and start time with every heartbeat ([`crate::mcp`]); one from
//! before 0.6.15 sends nothing, and is listed with no version, which is how the health check tells an
//! older build. The list names no client id: those are session ids (SR-26, R4), and `status` answers
//! every token holder.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// A process unheard for this long is no longer listed: two missed heartbeats and a margin, so one late
/// beat on a loaded machine does not drop it.
pub(crate) const MCP_GONE_AFTER: Duration = Duration::from_secs(75);
const _: () = assert!(MCP_GONE_AFTER.as_secs() > 2 * crate::mcp::HEARTBEAT_EVERY.as_secs());

/// How long after its start the service may not yet have heard every agent process: one heartbeat and a
/// margin. A process heartbeats on a timer, never at once (it would start a service), so one that called
/// the service before is unheard until its next beat.
pub(crate) const MCP_SETTLE: Duration = Duration::from_secs(crate::mcp::HEARTBEAT_EVERY.as_secs() + 5);

/// The most processes kept: a client that makes up pids cannot grow the table past it. The one heard
/// from least recently goes first.
const MOST: usize = 64;

#[derive(Debug)]
struct Heard {
    version: Option<String>,
    started: Option<u64>,
    seen: Instant,
}

/// The MCP processes heard within [`MCP_GONE_AFTER`], by client id and pid (0 when it sent none).
#[derive(Debug, Default)]
pub(crate) struct McpProcesses {
    by: HashMap<(String, u32), Heard>,
}

/// A build as a version string: 1 to 32 of `0-9 A-Z a-z . + -`. Anything else is no version.
fn version_of(args: &Value) -> Option<String> {
    let v = args.get("version")?.as_str()?;
    let ok =
        (1..=32).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    ok.then(|| v.to_owned())
}

fn pid_of(args: &Value) -> Option<u32> {
    args.get("pid").and_then(Value::as_u64).and_then(|p| u32::try_from(p).ok()).filter(|p| *p > 0)
}

impl McpProcesses {
    /// A heartbeat from `client` with `args` (`{version, pid, started}`, each optional).
    pub(crate) fn heard(&mut self, client: &str, args: &Value, now: Instant) {
        let key = (client.to_owned(), pid_of(args).unwrap_or(0));
        let started = args.get("started").and_then(Value::as_u64);
        if !self.by.contains_key(&key)
            && self.by.len() >= MOST
            && let Some(oldest) = self.by.iter().min_by_key(|(_, h)| h.seen).map(|(k, _)| k.clone())
        {
            self.by.remove(&oldest);
        }
        self.by.insert(key, Heard { version: version_of(args), started, seen: now });
    }

    /// `client`'s `disconnect`: its process with that pid, or every one of its processes when it sent
    /// none, is gone.
    pub(crate) fn gone(&mut self, client: &str, args: &Value) {
        match pid_of(args) {
            Some(pid) => {
                self.by.remove(&(client.to_owned(), pid));
            }
            None => self.by.retain(|(c, _), _| c != client),
        }
    }

    /// Whether `client` has been heard from as an agent process.
    fn has(&self, client: &str) -> bool {
        self.by.keys().any(|(c, _)| c == client)
    }

    /// Whether the list may still be short of an agent process: the service is younger than
    /// [`MCP_SETTLE`] and one of its `clients` (a handover's, or one that called) that is not the CLI's
    /// has not heartbeated yet. `phantab update --health` waits while it is.
    pub(crate) fn settling<'a>(&self, age: Duration, mut clients: impl Iterator<Item = &'a str>) -> bool {
        age < MCP_SETTLE && clients.any(|c| c != "operator" && !c.starts_with("cli:") && !self.has(c))
    }

    /// The processes heard within [`MCP_GONE_AFTER`] of `now`, earliest started first: `{version, pid,
    /// started, lastSeenMs}`, `null` for what a process did not send. Drops the rest.
    pub(crate) fn listed(&mut self, now: Instant) -> Value {
        self.by.retain(|_, h| now.saturating_duration_since(h.seen) <= MCP_GONE_AFTER);
        let mut rows: Vec<(&(String, u32), &Heard)> = self.by.iter().collect();
        rows.sort_by_key(|((_, pid), h)| (h.started.unwrap_or(u64::MAX), *pid));
        Value::Array(
            rows.into_iter()
                .map(|((_, pid), h)| {
                    let ms =
                        u64::try_from(now.saturating_duration_since(h.seen).as_millis()).unwrap_or(u64::MAX);
                    json!({
                        "version": h.version,
                        "pid": (*pid > 0).then_some(*pid),
                        "started": h.started,
                        "lastSeenMs": ms,
                    })
                })
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_each_process_by_its_build_and_never_its_client_id() {
        let now = Instant::now();
        let mut m = McpProcesses::default();
        m.heard("session:secret-a", &json!({ "version": "0.6.15", "pid": 40, "started": 2000 }), now);
        m.heard("session:secret-a", &json!({ "version": "0.6.15", "pid": 41, "started": 1000 }), now);
        // One from before 0.6.15 sends nothing.
        m.heard("session:secret-b", &json!({}), now);
        let listed = m.listed(now);
        assert_eq!(
            listed,
            json!([
                { "version": "0.6.15", "pid": 41, "started": 1000, "lastSeenMs": 0 },
                { "version": "0.6.15", "pid": 40, "started": 2000, "lastSeenMs": 0 },
                { "version": null, "pid": null, "started": null, "lastSeenMs": 0 },
            ])
        );
        assert!(!listed.to_string().contains("secret"), "{listed}");
    }

    #[test]
    fn a_silent_or_disconnected_process_leaves_the_list() {
        let now = Instant::now();
        let mut m = McpProcesses::default();
        m.heard("session:a", &json!({ "version": "0.6.15", "pid": 1 }), now);
        m.heard("session:a", &json!({ "version": "0.6.15", "pid": 2 }), now);
        m.heard("session:b", &json!({ "version": "0.6.15", "pid": 3 }), now);
        m.gone("session:a", &json!({ "pid": 1 }));
        assert_eq!(m.listed(now).as_array().unwrap().len(), 2);
        m.gone("session:a", &json!({}));
        assert_eq!(m.listed(now)[0]["pid"], 3);
        let later = now + MCP_GONE_AFTER + Duration::from_secs(1);
        assert_eq!(m.listed(later), json!([]));
    }

    /// Just after a start, a client of the handover that has not heartbeated yet keeps the list
    /// settling, until it beats or the settle is over; the CLI's ids never do.
    #[test]
    fn the_list_settles_once_every_agent_client_has_beaten() {
        let now = Instant::now();
        let mut m = McpProcesses::default();
        let young = Duration::from_secs(3);
        assert!(!m.settling(young, ["operator", "cli:task"].into_iter()));
        assert!(m.settling(young, ["operator", "session:a"].into_iter()));
        assert!(!m.settling(MCP_SETTLE, ["session:a"].into_iter()), "not past the settle");
        m.heard("session:a", &json!({}), now);
        assert!(!m.settling(young, ["operator", "session:a"].into_iter()));
    }

    #[test]
    fn what_a_process_sends_is_checked_and_the_table_is_bounded() {
        let now = Instant::now();
        let mut m = McpProcesses::default();
        let long = "1".repeat(33);
        for bad in [json!({ "version": "0.6.15 <b>" }), json!({ "version": long }), json!({ "version": 7 })] {
            m.heard("session:x", &bad, now);
            assert_eq!(m.listed(now)[0]["version"], Value::Null, "{bad}");
        }
        m.heard("session:x", &json!({ "pid": 0 }), now);
        m.heard("session:x", &json!({ "pid": 4_294_967_296_u64 }), now);
        assert_eq!(m.listed(now).as_array().unwrap().len(), 1, "pid 0 and one past u32 are no pid");
        for pid in 1..=200_u32 {
            m.heard("session:y", &json!({ "pid": pid }), now + Duration::from_millis(u64::from(pid)));
        }
        let listed = m.listed(now + Duration::from_secs(1));
        assert_eq!(listed.as_array().unwrap().len(), MOST);
        assert!(listed.as_array().unwrap().iter().any(|e| e["pid"] == 200), "the latest is kept");
    }
}
