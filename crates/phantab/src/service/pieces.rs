//! The agent (MCP) processes the service hears from, for `status`'s `mcp` list and so for
//! `phantab update --health`: which build each one runs (THREAT-MODEL SR-98).
//!
//! Each MCP process sends its build, pid and start time with every heartbeat ([`crate::mcp`]); one from
//! before 0.6.15 sends nothing, and is listed with no version, which is how the health check tells an
//! older build. Since 0.6.17 it also sends its client app (`client`, from MCP `initialize`), its front
//! (`front`, null for a process with none) and its last switch to the installed build (`switch`), so the
//! health check can say which chats switch by themselves and which need their client restarted. The
//! list names no client id: those are session ids (SR-26, R4), and `status` answers every token holder.
//! Every field is checked here, and one that fails is listed as null.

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
    client: Value,
    front: Value,
    switch: Value,
    switch_since: Instant,
    seen: Instant,
}

impl Heard {
    /// A back can keep asking a front that never starts the switch (for example, without an
    /// initialize exchange). No front deadline then fires. Count only consecutive heartbeats,
    /// allowing the full warm-up, idle wait, carry and adopt, plus a beat for the result.
    fn listed_switch(&self) -> Value {
        use crate::mcp_front::{CARRY_WITHIN, IDLE_WITHIN, WARM_UP_WITHIN};

        let within = WARM_UP_WITHIN + IDLE_WITHIN + 2 * CARRY_WITHIN + crate::mcp::HEARTBEAT_EVERY;
        if self.switch["failed"] == false
            && self.switch["to"] == crate::paths::build_version()
            && self.seen.saturating_duration_since(self.switch_since) > within
        {
            return json!({ "to": self.switch["to"], "failed": true, "reason": "timeout" });
        }
        self.switch.clone()
    }
}

/// The MCP processes heard within [`MCP_GONE_AFTER`], by client id and pid (0 when it sent none).
#[derive(Debug, Default)]
pub(crate) struct McpProcesses {
    by: HashMap<(String, u32), Heard>,
}

/// `args`' `version`, as [`version_str`].
fn version_of(args: &Value) -> Option<String> {
    version_str(args.get("version")?)
}

/// A build as a version string: 1 to 32 of `0-9 A-Z a-z . + -`. Anything else is no version.
fn version_str(v: &Value) -> Option<String> {
    let v = v.as_str()?;
    let ok =
        (1..=32).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    ok.then(|| v.to_owned())
}

/// A client app's name as `initialize`'s `clientInfo` gives it: 1 to 64 of `0-9 A-Z a-z . + - _` and
/// space, trimmed. Anything else is no name.
fn name_of(v: &Value) -> Option<String> {
    let v = v.as_str()?.trim();
    let ok =
        (1..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-._ ".contains(&b));
    ok.then(|| v.to_owned())
}

/// The client app `{name, version}` a process sends, each checked, or null when neither passes.
fn client_of(args: &Value) -> Value {
    let c = &args["client"];
    let name = name_of(&c["name"]);
    let version = version_of(c);
    if name.is_none() && version.is_none() {
        return Value::Null;
    }
    json!({ "name": name, "version": version })
}

/// The front `{protocol, version}` a process sends: its protocol a number from 1 to 1000, else null
/// (no front, or one this cannot read).
fn front_of(args: &Value) -> Value {
    let f = &args["front"];
    match f.get("protocol").and_then(Value::as_u64).filter(|p| (1..=1000).contains(p)) {
        Some(protocol) => json!({ "protocol": protocol, "version": version_of(f) }),
        None => Value::Null,
    }
}

/// Why a back's switch to the installed build failed: one fixed code, never the back's own words, as
/// `status` shows it to every token holder (SR-98).
pub(crate) const SWITCH_REASONS: [&str; 7] =
    ["spawn", "init", "timeout", "name", "tool-missing", "version", "carry"];

/// A process's last switch `{to, failed, reason}`: `to` a version, `failed` whether it failed, `reason`
/// one of [`SWITCH_REASONS`] or null. Null when there is no valid `to`.
fn switch_of(args: &Value) -> Value {
    let s = &args["switch"];
    let Some(to) = s.get("to").and_then(version_str) else {
        return Value::Null;
    };
    let failed = s.get("failed").and_then(Value::as_bool).unwrap_or(false);
    let reason = s.get("reason").and_then(Value::as_str).filter(|r| SWITCH_REASONS.contains(r));
    json!({ "to": to, "failed": failed, "reason": reason })
}

fn pid_of(args: &Value) -> Option<u32> {
    args.get("pid").and_then(Value::as_u64).and_then(|p| u32::try_from(p).ok()).filter(|p| *p > 0)
}

impl McpProcesses {
    /// A heartbeat from `client` with `args` (`{version, pid, started, client, front, switch}`, each
    /// optional).
    pub(crate) fn heard(&mut self, client: &str, args: &Value, now: Instant) {
        let key = (client.to_owned(), pid_of(args).unwrap_or(0));
        let started = args.get("started").and_then(Value::as_u64);
        if !self.by.contains_key(&key)
            && self.by.len() >= MOST
            && let Some(oldest) = self.by.iter().min_by_key(|(_, h)| h.seen).map(|(k, _)| k.clone())
        {
            self.by.remove(&oldest);
        }
        let mut heard = Heard {
            version: version_of(args),
            started,
            client: client_of(args),
            front: front_of(args),
            switch: switch_of(args),
            switch_since: now,
            seen: now,
        };
        if let Some(last) = self.by.get(&key)
            && now.saturating_duration_since(last.seen) <= MCP_GONE_AFTER
            && last.started == heard.started
            && last.version == heard.version
            && last.front == heard.front
            && last.switch == heard.switch
        {
            heard.switch_since = last.switch_since;
        }
        self.by.insert(key, heard);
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
    /// started, lastSeenMs, client, front, switch}`, `null` for what a process did not send. Drops the
    /// rest.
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
                        "client": h.client,
                        "front": h.front,
                        "switch": h.listed_switch(),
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
                { "version": "0.6.15", "pid": 41, "started": 1000, "lastSeenMs": 0, "client": null, "front": null, "switch": null },
                { "version": "0.6.15", "pid": 40, "started": 2000, "lastSeenMs": 0, "client": null, "front": null, "switch": null },
                { "version": null, "pid": null, "started": null, "lastSeenMs": 0, "client": null, "front": null, "switch": null },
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

    /// A process names its client app, its front and its last switch; each is listed as sent once it
    /// passes its check, and never with the client id.
    #[test]
    fn a_process_lists_its_client_app_front_and_switch() {
        let now = Instant::now();
        let mut m = McpProcesses::default();
        let beat = json!({
            "version": "0.6.17", "pid": 9, "started": 5,
            "client": { "name": "claude-code", "version": "2.1.348" },
            "front": { "protocol": 1, "version": "0.6.17" },
            "switch": { "to": "0.6.18", "failed": true, "reason": "tool-missing" },
        });
        m.heard("session:secret", &beat, now);
        let listed = m.listed(now);
        assert_eq!(listed[0]["client"], json!({ "name": "claude-code", "version": "2.1.348" }));
        assert_eq!(listed[0]["front"], json!({ "protocol": 1, "version": "0.6.17" }));
        assert_eq!(listed[0]["switch"], json!({ "to": "0.6.18", "failed": true, "reason": "tool-missing" }));
        assert!(!listed.to_string().contains("secret"), "{listed}");
    }

    #[test]
    fn a_new_switch_does_not_inherit_a_timeout() {
        let mut beat = json!({
            "version": "0.6.17", "pid": 9, "started": 5,
            "front": { "protocol": 1, "version": "0.6.17" },
            "switch": { "to": crate::paths::build_version(), "failed": false, "reason": null },
        });
        let mut m = McpProcesses::default();
        let mut now = Instant::now();
        let stall = |m: &mut McpProcesses, now: &mut Instant, beat: &Value| {
            for _ in 0..=20 {
                m.heard("session:a", beat, *now);
                *now += crate::mcp::HEARTBEAT_EVERY;
            }
            assert_eq!(m.listed(*now)[0]["switch"]["reason"], "timeout");
        };
        stall(&mut m, &mut now, &beat);
        let mut failed = beat.clone();
        failed["switch"]["failed"] = json!(true);
        failed["switch"]["reason"] = json!("init");
        m.heard("session:a", &failed, now);
        assert_eq!(m.listed(now)[0]["switch"], failed["switch"]);
        now += crate::mcp::HEARTBEAT_EVERY;
        m.heard("session:a", &beat, now);
        assert_eq!(m.listed(now)[0]["switch"], beat["switch"], "retry");

        stall(&mut m, &mut now, &beat);
        beat["started"] = json!(6);
        m.heard("session:a", &beat, now);
        assert_eq!(m.listed(now)[0]["switch"], beat["switch"], "reused pid");

        stall(&mut m, &mut now, &beat);
        now += MCP_GONE_AFTER;
        m.heard("session:a", &beat, now);
        assert_eq!(m.listed(now)[0]["switch"], beat["switch"], "gap between beats");
    }

    /// An odd or oversize client name, a front with no readable protocol, and a switch reason that is
    /// not one of the fixed codes are listed as null; a process before 0.6.17 sends none of them.
    #[test]
    fn the_new_fields_are_checked_like_the_version() {
        let now = Instant::now();
        let row = |beat: Value| {
            let mut m = McpProcesses::default();
            m.heard("session:x", &beat, now);
            m.listed(now)[0].clone()
        };
        let old = row(json!({ "version": "0.6.15", "pid": 3 }));
        assert_eq!(
            (&old["client"], &old["front"], &old["switch"]),
            (&Value::Null, &Value::Null, &Value::Null)
        );

        let long = "c".repeat(65);
        for name in [json!("<script>"), json!(long), json!(7), json!("  "), json!("line\nbreak")] {
            let r = row(json!({ "client": { "name": name, "version": "1.0" } }));
            assert_eq!(r["client"], json!({ "name": null, "version": "1.0" }), "{name}");
        }
        let r = row(json!({ "client": { "name": " Visual Studio Code ", "version": "1.0 beta" } }));
        assert_eq!(r["client"], json!({ "name": "Visual Studio Code", "version": null }));
        assert_eq!(row(json!({ "client": { "name": 1, "version": [] } }))["client"], Value::Null);
        assert_eq!(row(json!({ "client": "claude-code" }))["client"], Value::Null);

        for front in [
            json!(null),
            json!({}),
            json!({ "protocol": 0 }),
            json!({ "protocol": 1001 }),
            json!({ "protocol": "1" }),
            json!(1),
        ] {
            assert_eq!(row(json!({ "front": front }))["front"], Value::Null, "{front}");
        }
        let r = row(json!({ "front": { "protocol": 2, "version": "x y" } }));
        assert_eq!(r["front"], json!({ "protocol": 2, "version": null }));

        let r = row(
            json!({ "switch": { "to": "0.6.18", "failed": true, "reason": "the new back said: <secret page text>" } }),
        );
        assert_eq!(r["switch"], json!({ "to": "0.6.18", "failed": true, "reason": null }));
        for code in SWITCH_REASONS {
            let r = row(json!({ "switch": { "to": "0.6.18", "failed": true, "reason": code } }));
            assert_eq!(r["switch"]["reason"], code);
        }
        for switch in
            [json!({ "failed": true }), json!({ "to": "0.6 18" }), json!({ "to": 18 }), json!("0.6.18")]
        {
            assert_eq!(row(json!({ "switch": switch }))["switch"], Value::Null, "{switch}");
        }
        let r = row(json!({ "switch": { "to": "0.6.18", "failed": "yes" } }));
        assert_eq!(r["switch"], json!({ "to": "0.6.18", "failed": false, "reason": null }));
    }
}
