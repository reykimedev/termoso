//! A Labdex inventory as a dashboard (the Lab panel, #521): its hosts with zone, status and
//! whether they are up, and drift (what differs from Labdex, since when).
//!
//! Like the cluster API reader, this is sans-IO: [`requests`] lists the `GET`s, the caller sends
//! them with the Labdex API token as a bearer token and hands each answer to [`Inputs::add`],
//! then [`render`] builds the [`Dashboard`].
//!
//! Read-only on purpose: [`Inputs::add`] refuses a token that may change Labdex, so a leaked copy
//! of what the Lab panel holds can't edit the inventory or run a plan.

use serde::Deserialize;

use crate::model::{Card, Cell, Dashboard, Detail, Row, State, Table, col, num_col};
use crate::time::{fmt_age, parse_rfc3339};
use crate::{Error, Result};

/// Which answer a request belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// `GET /api/auth/status`: who the token is, and whether it is read-only. Sent first; the
    /// caller stops when [`Inputs::add`] refuses it.
    Me,
    /// `GET /api/hosts`.
    Hosts,
    /// `GET /api/drift`.
    Drift,
}

/// One `GET`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub part: Part,
    pub path: String,
}

/// Host fields the panel asks for. No addresses: the panel shows names, and logs never hold
/// host addresses.
const HOST_FIELDS: &str = "name,zone,zone_long,site,status,function,live";

/// The reads for one refresh, in order. `prefix` is the path Labdex is served under (`""`, or
/// `/labdex` behind a proxy), without a trailing slash.
pub fn requests(prefix: &str) -> Result<Vec<Request>> {
    if !(prefix.is_empty() || prefix.starts_with('/'))
        || prefix.ends_with('/')
        || prefix.contains(['?', '#', ' '])
    {
        return Err(Error::Invalid(format!(
            "not a Labdex path prefix: {prefix}"
        )));
    }
    Ok(vec![
        Request {
            part: Part::Me,
            path: format!("{prefix}/api/auth/status"),
        },
        Request {
            part: Part::Hosts,
            path: format!("{prefix}/api/hosts?fields={HOST_FIELDS}"),
        },
        Request {
            part: Part::Drift,
            path: format!("{prefix}/api/drift"),
        },
    ])
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Status {
    user: Option<User>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct User {
    username: String,
    #[serde(default)]
    read_only: bool,
}

/// A host as `GET /api/hosts?fields=…` returns it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Host {
    pub name: String,
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub zone_long: Option<String>,
    #[serde(default)]
    pub site: String,
    /// `active`, `planned`, `legacy` or `offline`.
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub function: Option<String>,
    /// `up`, `down` or `unknown`, from Labdex's monitoring sources.
    #[serde(default)]
    pub live: Option<String>,
}

/// One plan action as `GET /api/drift` returns it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DriftItem {
    pub integration: String,
    #[serde(default)]
    pub site: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub label: String,
    /// `in_sync`, `drift`, `applied`, `failed` or `unchecked`.
    pub state: String,
    #[serde(default)]
    pub changes: u64,
    #[serde(default)]
    pub schedule_minutes: u64,
    #[serde(default)]
    pub checked_at: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Drift {
    #[serde(default)]
    items: Vec<DriftItem>,
}

/// What one refresh read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inputs {
    /// The Labdex user the token belongs to.
    pub user: Option<String>,
    pub hosts: Option<Vec<Host>>,
    pub drift: Option<Vec<DriftItem>>,
    /// Things that could not be read; shown as hints.
    pub notes: Vec<String>,
}

impl Inputs {
    /// Take one answer. A refused token, a signed-out answer or a token that can write stops the
    /// refresh; any other failure becomes a note.
    pub fn add(&mut self, part: Part, status: u16, body: &[u8]) -> Result<()> {
        if status == 401 {
            return Err(Error::Invalid(
                "Labdex refused the token (401 Unauthorized)".into(),
            ));
        }
        match part {
            Part::Me => {
                if status != 200 {
                    return Err(Error::Invalid(format!(
                        "Labdex answered {status} to the sign-in check"
                    )));
                }
                let s: Status = parse(body)?;
                let u = s.user.ok_or_else(|| {
                    Error::Invalid("Labdex did not accept the token (not signed in)".into())
                })?;
                if !u.read_only {
                    return Err(Error::Invalid(
                        "this Labdex token can change Labdex; create a read-only token for Labterm"
                            .into(),
                    ));
                }
                self.user = Some(u.username);
            }
            Part::Hosts => match status {
                200 => self.hosts = Some(parse(body)?),
                403 => self
                    .notes
                    .push("The token may not list hosts (host:view).".into()),
                s => self.notes.push(format!("Hosts could not be read ({s}).")),
            },
            Part::Drift => match status {
                200 => self.drift = Some(parse::<Drift>(body)?.items),
                403 => self
                    .notes
                    .push("The token may not see drift (integration:view).".into()),
                s => self.notes.push(format!("Drift could not be read ({s}).")),
            },
        }
        Ok(())
    }
}

fn parse<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|e| Error::Parse(e.to_string()))
}

fn live_state(live: Option<&str>, status: &str) -> State {
    match (status, live) {
        // Only an active host that is down is a failure; a planned or offline one is expected to be.
        ("active", Some("down")) => State::Failing,
        (_, Some("up")) => State::Ok,
        _ => State::Unknown,
    }
}

fn drift_state(state: &str) -> State {
    match state {
        "in_sync" | "applied" => State::Ok,
        "drift" => State::Warning,
        "failed" => State::Failing,
        _ => State::Unknown,
    }
}

fn drift_word(state: &str) -> &str {
    match state {
        "in_sync" => "in sync",
        "drift" => "drift",
        "applied" => "applied",
        "failed" => "failed",
        "unchecked" => "not checked",
        other => other,
    }
}

fn age_cell(at: Option<&str>, now: i64) -> Cell {
    match at.and_then(parse_rfc3339) {
        Some(t) => Cell::num(fmt_age(now - t), (now - t) as f64),
        None => Cell::num("", -1.0),
    }
}

/// Build the dashboard. `source` is shown under the title (`Labdex at labdex.example.com`),
/// `now` is the current Unix time for ages.
pub fn render(inputs: &Inputs, source: &str, now: i64) -> Dashboard {
    let mut notes = inputs.notes.clone();
    let mut cards = Vec::new();
    let mut tables = Vec::new();

    if let Some(hosts) = &inputs.hosts {
        let active: Vec<&Host> = hosts.iter().filter(|h| h.status == "active").collect();
        let down = active
            .iter()
            .filter(|h| h.live.as_deref() == Some("down"))
            .count();
        let up = active
            .iter()
            .filter(|h| h.live.as_deref() == Some("up"))
            .count();
        cards.push(Card {
            id: "hosts".into(),
            label: "Hosts".into(),
            value: active.len().to_string(),
            detail: Some(format!("{} in the inventory", hosts.len())),
            state: State::Ok,
            ..Default::default()
        });
        cards.push(Card {
            id: "down".into(),
            label: "Down".into(),
            value: down.to_string(),
            detail: Some(format!("{up} up, {} unknown", active.len() - up - down)),
            state: if down > 0 { State::Failing } else { State::Ok },
            ..Default::default()
        });

        let mut rows: Vec<Row> = hosts
            .iter()
            .map(|h| {
                let live = h.live.as_deref().unwrap_or("unknown");
                let st = live_state(h.live.as_deref(), &h.status);
                let mut details = Vec::new();
                if let Some(z) = h.zone_long.as_deref().filter(|z| !z.is_empty()) {
                    details.push(Detail::new("Zone", z));
                }
                if let Some(f) = h.function.as_deref().filter(|f| !f.is_empty()) {
                    details.push(Detail::new("Function", f));
                }
                Row {
                    id: h.name.clone(),
                    state: st,
                    cells: vec![
                        Cell::text(&h.name),
                        Cell::text(&h.zone),
                        Cell::text(&h.site),
                        Cell::text(&h.status),
                        Cell::state(live, st),
                        Cell::text(h.function.as_deref().unwrap_or("")),
                    ],
                    details,
                    ..Default::default()
                }
            })
            .collect();
        // Problems first, then by name.
        rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));
        tables.push(Table {
            id: "hosts".into(),
            title: "Hosts".into(),
            columns: vec![
                col("name", "Name"),
                col("zone", "Zone"),
                col("site", "Site"),
                col("status", "Status"),
                col("live", "Live"),
                col("function", "Function"),
            ],
            rows,
            filter: Some("zone".into()),
            ..Default::default()
        });
    }

    if let Some(items) = &inputs.drift {
        let count = |s: &str| items.iter().filter(|i| i.state == s).count();
        let (drift, failed, unchecked) = (count("drift"), count("failed"), count("unchecked"));
        cards.push(Card {
            id: "drift".into(),
            label: "Drift".into(),
            value: drift.to_string(),
            detail: Some(format!("{} checks", items.len())),
            state: if drift > 0 { State::Warning } else { State::Ok },
            ..Default::default()
        });
        cards.push(Card {
            id: "failed".into(),
            label: "Failed checks".into(),
            value: failed.to_string(),
            detail: (unchecked > 0).then(|| format!("{unchecked} not checked yet")),
            state: if failed > 0 {
                State::Failing
            } else if unchecked > 0 {
                State::Unknown
            } else {
                State::Ok
            },
            ..Default::default()
        });
        let unscheduled = items.iter().filter(|i| i.schedule_minutes == 0).count();
        if unscheduled > 0 {
            notes.push(format!(
                "{unscheduled} checks run only by hand, so their drift may be old."
            ));
        }

        let mut rows: Vec<Row> = items
            .iter()
            .map(|i| {
                let st = drift_state(&i.state);
                let label = if i.label.is_empty() {
                    &i.action
                } else {
                    &i.label
                };
                let mut details = Vec::new();
                if let Some(e) = i.error.as_deref().filter(|e| !e.is_empty()) {
                    details.push(Detail::new("Error", e));
                }
                details.push(Detail::new(
                    "Schedule",
                    if i.schedule_minutes == 0 {
                        "by hand".to_owned()
                    } else {
                        format!("every {} min", i.schedule_minutes)
                    },
                ));
                Row {
                    id: format!("{}/{}", i.integration, i.action),
                    state: st,
                    cells: vec![
                        Cell::text(&i.integration),
                        Cell::text(label),
                        Cell::text(&i.site),
                        Cell::state(drift_word(&i.state), st),
                        Cell::num(i.changes.to_string(), i.changes as f64),
                        age_cell(i.since.as_deref(), now),
                        age_cell(i.checked_at.as_deref(), now),
                    ],
                    details,
                    ..Default::default()
                }
            })
            .collect();
        rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));
        tables.push(Table {
            id: "drift".into(),
            title: "Drift".into(),
            columns: vec![
                col("integration", "Integration"),
                col("check", "Check"),
                col("site", "Site"),
                col("state", "State"),
                num_col("changes", "Changes"),
                num_col("since", "Since"),
                num_col("checked", "Checked"),
            ],
            rows,
            filter: Some("site".into()),
            ..Default::default()
        });
    }

    let state = cards.iter().map(|c| c.state).fold(State::Ok, State::worst);
    let source = match &inputs.user {
        Some(u) => format!("{source} as {u} (read-only)"),
        None => source.to_owned(),
    };
    Dashboard {
        source,
        state,
        cards,
        tables,
        notes,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME_RO: &str = r#"{"setup_required":false,"user":{"id":1,"username":"mike","read_only":true,"is_admin":false}}"#;
    const HOSTS: &str = r#"[
        {"name":"web-01","zone":"DC_TC","zone_long":"Datacenter trusted core","site":"home","status":"active","function":"web","live":"up"},
        {"name":"db-01","zone":"DC_TC","site":"home","status":"active","live":"down"},
        {"name":"old-01","zone":"LAB","site":"home","status":"offline","live":"down"},
        {"name":"new-01","zone":"LAB","site":"lab","status":"planned"}
    ]"#;
    const DRIFT: &str = r#"{"items":[
        {"integration":"dns","site":"home","plugin":"technitium","action":"records","label":"DNS records","schedule_minutes":60,"state":"drift","changes":3,"job_id":7,"checked_at":"2026-12-11T08:00:00Z","since":"2026-12-10T08:00:00Z"},
        {"integration":"fw","site":"home","plugin":"opnsense","action":"aliases","label":"Aliases","schedule_minutes":0,"state":"in_sync","changes":0,"job_id":8,"checked_at":"2026-12-11T07:00:00Z","since":null},
        {"integration":"dhcp","site":"lab","plugin":"kea","action":"leases","label":"","schedule_minutes":30,"state":"failed","changes":0,"job_id":9,"checked_at":"2026-12-11T08:30:00Z","since":null,"error":"connection refused"}
    ],"summary":{"in_sync":1,"drift":1,"applied":0,"failed":1,"unchecked":0,"unscheduled":1}}"#;
    // 2026-12-11T09:00:00Z
    const NOW: i64 = 1_796_979_600;

    fn full() -> Inputs {
        let mut i = Inputs::default();
        i.add(Part::Me, 200, ME_RO.as_bytes()).unwrap();
        i.add(Part::Hosts, 200, HOSTS.as_bytes()).unwrap();
        i.add(Part::Drift, 200, DRIFT.as_bytes()).unwrap();
        i
    }

    #[test]
    fn requests_follow_the_prefix() {
        let r = requests("").unwrap();
        assert_eq!(r[0].path, "/api/auth/status");
        assert_eq!(r[0].part, Part::Me);
        assert!(r[1].path.starts_with("/api/hosts?fields="));
        assert!(!r[1].path.contains("interfaces"));
        assert_eq!(requests("/labdex").unwrap()[2].path, "/labdex/api/drift");
        for bad in ["labdex", "/labdex/", "/a?b", "/a b"] {
            assert!(requests(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn refuses_a_token_that_can_write() {
        let mut i = Inputs::default();
        let rw = r#"{"user":{"username":"mike","read_only":false}}"#;
        let e = i.add(Part::Me, 200, rw.as_bytes()).unwrap_err();
        assert!(e.to_string().contains("read-only"));
        assert!(i.user.is_none());
    }

    #[test]
    fn refuses_signed_out_and_401() {
        let mut i = Inputs::default();
        assert!(i.add(Part::Me, 200, br#"{"user":null}"#).is_err());
        assert!(i.add(Part::Me, 401, b"").is_err());
        assert!(i.add(Part::Hosts, 401, b"").is_err());
        assert!(i.add(Part::Me, 500, b"").is_err());
    }

    #[test]
    fn forbidden_parts_become_notes() {
        let mut i = Inputs::default();
        i.add(Part::Me, 200, ME_RO.as_bytes()).unwrap();
        i.add(Part::Hosts, 200, HOSTS.as_bytes()).unwrap();
        i.add(Part::Drift, 403, b"{}").unwrap();
        let d = render(&i, "Labdex", NOW);
        assert_eq!(d.tables.len(), 1);
        assert!(d.notes.iter().any(|n| n.contains("integration:view")));
    }

    #[test]
    fn cards_count_active_hosts_and_drift() {
        let d = render(&full(), "Labdex at labdex.example.com", NOW);
        assert_eq!(d.source, "Labdex at labdex.example.com as mike (read-only)");
        let card = |id: &str| d.cards.iter().find(|c| c.id == id).unwrap();
        assert_eq!(card("hosts").value, "2");
        assert_eq!(card("hosts").detail.as_deref(), Some("4 in the inventory"));
        // The offline host that is down doesn't count.
        assert_eq!(card("down").value, "1");
        assert_eq!(card("down").state, State::Failing);
        assert_eq!(card("drift").value, "1");
        assert_eq!(card("drift").state, State::Warning);
        assert_eq!(card("failed").state, State::Failing);
        assert_eq!(d.state, State::Failing);
        assert!(d.notes.iter().any(|n| n.contains("by hand")));
    }

    #[test]
    fn rows_put_problems_first() {
        let d = render(&full(), "Labdex", NOW);
        let hosts = &d.tables[0];
        assert_eq!(hosts.rows[0].id, "db-01");
        let old = hosts.rows.iter().find(|r| r.id == "old-01").unwrap();
        assert_eq!(old.state, State::Unknown);
        let web = hosts.rows.iter().find(|r| r.id == "web-01").unwrap();
        assert_eq!(web.details[0].value, "Datacenter trusted core");

        let drift = &d.tables[1];
        assert_eq!(drift.rows[0].id, "dhcp/leases");
        assert_eq!(drift.rows[0].cells[1].text, "leases");
        assert_eq!(drift.rows[0].details[0].value, "connection refused");
        let dns = drift.rows.iter().find(|r| r.id == "dns/records").unwrap();
        assert_eq!(dns.cells[3].text, "drift");
        assert_eq!(dns.cells[5].text, "25h");
        assert_eq!(dns.cells[6].text, "60m");
    }

    #[test]
    fn bad_json_is_a_parse_error() {
        let mut i = Inputs::default();
        i.add(Part::Me, 200, ME_RO.as_bytes()).unwrap();
        assert!(matches!(
            i.add(Part::Hosts, 200, b"{not json"),
            Err(Error::Parse(_))
        ));
    }
}
