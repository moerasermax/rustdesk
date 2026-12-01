// tkflyc-kms
//
// Approval gate for incoming connections. Instead of showing the accept dialog, the controlled
// side asks an external HTTP service ("gate") whether the peer address may connect, and polls it
// until the request is approved, denied, expired, or the wait runs out. A fixed password is still
// accepted, but only while the gate is unreachable or says passwords are allowed right now.
//
// This feature assumes peers connect by direct IP access only (no rendezvous server, no relay).
// For a connection that comes through a relay or a rendezvous punch, `peer_ip` is the address the
// server reported, not the TCP peer address, and must not be relied on for approval.
//
// Leaving `kms-gate-url` empty turns the feature off; every path then behaves as upstream.

use hbb_common::{
    config::Config,
    log,
    tokio::{
        self,
        sync::mpsc::UnboundedSender,
        time::{Duration, Instant},
    },
};
use serde_json::{Map, Value};

const OPTION_URL: &str = "kms-gate-url";
const OPTION_POLL_MS: &str = "kms-gate-poll-ms";
const OPTION_MAX_WAIT_SECS: &str = "kms-gate-max-wait-secs";

const DEFAULT_POLL_MS: u64 = 2000;
const MIN_POLL_MS: u64 = 500;
const DEFAULT_MAX_WAIT_SECS: u64 = 150;
const MIN_MAX_WAIT_SECS: u64 = 10;
// Below the connection's LOGIN_GRACE (180s), leaving room for the fallback query.
const MAX_MAX_WAIT_SECS: u64 = 170;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
// The gate pushes to the phone before answering, which can take about 30 seconds.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(40);
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
const FALLBACK_TIMEOUT: Duration = Duration::from_secs(3);

pub const PASSWORD_DENIED_MSG: &str = "Password login is only accepted when the approval service is unreachable. Clear the saved password and reconnect to request approval.";
// Shown on the controlling side while it waits. A build without the translation shows it as is.
pub const WAITING_MSG: &str = "Waiting for KMS approval...";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fallback {
    /// No usable answer: connect error, timeout, 5xx or other non-2xx outside 4xx, or a 200 whose
    /// body is not a JSON object with a boolean `allow_password`. Passwords are accepted.
    Unreachable,
    /// The gate answered 200 with `allow_password: true`. Passwords are accepted.
    Allow,
    /// The gate answered 200 with `allow_password: false`, or refused the caller with a 4xx.
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The gate approved the peer.
    Allow,
    /// Not approved, and passwords are not accepted now: close the connection.
    Reject,
    /// Not approved, but a password may be accepted now: keep the connection.
    Unavailable,
}

#[derive(Debug, PartialEq, Eq)]
enum RequestDecision {
    Allow,
    Pending(String),
    NotAllowed(String),
}

#[derive(Debug, PartialEq, Eq)]
enum StatusDecision {
    Pending,
    Allow,
    NotAllowed(String),
}

pub fn enabled() -> bool {
    gate_url().is_some()
}

fn gate_url() -> Option<String> {
    parse_url(&Config::get_option(OPTION_URL))
}

fn parse_url(v: &str) -> Option<String> {
    let v = v.trim().trim_end_matches('/');
    if v.is_empty() {
        None
    } else {
        Some(v.to_owned())
    }
}

fn parse_poll_ms(v: &str) -> u64 {
    v.trim()
        .parse::<u64>()
        .map(|x| x.max(MIN_POLL_MS))
        .unwrap_or(DEFAULT_POLL_MS)
}

fn parse_max_wait_secs(v: &str) -> u64 {
    v.trim()
        .parse::<u64>()
        .map(|x| x.clamp(MIN_MAX_WAIT_SECS, MAX_MAX_WAIT_SECS))
        .unwrap_or(DEFAULT_MAX_WAIT_SECS)
}

fn json_object(body: &str) -> Option<Map<String, Value>> {
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

fn str_field<'a>(m: &'a Map<String, Value>, key: &str) -> &'a str {
    m.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn parse_request(status: u16, body: &str) -> RequestDecision {
    if status != 200 {
        return RequestDecision::NotAllowed(format!("http {}", status));
    }
    let Some(m) = json_object(body) else {
        return RequestDecision::NotAllowed("bad response".to_owned());
    };
    match str_field(&m, "decision") {
        "allow" => RequestDecision::Allow,
        "pending" => {
            let ticket = str_field(&m, "ticket");
            if ticket.is_empty() {
                RequestDecision::NotAllowed("pending without ticket".to_owned())
            } else {
                RequestDecision::Pending(ticket.to_owned())
            }
        }
        "deny" => RequestDecision::NotAllowed(format!("deny: {}", str_field(&m, "reason"))),
        other => RequestDecision::NotAllowed(format!("unknown decision: {}", other)),
    }
}

fn parse_status(status: u16, body: &str) -> StatusDecision {
    if status != 200 {
        return StatusDecision::NotAllowed(format!("http {}", status));
    }
    let Some(m) = json_object(body) else {
        return StatusDecision::NotAllowed("bad response".to_owned());
    };
    match str_field(&m, "decision") {
        "pending" => StatusDecision::Pending,
        "allow" => StatusDecision::Allow,
        other => StatusDecision::NotAllowed(format!("{}: {}", other, str_field(&m, "reason"))),
    }
}

fn parse_fallback(status: u16, body: &str) -> Fallback {
    // The gate is up and refused this caller (e.g. 403 unknown_caller): not a reason to fall back.
    if (400..500).contains(&status) {
        return Fallback::Deny;
    }
    if status != 200 {
        return Fallback::Unreachable;
    }
    match json_object(body)
        .as_ref()
        .and_then(|m| m.get("allow_password"))
        .and_then(|v| v.as_bool())
    {
        Some(true) => Fallback::Allow,
        Some(false) => Fallback::Deny,
        None => Fallback::Unreachable,
    }
}

fn client(total: Duration) -> Option<reqwest::Client> {
    match reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(total)
        .build()
    {
        Ok(c) => Some(c),
        Err(e) => {
            log::warn!("[kms-gate] failed to create http client: {}", e);
            None
        }
    }
}

async fn send(req: reqwest::RequestBuilder) -> Option<(u16, String)> {
    match req.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            match resp.text().await {
                Ok(body) => Some((status, body)),
                Err(e) => {
                    log::warn!("[kms-gate] failed to read response: {}", e);
                    None
                }
            }
        }
        Err(e) => {
            log::warn!("[kms-gate] request failed: {}", e);
            None
        }
    }
}

async fn get(url: &str, total: Duration) -> Option<(u16, String)> {
    send(client(total)?.get(url)).await
}

async fn post_json(url: &str, body: String, total: Duration) -> Option<(u16, String)> {
    let req = client(total)?
        .post(url)
        .header("Content-Type", "application/json")
        .body(body);
    send(req).await
}

pub async fn fallback() -> Fallback {
    let res = match gate_url() {
        Some(base) => match get(&format!("{}/v1/fallback", base), FALLBACK_TIMEOUT).await {
            Some((status, body)) => parse_fallback(status, &body),
            None => Fallback::Unreachable,
        },
        None => Fallback::Unreachable,
    };
    log::info!("[kms-gate] fallback: {:?}", res);
    res
}

pub fn spawn_approval(
    peer_ip: String,
    peer_id: String,
    peer_name: String,
    tx: UnboundedSender<Outcome>,
) {
    tokio::spawn(async move {
        log::info!("[kms-gate] request approval for {}", peer_ip);
        // Racing `closed()` drops any request in flight as soon as the connection goes away.
        let outcome = tokio::select! {
            outcome = approve(&peer_ip, &peer_id, &peer_name, &tx) => outcome,
            _ = tx.closed() => None,
        };
        match outcome {
            Some(outcome) => {
                log::info!("[kms-gate] outcome for {}: {:?}", peer_ip, outcome);
                tx.send(outcome).ok();
            }
            None => log::info!("[kms-gate] connection from {} closed, abandon approval", peer_ip),
        }
    });
}

/// `None` when the connection has gone away and nobody is waiting for the outcome.
async fn approve(
    peer_ip: &str,
    peer_id: &str,
    peer_name: &str,
    tx: &UnboundedSender<Outcome>,
) -> Option<Outcome> {
    let deadline = Instant::now()
        + Duration::from_secs(parse_max_wait_secs(&Config::get_option(
            OPTION_MAX_WAIT_SECS,
        )));
    let approved = match gate_url() {
        Some(base) => {
            match tokio::time::timeout_at(
                deadline,
                wait_for_decision(&base, peer_ip, peer_id, peer_name, tx),
            )
            .await
            {
                Ok(Some(approved)) => approved,
                Ok(None) => return None,
                Err(_) => {
                    log::warn!("[kms-gate] gave up waiting for approval of {}", peer_ip);
                    false
                }
            }
        }
        None => false,
    };
    if approved {
        return Some(Outcome::Allow);
    }
    if tx.is_closed() {
        return None;
    }
    Some(match fallback().await {
        Fallback::Deny => Outcome::Reject,
        Fallback::Unreachable | Fallback::Allow => Outcome::Unavailable,
    })
}

/// `Some(true)` approved, `Some(false)` not approved, `None` the connection has gone away.
async fn wait_for_decision(
    base: &str,
    peer_ip: &str,
    peer_id: &str,
    peer_name: &str,
    tx: &UnboundedSender<Outcome>,
) -> Option<bool> {
    let mut body = Map::new();
    body.insert("peer_ip".to_owned(), Value::from(peer_ip));
    if !peer_id.is_empty() {
        body.insert("peer_id".to_owned(), Value::from(peer_id));
    }
    if !peer_name.is_empty() {
        body.insert("peer_name".to_owned(), Value::from(peer_name));
    }
    let decision = match post_json(
        &format!("{}/v1/connect/request", base),
        Value::Object(body).to_string(),
        REQUEST_TIMEOUT,
    )
    .await
    {
        Some((status, body)) => parse_request(status, &body),
        None => RequestDecision::NotAllowed("gate unreachable".to_owned()),
    };
    let ticket = match decision {
        RequestDecision::Allow => return Some(true),
        RequestDecision::NotAllowed(reason) => {
            log::info!("[kms-gate] request for {} not allowed: {}", peer_ip, reason);
            return Some(false);
        }
        RequestDecision::Pending(ticket) => ticket,
    };
    let url = format!(
        "{}/v1/connect/status?ticket={}",
        base,
        url::form_urlencoded::byte_serialize(ticket.as_bytes()).collect::<String>()
    );
    let poll = Duration::from_millis(parse_poll_ms(&Config::get_option(OPTION_POLL_MS)));
    loop {
        if tx.is_closed() {
            return None;
        }
        tokio::time::sleep(poll).await;
        if tx.is_closed() {
            return None;
        }
        let decision = match get(&url, STATUS_TIMEOUT).await {
            Some((status, body)) => parse_status(status, &body),
            None => StatusDecision::NotAllowed("gate unreachable".to_owned()),
        };
        match decision {
            StatusDecision::Pending => continue,
            StatusDecision::Allow => return Some(true),
            StatusDecision::NotAllowed(reason) => {
                log::info!("[kms-gate] request for {} not allowed: {}", peer_ip, reason);
                return Some(false);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_decisions() {
        assert_eq!(
            parse_request(200, r#"{"decision":"allow"}"#),
            RequestDecision::Allow
        );
        assert_eq!(
            parse_request(200, r#"{"decision":"pending","ticket":"t-1","notified":true}"#),
            RequestDecision::Pending("t-1".to_owned())
        );
        assert!(matches!(
            parse_request(200, r#"{"decision":"deny","reason":"unknown_peer"}"#),
            RequestDecision::NotAllowed(_)
        ));
        assert!(matches!(
            parse_request(200, r#"{"decision":"pending"}"#),
            RequestDecision::NotAllowed(_)
        ));
        assert!(matches!(
            parse_request(403, r#"{"error":"unknown_caller"}"#),
            RequestDecision::NotAllowed(_)
        ));
        assert!(matches!(
            parse_request(200, "not json"),
            RequestDecision::NotAllowed(_)
        ));
    }

    #[test]
    fn status_decisions() {
        assert_eq!(
            parse_status(200, r#"{"decision":"pending"}"#),
            StatusDecision::Pending
        );
        assert_eq!(
            parse_status(200, r#"{"decision":"allow"}"#),
            StatusDecision::Allow
        );
        assert!(matches!(
            parse_status(200, r#"{"decision":"deny","reason":"x"}"#),
            StatusDecision::NotAllowed(_)
        ));
        assert!(matches!(
            parse_status(200, r#"{"decision":"expired"}"#),
            StatusDecision::NotAllowed(_)
        ));
        assert!(matches!(
            parse_status(404, r#"{"decision":"allow","reason":"unknown_ticket"}"#),
            StatusDecision::NotAllowed(_)
        ));
    }

    #[test]
    fn fallback_decisions() {
        assert_eq!(
            parse_fallback(200, r#"{"allow_password":true,"reason":"kms_down"}"#),
            Fallback::Allow
        );
        assert_eq!(
            parse_fallback(200, r#"{"allow_password":false,"reason":"ok"}"#),
            Fallback::Deny
        );
        assert_eq!(
            parse_fallback(200, r#"{"reason":"ok"}"#),
            Fallback::Unreachable
        );
        assert_eq!(parse_fallback(200, "<html>"), Fallback::Unreachable);
        assert_eq!(
            parse_fallback(500, r#"{"allow_password":false}"#),
            Fallback::Unreachable
        );
        assert_eq!(
            parse_fallback(403, r#"{"error":"unknown_caller"}"#),
            Fallback::Deny
        );
        assert_eq!(parse_fallback(404, ""), Fallback::Deny);
        assert_eq!(
            parse_fallback(500, r#"{"allow_password":true}"#),
            Fallback::Unreachable
        );
        assert_eq!(parse_fallback(302, ""), Fallback::Unreachable);
    }

    #[test]
    fn options() {
        assert_eq!(parse_url(""), None);
        assert_eq!(parse_url("  "), None);
        assert_eq!(
            parse_url(" http://gate:8788/ "),
            Some("http://gate:8788".to_owned())
        );
        assert_eq!(parse_poll_ms(""), DEFAULT_POLL_MS);
        assert_eq!(parse_poll_ms("abc"), DEFAULT_POLL_MS);
        assert_eq!(parse_poll_ms("100"), MIN_POLL_MS);
        assert_eq!(parse_poll_ms("3000"), 3000);
        assert_eq!(parse_max_wait_secs(""), DEFAULT_MAX_WAIT_SECS);
        assert_eq!(parse_max_wait_secs("-5"), DEFAULT_MAX_WAIT_SECS);
        assert_eq!(parse_max_wait_secs("1"), MIN_MAX_WAIT_SECS);
        assert_eq!(parse_max_wait_secs("999"), MAX_MAX_WAIT_SECS);
        assert_eq!(parse_max_wait_secs("60"), 60);
    }
}
