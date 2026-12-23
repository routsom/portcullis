//! Upstream sessions through the edge: a stateful upstream's `Mcp-Session-Id`
//! reaches the client only inside a signed, caller-bound session token, comes
//! back out on later requests, survives a node change, and can be ended with
//! `DELETE`. Forged, foreign, or invalid ids never cross the edge.
//! CLAUDE.md §5 row #9.

mod common;

use common::{Harness, StatefulUpstream};
use serde_json::Value;

const KEY: &[u8] = b"shared-cluster-session-key-0001!";
const INIT: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;
const CALL: &[u8] =
    br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#;

async fn post(h: &Harness, body: &'static [u8], session: Option<&str>) -> reqwest::Response {
    let mut req = h
        .client
        .post(&h.gateway_url)
        .bearer_auth(&h.token)
        .header("content-type", "application/json")
        .body(body);
    if let Some(s) = session {
        req = req.header("mcp-session-id", s);
    }
    req.send().await.unwrap()
}

async fn delete(h: &Harness, session: Option<&str>) -> reqwest::Response {
    let mut req = h.client.delete(&h.gateway_url).bearer_auth(&h.token);
    if let Some(s) = session {
        req = req.header("mcp-session-id", s);
    }
    req.send().await.unwrap()
}

fn session_of(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get("mcp-session-id")
        .map(|v| v.to_str().unwrap().to_string())
}

/// Open a session through `h` and return the client's session token.
async fn open(h: &Harness) -> String {
    let resp = post(h, INIT, None).await;
    assert_eq!(resp.status(), 200);
    session_of(&resp).expect("the client gets a session id")
}

async fn upstream() -> (StatefulUpstream, String) {
    common::spawn_stateful().await
}

#[tokio::test]
async fn client_gets_a_signed_token_not_the_upstream_id() {
    let (up, url) = upstream().await;
    let h = common::start_node(&url, "alice", KEY).await;

    let token = open(&h).await;
    assert!(up.is_live("up-0"));
    assert!(
        !token.contains("up-0"),
        "the raw upstream id is not handed out"
    );
    assert!(token.contains('.'), "the edge's signed token form");
}

#[tokio::test]
async fn later_requests_carry_the_upstream_session() {
    let (_up, url) = upstream().await;
    let h = common::start_node(&url, "alice", KEY).await;
    let token = open(&h).await;

    let resp = post(&h, CALL, Some(&token)).await;
    assert_eq!(resp.status(), 200);
    let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(body["result"]["upstream_session"], "up-0");
}

#[tokio::test]
async fn any_node_resumes_the_session() {
    let (_up, url) = upstream().await;
    let a = common::start_node(&url, "alice", KEY).await;
    let b = common::start_node(&url, "alice", KEY).await;

    let token = open(&a).await;
    // Node B never saw this session; the token alone lets it reattach.
    let resp = post(&b, CALL, Some(&token)).await;
    assert_eq!(resp.status(), 200);
    let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(body["result"]["upstream_session"], "up-0");
}

#[tokio::test]
async fn tampered_token_is_unknown_and_not_forwarded() {
    let (up, url) = upstream().await;
    let h = common::start_node(&url, "alice", KEY).await;
    let token = open(&h).await;
    let hits = up.hits();

    let mut bytes = token.into_bytes();
    bytes[0] = if bytes[0] == b'7' { b'8' } else { b'7' };
    let tampered = String::from_utf8(bytes).unwrap();
    for bad in [tampered.as_str(), "up-0", "garbage"] {
        let resp = post(&h, CALL, Some(bad)).await;
        assert_eq!(resp.status(), 404, "presented {bad:?}");
    }
    assert_eq!(up.hits(), hits, "nothing reached the upstream");
}

#[tokio::test]
async fn token_from_another_principal_is_unknown() {
    let (up, url) = upstream().await;
    let alice = common::start_node(&url, "alice", KEY).await;
    let bob = common::start_node(&url, "bob", KEY).await;
    let token = open(&alice).await;
    let hits = up.hits();

    // Same cluster key, so the signature verifies; the binding does not.
    let resp = post(&bob, CALL, Some(&token)).await;
    assert_eq!(resp.status(), 404);
    assert_eq!(up.hits(), hits);
}

#[tokio::test]
async fn token_from_another_cluster_is_unknown() {
    let (_up, url) = upstream().await;
    let ours = common::start_node(&url, "alice", KEY).await;
    let theirs = common::start_node(&url, "alice", b"some-other-cluster-session-key!!").await;
    let token = open(&theirs).await;

    assert_eq!(post(&ours, CALL, Some(&token)).await.status(), 404);
}

#[tokio::test]
async fn invalid_upstream_session_id_is_not_relayed() {
    let (_up, url) = upstream().await;
    let h = common::start_node(&url, "alice", KEY).await;
    let init = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"bad-session","version":"0"}}}"#;

    let resp = post(&h, init, None).await;
    assert_eq!(resp.status(), 502);
    assert_eq!(session_of(&resp), None);
}

#[tokio::test]
async fn delete_ends_the_upstream_session() {
    let (up, url) = upstream().await;
    let h = common::start_node(&url, "alice", KEY).await;
    let token = open(&h).await;

    assert_eq!(delete(&h, Some(&token)).await.status(), 204);
    assert!(!up.is_live("up-0"));
    // The upstream no longer knows the session, and says so through the edge.
    assert_eq!(post(&h, CALL, Some(&token)).await.status(), 404);
}

#[tokio::test]
async fn delete_needs_a_session_this_caller_owns() {
    let (up, url) = upstream().await;
    let alice = common::start_node(&url, "alice", KEY).await;
    let bob = common::start_node(&url, "bob", KEY).await;
    let token = open(&alice).await;

    assert_eq!(delete(&alice, None).await.status(), 400);
    assert_eq!(delete(&bob, Some(&token)).await.status(), 404);
    assert!(up.is_live("up-0"), "bob could not end alice's session");
}

#[tokio::test]
async fn delete_requires_authentication() {
    let (up, url) = upstream().await;
    let h = common::start_node(&url, "alice", KEY).await;
    let token = open(&h).await;

    let resp = h
        .client
        .delete(&h.gateway_url)
        .header("mcp-session-id", &token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert!(up.is_live("up-0"));
}

#[tokio::test]
async fn stateless_upstream_gets_no_session() {
    // The echo upstream names no session.
    let h = common::start().await;
    let resp = h
        .client
        .post(&h.gateway_url)
        .bearer_auth(&h.token)
        .header("content-type", "application/json")
        .body(INIT)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(session_of(&resp), None);
}
