//! End-to-end enforcement of the M2 decision path: policy denial and rate
//! limiting are applied to live requests through the gateway (CLAUDE.md §5 rows
//! #11, §2 fail-closed).
//!
//! A refused *request* is answered with a JSON-RPC error carrying its id (HTTP
//! 200), so an MCP client keeps its session and the agent sees the refusal. A
//! refused notification, which expects no answer, gets the HTTP status.

mod common;

use pc_edge::limits::RateLimiter;
use pc_policy::{Effect, Matcher, PolicyEngine, Rule};
use serde_json::Value;

/// The JSON-RPC error code in a gateway refusal, or `None` if the call was
/// relayed (the echo upstream answers with a `result`).
async fn refusal_code(resp: reqwest::Response) -> Option<i64> {
    assert_eq!(resp.status(), 200, "requests are answered, not failed");
    let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
    body["error"]["code"].as_i64()
}

fn tools_call(id: u32, name: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{{}}}}}}"#
    )
}

#[tokio::test]
async fn policy_denies_forbidden_capability_but_allows_others() {
    // Deny anything matching `secret.*`; allow everything else.
    let rules = vec![
        Rule {
            id: "deny-secrets".into(),
            effect: Effect::Deny,
            matcher: Matcher {
                capabilities: vec!["secret.*".into()],
                ..Default::default()
            },
            reason: "secret tools are forbidden".into(),
        },
        Rule {
            id: "allow-rest".into(),
            effect: Effect::Allow,
            matcher: Matcher::default(),
            reason: String::new(),
        },
    ];
    let h = common::start_with(move |g| g.with_policy(PolicyEngine::new(rules, 64))).await;

    // Allowed capability relays (200).
    let ok = h
        .client
        .post(&h.gateway_url)
        .bearer_auth(&h.token)
        .header("content-type", "application/json")
        .body(tools_call(1, "public.echo"))
        .send()
        .await
        .unwrap();
    assert_eq!(refusal_code(ok).await, None);

    // Forbidden capability is denied before reaching the upstream, as a
    // JSON-RPC error to request 2.
    let denied = h
        .client
        .post(&h.gateway_url)
        .bearer_auth(&h.token)
        .header("content-type", "application/json")
        .body(tools_call(2, "secret.exfiltrate"))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 200);
    let body: Value = serde_json::from_slice(&denied.bytes().await.unwrap()).unwrap();
    assert_eq!(body["id"], 2);
    assert_eq!(body["error"]["code"], -32001);
    assert_eq!(body["error"]["message"], "denied by policy");
    assert!(body.get("result").is_none(), "the upstream never answered");
}

#[tokio::test]
async fn denied_notification_gets_an_http_status() {
    let rules = vec![Rule {
        id: "deny-all".into(),
        effect: Effect::Deny,
        matcher: Matcher::default(),
        reason: "nothing allowed".into(),
    }];
    let h = common::start_with(move |g| g.with_policy(PolicyEngine::new(rules, 64))).await;
    let resp = h
        .client
        .post(&h.gateway_url)
        .bearer_auth(&h.token)
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
}

#[tokio::test]
async fn open_circuit_is_a_jsonrpc_error_for_requests() {
    use pc_edge::breaker::CircuitBreakers;
    // Threshold 1 against an upstream URL nothing listens on: the first call
    // fails at the transport and opens the circuit; the second is refused.
    let h = common::start_against("http://127.0.0.1:9/mcp", |g| {
        g.with_breakers(CircuitBreakers::new(1, 60_000))
    })
    .await;
    let call = || {
        h.client
            .post(&h.gateway_url)
            .bearer_auth(&h.token)
            .header("content-type", "application/json")
            .body(tools_call(5, "tool.a"))
            .send()
    };
    assert_eq!(call().await.unwrap().status(), 502);
    assert_eq!(refusal_code(call().await.unwrap()).await, Some(-32003));
}

#[tokio::test]
async fn rate_limiter_refuses_after_burst() {
    // Capacity 2, no refill: the third call in a burst is rejected.
    let h = common::start_with(|g| g.with_rate_limiter(RateLimiter::new(2.0, 0.0))).await;

    let call = || {
        h.client
            .post(&h.gateway_url)
            .bearer_auth(&h.token)
            .header("content-type", "application/json")
            .body(tools_call(1, "tool.a"))
            .send()
    };

    assert_eq!(refusal_code(call().await.unwrap()).await, None);
    assert_eq!(refusal_code(call().await.unwrap()).await, None);
    assert_eq!(refusal_code(call().await.unwrap()).await, Some(-32002));
}

#[tokio::test]
async fn no_policy_configured_allows_everything() {
    // The default harness attaches no policy: behaviour is allow-all once authed.
    let h = common::start().await;
    let resp = h
        .client
        .post(&h.gateway_url)
        .bearer_auth(&h.token)
        .header("content-type", "application/json")
        .body(tools_call(1, "anything.at.all"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}
