//! Streamable HTTP transport.
//!
//! One POST endpoint terminates MCP over HTTP. Every request is authenticated
//! (no `--no-auth`), origin-checked (DNS-rebinding defence), routed to the
//! principal's upstream, and relayed - responses are streamed straight through,
//! never buffered (CLAUDE.md §5 rows #1, #4).
//!
//! When the upstream keeps a session (`Mcp-Session-Id`), the client never sees
//! its raw id. The edge wraps it in a signed session token bound to the tenant,
//! principal, and upstream, hands that token out as the client's
//! `Mcp-Session-Id`, and unwraps it on every later request. Any node holding
//! the shared key can do this, so sessions need no affinity (§5 row #9). A
//! token that fails to verify, or belongs to someone else, is answered with
//! 404 (the spec's "unknown session") and never forwarded.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use pc_proto_mcp::Message;
use pc_proto_mcp::{NegotiationOutcome, error_code};
use tracing::{debug, info, warn};

use crate::auth::{AuthContext, Authenticator};
use crate::error::Result;
use crate::gateway::{self, Gateway};
use crate::metrics::Outcome;
use crate::security::{RequestHeaders, SecurityPolicy};
use crate::session::SessionClaims;
use crate::upstream::{SESSION_HEADER, broker_error, upstream_session_id};

use super::Transport;

/// Streamable HTTP listener configuration, resolved to a bindable form.
#[derive(Clone, Debug)]
pub struct HttpTransport {
    bind: String,
    path: String,
    security: SecurityPolicy,
}

impl HttpTransport {
    #[must_use]
    pub fn new(bind: String, path: String, security: SecurityPolicy) -> Self {
        Self {
            bind,
            path,
            security,
        }
    }
}

#[derive(Clone)]
struct AppState {
    gateway: Gateway,
    security: Arc<SecurityPolicy>,
}

impl Transport for HttpTransport {
    async fn serve(self, gateway: Gateway) -> Result<()> {
        let state = AppState {
            gateway,
            security: Arc::new(self.security),
        };
        let app = Router::new()
            .route(&self.path, post(handle).delete(terminate))
            // Local-only metrics for a Prometheus scraper (Directive #8). Bind
            // the listener to a trusted interface if exposing metrics.
            .route("/metrics", get(metrics))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind(&self.bind).await?;
        info!(bind = %self.bind, path = %self.path, "http transport listening");
        axum::serve(listener, app)
            .await
            .map_err(crate::error::EdgeError::Io)?;
        Ok(())
    }
}

/// Prometheus metrics endpoint (local export only).
#[allow(clippy::unused_async)] // axum handler contract
async fn metrics(State(state): State<AppState>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        state.gateway.metrics().to_prometheus(),
    )
        .into_response()
}

/// Small JSON error body. Never contains token values or argument data.
fn error_response(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": message }))).into_response()
}

/// Why [`admit`] turned a request away.
#[derive(Clone, Copy, Debug)]
enum Rejection {
    Forbidden,
    Unauthorized,
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        match self {
            Self::Forbidden => error_response(StatusCode::FORBIDDEN, "forbidden"),
            Self::Unauthorized => unauthorized(),
        }
    }
}

/// Steps shared by every method on the MCP endpoint: origin/Host/
/// Sec-Fetch-Site hardening before anything else looks at the request, then
/// mandatory authentication.
fn admit(state: &AppState, headers: &HeaderMap) -> std::result::Result<AuthContext, Rejection> {
    let rh = RequestHeaders {
        host: header_str(headers, header::HOST),
        origin: header_str(headers, header::ORIGIN),
        sec_fetch_site: headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()),
    };
    if state.security.check(rh).is_err() {
        debug!("request rejected by origin/host policy");
        return Err(Rejection::Forbidden);
    }
    let Some(token) =
        header_str(headers, header::AUTHORIZATION).and_then(Authenticator::parse_bearer)
    else {
        return Err(Rejection::Unauthorized);
    };
    state
        .gateway
        .auth()
        .authenticate(token)
        .map_err(|_| Rejection::Unauthorized)
}

/// Record an upstream failure: a breaker failure signal, an audit event, and
/// the tenant's outcome counter.
fn upstream_failed(
    gw: &Gateway,
    ctx: &AuthContext,
    request_id: &str,
    capability: Option<&pc_core::CapabilityId>,
    method: &str,
) {
    gw.breaker_record(&ctx.upstream, false);
    record_refusal(
        gw,
        ctx,
        request_id,
        capability,
        method,
        "deny:upstream_error",
        Outcome::UpstreamError,
    );
}

/// Record a request the edge refused or could not complete: an audit event
/// (when audit is on) and the tenant's outcome counter.
fn record_refusal(
    gw: &Gateway,
    ctx: &AuthContext,
    request_id: &str,
    capability: Option<&pc_core::CapabilityId>,
    method: &str,
    decision: &str,
    outcome: Outcome,
) {
    if gw.has_audit() {
        gw.audit(gateway::audit_event(
            request_id, ctx, capability, method, decision,
        ));
    }
    gw.record_outcome(ctx.tenant.as_str(), outcome);
}

/// The caller's session, if it presented one. `Err` means the header was
/// present but is not a session this caller may resume: forged, tampered,
/// minted by another cluster, or bound to another tenant, principal, or
/// upstream. All of those look the same from outside.
fn resume_session(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &AuthContext,
) -> std::result::Result<Option<SessionClaims>, ()> {
    let Some(raw) = headers.get(SESSION_HEADER) else {
        return Ok(None);
    };
    let token = raw.to_str().map_err(|_| ())?;
    let claims = state.gateway.sessions().verify(token).map_err(|_| ())?;
    if claims.is_bound_to(
        ctx.tenant.as_str(),
        ctx.principal.id.as_str(),
        &ctx.upstream,
    ) {
        Ok(Some(claims))
    } else {
        Err(())
    }
}

/// Decide whether an upstream response may be relayed, and if so with which
/// client session header. `Err` names why not: the broker refused the call
/// itself (its status must not reach the client as the upstream's), or the
/// upstream sent a session id the edge will not carry.
fn accept_response(
    state: &AppState,
    ctx: &AuthContext,
    resp: &reqwest::Response,
    prior: Option<&SessionClaims>,
    negotiated: Option<&NegotiationOutcome>,
) -> std::result::Result<Option<HeaderValue>, &'static str> {
    if state.gateway.upstreams().is_brokered(&ctx.upstream) && broker_error(resp).is_some() {
        return Err("broker refused the call");
    }
    client_session(state, ctx, resp, prior, negotiated).map_err(|()| "invalid upstream session id")
}

/// The `Mcp-Session-Id` to hand the client for this response: a fresh signed
/// token when the upstream named a session, `None` when it did not. `Err` means
/// the upstream sent a session id the edge will not carry; it is not relayed.
fn client_session(
    state: &AppState,
    ctx: &AuthContext,
    upstream: &reqwest::Response,
    prior: Option<&SessionClaims>,
    negotiated: Option<&NegotiationOutcome>,
) -> std::result::Result<Option<HeaderValue>, ()> {
    let Some(id) = upstream_session_id(upstream).map_err(|_| ())? else {
        return Ok(None);
    };
    let protocol = negotiated.map_or_else(
        || prior.map(|c| c.protocol.clone()).unwrap_or_default(),
        |n| n.effective().as_str().to_string(),
    );
    let claims = SessionClaims {
        tenant: ctx.tenant.as_str().to_string(),
        principal: ctx.principal.id.as_str().to_string(),
        upstream: ctx.upstream.clone(),
        protocol,
        cursor: prior.map(|c| c.cursor.clone()).unwrap_or_default(),
        upstream_session: Some(id),
    };
    HeaderValue::from_str(&state.gateway.sessions().mint(&claims))
        .map(Some)
        .map_err(|_| ())
}

#[allow(clippy::unused_async)] // handler signature is async by axum contract
async fn handle(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    // 1-2. Origin hardening and mandatory authentication.
    let ctx = match admit(&state, &headers) {
        Ok(ctx) => ctx,
        Err(rejection) => return rejection.into_response(),
    };

    // 3. Parse just enough to route and negotiate; payload stays raw.
    let Ok(msg) = Message::parse(&body) else {
        return error_response(StatusCode::BAD_REQUEST, "malformed frame");
    };

    // 3b. Recover the upstream session from a verified, caller-bound token.
    let Ok(session) = resume_session(&state, &headers, &ctx) else {
        debug!("unknown or foreign session token");
        record_refusal(
            &state.gateway,
            &ctx,
            &request_id(&msg),
            None,
            msg.method().unwrap_or("<response>"),
            "deny:unknown_session",
            Outcome::Denied,
        );
        return error_response(StatusCode::NOT_FOUND, "unknown session");
    };

    // 4. Version negotiation (initialize only).
    let negotiated = state.gateway.negotiate(&msg);
    if let Some(outcome) = &negotiated {
        debug!(effective = %outcome.effective(), "protocol negotiated");
    }

    let gw = &state.gateway;
    let method = msg.method().unwrap_or("<response>").to_string();
    // When no policy/limiter/breaker/audit is configured, skip capability and
    // arg-shape extraction entirely so the hot path stays at passthrough cost.
    let need = gw.enforcement_active() || gw.has_audit();
    let capability = if need { gw.capability_of(&msg) } else { None };
    let request_id = if need {
        request_id(&msg)
    } else {
        String::new()
    };
    let cap_ref = capability.as_ref();

    // 5-7. Rate limit, policy, and circuit breaker (fail-closed).
    if need && let Some(blocked) = enforce(gw, &ctx, &msg, &method, cap_ref, &request_id) {
        return blocked;
    }

    info!(
        tenant = %ctx.tenant,
        principal = %ctx.principal,
        upstream = %ctx.upstream,
        method = %method,
        "relaying call"
    );

    // 8. Relay to the principal's upstream and stream the response back.
    let accept = header_str(&headers, header::ACCEPT);
    let upstream_session = session.as_ref().and_then(|c| c.upstream_session.as_deref());
    match gw
        .upstreams()
        .forward(&ctx.upstream, body, accept, upstream_session)
        .await
    {
        Ok(resp) => {
            let session_header =
                match accept_response(&state, &ctx, &resp, session.as_ref(), negotiated.as_ref()) {
                    Ok(h) => h,
                    Err(reason) => {
                        warn!(upstream = %ctx.upstream, reason, "upstream response refused");
                        upstream_failed(gw, &ctx, &request_id, cap_ref, &method);
                        return error_response(StatusCode::BAD_GATEWAY, "upstream error");
                    }
                };
            // Treat upstream 5xx as a breaker failure signal.
            let success = !resp.status().is_server_error();
            gw.breaker_record(&ctx.upstream, success);
            gw.record_outcome(
                ctx.tenant.as_str(),
                if success {
                    Outcome::Allowed
                } else {
                    Outcome::UpstreamError
                },
            );
            if gw.has_audit() {
                gw.audit(gateway::audit_event(
                    &request_id,
                    &ctx,
                    cap_ref,
                    &method,
                    "allow",
                ));
            }
            relay(resp, negotiated.as_ref(), session_header)
        }
        Err(e) => {
            warn!(error = %e, "upstream request failed");
            upstream_failed(gw, &ctx, &request_id, cap_ref, &method);
            error_response(StatusCode::BAD_GATEWAY, "upstream error")
        }
    }
}

/// The answer to a message the edge refuses. A request expects a JSON-RPC
/// answer, so it gets a JSON-RPC error carrying its id with HTTP 200, the way
/// the upstream would answer; an HTTP error status instead ends the whole
/// session in common MCP clients, so the agent could not act on the refusal.
/// Notifications and responses expect no answer and get the HTTP status.
fn refusal(msg: &Message, status: StatusCode, code: i64, message: &str) -> Response {
    match msg {
        Message::Request(req) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            pc_proto_mcp::error_response(&req.id, code, message),
        )
            .into_response(),
        Message::Notification(_) | Message::Response(_) => error_response(status, message),
    }
}

/// Apply rate limiting, policy authorization, and the circuit breaker. Returns
/// `Some(response)` if the request is blocked (already audited), `None` to
/// proceed.
fn enforce(
    gw: &Gateway,
    ctx: &crate::auth::AuthContext,
    msg: &Message,
    method: &str,
    cap_ref: Option<&pc_core::CapabilityId>,
    request_id: &str,
) -> Option<Response> {
    // Rate limiting (per tenant/principal/capability).
    if let Some(cap) = cap_ref
        && !gw.rate_limit_allow(ctx, cap)
    {
        gw.audit(gateway::audit_event(
            request_id,
            ctx,
            cap_ref,
            method,
            "deny:rate_limited",
        ));
        gw.record_outcome(ctx.tenant.as_str(), Outcome::Denied);
        return Some(refusal(
            msg,
            StatusCode::TOO_MANY_REQUESTS,
            error_code::RATE_LIMITED,
            "rate limit exceeded",
        ));
    }

    // Authorization (fail-closed policy; allow-all if unconfigured).
    if let Some(cap) = cap_ref {
        // Direct calls have a chain depth of 1; delegation parsing arrives later.
        let explained = gw.authorize(ctx, cap, 1, msg);
        if !explained.decision.is_allowed() {
            debug!(reason = %explained.reason, "denied by policy");
            gw.audit(gateway::audit_event(
                request_id,
                ctx,
                cap_ref,
                method,
                &format!("deny:{}", explained.reason),
            ));
            gw.record_outcome(ctx.tenant.as_str(), Outcome::Denied);
            return Some(refusal(
                msg,
                StatusCode::FORBIDDEN,
                error_code::POLICY_DENIED,
                "denied by policy",
            ));
        }
    }

    // Circuit breaker for the target upstream.
    if !gw.breaker_allow(&ctx.upstream) {
        gw.audit(gateway::audit_event(
            request_id,
            ctx,
            cap_ref,
            method,
            "deny:circuit_open",
        ));
        gw.record_outcome(ctx.tenant.as_str(), Outcome::Denied);
        return Some(refusal(
            msg,
            StatusCode::SERVICE_UNAVAILABLE,
            error_code::UPSTREAM_UNAVAILABLE,
            "upstream circuit open",
        ));
    }
    None
}

/// A stable-enough request id for correlation: the JSON-RPC id if present.
fn request_id(msg: &Message) -> String {
    match msg.id() {
        Some(pc_proto_mcp::Id::Number(n)) => format!("id-{n}"),
        Some(pc_proto_mcp::Id::String(s)) => s.clone(),
        None => format!("req-{}", gateway::now_ms()),
    }
}

/// End a session (Streamable HTTP `DELETE`). The upstream's own session, if
/// any, is ended through the edge; the edge's token is stateless and cannot be
/// revoked, so a session the upstream never had cannot be ended and gets 405.
#[allow(clippy::unused_async)] // handler signature is async by axum contract
async fn terminate(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match admit(&state, &headers) {
        Ok(ctx) => ctx,
        Err(rejection) => return rejection.into_response(),
    };
    let gw = &state.gateway;
    let audit = |decision: &str| {
        if gw.has_audit() {
            gw.audit(gateway::audit_event(
                &format!("req-{}", gateway::now_ms()),
                &ctx,
                None,
                "session/terminate",
                decision,
            ));
        }
    };
    let session = match resume_session(&state, &headers, &ctx) {
        Ok(Some(claims)) => claims,
        Ok(None) => {
            return error_response(StatusCode::BAD_REQUEST, "missing session");
        }
        Err(()) => {
            audit("deny:unknown_session");
            gw.record_outcome(ctx.tenant.as_str(), Outcome::Denied);
            return error_response(StatusCode::NOT_FOUND, "unknown session");
        }
    };
    let Some(upstream_session) = session.upstream_session.as_deref() else {
        return error_response(StatusCode::METHOD_NOT_ALLOWED, "session cannot be ended");
    };
    match gw
        .upstreams()
        .terminate(&ctx.upstream, upstream_session)
        .await
    {
        Ok(resp) if gw.upstreams().is_brokered(&ctx.upstream) && broker_error(&resp).is_some() => {
            warn!(upstream = %ctx.upstream, "broker refused the session termination");
            audit("deny:upstream_error");
            gw.record_outcome(ctx.tenant.as_str(), Outcome::UpstreamError);
            error_response(StatusCode::BAD_GATEWAY, "upstream error")
        }
        Ok(resp) => {
            audit("allow");
            let status =
                StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            status.into_response()
        }
        Err(e) => {
            warn!(error = %e, "upstream session termination failed");
            audit("deny:upstream_error");
            gw.record_outcome(ctx.tenant.as_str(), Outcome::UpstreamError);
            error_response(StatusCode::BAD_GATEWAY, "upstream error")
        }
    }
}

/// Turn an upstream reqwest response into a streamed axum response, preserving
/// status and content-type, annotating the negotiated protocol revision, and
/// attaching the client's session token when there is one.
fn relay(
    resp: reqwest::Response,
    negotiated: Option<&pc_proto_mcp::NegotiationOutcome>,
    session: Option<HeaderValue>,
) -> Response {
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();

    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(outcome) = negotiated {
        builder = builder.header("x-portcullis-protocol", outcome.effective().as_str());
    }
    if let Some(token) = session {
        builder = builder.header(SESSION_HEADER, token);
    }
    // Stream upstream bytes straight through without buffering.
    let body = Body::from_stream(resp.bytes_stream());
    builder
        .body(body)
        .unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "relay error"))
}

fn unauthorized() -> Response {
    // Advertise the scheme without hinting at valid tokens.
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        axum::Json(serde_json::json!({ "error": "authentication required" })),
    )
        .into_response()
}

fn header_str(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}
