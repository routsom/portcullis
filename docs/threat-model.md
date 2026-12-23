# Threat model

This document is updated in the same PR as any architectural change (CLAUDE.md
§12), not afterwards. It reflects the **M0 "Skeleton"** surface: transports,
authentication, origin hardening, stateless sessions, and HTTP passthrough. The
runner, broker, policy engine, and audit chain (M1-M2) extend - and will extend
this model.

## Assets

- Upstream credentials. Held only by the broker process, in its encrypted store
  and (for OAuth access tokens) its memory. Never in the edge (Directive #2,
  ADR-0006).
- The broker key, shared by the edge and the broker. It lets its holder ask the
  broker to call a brokered upstream; it is not an upstream credential.
- The session signing key.
- The authorization decision path and its integrity.
- The audit trail (plain structured tracing in M0; hash-chained in M2).

## Trust boundaries

```text
 client ── (untrusted) ──> edge ──────────────────────────────> upstream (HTTP)
                            │  brokered upstreams only
                            └── loopback, broker key ──> broker ──> upstream
                                                    (attaches the credential)
```

- **Client → edge**: fully untrusted. Every byte is attacker-influenceable: the
  JSON-RPC frame, all headers, the bearer token.
- **Edge → upstream**: the edge initiates an outbound HTTP call to a configured
  URL. Upstream *responses* are untrusted data and are relayed, never
  interpreted as instructions (Directive #6).
- **Edge → broker**: loopback HTTP, authenticated with the shared broker key
  (constant-time compare). The broker trusts the edge only to name a brokered
  upstream and supply the frame; it owns the URL and the credential.
- **Broker → upstream / token endpoint**: only URLs in the broker's config, each
  checked against its fail-closed egress allowlist at startup. Responses are
  untrusted data; only status, `Content-Type` and `Mcp-Session-Id` go back.

## Principals and entry points (M0)

| Entry point                              | Auth                         | Notes                                                          |
| ---------------------------------------- | ---------------------------- | -------------------------------------------------------------- |
| HTTP `POST {path}`                       | mandatory bearer (PAT)       | Origin/Host/Sec-Fetch-Site checked first.                      |
| HTTP `DELETE {path}`                     | mandatory bearer (PAT)       | Ends the caller's own upstream session; same checks as `POST`. |
| broker `POST`/`DELETE /relay/{upstream}` | broker key                   | Loopback only; the broker refuses any other bind address.      |
| stdio                                    | configured principal binding | Local pipe; bound to an explicit principal, not anonymous.     |

There is no unauthenticated path and no `--no-auth` (§5 row #4).

## Threats and mitigations (M0)

1. **DNS rebinding / drive-by** (CVE-2025-49596 / -64443 class). A victim
   browser is pointed at the loopback listener.
   - *Mitigation*: `Host` must be allow-listed (defaults to the bind address); a
     present `Origin` must be allow-listed (empty allowlist rejects all
     cross-origin); `Sec-Fetch-Site: cross-site` is rejected. The check runs
     before auth and before the body is parsed. Verified by
     `crates/pc-edge/tests/rebinding.rs`.

2. **Host takeover via prompt injection → in-process execution.**
   - *Mitigation*: the edge cannot execute anything. No `std::process` import,
     enforced by `xtask deny-imports`. Directive #1, §5 row #5.

3. **Credential theft from the gateway process.**
   - *Mitigation*: the edge holds no upstream credentials. A brokered upstream's
     calls go to the broker process, which attaches the credential and calls
     the upstream itself (ADR-0006). A compromised edge can ask the broker to
     make calls it could already make, but cannot read the credential or send
     it elsewhere: the broker owns the URL, does not follow redirects, and
     relays back only status, `Content-Type` and `Mcp-Session-Id`. Verified by
     `crates/pc-broker/tests/relay.rs` and `crates/pc-edge/tests/brokered.rs`.
   - *Broker key*: a holder of the broker key can use the broker as the edge
     does. It is read from the environment by both processes, never logged,
     and never sent beyond loopback (the edge refuses a non-loopback broker
     URL, the broker a non-loopback bind).
   - *Rotating refresh tokens*: the broker writes each rotated refresh token to
     the store (0600, synced before the rename) before using the new access
     token, and keeps it in memory if the write fails. One broker process per
     rotating credential; two would retire each other's tokens.
   - *Residual*: the link has no TLS. On loopback that matters only to an
     attacker who can already read loopback traffic (root on the host). mTLS is
     required before the broker may run on another host (a superseding ADR).

4. **Broker statuses mistaken for upstream answers.** A bad broker key or an
    unavailable credential is the gateway's failure, not the client's.
   - *Mitigation*: the broker marks responses it produced itself
     (`x-portcullis-broker-error`); for a brokered upstream the edge turns
     those into 502 and counts a breaker failure. Verified by
     `crates/pc-edge/tests/brokered.rs`.

5. **Token leakage via timing or logs.**
   - *Mitigation*: bearer tokens are compared in constant time
     (`subtle::ConstantTimeEq`); error messages never include token values;
     logging uses structured fields, never interpolated user data.

6. **Session pinning / forged session tokens.**
   - *Mitigation*: session tokens are HMAC-signed and verified in constant time;
     tampering or a wrong key is rejected. Tokens carry no secret, so signing
     (integrity) suffices in M0; an AEAD is the upgrade path if sensitive data is
     ever added. Verified by `crates/pc-edge/src/session.rs` tests.

7. **Upstream session hijack or swap through the edge.** A stateful upstream
    names a session in `Mcp-Session-Id`. A client that could choose the value
    the edge forwards could ride another principal's upstream session.
   - *Mitigation*: the client never supplies the upstream id. The edge carries
     it inside its signed token, bound to tenant, principal, and upstream, and
     forwards only the id from a token that verifies *and* is bound to the
     caller. Anything else (raw upstream ids, tampered tokens, another cluster's
     tokens, another principal's tokens) is answered 404 and nothing reaches the
     upstream. `DELETE` follows the same rule, so one principal cannot end
     another's session. Verified by `crates/pc-edge/tests/sessions.rs`.
   - *Upstream-controlled input*: the id the upstream sends is checked before it
     is carried: visible ASCII only (the spec's rule), at most 512 bytes. A bad
     id is not relayed; the request fails with 502 and counts as an upstream
     failure for the breaker.
   - *Disclosure*: the token is signed, not encrypted, so the caller can read
     the upstream id inside its own token. That id is a routing handle, not a
     credential: the upstream authenticates every request on its own. Switch
     the token to an AEAD before any secret is placed in it.
   - *Residual*: tokens are stateless and cannot be revoked by the edge. Ending
     a session relies on the upstream forgetting it; a token for a session the
     upstream has ended gets the upstream's own 404.

8. **Malformed/oversized frames.**
   - *Mitigation*: parsing never panics on arbitrary input (property-tested in
     `crates/pc-proto-mcp/tests/parse_fuzz.rs`); a bad frame yields a typed 400.
   - *Gap (tracked for M2)*: request/response **size caps** and rate limiting are
     not yet enforced (§5 row #11). Until then, deploy behind a reverse proxy
     that bounds body size if exposed beyond localhost.

9. **Information disclosure via debug endpoints.**
   - *Mitigation*: dev/introspection endpoints compile only under the
     `dev-endpoints` feature and are excluded from release builds. §5 row #4.

10. **Refusals that end the client's session.** A refused request answered with
    an HTTP error status is a transport failure to common MCP clients, which end
    the session; the agent never sees why.
    - *Mitigation*: a refused JSON-RPC request (policy, rate limit, open circuit)
      is answered with a JSON-RPC error carrying its id (-32001, -32002, -32003)
      and HTTP 200, so the client keeps its session and the agent can act on the
      refusal. The upstream is still never called. Verified by
      `crates/pc-edge/tests/policy.rs`.

## Residual risks / explicitly out of scope for M0

- No sandboxed execution (M1): do not point M0 at untrusted upstreams you would
  not already trust over plain HTTP.
- No policy engine (M2): the decision is allow-all once authenticated. The
  decision *path* exists and is fail-closed-shaped, but authorization rules are
  not yet evaluated.
- No hash-chained audit (M2), no egress control (M1), no IMDS blackhole (M1).

## Security questions to answer for every change (CLAUDE.md §12)

1. What new data crosses a boundary, and who can influence it?
2. If this input were fully attacker-controlled, what is the worst outcome?
3. Does this add a path from tool output into a decision, a privileged
   operation, or a shell?
4. Does this let a process read a secret it could not read before?
5. What is logged, and could it now contain credentials or user content?
6. Which §5 row does this touch, and is that row's test still meaningful?
