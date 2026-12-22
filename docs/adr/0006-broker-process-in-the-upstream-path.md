# ADR-0006: The broker is a separate process in the upstream request path

- Status: proposed
- Date: 2026-12-22

## Context

Directive #2 says credentials live in the broker and are injected at the
transport boundary of the upstream request. §4 adds that the edge process holds
no credentials for upstream systems, and draws the broker as its own process
reached over a loopback mTLS API.

Until now `pc-broker` was a library that nothing called. Its
`Broker::injection_for` returns the credential to the caller, so wiring it into
the edge in-process would put upstream credentials in the edge's memory, which
§4 rules out.

Real upstreams need more than a static header. An MCP server protected by
OAuth 2.1 issues short-lived access tokens plus a refresh token, and many
authorization servers rotate the refresh token on every use. Whoever holds the
credential must refresh it and store the rotated value.

## Decision

1. **The broker runs as its own process**: `portcullis broker --config
   broker.toml`. It is the only process that opens the secret store.
2. **The broker is in the upstream request path for brokered upstreams.** The
   edge sends the upstream call to `POST /relay/{upstream}` (and `DELETE` to
   end a session). The broker attaches the credential, calls the upstream, and
   streams the response back. The edge never receives a credential value, so a
   compromised edge can use the broker only for what the edge may already do,
   and cannot carry the credential away.
3. **The broker owns the upstream URLs.** The edge names a brokered upstream;
   it cannot choose where the credential goes. Every destination a credential
   can be sent to (upstream URLs and token endpoints) must pass the broker's
   egress allowlist at startup, which is fail-closed.
4. **Headers are allowlisted both ways.** To the upstream: `Content-Type`,
   `Accept`, `Mcp-Session-Id`, and the credential. Back to the edge: status,
   `Content-Type`, `Mcp-Session-Id`. Nothing else crosses, so an upstream
   cannot set headers on the client side through the broker.
5. **Credential kinds**: `static` (a header whose value comes from a stored
   secret) and `oauth_refresh` (the refresh-token grant of RFC 6749 §6). For
   `oauth_refresh` the broker caches the access token in memory until shortly
   before it expires, allows one refresh at a time, writes a rotated refresh
   token back to the store before it uses the new access token, and retries an
   upstream request once after a 401 with a fresh token.
6. **Edge to broker is loopback HTTP authenticated with a shared key**, not
   mTLS. The key is read from an environment variable by both processes and
   compared in constant time. The broker refuses to bind anything but a
   loopback address.

## Why not mTLS now

The workspace has no TLS stack. Adding one (`rustls` plus certificate tooling)
is a load-bearing dependency decision of its own. On loopback, mTLS adds
confidentiality only against an attacker who can already read loopback
traffic, which needs root on the host. The shared key gives the broker the
same authentication property as a client certificate: a compromised edge holds
either one. Refusing non-loopback binds keeps the deviation from turning into
a network exposure. mTLS is required before the broker may run on another
host; that is a superseding ADR.

## Consequences

- The edge holds no upstream credentials, as §4 states. It holds the broker key
  and the session key, neither of which is a credential for an upstream.
- A brokered call adds one loopback hop. Direct upstreams are unchanged, so the
  reference benchmark (echo upstream, direct) is unaffected.
- Edges stay stateless (Directive #7): any edge node can use any broker.
- **A rotating refresh token has a single writer.** Two broker processes
  refreshing the same credential would invalidate each other's refresh token.
  An `oauth_refresh` credential must therefore be served by one broker
  instance. Running several brokers for it needs a shared store with
  compare-and-swap, which is future work and a superseding ADR.
- `pc-broker` gains HTTP server and client dependencies (`axum`, `reqwest`,
  `tokio`), all already in the workspace. No new external crate.
- This deviates from the "loopback, mTLS" wording in §4, as ADR-0004 deviated
  from the literal "age" wording in §5 row #8. The threat model is updated in
  the same change.
