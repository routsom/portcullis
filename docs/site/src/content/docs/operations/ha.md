---
title: "High availability"
---

Sessions are **stateless**: a signed session token carries its own routing hint
and resumption cursor, so any node can serve any request — no sticky load
balancer, no shared session store. Configure a shared signing key across nodes:

```toml
[session]
secret_env = "PORTCULLIS_SESSION_SECRET"
```

A token minted by one node verifies on any other node holding the same key. Kill
a node mid-session and the next request succeeds on another node with zero
client-visible error — exercised by the active-active failover test.

## Stateful upstreams

Some MCP servers keep their own session and name it in an `Mcp-Session-Id`
header. portcullis does not pass that id to the client. It carries it inside
its own signed session token, bound to the tenant, principal, and upstream
that opened it, and hands the client that token as `Mcp-Session-Id`. On every
later request the edge verifies the token, checks it belongs to the caller, and
forwards the upstream's id. Any node with the shared key can do this, so a
stateful upstream still needs no sticky load balancer in front of portcullis.

A token that does not verify, or that belongs to another principal, gets
`404 Not Found` (the spec's "unknown session", which tells a client to start a
new one) and is never forwarded. `DELETE` on the MCP path ends the caller's own
upstream session. Upstream session ids must be visible ASCII and at most 512
bytes; portcullis answers `502` rather than relay anything else.
