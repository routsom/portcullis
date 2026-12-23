---
title: "Authorization policy"
---

Policy is ordered, fail-closed RBAC/ABAC. The first matching rule decides; no
match denies. Rules match on tenant, principal, **roles** (RBAC), capability
globs, delegation-chain depth, and **attribute predicates** (ABAC).

<figure class="pc-figure">
  <img src="/portcullis/img/request-lifecycle.svg" alt="the request lifecycle through the edge, from origin check to audit">
  <figcaption>The request lifecycle. <strong>Policy</strong> is stage 5 — evaluated fail-closed after rate limiting, before the upstream is ever touched.</figcaption>
</figure>

```toml
[[policy.rules]]
id = "deny-destructive"
effect = "deny"
matcher = { capabilities = ["*.delete", "*.destroy"] }

[[policy.rules]]
id = "writers-write"
effect = "allow"
matcher = { roles_any = ["writer"] }
```

Decisions are explainable (which rule, and why) for the audit log and future
`policy test` tooling, and cached on the full authorization inputs so repeated
decisions stay off the critical path. Roles and attributes come from each
principal's `[[auth.tokens]]` entry.

## What a denied call returns

A denied JSON-RPC request gets a JSON-RPC error with its own id and HTTP 200,
the way an upstream answers, so the MCP client keeps its session and the agent
sees the refusal:

```json
{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"denied by policy"}}
```

| Code | Meaning |
|---|---|
| `-32001` | denied by policy |
| `-32002` | rate limit exceeded (retry later) |
| `-32003` | upstream circuit open (retry later) |

The rule's `reason` goes to the audit log, not to the client. A denied
notification, which expects no answer, gets the HTTP status (`403`, `429` or
`503`).
