---
title: "Upstream credentials"
---

An upstream that needs a credential (an API key, a PAT, an OAuth token) is
**brokered**. The edge never holds the credential. It sends the upstream call
to the **broker**, a separate `portcullis broker` process that owns the
encrypted secret store, attaches the credential, and calls the upstream itself
(ADR-0006).

```text
agent ── edge ──(loopback, broker key)──> broker ──(credential)──> upstream
```

The broker owns each brokered upstream's URL, so the edge cannot choose where
a credential goes. Every URL a credential can reach must pass the broker's
egress allowlist when it starts. Only `Content-Type`, `Accept` and
`Mcp-Session-Id` cross to the upstream besides the credential, and only the
status, `Content-Type` and `Mcp-Session-Id` come back.

## Set up the broker

```sh
export PORTCULLIS_STORE_PASSPHRASE=...                  # unlocks the store
export PORTCULLIS_BROKER_KEY="$(openssl rand -hex 32)"  # shared with the edge

portcullis secret init --config broker.toml
printf %s "$GITHUB_PAT" | portcullis secret put --config broker.toml github_pat
portcullis broker --config broker.toml
```

Secret values are read from stdin, never from the command line, where other
users could see them in the process list. `portcullis secret list` prints names
only.

```toml
# broker.toml
[server]
bind = "127.0.0.1:8090"          # loopback only
key_env = "PORTCULLIS_BROKER_KEY"

[store]
path = "portcullis-secrets.pcs"
passphrase_env = "PORTCULLIS_STORE_PASSPHRASE"

[egress]
allow = ["api.githubcopilot.com"]

[[upstream]]
name = "github"
url = "https://api.githubcopilot.com/mcp/"
credential = { kind = "static", header = "authorization", secret = "github_pat", prefix = "Bearer " }
```

## Point the edge at it

```toml
# portcullis.toml
[[upstream]]
name = "github"
brokered = true            # no url here: the broker owns it

[broker]
url = "http://127.0.0.1:8090"
key_env = "PORTCULLIS_BROKER_KEY"
```

If the broker refuses a call itself (wrong broker key, unknown upstream,
credential unavailable), the client gets `502`, not the broker's status, and
the upstream's circuit breaker counts a failure.

## OAuth refresh tokens

For an MCP server protected by OAuth, store the refresh token and let the
broker exchange it for access tokens:

```toml
[[upstream]]
name = "example"
url = "https://mcp.example.com/mcp"
[upstream.credential]
kind = "oauth_refresh"
token_url = "https://auth.example.com/oauth2/token"
client_id = "portcullis-broker"          # the public client the token was issued to
refresh_secret = "example_refresh_token"
resource = "https://mcp.example.com/mcp" # RFC 8707, if the server wants it
```

The broker caches each access token until 30 seconds before it expires, runs
one refresh at a time, and retries a request once with a fresh token if the
upstream answers 401. When the authorization server rotates the refresh token,
the broker writes the new one to the store before using the new access token,
so a restart resumes with a valid token.

:::caution
Serve a rotating refresh token from **one** broker process. Two processes
refreshing the same token would retire each other's copy. Edges stay stateless:
any number of edge nodes can share one broker.
:::

## Limits

- The edge-to-broker link is loopback HTTP with a shared key, not mTLS. Both
  sides refuse a non-loopback address. Running the broker on another host needs
  mTLS first.
- Redirects from an upstream are relayed, never followed, so a credential is
  never sent to a URL the egress check did not see.
