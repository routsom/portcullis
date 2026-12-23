//! The shipped example config must always parse into `GatewayConfig`, so it
//! never rots (CLAUDE.md §9).

use pc_edge::GatewayConfig;

#[test]
fn example_config_parses() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/portcullis.toml"
    );
    let text = std::fs::read_to_string(path).expect("example config exists");
    let config: GatewayConfig = toml::from_str(&text).expect("example config parses");

    // Spot-check the M2 sections are wired through.
    assert!(config.policy.is_some(), "policy section present");
    assert!(config.rate_limit.is_some(), "rate_limit present");
    assert!(config.circuit_breaker.is_some(), "circuit_breaker present");
    assert!(config.audit.is_some(), "audit present");
    assert!(config.server.http.is_some(), "http listener present");
}

#[test]
fn example_config_brokered_section_parses_when_uncommented() {
    // The commented brokered example must stay valid too.
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/portcullis.toml"
    );
    let text = std::fs::read_to_string(path).expect("example config exists");
    let uncommented: String = text
        .lines()
        .map(|l| match l.strip_prefix("# ") {
            Some(rest)
                if rest.starts_with("[[upstream]]")
                    || rest.starts_with("name = \"github\"")
                    || rest.starts_with("brokered")
                    || rest.starts_with("[broker]")
                    || rest.starts_with("url = \"http://127.0.0.1:8090\"")
                    || rest.starts_with("key_env = \"PORTCULLIS_BROKER_KEY\"") =>
            {
                rest.to_string()
            }
            _ => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    let config: GatewayConfig = toml::from_str(&uncommented).expect("brokered example parses");
    assert!(
        config
            .upstream
            .iter()
            .any(|u| u.brokered && u.url.is_none())
    );
    assert!(config.broker.is_some());
}
