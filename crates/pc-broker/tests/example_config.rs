//! The shipped example broker config must always parse and validate, so it
//! never rots (CLAUDE.md §9).

use pc_broker::config::{BrokerConfig, CredentialConfig};
use pc_broker::relay::Relay;
use pc_broker::{MemoryStore, SecretStore};
use zeroize::Zeroizing;

#[test]
fn example_broker_config_parses_and_validates() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/broker.toml");
    let text = std::fs::read_to_string(path).expect("example broker config exists");
    let config: BrokerConfig = toml::from_str(&text).expect("example broker config parses");

    assert!(
        config
            .upstream
            .iter()
            .any(|u| matches!(u.credential, CredentialConfig::Static { .. }))
    );
    assert!(
        config
            .upstream
            .iter()
            .any(|u| matches!(u.credential, CredentialConfig::OauthRefresh { .. }))
    );

    // With the secrets it names present, the relay accepts it: loopback bind,
    // every URL inside the egress allowlist.
    let store = MemoryStore::new();
    for name in ["github_pat", "example_refresh_token"] {
        store.put(name, Zeroizing::new("x".into())).unwrap();
    }
    Relay::new(&config, Zeroizing::new(vec![b'k'; 32]), Box::new(store))
        .expect("example config validates");
}
