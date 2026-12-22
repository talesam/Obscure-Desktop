//! The probe of the server through a real Xray, against a second Xray on the
//! loopback as the server, which answers by itself: no traffic leaves the
//! machine.
//!
//! Skipped unless `OBSCURE_TEST_XRAY` points to a directory holding `xray`,
//! `geoip.dat` and `geosite.dat`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use obscure_core::Error;
use obscure_core::config::{ConfigOptions, build};
use obscure_core::latency::free_ports;
use obscure_core::links::parse_link;
use obscure_core::probe::{local_addresses, wait_for_answer};
use obscure_core::profile::{RoutePreset, RouteRule, RuleTarget};
use obscure_core::supervisor::{RunningCore, Supervisor, write_config};
use serde_json::json;

const ID: &str = "2b1e4a3c-6f7d-4e8a-9b0c-1d2e3f4a5b6c";

async fn start(xray_dir: &Path, name: &str, config: &serde_json::Value, port: u16) -> RunningCore {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join(name);
    write_config(&path, config).expect("configuration written");
    Supervisor::new(xray_dir.join("xray"), xray_dir.to_path_buf())
        .start(&path, port)
        .await
        .expect("core starts")
}

#[tokio::test]
async fn only_server_decides_answer() {
    let Ok(dir) = std::env::var("OBSCURE_TEST_XRAY") else {
        eprintln!("skipping: OBSCURE_TEST_XRAY not set");
        return;
    };
    let dir = PathBuf::from(dir);
    let [server_port, local, first, second] = free_ports().unwrap();
    let server = start(
        &dir,
        "server.json",
        &json!({
            "inbounds": [{ "listen": "127.0.0.1", "port": server_port, "protocol": "vless",
                "settings": { "clients": [{ "id": ID }], "decryption": "none" } }],
            // Answers every request by itself.
            "outbounds": [{ "protocol": "blackhole",
                "settings": { "response": { "type": "http" } } }],
        }),
        server_port,
    )
    .await;

    // Rules that would block one target and send the other around the server.
    let rules = [
        RouteRule {
            pattern: "1.1.1.1".into(),
            target: RuleTarget::Block,
        },
        RouteRule {
            pattern: "8.8.8.8".into(),
            target: RuleTarget::Direct,
        },
    ];
    let link = format!("vless://{ID}@127.0.0.1:{server_port}?security=none#S");
    let entry = parse_link(&link).unwrap();
    let mut opts = ConfigOptions::new(&entry);
    opts.local_port = local;
    opts.probe_ports = Some([first, second]);
    opts.route_preset = RoutePreset::OnlyListed;
    opts.custom_rules = &rules;
    let core = start(&dir, "client.json", &build(&opts), local).await;

    let probes = local_addresses([first, second]);
    wait_for_answer(&probes, Duration::from_secs(10))
        .await
        .expect("the server answers");

    server.stop().await;
    let err = wait_for_answer(&probes, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NoAnswer));
    core.stop().await;
}
