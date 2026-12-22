//! The probe of the server through a real Xray, against a second Xray on the
//! loopback as the server: no traffic leaves the machine.
//!
//! Skipped unless `OBSCURE_TEST_XRAY` points to a directory holding `xray`,
//! `geoip.dat` and `geosite.dat`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use obscure_core::Error;
use obscure_core::config::{ConfigOptions, build};
use obscure_core::latency::free_ports;
use obscure_core::links::parse_link;
use obscure_core::probe::{local_addresses, wait_for_answer};
use obscure_core::profile::{RoutePreset, RouteRule, RuleTarget};
use obscure_core::supervisor::{RunningCore, Supervisor, write_config};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ID: &str = "2b1e4a3c-6f7d-4e8a-9b0c-1d2e3f4a5b6c";

fn xray_dir() -> Option<PathBuf> {
    let dir = std::env::var_os("OBSCURE_TEST_XRAY");
    if dir.is_none() {
        eprintln!("skipping: OBSCURE_TEST_XRAY not set");
    }
    dir.map(PathBuf::from)
}

async fn start(xray_dir: &Path, name: &str, config: &Value, port: u16) -> RunningCore {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join(name);
    write_config(&path, config).expect("configuration written");
    Supervisor::new(xray_dir.join("xray"), xray_dir.to_path_buf())
        .start(&path, port)
        .await
        .expect("core starts")
}

/// The internet behind the server: a SOCKS proxy that notes where each
/// connection was asked to go and answers it as a TLS server does.
async fn internet() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("free port");
    let port = listener.local_addr().expect("bound").port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let notes = asked.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let notes = notes.clone();
            tokio::spawn(async move { answer_as_tls(stream, &notes).await });
        }
    });
    (port, asked)
}

async fn answer_as_tls(mut stream: TcpStream, asked: &Mutex<Vec<String>>) -> std::io::Result<()> {
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await?;
    stream.write_all(&[5, 0]).await?;
    let mut request = [0; 4];
    stream.read_exact(&mut request).await?;
    let is_name = request[3] == 3;
    let length = if is_name { stream.read_u8().await? } else { 4 };
    let mut host = vec![0; length.into()];
    stream.read_exact(&mut host).await?;
    let _port = stream.read_u16().await?;
    let host = match <[u8; 4]>::try_from(host.as_slice()) {
        Ok(ip) if !is_name => std::net::Ipv4Addr::from(ip).to_string(),
        _ => String::from_utf8_lossy(&host).into_owned(),
    };
    asked.lock().expect("not poisoned").push(host);
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    if stream.read_u8().await? == 0x16 {
        stream.write_all(b"\x16\x03\x03").await?;
    }
    Ok(())
}

fn to_internet(port: u16) -> Value {
    json!([{ "protocol": "socks", "settings": { "address": "127.0.0.1", "port": port } }])
}

#[tokio::test]
async fn only_server_decides_answer() {
    let Some(dir) = xray_dir() else { return };
    let (internet_port, asked) = internet().await;
    let ([server_port, local, first, second], _held) = free_ports().unwrap();
    let server = start(
        &dir,
        "server.json",
        &json!({
            "inbounds": [{ "listen": "127.0.0.1", "port": server_port, "protocol": "vless",
                "settings": { "clients": [{ "id": ID }], "decryption": "none" } }],
            "outbounds": to_internet(internet_port),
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
            pattern: "gstatic.com".into(),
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
    for probe in probes {
        wait_for_answer(&[probe], Duration::from_secs(10))
            .await
            .expect("the server answers");
    }
    // The name goes as it is: the server resolves it.
    assert_eq!(*asked.lock().unwrap(), ["1.1.1.1", "www.gstatic.com"]);

    server.stop().await;
    let err = wait_for_answer(&probes, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NoAnswer));
    core.stop().await;
}

/// Trojan hands who does not know the password to a web server.
#[tokio::test]
async fn trojan_web_fallback_is_no_answer() {
    let Some(dir) = xray_dir() else { return };
    let (internet_port, _) = internet().await;
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = web.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = web.accept().await {
            let _ = stream.read(&mut [0; 4096]).await;
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        }
    });
    let ([server_port, good, bad, first, second, third, fourth], _held) = free_ports().unwrap();
    let server = start(
        &dir,
        "server.json",
        &json!({
            "inbounds": [{ "listen": "127.0.0.1", "port": server_port, "protocol": "trojan",
                "settings": { "clients": [{ "password": "known" }],
                    "fallbacks": [{ "dest": web_port }] } }],
            "outbounds": to_internet(internet_port),
        }),
        server_port,
    )
    .await;
    for (password, local, ports, answers) in [
        ("known", good, [first, second], true),
        ("unknown", bad, [third, fourth], false),
    ] {
        let link = format!("trojan://{password}@127.0.0.1:{server_port}?security=none#S");
        let entry = parse_link(&link).unwrap();
        let mut opts = ConfigOptions::new(&entry);
        opts.local_port = local;
        opts.probe_ports = Some(ports);
        let core = start(&dir, "client.json", &build(&opts), local).await;
        let answer = wait_for_answer(&local_addresses(ports), Duration::from_secs(5)).await;
        assert_eq!(answer.is_ok(), answers, "{password}: {answer:?}");
        core.stop().await;
    }
    server.stop().await;
}
