//! Subscription fetching: downloads a list of share links and reads the
//! de-facto standard headers (`subscription-userinfo`, `profile-title`,
//! `profile-update-interval`, `profile-web-page-url`, `support-url`).

use std::cell::Cell;
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{Error, Result};
use crate::links::{Server, clean_name, decode_base64_lenient, parse_many};

/// Quota information from `subscription-userinfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    /// Unix timestamp of expiry.
    pub expire: Option<u64>,
}

impl UserInfo {
    pub fn used(&self) -> Option<u64> {
        match (self.upload, self.download) {
            (None, None) => None,
            (u, d) => Some(u.unwrap_or(0).saturating_add(d.unwrap_or(0))),
        }
    }

    /// Fraction used (0.0–1.0) when total is known and non-zero.
    pub fn fraction_used(&self) -> Option<f64> {
        let total = self.total.filter(|t| *t > 0)?;
        Some((self.used()? as f64 / total as f64).min(1.0))
    }
}

/// Parses `upload=123; download=456; total=789; expire=1700000000`.
pub fn parse_userinfo(header: &str) -> UserInfo {
    let mut info = UserInfo::default();
    for part in header.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let v = v.trim().parse::<u64>().ok();
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => info.upload = v,
            "download" => info.download = v,
            "total" => info.total = v,
            "expire" => info.expire = v,
            _ => {}
        }
    }
    info
}

/// Result of fetching a subscription.
#[derive(Debug, Clone, PartialEq)]
pub struct Fetched {
    pub servers: Vec<Server>,
    /// Links that were present but could not be parsed.
    pub failed: Vec<String>,
    pub user_info: Option<UserInfo>,
    pub title: Option<String>,
    /// Suggested refresh interval.
    pub update_interval: Option<Duration>,
    pub web_page_url: Option<String>,
    pub support_url: Option<String>,
    /// Set when the server redirected permanently; callers should store it.
    pub new_url: Option<String>,
}

/// Decodes the subscription body: whole-body base64 (any alphabet, with or
/// without padding) or plain text.
///
/// # Errors
///
/// [`Error::ClashYaml`] for a Clash file, [`Error::Subscription`] for anything
/// else that holds no links.
pub fn decode_body(body: &str) -> Result<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(Error::Subscription("empty response".into()));
    }
    if looks_like_clash_yaml(trimmed) {
        return Err(Error::ClashYaml);
    }
    if trimmed.contains("://") {
        return Ok(trimmed.to_owned());
    }
    if let Some(bytes) = decode_base64_lenient(trimmed) {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if looks_like_clash_yaml(&text) {
            return Err(Error::ClashYaml);
        }
        if text.contains("://") {
            return Ok(text);
        }
    }
    Err(Error::Subscription(
        "body is neither share links nor base64".into(),
    ))
}

fn looks_like_clash_yaml(text: &str) -> bool {
    text.lines().take(50).any(|l| {
        l.starts_with("proxies:") || l.starts_with("proxy-groups:") || l.starts_with("mixed-port:")
    })
}

/// Decodes `profile-title`, which may be `base64:<...>`, into a name safe
/// to show.
pub fn decode_title(header: &str) -> Option<String> {
    let h = header.trim();
    if let Some(b64) = h.strip_prefix("base64:") {
        return decode_base64_lenient(b64)
            .and_then(|bytes| clean_name(&String::from_utf8_lossy(&bytes)));
    }
    clean_name(h)
}

/// Largest subscription body accepted.
pub const MAX_BODY_SIZE: usize = 8 * 1024 * 1024;

/// Redirects seen while fetching one subscription.
#[derive(Debug, Clone, Copy)]
struct RedirectTrail {
    hops: u32,
    all_permanent: bool,
}

tokio::task_local! {
    static REDIRECTS: Cell<RedirectTrail>;
}

/// Called by the redirect policy of [`crate::http_client`] for every hop it
/// follows. Only records something inside [`fetch`]; the policy runs while
/// the request future is polled, i.e. on the fetching task.
pub(crate) fn record_redirect(status: reqwest::StatusCode) {
    let _ = REDIRECTS.try_with(|trail| {
        let mut t = trail.get();
        t.hops += 1;
        t.all_permanent &= matches!(
            status,
            reqwest::StatusCode::MOVED_PERMANENTLY | reqwest::StatusCode::PERMANENT_REDIRECT
        );
        trail.set(t);
    });
}

fn too_large() -> Error {
    Error::Subscription("subscription is too large".into())
}

/// Validates a URL the server asks us to use from now on: it must be HTTP(S)
/// and must not downgrade an HTTPS subscription to plain HTTP.
fn acceptable_new_url(original: &Url, candidate: &str) -> Option<Url> {
    let new = Url::parse(candidate).ok()?;
    crate::check_redirect(Some(original), &new, 1).ok()?;
    (new != *original).then_some(new)
}

/// Fetches and decodes a subscription. With a client from
/// [`crate::http_client`], `new_url` is only reported when every redirect
/// was permanent (301/308); temporary ones never replace the stored URL.
///
/// # Errors
///
/// [`Error::Http`] on a failed or refused request; [`Error::Subscription`] or
/// [`Error::ClashYaml`] when the body is too large or holds no server.
pub async fn fetch(client: &reqwest::Client, url: &str) -> Result<Fetched> {
    let trail = Cell::new(RedirectTrail {
        hops: 0,
        all_permanent: true,
    });
    let (resp, trail) = REDIRECTS
        .scope(trail, async {
            let resp = client
                .get(url)
                .header("Accept", "text/plain, */*")
                .send()
                .await;
            (resp, REDIRECTS.with(Cell::get))
        })
        .await;
    let resp = resp?.error_for_status()?;

    let headers = resp.headers().clone();
    let header = |name: &str| {
        headers
            .get(name)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let original = Url::parse(url).ok();
    let new_url = original.as_ref().and_then(|orig| {
        let header_url = header("moved-permanently-to").and_then(|h| acceptable_new_url(orig, &h));
        let redirected = (trail.hops > 0 && trail.all_permanent && resp.url() != orig)
            .then(|| resp.url().clone());
        header_url.or(redirected).map(String::from)
    });

    if resp
        .content_length()
        .is_some_and(|len| len > MAX_BODY_SIZE as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len() + chunk.len() > MAX_BODY_SIZE {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    let text = decode_body(&String::from_utf8_lossy(&body))?;
    let (servers, failed) = parse_many(&text);
    if servers.is_empty() {
        return Err(Error::Subscription("no servers in subscription".into()));
    }
    Ok(Fetched {
        servers,
        failed: failed.into_iter().map(|(l, _)| l).collect(),
        user_info: header("subscription-userinfo").map(|h| parse_userinfo(&h)),
        title: header("profile-title").and_then(|h| decode_title(&h)),
        update_interval: header("profile-update-interval")
            .and_then(|h| h.parse::<u64>().ok())
            .filter(|h| *h > 0)
            .map(|hours| Duration::from_secs(hours.saturating_mul(3600))),
        web_page_url: header("profile-web-page-url"),
        support_url: header("support-url"),
        new_url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const UUID: &str = "2b1e4a3c-6f7d-4e8a-9b0c-1d2e3f4a5b6c";

    #[test]
    fn userinfo_parsing_and_fraction() {
        let u = parse_userinfo("upload=100; download=300; total=1000; expire=1700000000");
        assert_eq!(u.upload, Some(100));
        assert_eq!(u.used(), Some(400));
        assert!((u.fraction_used().unwrap() - 0.4).abs() < 1e-9);
        assert_eq!(u.expire, Some(1_700_000_000));
        let empty = parse_userinfo("garbage");
        assert_eq!(empty.used(), None);
        assert_eq!(empty.fraction_used(), None);
    }

    #[test]
    fn body_decoding() {
        let links = format!(
            "vless://{UUID}@a.example:443?security=none#A\nvless://{UUID}@b.example:443?security=none#B\n"
        );
        assert_eq!(decode_body(&links).unwrap(), links.trim());
        let b64 = STANDARD.encode(&links);
        // Line-wrapped base64 must also work.
        let wrapped: String = b64
            .as_bytes()
            .chunks(20)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(decode_body(&wrapped).unwrap(), links);
        assert_eq!(decode_body(&URL_SAFE_NO_PAD.encode(&links)).unwrap(), links);
        assert!(matches!(
            decode_body("proxies:\n  - name: x\n"),
            Err(Error::ClashYaml)
        ));
        assert!(matches!(
            decode_body(&STANDARD.encode("proxies:\n  - name: x\n")),
            Err(Error::ClashYaml)
        ));
        assert!(matches!(decode_body(""), Err(Error::Subscription(_))));
        assert!(matches!(
            decode_body("hello world"),
            Err(Error::Subscription(_))
        ));
    }

    #[test]
    fn title_decoding() {
        assert_eq!(decode_title("My Sub").as_deref(), Some("My Sub"));
        assert_eq!(
            decode_title(&format!("base64:{}", STANDARD.encode("Olá"))).as_deref(),
            Some("Olá")
        );
        assert_eq!(decode_title(""), None);
        assert_eq!(decode_title("base64:"), None);
        assert_eq!(
            decode_title(&format!("base64:{}", STANDARD.encode("My\n\u{202e}Sub"))).as_deref(),
            Some("MySub")
        );
        assert_eq!(
            decode_title(&"t".repeat(700)).map(|t| t.len()),
            Some(crate::links::MAX_NAME_CHARS)
        );
    }

    /// Minimal one-shot HTTP server returning `response` verbatim.
    async fn serve_once(response: String) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            sock.write_all(response.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
        });
        port
    }

    #[tokio::test]
    async fn fetch_reads_headers_and_links() {
        crate::init_crypto();
        let links = format!(
            "vless://{UUID}@a.example:443?security=none#A\ntrojan://pw@b.example:443#B\nvless://broken\n"
        );
        let body = STANDARD.encode(&links);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nsubscription-userinfo: upload=1; download=2; total=10; expire=99\r\nprofile-title: base64:{}\r\nprofile-update-interval: 12\r\nprofile-web-page-url: https://panel.example\r\nsupport-url: https://t.me/x\r\nConnection: close\r\n\r\n{}",
            body.len(),
            STANDARD.encode("Painel"),
            body
        );
        let port = serve_once(resp).await;
        let client = reqwest::Client::builder()
            .user_agent("Obscure/test")
            .build()
            .unwrap();
        let f = fetch(&client, &format!("http://127.0.0.1:{port}/sub"))
            .await
            .unwrap();
        assert_eq!(f.servers.len(), 2);
        assert_eq!(f.failed, vec!["vless://broken".to_owned()]);
        assert_eq!(f.title.as_deref(), Some("Painel"));
        assert_eq!(f.user_info.unwrap().total, Some(10));
        assert_eq!(f.update_interval, Some(Duration::from_secs(12 * 3600)));
        assert_eq!(f.web_page_url.as_deref(), Some("https://panel.example"));
        assert_eq!(f.support_url.as_deref(), Some("https://t.me/x"));
        assert_eq!(f.new_url, None);
    }

    /// Serves the responses built by `make(port)`, one per connection, in order.
    async fn serve_seq(make: impl FnOnce(u16) -> Vec<String>) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let responses = make(port);
        tokio::spawn(async move {
            for response in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                sock.write_all(response.as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
            }
        });
        port
    }

    fn redirect(status: &str, port: u16, path: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nLocation: http://127.0.0.1:{port}{path}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    fn links_ok() -> String {
        let body = format!("vless://{UUID}@a.example:443?security=none#A\n");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    async fn fetch_after(chain: &'static [&'static str]) -> Result<Fetched> {
        crate::init_crypto();
        let port = serve_seq(|port| {
            let mut v: Vec<String> = chain
                .iter()
                .enumerate()
                .map(|(i, status)| redirect(status, port, &format!("/hop{}", i + 1)))
                .collect();
            v.push(links_ok());
            v
        })
        .await;
        let client = crate::http_client("Obscure/test");
        fetch(&client, &format!("http://127.0.0.1:{port}/sub")).await
    }

    #[tokio::test]
    async fn only_permanent_redirects_replace_the_url() {
        let f = fetch_after(&["302 Found"]).await.unwrap();
        assert_eq!(f.new_url, None, "temporary redirect");
        let f = fetch_after(&["307 Temporary Redirect"]).await.unwrap();
        assert_eq!(f.new_url, None, "temporary redirect");
        let f = fetch_after(&["301 Moved Permanently", "302 Found"])
            .await
            .unwrap();
        assert_eq!(f.new_url, None, "mixed chain");
        let f = fetch_after(&["301 Moved Permanently"]).await.unwrap();
        assert!(f.new_url.unwrap().ends_with("/hop1"));
        let f = fetch_after(&["308 Permanent Redirect", "301 Moved Permanently"])
            .await
            .unwrap();
        assert!(f.new_url.unwrap().ends_with("/hop2"));
    }

    #[tokio::test]
    async fn redirect_chains_are_limited() {
        let err = fetch_after(&["302 Found"; 6]).await.unwrap_err();
        assert!(
            matches!(err, Error::Http(ref e) if e.is_redirect()),
            "{err:?}"
        );
        assert!(fetch_after(&["302 Found"; 5]).await.is_ok());
    }

    #[test]
    fn moved_permanently_header_cannot_downgrade() {
        let https = Url::parse("https://a.example/sub?token=1").unwrap();
        assert_eq!(acceptable_new_url(&https, "http://a.example/sub"), None);
        assert_eq!(acceptable_new_url(&https, "not a url"), None);
        assert_eq!(acceptable_new_url(&https, https.as_str()), None);
        assert!(acceptable_new_url(&https, "https://b.example/sub").is_some());
    }

    #[tokio::test]
    async fn oversized_bodies_are_refused() {
        crate::init_crypto();
        let client = crate::http_client("Obscure/test");
        // Announced size over the limit: refused before reading.
        let port = serve_once(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\nvless://",
            MAX_BODY_SIZE + 1
        ))
        .await;
        let err = fetch(&client, &format!("http://127.0.0.1:{port}/"))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Subscription(m) if m.contains("too large")),
            "{err:?}"
        );
        // No length announced: the stream is cut at the limit.
        let body = "a".repeat(MAX_BODY_SIZE + 1024);
        let port = serve_once(format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}"
        ))
        .await;
        let err = fetch(&client, &format!("http://127.0.0.1:{port}/"))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Subscription(m) if m.contains("too large")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn raw_utf8_title_and_huge_numbers() {
        crate::init_crypto();
        let body = format!("vless://{UUID}@a.example:443?security=none#A\n");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nprofile-title: Assinatura São Paulo\r\nprofile-update-interval: {}\r\nsubscription-userinfo: upload={}; download={}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
            u64::MAX,
            u64::MAX,
            u64::MAX
        );
        let port = serve_once(resp).await;
        let client = crate::http_client("Obscure/test");
        let f = fetch(&client, &format!("http://127.0.0.1:{port}/"))
            .await
            .unwrap();
        assert_eq!(f.title.as_deref(), Some("Assinatura São Paulo"));
        assert_eq!(f.update_interval, Some(Duration::from_secs(u64::MAX)));
        assert_eq!(f.user_info.unwrap().used(), Some(u64::MAX));
    }

    #[tokio::test]
    async fn fetch_reports_clash_yaml() {
        crate::init_crypto();
        let body = "proxies:\n  - name: x\n";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let port = serve_once(resp).await;
        let client = reqwest::Client::new();
        let err = fetch(&client, &format!("http://127.0.0.1:{port}/"))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::ClashYaml));
    }

    #[tokio::test]
    async fn subscription_without_servers_is_refused() {
        crate::init_crypto();
        let client = crate::http_client("Obscure/test");
        for body in ["", "vless://broken\nhttps://panel.example\n"] {
            let port = serve_once(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ))
            .await;
            let result = fetch(&client, &format!("http://127.0.0.1:{port}/")).await;
            assert!(
                matches!(result, Err(Error::Subscription(_))),
                "{body:?}: {result:?}"
            );
        }
    }
}
