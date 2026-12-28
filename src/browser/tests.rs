//! Browser unit tests that do not need a real Chromium binary (policy, egress proxy, image
//! metadata). The real-browser tests live at the bottom and are gated on
//! `LOOPHOLE_BROWSER_TESTS=1`.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::manager::image_dimensions;
use super::net::{resolve_target, BrowserProxy};

fn ports(list: &[u16]) -> HashSet<u16> {
    list.iter().copied().collect()
}

#[tokio::test]
async fn resolve_target_enforces_loopback_allowlist_and_private_blocks() {
    let allowed = ports(&[54225, 51924]);
    // Allowed lab-testnet loopback ports connect to 127.0.0.1:<port>.
    let addr = resolve_target("127.0.0.1", 54225, &allowed).await.unwrap();
    assert_eq!(addr.to_string(), "127.0.0.1:54225");
    let addr = resolve_target("localhost", 51924, &allowed).await.unwrap();
    assert_eq!(addr.to_string(), "127.0.0.1:51924");
    let addr = resolve_target("::1", 54225, &allowed).await.unwrap();
    assert_eq!(addr.to_string(), "127.0.0.1:54225");
    // Workbench (:8787), live node (:7509), arbitrary loopback and private addresses are denied.
    for (host, port) in [
        ("127.0.0.1", 8787u16),
        ("127.0.0.1", 7509),
        ("localhost", 8080),
        ("10.0.0.1", 80),
        ("192.168.1.10", 443),
        ("169.254.169.254", 80),
        ("[::1]", 8787),
    ] {
        let err = resolve_target(host, port, &allowed).await.unwrap_err();
        assert!(
            err.contains("blocked") || err.contains("private") || err.contains("loopback"),
            "{host}:{port} -> {err}"
        );
    }
    // A public literal IP is allowed by the resolution policy.
    let addr = resolve_target("1.1.1.1", 443, &allowed).await.unwrap();
    assert_eq!(addr.to_string(), "1.1.1.1:443");
}

#[tokio::test]
async fn proxy_tunnels_allowed_loopback_and_denies_other_loopback() {
    // Upstream test server: replies to any bytes with a fixed HTTP response.
    let upstream = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    let up_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = upstream.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello").await;
        }
    });
    let allowed = Arc::new(RwLock::new(ports(&[up_port])));
    let proxy = BrowserProxy::start(allowed.clone()).await.unwrap();
    let pport = proxy.port();

    // Allowed loopback port: plain HTTP forward-proxy request is rewritten and reaches upstream.
    let mut c = TcpStream::connect(("127.0.0.1", pport)).await.unwrap();
    c.write_all(format!("GET http://127.0.0.1:{up_port}/test?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nProxy-Connection: keep-alive\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut resp)).await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "allowed request failed: {text}");
    assert!(text.ends_with("hello"), "upstream body missing: {text}");
    up_task.await.unwrap();

    // CONNECT to the allowed port also tunnels (used for WebSockets/HTTPS).
    let upstream2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let up2_port = upstream2.local_addr().unwrap().port();
    let up2_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = upstream2.accept().await {
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let _ = s.write_all(&buf[..n]).await;
        }
    });
    allowed.write().unwrap().insert(up2_port);
    let mut c = TcpStream::connect(("127.0.0.1", pport)).await.unwrap();
    c.write_all(format!("CONNECT 127.0.0.1:{up2_port} HTTP/1.1\r\nHost: 127.0.0.1:{up2_port}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut hdr = [0u8; 39];
    c.read_exact(&mut hdr).await.unwrap();
    assert_eq!(&hdr[..], b"HTTP/1.1 200 Connection Established\r\n\r\n");
    c.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    c.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");
    up2_task.await.unwrap();

    // Disallowed loopback port (:8787-like) gets a 403 and never connects.
    let mut c = TcpStream::connect(("127.0.0.1", pport)).await.unwrap();
    c.write_all(b"CONNECT 127.0.0.1:8787 HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n\r\n").await.unwrap();
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut resp)).await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 403"), "blocked loopback should be 403: {text}");
    assert!(text.contains("loopback target 127.0.0.1:8787 is blocked"), "{text}");

    // Plain HTTP request to the workbench is denied too.
    let mut c = TcpStream::connect(("127.0.0.1", pport)).await.unwrap();
    c.write_all(b"GET http://127.0.0.1:8787/api/health HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n\r\n").await.unwrap();
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut resp)).await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
}

#[test]
fn image_dimensions_parses_png_and_jpeg_headers() {
    // Minimal PNG signature + IHDR chunk (width=640, height=480).
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&[0, 0, 0, 13]);
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&640u32.to_be_bytes());
    png.extend_from_slice(&480u32.to_be_bytes());
    png.extend_from_slice(&[8, 6, 0, 0, 0]);
    assert_eq!(image_dimensions(&png), Some((640, 480)));

    // Minimal JPEG with SOF0 (height=900, width=1440).
    let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08];
    jpg.extend_from_slice(&900u16.to_be_bytes());
    jpg.extend_from_slice(&1440u16.to_be_bytes());
    jpg.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    assert_eq!(image_dimensions(&jpg), Some((1440, 900)));
    assert_eq!(image_dimensions(&[0u8; 4]), None);
}

// ---------------------------------------------------------------------------
// Gated real-browser integration test: needs a Chrome/Chromium binary. Run with
//   LOOPHOLE_BROWSER_TESTS=1 RUSTC_WRAPPER= cargo test --lib browser::tests::real_ -- --ignored --nocapture
// (LOOPHOLE_CHROMIUM_BIN overrides auto-detection; the test uses a throwaway data dir, a
// local loopback HTTP server and calls the manager directly, so it never touches the live
// workbench, `:7509`, or the repository data dir.)
// ---------------------------------------------------------------------------

/// Serve a tiny two-page test app on loopback: `/` (input, button, link, output div, script)
/// and `/next` (second page). Returns the bound port and the accept task (aborted at the end).
async fn spawn_test_site() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = match tokio::time::timeout(Duration::from_secs(3), sock.read(&mut buf)).await {
                    Ok(Ok(n)) => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let html = if path.starts_with("/next") {
                    "<!doctype html><html><head><title>Second Page</title></head><body>\
                     <h1>Second Page</h1><p>You reached the second page.</p>\
                     <a id=\"back\" href=\"/\">Back</a></body></html>"
                } else {
                    "<!doctype html><html><head><title>Browser E2E</title></head><body>\
                     <h1>Browser E2E</h1><form action=\"/next\" method=\"get\">\
                     <input id=\"q\" name=\"q\" placeholder=\"Search\" autocomplete=\"off\">\
                     <button id=\"do\" type=\"button\" onclick=\"document.getElementById('out').textContent='clicked:'+document.getElementById('q').value\">Do it</button>\
                     </form><a id=\"next\" href=\"/next\">Next page</a>\
                     <div id=\"out\"></div></body></html>"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, task)
}

#[tokio::test]
#[ignore = "requires a Chromium/Chrome binary; run with: LOOPHOLE_BROWSER_TESTS=1 RUSTC_WRAPPER= cargo test --lib browser::tests::real_ -- --ignored --nocapture"]
async fn real_browser_launch_navigate_snapshot_click_type_screenshot() {
    if std::env::var("LOOPHOLE_BROWSER_TESTS").as_deref() != Ok("1") {
        eprintln!("skipping: set LOOPHOLE_BROWSER_TESTS=1 to run the real-browser test");
        return;
    }
    let tmp = std::env::temp_dir().join(format!("loophole-browser-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let (site_port, site_task) = spawn_test_site().await;
    // A second loopback listener that is NOT an allowed lab-testnet port: the proxy must block it.
    let blocked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blocked_port = blocked_listener.local_addr().unwrap().port();

    let mut cfg = crate::config::Config::from_env();
    cfg.data_dir = tmp.clone();
    cfg.browser_disabled = false;
    cfg.browser_width = 1000;
    cfg.browser_height = 700;
    if let Ok(bin) = std::env::var("LOOPHOLE_TEST_CHROMIUM_BIN") {
        cfg.chromium_bin = Some(bin);
    }
    let manager = super::manager::BrowserManager::new(&cfg).unwrap();
    manager.set_test_allowed_ports(&[site_port]);

    let info = manager.ensure_operator_session().await.expect("launch shared browser");
    assert_eq!(info.id, "operator");

    // session=operator: the manager allows navigating its own operator session; policy
    // validation lives in the HTTP/tool layers. Loopback site port is allowed by the proxy.
    let base = format!("http://127.0.0.1:{site_port}");
    let nav = manager.navigate("operator", &format!("{base}/"), Some(20_000)).await.unwrap();
    assert_eq!(nav["title"].as_str(), Some("Browser E2E"), "nav={nav}");
    assert_eq!(nav["url"].as_str(), Some(format!("{base}/").as_str()));

    // Snapshot lists interactive elements with eN refs and page text.
    let snap = manager.snapshot("operator", 4000, true).await.unwrap();
    let elements = snap["elements"].as_array().expect("elements array");
    assert!(snap["text"].as_str().unwrap().contains("Browser E2E"), "snapshot={snap}");
    let input_ref = elements
        .iter()
        .find(|e| e["tag"] == "input")
        .and_then(|e| e["ref"].as_str())
        .expect("input element in snapshot")
        .to_string();
    let button_ref = elements
        .iter()
        .find(|e| e["tag"] == "button")
        .and_then(|e| e["ref"].as_str())
        .expect("button element in snapshot")
        .to_string();
    let link_ref = elements
        .iter()
        .find(|e| e["tag"] == "a")
        .and_then(|e| e["ref"].as_str())
        .expect("link element in snapshot")
        .to_string();
    assert!(input_ref.starts_with('e') && button_ref.starts_with('e') && link_ref.starts_with('e'));

    // Type into the input by ref (clears first, no submit) and check the value.
    manager.type_text("operator", &input_ref, "hello", true, false).await.unwrap();
    let val = manager.eval("operator", "document.getElementById('q').value", true).await.unwrap();
    assert_eq!(val["value"], "hello", "eval={val}");

    // Click the button by ref -> onclick handler writes the output div.
    manager.click("operator", Some(&button_ref), None, None, None, None).await.unwrap();
    let out = manager
        .eval("operator", "document.getElementById('out').textContent", true)
        .await
        .unwrap();
    assert_eq!(out["value"], "clicked:hello", "eval={out}");

    // Click the link by ref -> navigation to /next (click settles for navigation).
    let clicked = manager.click("operator", Some(&link_ref), None, None, None, None).await.unwrap();
    assert_eq!(clicked["title"].as_str(), Some("Second Page"), "click={clicked}");
    assert_eq!(clicked["url"].as_str(), Some(format!("{base}/next").as_str()));

    // Eval robustness: expression, async arrow function, and JS exception.
    let sum = manager.eval("operator", "20 + 22", true).await.unwrap();
    assert_eq!(sum["value"], 42, "eval={sum}");
    let async_arrow = manager.eval("operator", "async () => 6 * 7", true).await.unwrap();
    assert_eq!(async_arrow["value"], 42, "eval={async_arrow}");
    assert!(manager.eval("operator", "(() => { throw new Error('boom') })()", true).await.is_err());

    // History: back -> /, forward -> /next, reload -> /next.
    let back = manager.history("operator", "back").await.unwrap();
    assert_eq!(back["url"].as_str(), Some(format!("{base}/").as_str()), "back={back}");
    let fwd = manager.history("operator", "forward").await.unwrap();
    assert_eq!(fwd["url"].as_str(), Some(format!("{base}/next").as_str()), "fwd={fwd}");
    let reload = manager.history("operator", "reload").await.unwrap();
    assert_eq!(reload["title"].as_str(), Some("Second Page"), "reload={reload}");

    // Wait for a selector (already present) and for a missing one (bounded timeout).
    let found = manager.wait("operator", Some("#back"), None, Some(2_000)).await.unwrap();
    assert_eq!(found["found"], true, "wait={found}");
    assert!(manager.wait("operator", Some("#does-not-exist"), None, Some(300)).await.is_err());

    // Screenshot PNG: valid PNG magic and viewport dimensions.
    let shot = manager.screenshot_png("operator", false).await.unwrap();
    assert_eq!(&shot.bytes[..4], b"\x89PNG");
    assert_eq!((shot.width, shot.height), (1000, 700));
    assert!(shot.bytes.len() > 2_000);

    // Egress proxy enforcement: a loopback port that is not an allowed lab-testnet port is
    // blocked (403 block page) even if a server is listening there, and the listening server
    // must NOT receive a connection. Operator policy validation normally rejects this earlier.
    let blocked_url = format!("http://127.0.0.1:{blocked_port}/");
    let res = manager.navigate("operator", &blocked_url, Some(5_000)).await;
    // `goto` resolves to the proxy's 403 page; body text carries the block reason.
    match res {
        Ok(_) => {
            let body = manager.eval("operator", "document.body.innerText", true).await.unwrap();
            assert!(
                body["value"].as_str().unwrap_or("").contains("loophole browser proxy"),
                "expected proxy block page, got {body}"
            );
        }
        Err(e) => {
            let msg = format!("{e:#}");
            assert!(msg.contains("blocked") || msg.contains("navigation"), "unexpected error: {msg}");
        }
    }
    let direct = tokio::time::timeout(Duration::from_millis(300), blocked_listener.accept()).await;
    assert!(direct.is_err(), "blocked listener must not receive a connection through the proxy");

    // JPEG frame for the live view stream: valid JPEG magic + viewport dimensions.
    let frame = manager.screenshot_jpeg("operator", 70).await.unwrap();
    assert_eq!(&frame.bytes[..2], &[0xFF, 0xD8]);
    assert_eq!((frame.width, frame.height), (1000, 700));

    // Agent sessions: per-agent page, listed in status, and closed when the run ends
    // (close_run_sessions keeps the operator page).
    let agent = manager.ensure_agent_session("run_test_1", "agent_test_1", "worker").await.unwrap();
    assert_eq!(agent.id, "agent:agent_test_1");
    let agent_nav = manager.navigate("agent:agent_test_1", &format!("{base}/"), Some(20_000)).await.unwrap();
    assert_eq!(agent_nav["title"].as_str(), Some("Browser E2E"), "agent nav={agent_nav}");
    let st = manager.status().await;
    let ids: Vec<&str> = st["sessions"].as_array().unwrap().iter().filter_map(|s| s["id"].as_str()).collect();
    assert!(ids.contains(&"agent:agent_test_1") && ids.contains(&"operator"), "sessions={ids:?}");
    // Another run's agent session is not touched.
    let other = manager.ensure_agent_session("run_test_2", "agent_test_2", "reverse").await.unwrap();
    assert_eq!(other.id, "agent:agent_test_2");
    assert_eq!(manager.close_run_sessions("run_test_1").await, 1);
    let st = manager.status().await;
    let ids: Vec<&str> = st["sessions"].as_array().unwrap().iter().filter_map(|s| s["id"].as_str()).collect();
    assert!(ids.contains(&"operator") && ids.contains(&"agent:agent_test_2") && !ids.contains(&"agent:agent_test_1"), "after cleanup sessions={ids:?}");
    assert_eq!(manager.close_run_sessions("run_test_2").await, 1);

    // Close the session (operator can be recreated) then shut the browser down.
    manager.close_session("operator").await.unwrap();
    let recreated = manager.ensure_operator_session().await.unwrap();
    assert_eq!(recreated.id, "operator");
    manager.shutdown().await;

    site_task.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}
