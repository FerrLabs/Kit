use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header::CONTENT_LENGTH},
    middleware::from_fn_with_state,
    routing::any,
};
use ferrlabs_middleware::demo::{
    DemoConfig, DemoGuard, DenyRule, MemoryWriteBudget, WriteBudget, demo_guard, demo_reset_allowed,
};
use tower::ServiceExt;

const ORG_HEADER: &str = "x-org";

fn app(config: DemoConfig) -> Router {
    let guard = DemoGuard::new(config, |req| {
        req.headers()
            .get(ORG_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    });
    Router::new()
        .route(
            "/{*path}",
            any(|body: String| async move { body.len().to_string() }),
        )
        .layer(from_fn_with_state(guard, demo_guard))
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    org: Option<&str>,
    body: Vec<u8>,
) -> StatusCode {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(org) = org {
        builder = builder.header(ORG_HEADER, org);
    }
    let req = builder.body(Body::from(body)).unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

fn methods() -> [Method; 6] {
    [
        Method::GET,
        Method::HEAD,
        Method::POST,
        Method::PUT,
        Method::PATCH,
        Method::DELETE,
    ]
}

fn is_write(m: &Method) -> bool {
    matches!(
        *m,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

#[test]
fn budget_grants_exactly_limit_per_org_and_never_after_refusal() {
    for limit in 0..6u32 {
        for pattern in 0..64u32 {
            let budget = MemoryWriteBudget::new(limit);
            let mut granted = [0u32; 2];
            let mut refused = [false; 2];
            for step in 0..12 {
                let org = ((pattern >> (step % 6)) & 1) as usize;
                let ok = budget.try_consume(if org == 0 { "a" } else { "b" });
                if ok {
                    assert!(!refused[org]);
                    granted[org] += 1;
                } else {
                    refused[org] = true;
                }
                assert!(granted[org] <= limit);
            }
            for org in 0..2 {
                if refused[org] {
                    assert_eq!(granted[org], limit);
                }
            }
        }
    }
}

#[test]
fn budget_is_exact_under_concurrency() {
    for limit in [0u32, 1, 7, 50] {
        let budget = Arc::new(MemoryWriteBudget::new(limit));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let budget = Arc::clone(&budget);
                std::thread::spawn(move || (0..20).filter(|_| budget.try_consume("org")).count())
            })
            .collect();
        let total: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(total, limit as usize);
    }
}

#[tokio::test]
async fn body_passes_iff_within_limit() {
    for limit in 0..6usize {
        let app = app(DemoConfig::new(true)
            .max_body_bytes(limit)
            .write_budget(u32::MAX));
        for len in 0..limit + 4 {
            for method in methods() {
                let expected = if len <= limit {
                    StatusCode::OK
                } else {
                    StatusCode::PAYLOAD_TOO_LARGE
                };
                assert_eq!(
                    send(&app, method, "/x", Some("a"), vec![b'a'; len]).await,
                    expected
                );
            }
        }
    }
}

#[tokio::test]
async fn declared_length_over_limit_is_rejected_whatever_the_real_body() {
    for limit in 0..5usize {
        let app = app(DemoConfig::new(true).max_body_bytes(limit));
        for declared in 0..limit + 4 {
            let actual = declared.min(limit);
            let req = Request::builder()
                .method(Method::POST)
                .uri("/x")
                .header(CONTENT_LENGTH, declared.to_string())
                .body(Body::from(vec![b'a'; actual]))
                .unwrap();
            let status = app.clone().oneshot(req).await.unwrap().status();
            if declared > limit {
                assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
            } else {
                assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE);
            }
        }
    }
}

#[tokio::test]
async fn only_accepted_writes_consume_budget_and_reads_are_free() {
    for limit in 0..4u32 {
        for seq in 0..256u32 {
            let app = app(DemoConfig::new(true)
                .write_budget(limit)
                .max_body_bytes(2)
                .deny(DenyRule::any_method("/blocked/**")));
            let mut used = 0u32;
            for step in 0..4 {
                let op = (seq >> (step * 2)) & 3;
                let (method, path, body) = match op {
                    0 => (Method::POST, "/x", vec![]),
                    1 => (Method::GET, "/x", vec![]),
                    2 => (Method::DELETE, "/blocked/a", vec![]),
                    _ => (Method::PUT, "/x", vec![b'a'; 3]),
                };
                let status = send(&app, method.clone(), path, Some("a"), body).await;
                match op {
                    0 => {
                        if used < limit {
                            assert_eq!(status, StatusCode::OK);
                            used += 1;
                        } else {
                            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
                        }
                    }
                    1 => assert_eq!(status, StatusCode::OK),
                    2 => assert_eq!(status, StatusCode::FORBIDDEN),
                    _ => assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE),
                }
            }
        }
    }
}

#[tokio::test]
async fn disabled_guard_passes_every_request() {
    let app = app(DemoConfig::new(false)
        .write_budget(0)
        .max_body_bytes(0)
        .deny(DenyRule::any_method("/**")));
    for method in methods() {
        for len in [0usize, 1, 100] {
            for org in [None, Some("a")] {
                assert_eq!(
                    send(&app, method.clone(), "/x/y", org, vec![b'a'; len]).await,
                    StatusCode::OK
                );
            }
        }
    }
}

#[tokio::test]
async fn writes_without_org_are_not_budgeted_and_reads_never_are() {
    let app = app(DemoConfig::new(true).write_budget(0));
    for method in methods() {
        let expected = if is_write(&method) {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::OK
        };
        assert_eq!(
            send(&app, method.clone(), "/x", Some("a"), vec![]).await,
            expected
        );
        assert_eq!(send(&app, method, "/x", None, vec![]).await, StatusCode::OK);
    }
}

#[test]
#[ignore = "child process probe spawned by the DEMO_MODE sweep"]
fn demo_mode_child_probe() {
    let Ok(expect) = std::env::var("DEMO_PROBE_EXPECT") else {
        return;
    };
    let expect = expect == "1";
    assert_eq!(demo_reset_allowed().is_ok(), expect);
    assert_eq!(DemoConfig::from_env().enabled, expect);
}

fn probe(value: Option<&str>, expect: bool) {
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "demo_mode_child_probe",
        "--ignored",
        "--test-threads=1",
    ])
    .env("DEMO_PROBE_EXPECT", if expect { "1" } else { "0" })
    .env_remove("DEMO_MODE");
    if let Some(value) = value {
        cmd.env("DEMO_MODE", value);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{value:?} {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "{value:?}"
    );
}

#[test]
fn demo_reset_allowed_only_for_true_in_any_case_with_surrounding_whitespace() {
    for mask in 0..16u32 {
        let word: String = "true"
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if mask >> i & 1 == 1 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        for (pre, post) in [("", ""), (" ", ""), ("", "\t"), (" \n", " ")] {
            probe(Some(&format!("{pre}{word}{post}")), true);
        }
    }
    for value in [
        "", " ", "false", "1", "yes", "on", "truee", "tru", "t rue", "true1", "xtrue", "TRUEtrue",
        "ture",
    ] {
        probe(Some(value), false);
    }
    probe(None, false);
}

fn seq(n: usize, len: usize, base: usize) -> Vec<usize> {
    let mut n = n;
    (0..len)
        .map(|_| {
            let d = n % base;
            n /= base;
            d
        })
        .collect()
}

fn glob_expected(pat: &[usize], globstar: bool, path: &[usize]) -> bool {
    let length_ok = if globstar {
        path.len() >= pat.len()
    } else {
        path.len() == pat.len()
    };
    length_ok && pat.iter().zip(path).all(|(p, s)| *p == 2 || p == s)
}

#[tokio::test]
async fn deny_rule_blocks_exactly_the_paths_its_glob_describes() {
    const PAT: [&str; 3] = ["a", "b", "*"];
    const SEG: [&str; 2] = ["a", "b"];
    let mut paths = Vec::new();
    for (slen, count) in [(0usize, 1usize), (1, 2), (2, 4), (3, 8)] {
        for n in 0..count {
            let segs = seq(n, slen, 2);
            for (doubled, trailing) in [(false, false), (true, false), (false, true)] {
                let mut path = String::new();
                for (i, s) in segs.iter().enumerate() {
                    path.push('/');
                    if doubled && i > 0 {
                        path.push('/');
                    }
                    path.push_str(SEG[*s]);
                }
                if trailing || path.is_empty() {
                    path.push('/');
                }
                paths.push((segs.clone(), path));
            }
        }
    }
    for (plen, count) in [(0usize, 1usize), (1, 3), (2, 9), (3, 27)] {
        for n in 0..count {
            let pat = seq(n, plen, 3);
            for globstar in [false, true] {
                let mut pattern = String::new();
                for p in &pat {
                    pattern.push('/');
                    pattern.push_str(PAT[*p]);
                }
                if globstar {
                    pattern.push_str("/**");
                }
                let any = app(DemoConfig::new(true).deny(DenyRule::any_method(&pattern)));
                let delete_only =
                    app(DemoConfig::new(true).deny(DenyRule::new(Method::DELETE, &pattern)));
                for (segs, path) in &paths {
                    let blocked = glob_expected(&pat, globstar, segs);
                    let status = send(&any, Method::GET, path, None, vec![]).await;
                    assert_eq!(status == StatusCode::FORBIDDEN, blocked, "{pattern} {path}");
                    let status = send(&delete_only, Method::GET, path, None, vec![]).await;
                    assert_ne!(status, StatusCode::FORBIDDEN, "{pattern} {path}");
                    let status = send(&delete_only, Method::DELETE, path, None, vec![]).await;
                    assert_eq!(status == StatusCode::FORBIDDEN, blocked, "{pattern} {path}");
                }
            }
        }
    }
}
