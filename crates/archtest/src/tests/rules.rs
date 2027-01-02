use std::fmt::Write as _;
use std::time::{Duration, Instant};

use super::{Fixture, check};
use crate::Rule;

#[test]
fn routes_are_the_edge_flags_every_reference_form() {
    let fixture = Fixture::new(&[
        (
            "src/lib.rs",
            "mod routes; mod by_use; mod by_path; mod by_alias; mod domain;",
        ),
        ("src/routes/mod.rs", "pub mod issues;"),
        ("src/routes/issues.rs", "pub struct Issue; pub fn list() {}"),
        ("src/by_use.rs", "use crate::routes::issues::Issue;"),
        (
            "src/by_path.rs",
            "fn call() { crate::routes::issues::list(); }",
        ),
        (
            "src/by_alias.rs",
            "use crate::routes::issues as api;\nfn call() { api::list(); }",
        ),
        ("src/domain/mod.rs", "mod deep;"),
        (
            "src/domain/deep.rs",
            "fn call() { super::super::routes::issues::list(); }",
        ),
    ]);
    assert_eq!(
        fixture.found(Rule::RoutesAreTheEdge),
        [
            "src/by_alias.rs -> src/routes/issues.rs",
            "src/by_path.rs -> src/routes/issues.rs",
            "src/by_use.rs -> src/routes/issues.rs",
            "src/domain/deep.rs -> src/routes/issues.rs",
        ]
    );
}

#[test]
fn routes_are_the_edge_allows_edge_roots_and_fuzzing() {
    let fixture = Fixture::new(&[
        (
            "src/lib.rs",
            "mod routes; mod handlers; mod fuzzing; mod domain;\nuse crate::routes::router;",
        ),
        (
            "src/routes.rs",
            "pub fn router() { crate::handlers::list(); crate::domain::load(); }",
        ),
        ("src/handlers.rs", "pub fn list() {}"),
        ("src/fuzzing.rs", "fn run() { crate::routes::router(); }"),
        ("src/domain.rs", "pub fn load() {}"),
    ]);
    assert_eq!(fixture.found(Rule::RoutesAreTheEdge), Vec::<String>::new());
}

#[test]
fn config_owns_env_flags_reads_elsewhere() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a; mod b; mod c; mod d; mod e;"),
        (
            "src/a.rs",
            "use std::env::var;\nfn read() { let _ = var(\"A\"); }",
        ),
        ("src/b.rs", "fn read() { let _ = std::env::var_os(\"B\"); }"),
        (
            "src/c.rs",
            "use std::env as process;\nfn read() { process::vars(); }",
        ),
        (
            "src/d.rs",
            "fn read() { use std::env; let _ = env::var(\"D\"); }",
        ),
        ("src/e.rs", "fn read() { std::env::vars_os(); }"),
    ]);
    assert_eq!(
        fixture.found(Rule::ConfigOwnsEnv),
        [
            "src/a.rs -> std::env::var",
            "src/b.rs -> std::env::var_os",
            "src/c.rs -> std::env::vars",
            "src/d.rs -> std::env::var",
            "src/e.rs -> std::env::vars_os",
        ]
    );
}

#[test]
fn config_owns_env_allows_owners_and_local_env_modules() {
    let read = "pub fn read() { let _ = std::env::var(\"A\"); }";
    let fixture = Fixture::new(&[
        (
            "src/lib.rs",
            "mod config; mod cli; mod migrate; mod env; mod user;",
        ),
        ("src/main.rs", read),
        ("build.rs", read),
        ("src/config.rs", "mod nested;"),
        ("src/config/nested.rs", read),
        ("src/cli.rs", read),
        ("src/migrate.rs", read),
        (
            "src/env.rs",
            "pub fn var() {}\npub fn dir() { let _ = std::env::current_dir(); }",
        ),
        ("src/user.rs", "use crate::env;\nfn read() { env::var(); }"),
    ]);
    assert_eq!(fixture.found(Rule::ConfigOwnsEnv), Vec::<String>::new());
}

#[test]
fn http_clients_without_timeouts_are_flagged() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a; mod b; mod c; mod d;"),
        (
            "src/a.rs",
            "use reqwest::Client;\nfn build() { Client::new(); }",
        ),
        ("src/b.rs", "fn build() { reqwest::Client::new(); }"),
        (
            "src/c.rs",
            "use reqwest::Client as Http;\nfn build() { Http::new(); }",
        ),
        (
            "src/d.rs",
            "use reqwest as web;\nfn build() { web::Client::new(); }",
        ),
    ]);
    let client = "reqwest::Client::new";
    assert_eq!(
        fixture.found(Rule::HttpClientsHaveTimeouts),
        ["a", "b", "c", "d"].map(|name| format!("src/{name}.rs -> {client}"))
    );
}

#[test]
fn built_and_foreign_http_clients_are_allowed() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a; mod local;"),
        (
            "src/a.rs",
            "use crate::local::Client;\nfn build() { Client::new(); reqwest::Client::builder(); }",
        ),
        ("src/local.rs", "pub struct Client;"),
    ]);
    assert_eq!(
        fixture.found(Rule::HttpClientsHaveTimeouts),
        Vec::<String>::new()
    );
}

#[test]
fn kit_dependencies_are_flagged() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod logs; mod seal; mod password;"),
        ("src/logs.rs", "fn init() { tracing_subscriber::fmt(); }"),
        ("src/seal.rs", "use aes_gcm::Aes256Gcm as Cipher;"),
        (
            "src/password.rs",
            "fn hash() { argon2::Argon2::default(); }",
        ),
    ]);
    assert_eq!(
        fixture.found(Rule::KitDependencies),
        [
            "src/logs.rs -> tracing_subscriber",
            "src/password.rs -> argon2",
            "src/seal.rs -> aes_gcm",
        ]
    );
}

#[test]
fn local_modules_named_like_kit_dependencies_are_allowed() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod security; mod user;"),
        ("src/security.rs", "pub mod argon2 { pub fn hash() {} }"),
        (
            "src/user.rs",
            "fn hash() { crate::security::argon2::hash(); }",
        ),
    ]);
    assert_eq!(fixture.found(Rule::KitDependencies), Vec::<String>::new());
}

#[test]
fn kit_modules_must_build_on_kit() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod ssrf; mod rate_limit; mod net;"),
        ("src/ssrf.rs", "pub fn guard() {}"),
        ("src/rate_limit/mod.rs", "mod bucket;"),
        ("src/rate_limit/bucket.rs", "pub struct Bucket;"),
        ("src/net.rs", "mod client_ip;"),
        ("src/net/client_ip.rs", "pub fn extract() {}"),
    ]);
    assert_eq!(
        fixture.found(Rule::KitModules),
        [
            "src/net/client_ip.rs -> ferrlabs_ratelimit",
            "src/rate_limit/mod.rs -> ferrlabs_ratelimit",
            "src/ssrf.rs -> ferrlabs_http",
        ]
    );
}

#[test]
fn kit_modules_referencing_kit_are_allowed() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod net_guard; mod limiter;"),
        ("src/net_guard.rs", "pub use ferrlabs_http::trusted_client;"),
        ("src/limiter/mod.rs", "mod bucket;"),
        ("src/limiter/bucket.rs", "use ferrlabs_ratelimit::Limiter;"),
    ]);
    assert_eq!(fixture.found(Rule::KitModules), Vec::<String>::new());
}

#[test]
fn mutual_top_level_modules_are_flagged_with_both_locations() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod introspect; mod introspect_cache;"),
        (
            "src/introspect.rs",
            "use crate::introspect_cache::Cache;\npub struct Token;",
        ),
        (
            "src/introspect_cache.rs",
            "pub struct Cache;\nfn get(_: super::introspect::Token) {}",
        ),
    ]);
    let report = check(&fixture.arch().without(Rule::RoutesAreTheEdge)).expect("check");
    assert_eq!(report.new.len(), 1);
    assert_eq!(report.new[0].source, "introspect");
    assert_eq!(report.new[0].subject, "introspect_cache");
    let text = report.to_string();
    assert!(text.contains("src/introspect.rs:1"), "{text}");
    assert!(text.contains("src/introspect_cache.rs:2"), "{text}");
}

#[test]
fn one_way_and_shared_dependencies_are_not_mutual() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a; mod b; mod state;\npub use a::A;"),
        (
            "src/a.rs",
            "pub struct A; use crate::b::B; use crate::state::State;",
        ),
        ("src/b.rs", "pub struct B;"),
        ("src/state.rs", "pub struct State; use crate::a::A;"),
    ]);
    assert_eq!(fixture.found(Rule::NoMutualModules), Vec::<String>::new());
}

#[test]
fn a_cycle_through_a_pub_use_facade_is_mutual() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a; mod b;\npub use a::A;"),
        ("src/a.rs", "pub struct A; use crate::b::B;"),
        ("src/b.rs", "pub struct B; use crate::A;"),
    ]);
    assert_eq!(fixture.found(Rule::NoMutualModules), ["a -> b"]);
}

#[test]
fn dense_module_graphs_are_checked_quickly() {
    let fixture = Fixture::new(&[]);
    let mut root = String::new();
    for module in 0..25 {
        writeln!(root, "mod m{module};").expect("write");
        let mut source = String::from("pub struct T;\n");
        for other in (0..25).filter(|other| *other != module) {
            writeln!(source, "use crate::m{other}::T as T{other};").expect("write");
        }
        fixture.write(&format!("src/m{module}.rs"), &source);
    }
    fixture.write("src/lib.rs", &root);

    let started = Instant::now();
    assert_eq!(fixture.found(Rule::NoMutualModules).len(), 300);
    assert!(started.elapsed() < Duration::from_secs(10));
}
