use super::{Fixture, MANIFEST};
use crate::Rule;

#[test]
fn a_root_package_does_not_check_its_nested_members() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a;"),
        ("src/a.rs", "fn read() { let _ = std::env::var(\"A\"); }"),
        ("other/src/lib.rs", "mod b;"),
        (
            "other/src/b.rs",
            "fn read() { let _ = std::env::var(\"B\"); }",
        ),
    ]);
    fixture.write(
        "Cargo.toml",
        &MANIFEST.replace("[workspace]", "[workspace]\nmembers = [\"other\"]"),
    );
    fixture.write(
        "other/Cargo.toml",
        &MANIFEST
            .replace("fixture", "other")
            .replace("[workspace]", ""),
    );
    assert_eq!(
        fixture.found(Rule::ConfigOwnsEnv),
        ["src/a.rs -> std::env::var"]
    );
}

#[test]
fn a_feature_module_may_mount_its_own_handlers() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod billing; mod audit;"),
        (
            "src/billing/mod.rs",
            "mod handlers; mod service;\nfn router() { handlers::list(); }",
        ),
        ("src/billing/handlers.rs", "pub fn list() {}"),
        (
            "src/billing/service.rs",
            "fn run() { super::handlers::list(); }",
        ),
        ("src/audit.rs", "use crate::billing::handlers::list;"),
    ]);
    assert_eq!(
        fixture.found(Rule::RoutesAreTheEdge),
        [
            "src/audit.rs -> src/billing/handlers.rs",
            "src/billing/service.rs -> src/billing/handlers.rs",
        ]
    );
}

#[test]
fn kit_modules_report_the_outermost_match_and_skip_the_edge() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod rate_limit; mod routes;"),
        ("src/rate_limit/mod.rs", "mod limiter;"),
        ("src/rate_limit/limiter.rs", "pub struct Limiter;"),
        ("src/routes/mod.rs", "mod rate_limit; mod ssrf;"),
        ("src/routes/rate_limit.rs", "pub fn show() {}"),
        ("src/routes/ssrf.rs", "pub fn show() {}"),
    ]);
    assert_eq!(
        fixture.found(Rule::KitModules),
        ["src/rate_limit/mod.rs -> ferrlabs_ratelimit"]
    );
}
