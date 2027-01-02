use std::ffi::OsString;
use std::path::PathBuf;

use super::{Fixture, MANIFEST, check};
use crate::{ArchTestError, BaselineEntry, Rule};

const BASELINE: &str = "tests/architecture_baseline.txt";

fn fixture() -> Fixture {
    Fixture::new(&[
        ("src/lib.rs", "mod a; mod routes;"),
        ("src/routes.rs", "pub fn list() {}"),
        (
            "src/a.rs",
            "fn read() { let _ = std::env::var(\"A\"); crate::routes::list(); }",
        ),
    ])
}

fn update(ci: bool) -> impl Fn(&str) -> Option<OsString> {
    move |name| match name {
        "ARCHTEST_UPDATE" => Some("1".into()),
        "CI" if ci => Some("true".into()),
        _ => None,
    }
}

#[test]
fn workspace_members_report_member_relative_paths() {
    let fixture = Fixture::empty(PathBuf::from("api"));
    fixture.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"api\", \"other\"]\nresolver = \"3\"\n",
    );
    let package = MANIFEST.replace("[workspace]", "");
    fixture.write("api/Cargo.toml", &package);
    fixture.write("api/src/lib.rs", "mod a;");
    fixture.write(
        "api/src/a.rs",
        "fn read() { let _ = std::env::var(\"A\"); }",
    );
    fixture.write("other/Cargo.toml", &package.replace("fixture", "other"));
    fixture.write("other/src/lib.rs", "mod b;");
    fixture.write(
        "other/src/b.rs",
        "fn read() { let _ = std::env::var(\"B\"); }",
    );
    assert_eq!(
        fixture.found(Rule::ConfigOwnsEnv),
        ["src/a.rs -> std::env::var"]
    );
}

#[test]
fn missing_edge_module_is_an_error_unless_disabled() {
    let fixture = Fixture::new(&[("src/lib.rs", "")]);
    assert!(matches!(
        check(&fixture.arch()),
        Err(ArchTestError::NoEdgeModule)
    ));
    assert!(check(&fixture.arch().without(Rule::RoutesAreTheEdge)).is_ok());
}

#[test]
fn missing_module_file_is_an_error() {
    let fixture = Fixture::new(&[("src/lib.rs", "mod gone;")]);
    assert!(matches!(
        check(&fixture.arch()),
        Err(ArchTestError::Diagnostics(_))
    ));
}

#[test]
fn unreached_file_is_not_an_error() {
    let fixture = Fixture::new(&[("src/lib.rs", ""), ("src/orphan.rs", "pub struct Orphan;")]);
    assert!(check(&fixture.arch().without(Rule::RoutesAreTheEdge)).is_ok());
}

#[test]
fn new_violations_fail_with_location_and_fix() {
    let fixture = fixture();
    let report = check(&fixture.arch()).expect("check");
    assert_eq!(report.new.len(), 2);
    let text = report.to_string();
    assert!(text.contains("src/a.rs:1 std::env::var"), "{text}");
    assert!(text.contains("read it in the config module"), "{text}");
}

#[test]
fn stale_entries_fail() {
    let fixture = fixture();
    fixture.write(BASELINE, "config-owns-env src/gone.rs -> std::env::var\n");
    let report = check(&fixture.arch()).expect("check");
    assert_eq!(
        report.stale,
        [BaselineEntry {
            rule: Rule::ConfigOwnsEnv,
            source: "src/gone.rs".into(),
            subject: "std::env::var".into(),
        }]
    );
    assert!(report.to_string().contains("remove them"));
    let without = fixture.arch().without(Rule::ConfigOwnsEnv);
    assert_eq!(check(&without).expect("check").stale, Vec::new());
}

#[test]
fn update_writes_a_sorted_baseline_that_passes() {
    let fixture = fixture();
    fixture.arch().check_with(update(false)).expect("update");
    assert_eq!(
        fixture.read(BASELINE),
        "config-owns-env src/a.rs -> std::env::var\n\
         routes-are-the-edge src/a.rs -> src/routes.rs\n"
    );
    let report = check(&fixture.arch()).expect("check");
    assert!(report.new.is_empty() && report.stale.is_empty());
    fixture.arch().assert();
}

#[test]
fn update_keeps_entries_of_disabled_rules() {
    let fixture = fixture();
    fixture.write(
        BASELINE,
        "config-owns-env src/gone.rs -> std::env::var\n\
         routes-are-the-edge src/kept.rs -> src/routes.rs\n",
    );
    fixture
        .arch()
        .without(Rule::RoutesAreTheEdge)
        .check_with(update(false))
        .expect("update");
    assert_eq!(
        fixture.read(BASELINE),
        "config-owns-env src/a.rs -> std::env::var\n\
         routes-are-the-edge src/kept.rs -> src/routes.rs\n"
    );
}

#[test]
fn update_is_refused_under_ci() {
    let fixture = fixture();
    assert!(matches!(
        fixture.arch().check_with(update(true)),
        Err(ArchTestError::UpdateUnderCi)
    ));
    assert!(!fixture.root().join(BASELINE).exists());
}

#[test]
fn malformed_baseline_lines_are_errors() {
    let fixture = fixture();
    fixture.write(BASELINE, "\nconfig-owns-env src/a.rs\n");
    assert!(matches!(
        check(&fixture.arch()),
        Err(ArchTestError::Baseline { line: 2, .. })
    ));
}

#[test]
#[should_panic(expected = "new architecture violations")]
fn assert_panics_on_new_violations() {
    fixture().arch().assert();
}
