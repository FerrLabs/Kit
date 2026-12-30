use super::{Fixture, check};
use crate::{ArchTestError, Rule};

const ENV: &str = "std::env::var(\"A\")";

#[test]
fn cfg_test_is_honoured_below_item_level() {
    let source = format!(
        "fn statements(mut x: u8) {{
    #[cfg(test)]
    let _ = {ENV};
    #[cfg(test)]
    {{ let _ = {ENV}; }}
    #[cfg(test)]
    {ENV}.ok();
    #[cfg(test)]
    x += {ENV}.map_or(0, |_| 1);
    #[cfg(test)]
    println!(\"{{x}}\", x = std::env::consts::OS);
    match x {{
        #[cfg(test)]
        1 => drop({ENV}),
        _ => {{}}
    }}
}}
struct S;
impl S {{
    #[cfg(test)]
    const A: fn() = || drop({ENV});
}}
trait T {{
    #[cfg(test)]
    const B: fn() = || drop({ENV});
}}
"
    );
    let fixture = Fixture::new(&[("src/lib.rs", "mod a;"), ("src/a.rs", &source)]);
    assert_eq!(fixture.found(Rule::ConfigOwnsEnv), Vec::<String>::new());
}

#[test]
fn production_statements_next_to_test_ones_stay_checked() {
    let source = format!("fn read() {{\n    #[cfg(test)]\n    let _ = 1;\n    let _ = {ENV};\n}}");
    let fixture = Fixture::new(&[("src/lib.rs", "mod a;"), ("src/a.rs", &source)]);
    assert_eq!(
        fixture.found(Rule::ConfigOwnsEnv),
        ["src/a.rs -> std::env::var"]
    );
}

#[test]
fn use_bindings_stay_in_their_module_or_block() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a; mod b; mod env;"),
        ("src/env.rs", "pub fn var() {}"),
        (
            "src/a.rs",
            "use crate::env;\nfn local() { env::var(); }\nmod inner {\n    use std::env;\n    fn dir() { env::current_dir(); }\n}\nfn other() {\n    use std::env;\n    env::current_dir();\n}\nfn again() { env::var(); }",
        ),
        (
            "src/b.rs",
            "use std::env;\nfn read() { env::var(\"A\"); }\nmod inner {\n    use crate::env;\n    fn local() { env::var(); }\n}",
        ),
    ]);
    let report = check(&fixture.arch().without(Rule::RoutesAreTheEdge)).expect("check");
    let lines: Vec<_> = report
        .new
        .iter()
        .filter(|violation| violation.rule == Rule::ConfigOwnsEnv)
        .map(|violation| (violation.source.as_str(), violation.line))
        .collect();
    assert_eq!(lines, [("src/b.rs", 2)]);
}

#[test]
fn ignore_directives_are_rejected() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a;"),
        ("src/a.rs", "\nuse reqwest::Client; // archunit: ignore\n"),
    ]);
    assert!(matches!(
        check(&fixture.arch()),
        Err(ArchTestError::IgnoreDirective { file, line: 2 }) if file == "src/a.rs"
    ));
}

#[test]
fn archignore_files_are_rejected() {
    let fixture = Fixture::new(&[("src/lib.rs", "")]);
    fixture.write(".archignore", "src/**\n");
    assert!(matches!(
        check(&fixture.arch()),
        Err(ArchTestError::IgnoreFile(_))
    ));
}
