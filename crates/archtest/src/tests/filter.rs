use super::Fixture;
use crate::Rule;

const READ: &str = "fn read() { let _ = std::env::var(\"A\"); }";

#[test]
fn inline_test_code_is_ignored() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a; mod b;"),
        (
            "src/a.rs",
            "#[cfg(test)]\nmod tests {\n    fn read() { let _ = std::env::var(\"A\"); }\n}\n\
             #[cfg(all(test, unix))]\nfn unix() { let _ = std::env::var(\"A\"); }\n\
             #[test]\nfn case() { let _ = std::env::var(\"A\"); }\n\
             struct S;\nimpl S {\n    #[cfg(test)]\n    fn helper() { let _ = std::env::var(\"A\"); }\n}\n",
        ),
        (
            "src/b.rs",
            "#![cfg(test)]\nfn read() { let _ = std::env::var(\"A\"); }",
        ),
    ]);
    assert_eq!(fixture.found(Rule::ConfigOwnsEnv), Vec::<String>::new());
}

#[test]
fn outlined_test_modules_and_their_children_are_ignored() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a;"),
        ("src/a.rs", "#[cfg(test)]\nmod tests;"),
        (
            "src/a/tests.rs",
            "mod helpers;\nfn read() { let _ = std::env::var(\"A\"); }",
        ),
        ("src/a/tests/helpers.rs", READ),
    ]);
    assert_eq!(fixture.found(Rule::ConfigOwnsEnv), Vec::<String>::new());
}

#[test]
fn any_test_configuration_stays_production() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a;"),
        (
            "src/a.rs",
            "#[cfg(any(test, unix))]\nfn read() { let _ = std::env::var(\"A\"); }",
        ),
    ]);
    assert_eq!(
        fixture.found(Rule::ConfigOwnsEnv),
        ["src/a.rs -> std::env::var"]
    );
}

#[test]
fn references_inside_macro_arguments_are_detected() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a;"),
        (
            "src/a.rs",
            "fn read() { println!(\"{:?}\", std::env::var(\"A\")); }",
        ),
    ]);
    assert_eq!(
        fixture.found(Rule::ConfigOwnsEnv),
        ["src/a.rs -> std::env::var"]
    );
}
