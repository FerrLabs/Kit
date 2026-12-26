use super::Fixture;
use crate::Rule;

#[test]
fn default_and_get_shortcuts_are_flagged() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a; mod b; mod c;"),
        (
            "src/a.rs",
            "use reqwest::Client;\nfn build() { Client::default(); }",
        ),
        ("src/b.rs", "fn fetch() { let _ = reqwest::get(\"u\"); }"),
        ("src/c.rs", "use reqwest::get as fetch;"),
    ]);
    assert_eq!(
        fixture.found(Rule::HttpClientsHaveTimeouts),
        [
            "src/a.rs -> reqwest::Client::default",
            "src/b.rs -> reqwest::get",
            "src/c.rs -> reqwest::get",
        ]
    );
}

#[test]
fn blocking_clients_are_allowed() {
    let fixture = Fixture::new(&[
        ("src/lib.rs", "mod a; mod b;"),
        (
            "src/a.rs",
            "use reqwest::blocking::Client;\nfn build() { Client::new(); }",
        ),
        (
            "src/b.rs",
            "fn build() { reqwest::blocking::Client::default(); reqwest::blocking::get(\"u\"); }",
        ),
    ]);
    assert_eq!(
        fixture.found(Rule::HttpClientsHaveTimeouts),
        Vec::<String>::new()
    );
}
