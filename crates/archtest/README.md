# ferrlabs-archtest

Ready-made architecture tests for FerrLabs APIs. Dependencies are extracted from source with
[ArchUnitRust](https://github.com/LukasNiessen/ArchUnitRust); the rules are fixed.

## Adopt

```toml
[dev-dependencies]
ferrlabs-archtest = "0.1"
```

`tests/architecture.rs`:

```rust,ignore
use ferrlabs_archtest::ArchTest;

#[test]
fn architecture() {
    ArchTest::api(env!("CARGO_MANIFEST_DIR")).assert();
}
```

A crate without a `routes` or `handlers` module has to drop that rule:
`.without(ferrlabs_archtest::Rule::RoutesAreTheEdge)`.

## Rules

| Rule | Fails when | Instead |
|---|---|---|
| `routes-are-the-edge` | a module outside `routes`/`handlers` references one inside. Crate roots, `fuzzing` and the modules enclosing the `routes`/`handlers` module are exempt | move the shared item out |
| `config-owns-env` | `std::env::{var,var_os,vars,vars_os}` is used outside `config`, `main`, `lib`, `bin`, `cli`, `migrate` and crate roots | read it in `config` |
| `http-clients-have-timeouts` | `reqwest::Client::new`, `reqwest::Client::default` or `reqwest::get` is used. `reqwest::blocking` is allowed | `ferrlabs_http::trusted_client()` |
| `kit-dependencies` | `tracing_subscriber`, `aes_gcm` or `argon2` is used directly | `ferrlabs-telemetry`, `ferrlabs-crypto`, `ferrlabs-auth` |
| `kit-modules` | a `ssrf`/`net_guard` module does not reference `ferrlabs_http`, or a `rate_limit`/`limiter`/`client_ip` module does not reference `ferrlabs_ratelimit`. Only the outermost such module counts, and none under `routes`/`handlers` | build on the Kit crate |
| `no-mutual-modules` | two top-level modules depend on each other. `state`, `routes`, `handlers` and crate roots are ignored | move the shared part out |

Only sources of the crate under test are checked. Test code is excluded: `#[test]`, `#[cfg(test)]`,
`#[cfg(all(test, ...))]`, on items, statements or expressions, and the files they declare. `#[cfg(any(test, ...))]` counts as production.

## Baseline

`// archunit: ignore` comments and `.archignore` files are rejected: the baseline is the only way to
accept a violation.

Existing violations go in `tests/architecture_baseline.txt`, one per line:

```text
routes-are-the-edge src/ai/apply.rs -> src/routes/issues.rs
no-mutual-modules introspect -> introspect_cache
```

Generate it with `ARCHTEST_UPDATE=1 cargo test --test architecture`. The update is refused when `CI`
is set, and keeps the entries of rules disabled with `.without`. A violation missing from the file
fails, and so does an entry that no longer matches, so the list only shrinks. Entries carry no line
number: a second occurrence of an accepted `source -> subject` pair passes.

## Upgrading

Since archunit 1.1 a path through a `pub use` re-export also depends on the file that defines the
name, so `no-mutual-modules` and other internal-edge rules can report cycles that a facade used to
hide. Such violations are new to your baseline: fix the cycle or accept it with `ARCHTEST_UPDATE=1`.

## Limitations

- References inside macro arguments are seen only when the arguments parse as Rust: `println!("{:?}", std::env::var("A"))` is reported, but the input of text macros such as `stringify!` or `quote!` is skipped.
- Glob imports are not expanded: `use std::env::*;` followed by `var("A")` passes, and so does a
  name a child module picks up through `use super::*;`.
- Re-exports are not followed: after `pub use reqwest::Client;`, `crate::http::Client::new()` passes.
- Shadowing is not modelled: a local item or variable named like an import is read as the import.
- Builders are not inspected: `reqwest::Client::builder().build()` and `ClientBuilder::new().build()`
  pass without a timeout, as does `Client` built through `Default::default()` or a derive.
