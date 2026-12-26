use super::Findings;
use crate::Rule;
use crate::code::Code;
use crate::module;
use crate::report::Evidence;

const ENV_OWNERS: [&str; 6] = ["config", "main", "lib", "bin", "cli", "migrate"];
const ENV_READS: [&str; 4] = [
    "std::env::var",
    "std::env::var_os",
    "std::env::vars",
    "std::env::vars_os",
];

pub(super) fn config_owns_env(code: &Code, findings: &mut Findings) {
    matching(code, Rule::ConfigOwnsEnv, findings, |source, path| {
        !code.crate_roots.contains(source)
            && !ENV_OWNERS.contains(&module::top(source))
            && ENV_READS.contains(&path)
    });
}

pub(super) fn http_clients_have_timeouts(code: &Code, findings: &mut Findings) {
    matching(code, Rule::HttpClientsHaveTimeouts, findings, |_, path| {
        is_unbounded_client(path)
    });
}

fn is_unbounded_client(path: &str) -> bool {
    path == "reqwest::get"
        || (path.starts_with("reqwest::")
            && !path.starts_with("reqwest::blocking::")
            && (path.ends_with("::Client::new") || path.ends_with("::Client::default")))
}

fn matching(
    code: &Code,
    rule: Rule,
    findings: &mut Findings,
    forbidden: impl Fn(&str, &str) -> bool,
) {
    for reference in &code.references {
        if let Some(path) = code.full_path(reference)
            && forbidden(&reference.source, &path)
        {
            let evidence = Evidence {
                file: reference.source.clone(),
                line: reference.line,
                path: reference.path.clone(),
            };
            findings.add(rule, &reference.source, &path, evidence);
        }
    }
}
