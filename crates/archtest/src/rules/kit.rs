use std::collections::BTreeMap;

use super::Findings;
use crate::Rule;
use crate::code::Code;
use crate::module;
use crate::project::Target;
use crate::report::Evidence;

const WRAPPED: [&str; 3] = ["tracing_subscriber", "aes_gcm", "argon2"];

pub(super) fn dependencies(code: &Code, findings: &mut Findings) {
    for reference in &code.references {
        if let Some(Target::External(name)) = &reference.target
            && WRAPPED.contains(&name.as_str())
        {
            let evidence = Evidence {
                file: reference.source.clone(),
                line: reference.line,
                path: reference.path.clone(),
            };
            findings.add(Rule::KitDependencies, &reference.source, name, evidence);
        }
    }
}

fn required_crate(module: &str) -> Option<&'static str> {
    match module {
        "ssrf" | "net_guard" => Some("ferrlabs_http"),
        "rate_limit" | "limiter" | "client_ip" => Some("ferrlabs_ratelimit"),
        _ => None,
    }
}

pub(super) fn modules(code: &Code, findings: &mut Findings) {
    let mut reimplemented = BTreeMap::new();
    for file in &code.files {
        let segments = module::segments(file);
        let outermost = segments
            .iter()
            .take_while(|name| !module::is_edge_name(name))
            .enumerate()
            .find_map(|(depth, name)| Some((depth, required_crate(name)?)));
        if let Some((depth, required)) = outermost {
            let root = reimplemented
                .entry(segments[..=depth].to_vec())
                .or_insert((file, required));
            if segments.len() == depth + 1 {
                root.0 = file;
            }
        }
    }
    for (prefix, (file, required)) in reimplemented {
        let uses_kit = code.references.iter().any(|reference| {
            module::segments(&reference.source).starts_with(&prefix)
                && matches!(&reference.target, Some(Target::External(name)) if name == required)
        });
        if !uses_kit {
            let evidence = Evidence {
                file: file.clone(),
                line: 1,
                path: prefix.join("::"),
            };
            findings.add(Rule::KitModules, file, required, evidence);
        }
    }
}
