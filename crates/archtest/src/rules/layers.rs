use std::collections::BTreeMap;

use super::Findings;
use crate::code::Code;
use crate::module;
use crate::project::{Reference, Target};
use crate::report::Evidence;
use crate::{ArchTestError, Rule};

const SHARED: [&str; 3] = ["state", "routes", "handlers"];

fn internal_edges(code: &Code) -> impl Iterator<Item = (&Reference, &str)> {
    code.references
        .iter()
        .filter_map(|reference| match &reference.target {
            Some(Target::Internal(target))
                if !reference.declares_module && *target != reference.source =>
            {
                Some((reference, target.as_str()))
            }
            _ => None,
        })
}

fn evidence(reference: &Reference) -> Evidence {
    Evidence {
        file: reference.source.clone(),
        line: reference.line,
        path: reference.path.clone(),
    }
}

pub(super) fn routes_are_the_edge(
    code: &Code,
    findings: &mut Findings,
) -> Result<(), ArchTestError> {
    if !code.files.iter().any(|file| module::is_edge(file)) {
        return Err(ArchTestError::NoEdgeModule);
    }
    for (reference, target) in internal_edges(code) {
        let source = reference.source.as_str();
        let exempt = code.crate_roots.contains(source) || module::top(source) == "fuzzing";
        if !exempt
            && !module::is_edge(source)
            && module::is_edge(target)
            && !module::mounts(source, target)
        {
            findings.add(Rule::RoutesAreTheEdge, source, target, evidence(reference));
        }
    }
    Ok(())
}

pub(super) fn no_mutual_modules(code: &Code, findings: &mut Findings) {
    let mut edges = BTreeMap::new();
    for (reference, target) in internal_edges(code) {
        let layered =
            |file: &str| !code.crate_roots.contains(file) && !SHARED.contains(&module::top(file));
        let from = module::top(&reference.source);
        let to = module::top(target);
        if from != to && layered(&reference.source) && layered(target) {
            edges.entry((from, to)).or_insert(reference);
        }
    }
    for (&(from, to), &forward) in &edges {
        if from < to
            && let Some(&backward) = edges.get(&(to, from))
        {
            let pair = [evidence(forward), evidence(backward)];
            findings.add_pair(Rule::NoMutualModules, from, to, pair);
        }
    }
}
