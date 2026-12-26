mod calls;
mod kit;
mod layers;

use std::collections::{BTreeMap, BTreeSet};

use crate::code::Code;
use crate::report::{Evidence, Violation};
use crate::{ArchTestError, Rule};

#[derive(Debug, Default)]
pub(crate) struct Findings(BTreeMap<(Rule, String, String), Vec<Evidence>>);

impl Findings {
    fn add(&mut self, rule: Rule, source: &str, subject: &str, evidence: Evidence) {
        let found = self
            .0
            .entry((rule, source.to_owned(), subject.to_owned()))
            .or_default();
        if found.is_empty() {
            found.push(evidence);
        }
    }

    fn add_pair(&mut self, rule: Rule, source: &str, subject: &str, evidence: [Evidence; 2]) {
        self.0.insert(
            (rule, source.to_owned(), subject.to_owned()),
            evidence.into(),
        );
    }

    fn into_violations(self) -> Vec<Violation> {
        self.0
            .into_iter()
            .map(|((rule, source, subject), evidence)| Violation {
                rule,
                source,
                subject,
                line: evidence.first().map_or(1, |first| first.line),
                evidence,
            })
            .collect()
    }
}

pub(crate) fn evaluate(
    code: &Code,
    enabled: &BTreeSet<Rule>,
) -> Result<Vec<Violation>, ArchTestError> {
    let mut findings = Findings::default();
    for &rule in enabled {
        match rule {
            Rule::RoutesAreTheEdge => layers::routes_are_the_edge(code, &mut findings)?,
            Rule::ConfigOwnsEnv => calls::config_owns_env(code, &mut findings),
            Rule::HttpClientsHaveTimeouts => calls::http_clients_have_timeouts(code, &mut findings),
            Rule::KitDependencies => kit::dependencies(code, &mut findings),
            Rule::KitModules => kit::modules(code, &mut findings),
            Rule::NoMutualModules => layers::no_mutual_modules(code, &mut findings),
        }
    }
    Ok(findings.into_violations())
}
