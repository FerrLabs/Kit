use std::collections::BTreeSet;
use std::fmt;

use crate::Rule;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Evidence {
    pub file: String,
    pub line: usize,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub rule: Rule,
    pub source: String,
    pub line: usize,
    pub subject: String,
    pub(crate) evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaselineEntry {
    pub rule: Rule,
    pub source: String,
    pub subject: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub new: Vec<Violation>,
    pub stale: Vec<BaselineEntry>,
}

impl Violation {
    pub(crate) fn entry(&self) -> BaselineEntry {
        BaselineEntry {
            rule: self.rule,
            source: self.source.clone(),
            subject: self.subject.clone(),
        }
    }
}

impl Report {
    pub(crate) fn compare(
        violations: Vec<Violation>,
        accepted: BTreeSet<BaselineEntry>,
        enabled: &BTreeSet<Rule>,
    ) -> Self {
        let found: BTreeSet<_> = violations.iter().map(Violation::entry).collect();
        Self {
            new: violations
                .into_iter()
                .filter(|violation| !accepted.contains(&violation.entry()))
                .collect(),
            stale: accepted
                .into_iter()
                .filter(|entry| enabled.contains(&entry.rule) && !found.contains(entry))
                .collect(),
        }
    }

    pub(crate) fn is_clean(&self) -> bool {
        self.new.is_empty() && self.stale.is_empty()
    }
}

impl fmt::Display for BaselineEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {} -> {}",
            self.rule, self.source, self.subject
        )
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "{}", self.entry())?;
        for Evidence { file, line, path } in &self.evidence {
            writeln!(formatter, "  {file}:{line} {path}")?;
        }
        writeln!(formatter, "  why: {}", self.rule.reason())?;
        writeln!(formatter, "  fix: {}", self.rule.replacement(&self.subject))
    }
}

impl fmt::Display for Report {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.new.is_empty() {
            writeln!(formatter, "{} new architecture violations:", self.new.len())?;
            for violation in &self.new {
                write!(formatter, "{violation}")?;
            }
        }
        if !self.stale.is_empty() {
            writeln!(
                formatter,
                "{} stale baseline entries, remove them from tests/architecture_baseline.txt:",
                self.stale.len()
            )?;
            for entry in &self.stale {
                writeln!(formatter, "{entry}")?;
            }
        }
        Ok(())
    }
}
