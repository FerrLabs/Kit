mod baseline;
mod cfg;
mod code;
mod error;
mod module;
mod project;
mod report;
mod rule;
mod rules;
mod scan;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::PathBuf;

pub use error::ArchTestError;
pub use report::{BaselineEntry, Report, Violation};
pub use rule::Rule;

#[derive(Debug, Clone)]
pub struct ArchTest {
    manifest_dir: PathBuf,
    rules: BTreeSet<Rule>,
}

impl ArchTest {
    pub fn api(manifest_dir: impl Into<PathBuf>) -> Self {
        Self {
            manifest_dir: manifest_dir.into(),
            rules: Rule::ALL.into_iter().collect(),
        }
    }

    #[must_use]
    pub fn without(mut self, rule: Rule) -> Self {
        self.rules.remove(&rule);
        self
    }

    pub fn check(&self) -> Result<Report, ArchTestError> {
        self.check_with(|name| std::env::var_os(name))
    }

    #[track_caller]
    pub fn assert(&self) {
        match self.check() {
            Ok(report) => assert!(report.is_clean(), "{report}"),
            Err(error) => panic!("{error}"),
        }
    }

    fn check_with(&self, env: impl Fn(&str) -> Option<OsString>) -> Result<Report, ArchTestError> {
        let update = env("ARCHTEST_UPDATE").is_some_and(|value| value == "1");
        if update && env("CI").is_some() {
            return Err(ArchTestError::UpdateUnderCi);
        }
        let analysis = project::load(&self.manifest_dir)?;
        let code = code::production_code(analysis)?;
        let violations = rules::evaluate(&code, &self.rules)?;
        if update {
            baseline::write(&self.manifest_dir, &violations, &self.rules)?;
            return Ok(Report::default());
        }
        let accepted = baseline::read(&self.manifest_dir)?;
        Ok(Report::compare(violations, accepted, &self.rules))
    }
}
