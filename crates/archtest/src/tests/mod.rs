mod adoption;
mod clients;
mod filter;
mod layout;
mod rules;
mod scoping;

use std::fs;
use std::path::PathBuf;

use tempfile::TempDir;

use crate::{ArchTest, ArchTestError, Report, Rule};

pub(crate) const MANIFEST: &str = r#"
[package]
name = "fixture"
version = "0.1.0"
edition = "2024"

[dependencies]
reqwest = "0.13"
tracing-subscriber = "0.3"
aes-gcm = "0.11"
argon2 = "0.6"
ferrlabs-http = "2"
ferrlabs-ratelimit = "2"

[workspace]
"#;

pub(crate) fn check(arch: &ArchTest) -> Result<Report, ArchTestError> {
    arch.check_with(|_| None)
}

pub(crate) struct Fixture {
    directory: TempDir,
    member: PathBuf,
}

impl Fixture {
    pub(crate) fn new(files: &[(&str, &str)]) -> Self {
        let fixture = Self::empty(PathBuf::new());
        fixture.write("Cargo.toml", MANIFEST);
        for (path, content) in files {
            fixture.write(path, content);
        }
        fixture
    }

    pub(crate) fn empty(member: PathBuf) -> Self {
        Self {
            directory: tempfile::tempdir().expect("temp dir"),
            member,
        }
    }

    pub(crate) fn write(&self, path: &str, content: &str) {
        let path = self.directory.path().join(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        fs::write(path, content).expect("write fixture");
    }

    pub(crate) fn read(&self, path: &str) -> String {
        fs::read_to_string(self.root().join(path)).expect("read fixture")
    }

    pub(crate) fn root(&self) -> PathBuf {
        self.directory.path().join(&self.member)
    }

    pub(crate) fn arch(&self) -> ArchTest {
        ArchTest::api(self.root())
    }

    pub(crate) fn found(&self, rule: Rule) -> Vec<String> {
        let arch = Rule::ALL
            .into_iter()
            .filter(|other| *other != rule)
            .fold(self.arch(), ArchTest::without);
        check(&arch)
            .expect("check")
            .new
            .iter()
            .map(|violation| format!("{} -> {}", violation.source, violation.subject))
            .collect()
    }
}
