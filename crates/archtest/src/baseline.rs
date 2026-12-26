use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::{ArchTestError, BaselineEntry, Rule, Violation};

fn file(manifest_dir: &Path) -> PathBuf {
    manifest_dir.join("tests/architecture_baseline.txt")
}

pub(crate) fn read(manifest_dir: &Path) -> Result<BTreeSet<BaselineEntry>, ArchTestError> {
    let path = file(manifest_dir);
    let content = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(error) => return Err(ArchTestError::io(path)(error)),
    };
    content
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            parse(line).ok_or_else(|| ArchTestError::Baseline {
                line: index + 1,
                content: line.to_owned(),
            })
        })
        .collect()
}

fn parse(line: &str) -> Option<BaselineEntry> {
    let (rule, rest) = line.trim_end().split_once(' ')?;
    let (source, subject) = rest.split_once(" -> ")?;
    if source.is_empty() || subject.is_empty() {
        return None;
    }
    Some(BaselineEntry {
        rule: Rule::from_name(rule)?,
        source: source.to_owned(),
        subject: subject.to_owned(),
    })
}

pub(crate) fn write(
    manifest_dir: &Path,
    violations: &[Violation],
    enabled: &BTreeSet<Rule>,
) -> Result<(), ArchTestError> {
    let path = file(manifest_dir);
    let lines: BTreeSet<String> = read(manifest_dir)?
        .into_iter()
        .filter(|entry| !enabled.contains(&entry.rule))
        .chain(violations.iter().map(Violation::entry))
        .map(|entry| format!("{entry}\n"))
        .collect();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(ArchTestError::io(parent))?;
    }
    fs::write(&path, lines.into_iter().collect::<String>()).map_err(ArchTestError::io(path))
}
