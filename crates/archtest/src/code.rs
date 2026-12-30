use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use crate::ArchTestError;
use crate::project::{Analysis, Reference, Target};
use crate::scan::FileScan;

#[derive(Debug)]
pub(crate) struct Code {
    pub files: BTreeSet<String>,
    pub crate_roots: BTreeSet<String>,
    pub references: Vec<Reference>,
    scans: BTreeMap<String, FileScan>,
}

impl Code {
    pub(crate) fn full_path(&self, reference: &Reference) -> Option<String> {
        let written = reference.path.trim_start_matches("::");
        let (head, tail) = written.split_once("::").unwrap_or((written, ""));
        let bound = self
            .scans
            .get(&reference.source)
            .and_then(|scan| scan.binding(head, reference.line))
            .filter(|path| path.first().is_some_and(|first| first != head));
        let full = match bound {
            Some(path) if tail.is_empty() => path.join("::"),
            Some(path) => format!("{}::{tail}", path.join("::")),
            None => written.to_owned(),
        };
        let krate = full.split("::").next()?;
        match &reference.target {
            Some(Target::External(external)) => (external == krate).then_some(full),
            Some(Target::Internal(_)) => None,
            None => bound.is_some().then_some(full),
        }
    }
}

pub(crate) fn production_code(analysis: Analysis) -> Result<Code, ArchTestError> {
    let mut scans = BTreeMap::new();
    for (name, path) in &analysis.files {
        let content = fs::read_to_string(path).map_err(ArchTestError::io(path))?;
        reject_ignore_directives(name, &content)?;
        scans.insert(name.clone(), FileScan::parse(&content));
    }
    let in_test = |reference: &Reference| {
        scans
            .get(&reference.source)
            .is_some_and(|scan| scan.in_test(reference.line))
    };
    let test_files = test_files(&analysis.references, &in_test);
    let references: Vec<_> = analysis
        .references
        .into_iter()
        .filter(|reference| !test_files.contains(&reference.source) && !in_test(reference))
        .collect();

    let mut files: BTreeSet<String> = analysis.crate_roots.clone();
    files.extend(
        references
            .iter()
            .filter(|reference| reference.declares_module)
            .filter_map(|reference| match &reference.target {
                Some(Target::Internal(target)) => Some(target.clone()),
                _ => None,
            }),
    );
    files.retain(|file| !test_files.contains(file));

    Ok(Code {
        files,
        crate_roots: analysis.crate_roots,
        references,
        scans,
    })
}

fn reject_ignore_directives(file: &str, content: &str) -> Result<(), ArchTestError> {
    let directive = content.lines().position(|line| {
        line.split_once("//")
            .and_then(|(_, comment)| comment.trim_start().strip_prefix("archunit:"))
            .is_some_and(|rest| rest.trim_start().starts_with("ignore"))
    });
    match directive {
        Some(index) => Err(ArchTestError::IgnoreDirective {
            file: file.to_owned(),
            line: index + 1,
        }),
        None => Ok(()),
    }
}

fn test_files(references: &[Reference], in_test: &impl Fn(&Reference) -> bool) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    loop {
        let before = files.len();
        for reference in references.iter().filter(|r| r.declares_module) {
            if let Some(Target::Internal(target)) = &reference.target
                && *target != reference.source
                && (files.contains(&reference.source) || in_test(reference))
            {
                files.insert(target.clone());
            }
        }
        if files.len() == before {
            return files;
        }
    }
}
