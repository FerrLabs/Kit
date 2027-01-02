use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use archunit::{
    ExtractionDiagnostic, ExtractionDiagnosticKind, ImportKind, ProjectLocator, SourceOptions,
    enumerate_source_files, extract_dependencies, locate_project_from,
};

use crate::ArchTestError;

#[derive(Debug)]
pub(crate) struct Analysis {
    pub files: Vec<(String, PathBuf)>,
    pub crate_roots: BTreeSet<String>,
    pub references: Vec<Reference>,
}

#[derive(Debug)]
pub(crate) struct Reference {
    pub source: String,
    pub line: usize,
    pub declares_module: bool,
    pub path: String,
    pub target: Option<Target>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Internal(String),
    External(String),
}

fn engine(error: impl std::fmt::Display) -> ArchTestError {
    ArchTestError::Engine(error.to_string())
}

pub(crate) fn load(manifest_dir: &Path) -> Result<Analysis, ArchTestError> {
    let manifest_dir = manifest_dir
        .canonicalize()
        .map_err(ArchTestError::io(manifest_dir))?;
    let project = locate_project_from(&ProjectLocator::from_path(&manifest_dir)).map_err(engine)?;
    let root = project
        .root()
        .canonicalize()
        .map_err(ArchTestError::io(project.root()))?;
    let ignore_file = root.join(".archignore");
    if ignore_file.exists() {
        return Err(ArchTestError::IgnoreFile(ignore_file));
    }
    let prefix = directory_prefix(&root, &manifest_dir)?;
    let mut nested = Vec::new();
    for member in project.member_roots() {
        let member = member.canonicalize().map_err(ArchTestError::io(member))?;
        if member != manifest_dir && member.starts_with(&manifest_dir) {
            nested.push(directory_prefix(&manifest_dir, &member)?);
        }
    }
    let local = |identifier: &str| {
        identifier
            .strip_prefix(&prefix)
            .filter(|path| !nested.iter().any(|member| path.starts_with(member)))
            .map(str::to_owned)
    };

    let files: Vec<_> = enumerate_source_files(&project, SourceOptions::new())
        .map_err(engine)?
        .iter()
        .filter_map(|file| Some((local(file.identifier())?, file.path().to_path_buf())))
        .collect();
    if files.is_empty() {
        return Err(ArchTestError::NoSources(manifest_dir));
    }

    let extraction = extract_dependencies(&project, SourceOptions::new()).map_err(engine)?;
    let blocking: Vec<_> = extraction
        .diagnostics()
        .iter()
        .filter(|diagnostic| is_blocking(diagnostic) && local(diagnostic.source()).is_some())
        .map(describe)
        .collect();
    if !blocking.is_empty() {
        return Err(ArchTestError::Diagnostics(blocking.join("\n")));
    }

    let references = extraction
        .references()
        .iter()
        .filter_map(|reference| {
            let target = if let Some(external) = reference.external_target() {
                Some(Target::External(external.to_owned()))
            } else {
                reference
                    .internal_target()
                    .and_then(local)
                    .map(Target::Internal)
            };
            Some(Reference {
                source: local(reference.source())?,
                line: reference.line(),
                declares_module: reference.kind() == ImportKind::Mod,
                path: reference.referenced_path().to_owned(),
                target,
            })
        })
        .collect();

    let crate_roots = project
        .source_targets(SourceOptions::new())
        .filter_map(|target| local(target.source().identifier()))
        .collect();

    Ok(Analysis {
        files,
        crate_roots,
        references,
    })
}

fn directory_prefix(base: &Path, directory: &Path) -> Result<String, ArchTestError> {
    let mut prefix = String::new();
    for part in directory.strip_prefix(base).map_err(engine)?.components() {
        prefix.push_str(&part.as_os_str().to_string_lossy());
        prefix.push('/');
    }
    Ok(prefix)
}

fn is_blocking(diagnostic: &ExtractionDiagnostic) -> bool {
    !matches!(
        diagnostic.kind(),
        ExtractionDiagnosticKind::UnknownReference
            | ExtractionDiagnosticKind::AmbiguousReference
            | ExtractionDiagnosticKind::UnreachedFile
    )
}

fn describe(diagnostic: &ExtractionDiagnostic) -> String {
    format!(
        "{}:{} {} {}",
        diagnostic.source(),
        diagnostic.line().unwrap_or(1),
        diagnostic.kind().as_str(),
        diagnostic
            .subject()
            .or_else(|| diagnostic.detail())
            .unwrap_or_default()
    )
}
