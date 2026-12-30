use std::io;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ArchTestError {
    #[error("dependency extraction failed: {0}")]
    Engine(String),
    #[error("dependency extraction is incomplete:\n{0}")]
    Diagnostics(String),
    #[error("no Rust sources found under {}", .0.display())]
    NoSources(PathBuf),
    #[error(
        "{file}:{line} has an `archunit: ignore` directive, which is not supported: \
         accept the violation in tests/architecture_baseline.txt"
    )]
    IgnoreDirective { file: String, line: usize },
    #[error(
        "{} is not supported: accept violations in tests/architecture_baseline.txt",
        .0.display()
    )]
    IgnoreFile(PathBuf),
    #[error("malformed baseline line {line}: {content}")]
    Baseline { line: usize, content: String },
    #[error("cannot access {}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "routes-are-the-edge is enabled but there is no routes or handlers module, \
         use .without(Rule::RoutesAreTheEdge)"
    )]
    NoEdgeModule,
    #[error("ARCHTEST_UPDATE=1 is refused when CI is set")]
    UpdateUnderCi,
}

impl ArchTestError {
    pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(io::Error) -> Self {
        let path = path.into();
        move |source| Self::Io { path, source }
    }
}
