pub(crate) fn segments(file: &str) -> Vec<&str> {
    let relative = file.strip_prefix("src/").unwrap_or(file);
    let mut segments: Vec<_> = relative
        .strip_suffix(".rs")
        .unwrap_or(relative)
        .split('/')
        .collect();
    if segments.len() > 1 && segments.last() == Some(&"mod") {
        segments.pop();
    }
    segments
}

pub(crate) fn top(file: &str) -> &str {
    segments(file)[0]
}

pub(crate) fn is_edge(file: &str) -> bool {
    segments(file).iter().any(|segment| is_edge_name(segment))
}

pub(crate) fn is_edge_name(segment: &str) -> bool {
    matches!(segment, "routes" | "handlers")
}

pub(crate) fn mounts(source: &str, target: &str) -> bool {
    let source = segments(source);
    let target = segments(target);
    target
        .iter()
        .position(|segment| is_edge_name(segment))
        .is_some_and(|edge| target[..edge].starts_with(&source))
}

#[cfg(test)]
mod tests {
    use super::{is_edge, segments, top};

    #[test]
    fn folder_and_file_modules_share_a_path() {
        assert_eq!(segments("src/ai/mod.rs"), ["ai"]);
        assert_eq!(segments("src/ai.rs"), ["ai"]);
        assert_eq!(segments("src/ai/apply.rs"), ["ai", "apply"]);
        assert_eq!(top("build.rs"), "build");
        assert!(is_edge("src/billing/handlers.rs"));
        assert!(!is_edge("src/routes_table.rs"));
    }
}
