use axum::http::Method;

#[derive(Clone, Debug)]
pub struct DenyRule {
    method: Option<Method>,
    segments: Vec<String>,
}

impl DenyRule {
    #[must_use]
    pub fn new(method: Method, pattern: &str) -> Self {
        Self {
            method: Some(method),
            segments: split(pattern),
        }
    }

    #[must_use]
    pub fn any_method(pattern: &str) -> Self {
        Self {
            method: None,
            segments: split(pattern),
        }
    }

    pub(crate) fn matches(&self, method: &Method, path: &str) -> bool {
        if self.method.as_ref().is_some_and(|m| m != method) {
            return false;
        }
        let mut path_segments = path.split('/').filter(|s| !s.is_empty());
        for (i, expected) in self.segments.iter().enumerate() {
            if expected == "**" && i + 1 == self.segments.len() {
                return true;
            }
            match path_segments.next() {
                Some(actual) if expected == "*" || expected == actual => {}
                _ => return false,
            }
        }
        path_segments.next().is_none()
    }
}

fn split(pattern: &str) -> Vec<String> {
    pattern
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_path_matches_only_that_path() {
        let rule = DenyRule::new(Method::POST, "/v1/billing/checkout");
        assert!(rule.matches(&Method::POST, "/v1/billing/checkout"));
        assert!(rule.matches(&Method::POST, "/v1/billing/checkout/"));
        assert!(!rule.matches(&Method::POST, "/v1/billing/checkout/extra"));
        assert!(!rule.matches(&Method::POST, "/v1/billing"));
    }

    #[test]
    fn method_is_respected() {
        let rule = DenyRule::new(Method::DELETE, "/v1/orgs/*");
        assert!(rule.matches(&Method::DELETE, "/v1/orgs/abc"));
        assert!(!rule.matches(&Method::GET, "/v1/orgs/abc"));
    }

    #[test]
    fn any_method_matches_every_method() {
        let rule = DenyRule::any_method("/v1/admin/**");
        assert!(rule.matches(&Method::GET, "/v1/admin/users"));
        assert!(rule.matches(&Method::PUT, "/v1/admin/a/b/c"));
    }

    #[test]
    fn single_wildcard_matches_exactly_one_segment() {
        let rule = DenyRule::any_method("/v1/orgs/*/tokens");
        assert!(rule.matches(&Method::GET, "/v1/orgs/x/tokens"));
        assert!(!rule.matches(&Method::GET, "/v1/orgs/tokens"));
        assert!(!rule.matches(&Method::GET, "/v1/orgs/x/y/tokens"));
    }

    #[test]
    fn double_wildcard_matches_the_prefix_itself() {
        let rule = DenyRule::any_method("/v1/admin/**");
        assert!(rule.matches(&Method::GET, "/v1/admin"));
        assert!(!rule.matches(&Method::GET, "/v1/other"));
    }
}
