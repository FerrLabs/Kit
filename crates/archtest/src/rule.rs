use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Rule {
    RoutesAreTheEdge,
    ConfigOwnsEnv,
    HttpClientsHaveTimeouts,
    KitDependencies,
    KitModules,
    NoMutualModules,
}

impl Rule {
    pub(crate) const ALL: [Self; 6] = [
        Self::RoutesAreTheEdge,
        Self::ConfigOwnsEnv,
        Self::HttpClientsHaveTimeouts,
        Self::KitDependencies,
        Self::KitModules,
        Self::NoMutualModules,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::RoutesAreTheEdge => "routes-are-the-edge",
            Self::ConfigOwnsEnv => "config-owns-env",
            Self::HttpClientsHaveTimeouts => "http-clients-have-timeouts",
            Self::KitDependencies => "kit-dependencies",
            Self::KitModules => "kit-modules",
            Self::NoMutualModules => "no-mutual-modules",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|rule| rule.name() == name)
    }

    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::RoutesAreTheEdge => "routes and handlers are the edge, nothing depends on them",
            Self::ConfigOwnsEnv => "the environment is read in one place",
            Self::HttpClientsHaveTimeouts => "this client has no timeout",
            Self::KitDependencies => "Kit already wraps this crate",
            Self::KitModules => "Kit already provides what this module reimplements",
            Self::NoMutualModules => "these modules depend on each other",
        }
    }

    pub(crate) fn replacement(self, subject: &str) -> &'static str {
        match self {
            Self::RoutesAreTheEdge => "move the shared item out of routes or handlers",
            Self::ConfigOwnsEnv => "read it in the config module and pass the value down",
            Self::HttpClientsHaveTimeouts => "use ferrlabs_http::trusted_client()",
            Self::KitDependencies => match subject {
                "tracing_subscriber" => "use ferrlabs-telemetry",
                "aes_gcm" => "use ferrlabs-crypto",
                _ => "use ferrlabs-auth",
            },
            Self::KitModules => match subject {
                "ferrlabs_http" => "build it on ferrlabs-http",
                _ => "build it on ferrlabs-ratelimit",
            },
            Self::NoMutualModules => "move the shared part into a module both can depend on",
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}
