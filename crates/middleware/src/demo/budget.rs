use std::{collections::HashMap, sync::Mutex};

pub trait WriteBudget: Send + Sync {
    fn try_consume(&self, org: &str) -> bool;
}

#[derive(Debug)]
pub struct MemoryWriteBudget {
    limit: u32,
    used: Mutex<HashMap<String, u32>>,
}

impl MemoryWriteBudget {
    #[must_use]
    pub fn new(limit: u32) -> Self {
        Self {
            limit,
            used: Mutex::new(HashMap::new()),
        }
    }
}

impl WriteBudget for MemoryWriteBudget {
    fn try_consume(&self, org: &str) -> bool {
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = used.entry(org.to_owned()).or_insert(0);
        if *count >= self.limit {
            return false;
        }
        *count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_exactly_limit_then_refuses() {
        let budget = MemoryWriteBudget::new(3);
        assert!(budget.try_consume("a"));
        assert!(budget.try_consume("a"));
        assert!(budget.try_consume("a"));
        assert!(!budget.try_consume("a"));
        assert!(!budget.try_consume("a"));
    }

    #[test]
    fn orgs_are_isolated() {
        let budget = MemoryWriteBudget::new(1);
        assert!(budget.try_consume("a"));
        assert!(!budget.try_consume("a"));
        assert!(budget.try_consume("b"));
    }

    #[test]
    fn zero_limit_refuses_everything() {
        assert!(!MemoryWriteBudget::new(0).try_consume("a"));
    }
}
