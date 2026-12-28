//! `PolicyStore` seam: the hot path reads an in-memory policy
//! snapshot only, never a database. A server implements it over snapshots it
//! loads and refreshes off the request path; this crate ships an in-memory
//! seed for embedded and local use.

use std::collections::HashMap;

use crate::Policy;

/// Snapshot lookup — no I/O on the hot path. Implementations own how/when
/// their snapshot is refreshed (e.g. on a database notification).
pub trait PolicyStore: Send + Sync {
    fn get(&self, policy_id: &str) -> Option<Policy>;
}

/// Seeded with the default policy.
pub struct InMemoryPolicyStore {
    policies: HashMap<String, Policy>,
}

impl InMemoryPolicyStore {
    pub fn new() -> Self {
        let default = Policy::default();
        let mut policies = HashMap::new();
        policies.insert(default.id.clone(), default);
        InMemoryPolicyStore { policies }
    }

    pub fn insert(&mut self, policy: Policy) {
        self.policies.insert(policy.id.clone(), policy);
    }
}

impl Default for InMemoryPolicyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyStore for InMemoryPolicyStore {
    fn get(&self, policy_id: &str) -> Option<Policy> {
        self.policies.get(policy_id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_with_default_policy() {
        let store = InMemoryPolicyStore::new();
        let policy = store.get("default").expect("default policy present");
        assert_eq!(policy.id, "default");
    }

    #[test]
    fn unknown_policy_id_returns_none() {
        let store = InMemoryPolicyStore::new();
        assert!(store.get("nonexistent").is_none());
    }

    #[test]
    fn insert_makes_a_policy_retrievable() {
        let mut store = InMemoryPolicyStore::new();
        store.insert(Policy {
            id: "strict-inbound".to_string(),
            ..Policy::default()
        });
        assert_eq!(store.get("strict-inbound").map(|p| p.id), Some("strict-inbound".to_string()));
    }
}
