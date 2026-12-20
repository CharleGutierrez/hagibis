//! Vector-Clock Causal Ordering & Lightweight Raft Quorum Guard (`hgb-mesh`).
//!
//! Guarantees deterministic causal ordering across distributed edge nodes and prevents
//! split-brain commits via majority-quorum fencing checks before state synchronization.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Causal ordering relationship between two vector clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CausalOrder {
    Equal,
    HappensBefore,
    HappensAfter,
    Concurrent,
}

/// Deterministic Lamport-style Vector Clock tracking per-node logical timestamps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorClock {
    clocks: BTreeMap<String, u64>,
}

impl VectorClock {
    pub fn new() -> Self {
        Self {
            clocks: BTreeMap::new(),
        }
    }

    pub fn tick(&mut self, node_id: &str) -> u64 {
        let entry = self.clocks.entry(node_id.to_string()).or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    pub fn get(&self, node_id: &str) -> u64 {
        self.clocks.get(node_id).copied().unwrap_or(0)
    }

    /// Merges remote vector clock component-wise (`max(local, remote)`).
    pub fn merge(&mut self, other: &VectorClock) {
        for (node, &remote_ts) in &other.clocks {
            let entry = self.clocks.entry(node.clone()).or_insert(0);
            if remote_ts > *entry {
                *entry = remote_ts;
            }
        }
    }

    /// Compares causal ordering (`self` vs `other`) without wall-clock skew assumptions.
    pub fn compare(&self, other: &VectorClock) -> CausalOrder {
        let mut self_lt = false;
        let mut self_gt = false;
        let mut keys: BTreeSet<&str> = BTreeSet::new();
        for k in self.clocks.keys() {
            keys.insert(k.as_str());
        }
        for k in other.clocks.keys() {
            keys.insert(k.as_str());
        }
        for k in keys {
            let a = self.get(k);
            let b = other.get(k);
            if a < b {
                self_lt = true;
            } else if a > b {
                self_gt = true;
            }
        }
        match (self_lt, self_gt) {
            (false, false) => CausalOrder::Equal,
            (true, false) => CausalOrder::HappensBefore,
            (false, true) => CausalOrder::HappensAfter,
            (true, true) => CausalOrder::Concurrent,
        }
    }
}

/// Lightweight Raft quorum & split-brain fencing checker for edge cluster state sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RaftQuorumGuard {
    pub node_id: String,
    pub total_voters: usize,
    pub current_term: u64,
    pub leader_id: Option<String>,
    acked_voters: BTreeSet<String>,
}

impl RaftQuorumGuard {
    pub fn new(node_id: impl Into<String>, total_voters: usize, initial_term: u64) -> Self {
        Self {
            node_id: node_id.into(),
            total_voters: total_voters.max(1),
            current_term: initial_term,
            leader_id: None,
            acked_voters: BTreeSet::new(),
        }
    }

    /// Strict majority quorum size: `floor(N / 2) + 1`.
    pub fn quorum_size(&self) -> usize {
        (self.total_voters / 2) + 1
    }

    /// Records a replication/heartbeat ACK from `voter_id` for `term`, fencing stale terms.
    pub fn record_ack(&mut self, voter_id: impl Into<String>, term: u64) -> Result<bool, String> {
        if term < self.current_term {
            return Err(format!(
                "Stale Raft term {term} rejected (current_term={})",
                self.current_term
            ));
        }
        if term > self.current_term {
            self.current_term = term;
            self.acked_voters.clear();
            self.leader_id = None;
        }
        self.acked_voters.insert(voter_id.into());
        Ok(self.has_quorum())
    }

    pub fn has_quorum(&self) -> bool {
        self.acked_voters.len() >= self.quorum_size()
    }

    /// Verifies that no competing leader claims authority in the same or higher term (split-brain guard).
    pub fn verify_leader_lease(&mut self, claimed_leader: &str, term: u64) -> Result<(), String> {
        if term < self.current_term {
            return Err(format!(
                "Split-brain fenced: stale leader '{claimed_leader}' at term {term} < {}",
                self.current_term
            ));
        }
        if term > self.current_term {
            self.current_term = term;
            self.leader_id = Some(claimed_leader.to_string());
            self.acked_voters.clear();
            self.acked_voters.insert(claimed_leader.to_string());
            return Ok(());
        }
        if let Some(ref cur) = self.leader_id {
            if cur != claimed_leader {
                return Err(format!(
                    "Split-brain detected in term {term}: active leader '{cur}' conflicts with '{claimed_leader}'"
                ));
            }
        } else {
            self.leader_id = Some(claimed_leader.to_string());
        }
        Ok(())
    }

    /// Authorizes atomic state commit only if strict majority quorum holds for `term`.
    pub fn authorize_commit(&self, term: u64) -> Result<(), String> {
        if term != self.current_term {
            return Err(format!(
                "Commit fenced: term mismatch ({term} != {})",
                self.current_term
            ));
        }
        if !self.has_quorum() {
            return Err(format!(
                "Commit fenced: insufficient quorum ({}/{})",
                self.acked_voters.len(),
                self.quorum_size()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vector_clock_causal_ordering_and_merge() {
        let mut a = VectorClock::new();
        let mut b = VectorClock::new();
        assert_eq!(a.compare(&b), CausalOrder::Equal);

        a.tick("edge-a");
        assert_eq!(a.compare(&b), CausalOrder::HappensAfter);
        assert_eq!(b.compare(&a), CausalOrder::HappensBefore);

        b.tick("edge-b");
        assert_eq!(a.compare(&b), CausalOrder::Concurrent);

        b.merge(&a);
        b.tick("edge-b");
        assert_eq!(a.compare(&b), CausalOrder::HappensBefore);
        assert_eq!(b.get("edge-a"), 1);
        assert_eq!(b.get("edge-b"), 2);
    }

    #[test]
    fn test_raft_quorum_guard_prevents_split_brain_and_stale_commit() {
        let mut q = RaftQuorumGuard::new("node-1", 3, 1);
        assert_eq!(q.quorum_size(), 2);
        q.verify_leader_lease("node-1", 1).unwrap();
        assert!(q.verify_leader_lease("node-2", 1).is_err());

        // Only 1/3 ACK -> commit fenced
        assert!(!q.record_ack("node-1", 1).unwrap());
        assert!(q.authorize_commit(1).is_err());

        // 2/3 ACKs -> majority quorum commit authorized
        assert!(q.record_ack("node-2", 1).unwrap());
        assert!(q.authorize_commit(1).is_ok());

        // Stale term fenced
        assert!(q.record_ack("node-3", 0).is_err());
        assert!(q.authorize_commit(0).is_err());

        // Term advance resets prior quorum cleanly
        q.verify_leader_lease("node-2", 2).unwrap();
        assert!(!q.has_quorum());
        assert!(q.authorize_commit(2).is_err());
    }
}
