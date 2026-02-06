use std::collections::HashSet;

use sfs_common::Hash32;

#[derive(Debug, Default, Clone)]
pub struct ReachabilitySet {
    pub objects: HashSet<String>,
}

impl ReachabilitySet {
    pub fn mark_hash(&mut self, h: &Hash32) {
        self.objects.insert(h.to_hex());
    }
}
