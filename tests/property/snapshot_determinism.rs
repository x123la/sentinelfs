use proptest::prelude::*;

proptest! {
    #[test]
    fn deterministic_manifest_hash(data in proptest::collection::vec(any::<u8>(), 0..20000)) {
        let h1 = sfs_cas::hash_payload(&data);
        let h2 = sfs_cas::hash_payload(&data);
        prop_assert_eq!(h1, h2);
    }
}
