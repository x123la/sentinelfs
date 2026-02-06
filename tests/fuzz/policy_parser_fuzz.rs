#[test]
fn fuzz_like_policy_inputs_do_not_panic() {
    for s in ["", "rule x {", "rule r { effect: deny ops: [write] when: a == b }", "@@@@"] {
        let _ = sfs_policy::parse_policy(s, true);
    }
}
