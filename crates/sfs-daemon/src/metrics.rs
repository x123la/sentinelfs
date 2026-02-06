#[allow(dead_code)]
#[derive(Debug, Default, Clone)]
pub struct Metrics {
    pub requests_total: u64,
    pub denied_total: u64,
    pub commits_total: u64,
}
