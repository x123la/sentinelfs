mod admin_socket;
mod bootstrap;
mod metrics;
mod runtime;

fn main() -> anyhow::Result<()> {
    runtime::run()
}
