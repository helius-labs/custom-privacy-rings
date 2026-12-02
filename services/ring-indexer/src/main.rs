use std::process::ExitCode;

use clap::Parser;
use zolana_ring_indexer::redact::redacted;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    match ring_indexer::run(ring_indexer::Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", redacted(&format!("{error:#}")));
            ExitCode::FAILURE
        }
    }
}
