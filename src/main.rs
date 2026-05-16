use clap::Parser;
use tracing_subscriber::EnvFilter;

fn main() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("payload_dumper=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let args = payload_dumper::cli::Args::parse();
    let result = payload_dumper::cli::config_from_args(args).and_then(payload_dumper::run);

    if let Err(error) = result {
        tracing::error!(error = %error, "payload dumper failed");
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
