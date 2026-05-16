use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "payload-dumper",
    about = "Dump partitions from Android payload.bin"
)]
pub struct Args {
    pub payloadfile: String,
    #[arg(long, default_value = "output")]
    pub out: PathBuf,
    #[arg(long)]
    pub diff: bool,
    #[arg(long, default_value = "old")]
    pub old: PathBuf,
    #[arg(long, default_value = "")]
    pub partitions: String,
    #[arg(long, default_value_t = num_cpus::get())]
    pub workers: usize,
    #[arg(long)]
    pub list: bool,
    #[arg(long)]
    pub metadata: bool,
    #[arg(long, num_args = 2)]
    pub header: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub payloadfile: String,
    pub out: PathBuf,
    pub diff: bool,
    pub old: PathBuf,
    pub partitions: Vec<String>,
    pub workers: usize,
    pub list: bool,
    pub metadata: bool,
    pub headers: Vec<(String, String)>,
}

pub fn config_from_args(args: Args) -> crate::error::Result<Config> {
    let partitions = args
        .partitions
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    let headers = args
        .header
        .chunks_exact(2)
        .map(|pair| (pair[0].clone(), pair[1].clone()))
        .collect();

    Ok(Config {
        payloadfile: args.payloadfile,
        out: args.out,
        diff: args.diff,
        old: args.old,
        partitions,
        workers: args.workers.max(1),
        list: args.list,
        metadata: args.metadata,
        headers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_partition_list_and_headers() {
        let args = Args::parse_from([
            "payload-dumper",
            "https://example.test/ota.zip",
            "--partitions",
            "boot, init_boot,,vbmeta",
            "--header",
            "Authorization",
            "Bearer token",
            "--workers",
            "0",
        ]);

        let config = config_from_args(args).expect("config parses");

        assert_eq!(config.partitions, ["boot", "init_boot", "vbmeta"]);
        assert_eq!(
            config.headers,
            [("Authorization".to_string(), "Bearer token".to_string())]
        );
        assert_eq!(config.workers, 1);
    }
}
