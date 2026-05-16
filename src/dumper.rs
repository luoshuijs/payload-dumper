use std::fs::File;
use std::path::Path;
use std::sync::Arc;

use rayon::prelude::*;
use serde::Serialize;

use crate::cli::Config;
use crate::error::{DumperError, Error};
use crate::ops::{OperationContext, apply_diff_operation, apply_full_operation};
use crate::payload::PayloadMetadata;
use crate::proto::chromeos_update_engine::install_operation::Type;
use crate::proto::chromeos_update_engine::{InstallOperation, PartitionUpdate};
use crate::reader::ReadAt;

pub fn select_partitions<'a>(
    manifest: &'a [PartitionUpdate],
    requested: &[String],
) -> Vec<&'a PartitionUpdate> {
    if requested.is_empty() {
        return manifest.iter().collect();
    }

    manifest
        .iter()
        .filter(|partition| requested.contains(&partition.partition_name))
        .collect()
}

pub struct Dumper {
    config: Config,
    reader: Arc<dyn ReadAt>,
    payload_base: u64,
    payload_entry_size: Option<u64>,
    metadata: PayloadMetadata,
}

impl Dumper {
    pub fn new(
        config: Config,
        reader: Arc<dyn ReadAt>,
        payload_base: u64,
        payload_entry_size: Option<u64>,
        metadata: PayloadMetadata,
    ) -> Self {
        Self {
            config,
            reader,
            payload_base,
            payload_entry_size,
            metadata,
        }
    }

    pub fn run(&self) -> crate::error::Result<()> {
        tracing::info!(out = %self.config.out.display(), "starting dump orchestration");
        std::fs::create_dir_all(&self.config.out).map_err(|source| Error::Io {
            context: "creating output directory",
            source,
        })?;

        if self.config.list {
            let partitions: Vec<_> = self.metadata.manifest.partitions.iter().collect();
            write_partition_info(&self.config.out, &partitions, self.metadata.block_size)?;
            for partition in &self.metadata.manifest.partitions {
                println!("{}", partition.partition_name);
            }
            tracing::info!("listed payload partitions");
            return Ok(());
        }

        let selected =
            select_partitions(&self.metadata.manifest.partitions, &self.config.partitions);
        warn_missing_requested(&self.metadata.manifest.partitions, &self.config.partitions);
        if selected.is_empty() {
            tracing::warn!("Not operating on any partitions");
            eprintln!("Not operating on any partitions");
            return Ok(());
        }

        write_partition_info(&self.config.out, &selected, self.metadata.block_size)?;

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(self.config.workers)
            .build()
            .map_err(|source| Error::WorkerPool { source })?;
        pool.install(|| {
            selected.par_iter().try_for_each(|partition| {
                self.extract_partition(partition).map_err(|error| {
                    tracing::error!(partition = %partition.partition_name, error = %error, "partition extraction failed");
                    error
                })
            })
        })
    }

    fn extract_partition(&self, partition: &PartitionUpdate) -> crate::error::Result<()> {
        let output_path = self
            .config
            .out
            .join(format!("{}.img", partition.partition_name));
        tracing::info!(partition = %partition.partition_name, output = %output_path.display(), "extracting partition");
        let uses_diff_operations = self.config.diff && partition_has_diff_operations(partition);
        let mut old = if uses_diff_operations {
            let old_path = self
                .config
                .old
                .join(format!("{}.img", partition.partition_name));
            tracing::debug!(partition = %partition.partition_name, old = %old_path.display(), "opening old partition image");
            Some(File::open(&old_path).map_err(|source| Error::Io {
                context: "opening old partition image",
                source,
            })?)
        } else {
            None
        };
        let mut out = File::create(&output_path).map_err(|source| Error::Io {
            context: "creating partition image",
            source,
        })?;
        let context = OperationContext {
            partition: &partition.partition_name,
            block_size: self.metadata.block_size,
        };

        for operation in &partition.operations {
            let data = self.read_operation_data(operation)?;
            if let Some(old) = old.as_mut() {
                apply_diff_operation(&context, operation, &data, old, &mut out)?;
            } else {
                apply_full_operation(&context, operation, &data, &mut out)?;
            }
        }

        tracing::info!(partition = %partition.partition_name, "finished partition extraction");
        Ok(())
    }

    fn read_operation_data(&self, operation: &InstallOperation) -> crate::error::Result<Vec<u8>> {
        let data_offset = operation.data_offset.unwrap_or_default();
        let data_length = operation.data_length.unwrap_or_default();
        let payload_data_base = checked_add(
            self.payload_base,
            self.metadata.data_offset,
            "calculating payload data base",
        )?;
        if let Some(entry_size) = self.payload_entry_size {
            let operation_data_end = checked_add(
                self.metadata.data_offset,
                checked_add(data_offset, data_length, "calculating operation data end")?,
                "calculating operation data entry end",
            )?;
            if operation_data_end > entry_size {
                tracing::error!(
                    data_offset,
                    data_length,
                    operation_data_end,
                    entry_size,
                    "operation data exceeds payload ZIP entry"
                );
                return Err(Error::Dumper(
                    DumperError::OperationDataExceedsPayloadEntry {
                        operation_data_end,
                        entry_size,
                    },
                ));
            }
        }
        let blob_offset = checked_add(
            payload_data_base,
            data_offset,
            "calculating operation blob offset",
        )?;
        let blob_len = usize::try_from(data_length).map_err(|source| {
            tracing::error!(data_length, "operation data length does not fit usize");
            Error::Dumper(DumperError::LengthTooLarge {
                context: "reading operation data",
                value: data_length,
                source,
            })
        })?;
        tracing::debug!(blob_offset, blob_len, "reading operation data blob");
        self.reader.read_at(blob_offset, blob_len)
    }
}

fn partition_has_diff_operations(partition: &PartitionUpdate) -> bool {
    partition.operations.iter().any(|operation| {
        matches!(
            Type::try_from(operation.r#type),
            Ok(Type::SourceCopy | Type::SourceBsdiff | Type::BrotliBsdiff)
        )
    })
}

#[derive(Serialize)]
struct PartitionInfoJson {
    partition_name: String,
    size_in_blocks: u64,
    size_in_bytes: u64,
    size_readable: String,
    hash: String,
}

pub fn write_partition_info(
    out: &Path,
    partitions: &[&PartitionUpdate],
    block_size: u32,
) -> crate::error::Result<()> {
    let mut infos = Vec::with_capacity(partitions.len());
    for partition in partitions {
        let size_in_blocks = partition_size_blocks(partition)?;
        let size_in_bytes = checked_mul(
            size_in_blocks,
            u64::from(block_size),
            "calculating partition byte size",
        )?;
        let hash = partition
            .new_partition_info
            .as_ref()
            .and_then(|info| info.hash.as_ref())
            .map(hex::encode)
            .unwrap_or_default();
        infos.push(PartitionInfoJson {
            partition_name: partition.partition_name.clone(),
            size_in_blocks,
            size_in_bytes,
            size_readable: readable_size(size_in_bytes),
            hash,
        });
    }

    let path = out.join("partitions_info.json");
    let file = File::create(&path).map_err(|source| Error::Io {
        context: "creating partitions info JSON",
        source,
    })?;
    serde_json::to_writer_pretty(file, &infos).map_err(|source| Error::Json {
        context: "writing partitions info JSON",
        source,
    })?;
    tracing::info!(path = %path.display(), "wrote partitions info");
    Ok(())
}

fn partition_size_blocks(partition: &PartitionUpdate) -> crate::error::Result<u64> {
    let mut size = 0_u64;
    for operation in &partition.operations {
        for extent in &operation.dst_extents {
            if extent.start_block == Some(u64::MAX) {
                continue;
            }
            let start = extent.start_block.unwrap_or_default();
            let blocks = extent.num_blocks.unwrap_or_default();
            let end = checked_add(start, blocks, "calculating partition extent end")?;
            size = size.max(end);
        }
    }
    Ok(size)
}

fn readable_size(bytes: u64) -> String {
    let bytes = bytes as f64;
    if bytes >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} GB", bytes / 1024.0 / 1024.0 / 1024.0)
    } else if bytes >= 1024.0 * 1024.0 {
        format!("{:.1} MB", bytes / 1024.0 / 1024.0)
    } else {
        format!("{:.1} KB", bytes / 1024.0)
    }
}

fn missing_requested_partitions<'a>(
    manifest: &[PartitionUpdate],
    requested: &'a [String],
) -> Vec<&'a str> {
    requested
        .iter()
        .filter(|name| {
            !manifest
                .iter()
                .any(|partition| partition.partition_name == name.as_str())
        })
        .map(String::as_str)
        .collect()
}

fn warn_missing_requested(manifest: &[PartitionUpdate], requested: &[String]) {
    for name in missing_requested_partitions(manifest, requested) {
        tracing::warn!(partition = %name, "requested partition not found");
        eprintln!("warning: requested partition not found: {name}");
    }
}

fn checked_add(left: u64, right: u64, context: &'static str) -> crate::error::Result<u64> {
    left.checked_add(right).ok_or_else(|| {
        tracing::error!(left, right, context, "dumper arithmetic overflow");
        Error::Dumper(DumperError::ArithmeticOverflow { context })
    })
}

fn checked_mul(left: u64, right: u64, context: &'static str) -> crate::error::Result<u64> {
    left.checked_mul(right).ok_or_else(|| {
        tracing::error!(left, right, context, "dumper arithmetic overflow");
        Error::Dumper(DumperError::ArithmeticOverflow { context })
    })
}

#[cfg(test)]
mod tests {
    use crate::proto::chromeos_update_engine::install_operation::Type;
    use crate::proto::chromeos_update_engine::{
        Extent, InstallOperation, PartitionInfo, PartitionUpdate,
    };
    use std::sync::Arc;

    struct EmptyReader;

    impl crate::reader::ReadAt for EmptyReader {
        fn len(&self) -> crate::error::Result<u64> {
            Ok(0)
        }

        fn read_at(&self, offset: u64, len: usize) -> crate::error::Result<Vec<u8>> {
            if len == 0 {
                return Ok(Vec::new());
            }
            Err(crate::error::Error::ShortRead {
                offset,
                expected: len,
                actual: 0,
            })
        }
    }

    struct MemoryReader {
        bytes: Vec<u8>,
    }

    impl crate::reader::ReadAt for MemoryReader {
        fn len(&self) -> crate::error::Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn read_at(&self, offset: u64, len: usize) -> crate::error::Result<Vec<u8>> {
            let start = usize::try_from(offset).expect("fixture offset fits usize");
            let end = start.checked_add(len).expect("fixture range fits usize");
            if end > self.bytes.len() {
                return Err(crate::error::Error::ShortRead {
                    offset,
                    expected: len,
                    actual: self.bytes.len().saturating_sub(start),
                });
            }
            Ok(self.bytes[start..end].to_vec())
        }
    }

    fn partition(name: &str) -> PartitionUpdate {
        PartitionUpdate {
            partition_name: name.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn select_all_when_request_is_empty() {
        let manifest = [partition("boot"), partition("system")];

        let selected = super::select_partitions(&manifest, &[]);

        let names: Vec<_> = selected
            .into_iter()
            .map(|partition| partition.partition_name.as_str())
            .collect();
        assert_eq!(names, ["boot", "system"]);
    }

    #[test]
    fn selects_requested_partitions_only() {
        let manifest = [partition("boot"), partition("system"), partition("vendor")];
        let requested = vec!["vendor".to_owned(), "boot".to_owned()];

        let selected = super::select_partitions(&manifest, &requested);

        let names: Vec<_> = selected
            .into_iter()
            .map(|partition| partition.partition_name.as_str())
            .collect();
        assert_eq!(names, ["boot", "vendor"]);
    }

    #[test]
    fn missing_requested_partition_selects_none() {
        let manifest = [partition("boot")];
        let requested = vec!["system".to_owned()];

        let selected = super::select_partitions(&manifest, &requested);

        assert!(selected.is_empty());
    }

    #[test]
    fn write_partition_info_writes_json() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let partition = PartitionUpdate {
            partition_name: "boot".to_owned(),
            new_partition_info: Some(PartitionInfo {
                size: Some(12_288),
                hash: Some(vec![0xab, 0xcd]),
            }),
            operations: vec![crate::proto::chromeos_update_engine::InstallOperation {
                dst_extents: vec![Extent {
                    start_block: Some(0),
                    num_blocks: Some(3),
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        super::write_partition_info(temp.path(), &[&partition], 4096).expect("write info");

        let json = std::fs::read_to_string(temp.path().join("partitions_info.json"))
            .expect("read partition info");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(value[0]["partition_name"], "boot");
        assert_eq!(value[0]["size_in_blocks"], 3);
        assert_eq!(value[0]["size_in_bytes"], 12_288);
        assert_eq!(value[0]["size_readable"], "12.0 KB");
        assert_eq!(value[0]["hash"], "abcd");
    }

    #[test]
    fn write_partition_info_ignores_sparse_hole_extents_for_size() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let partition = PartitionUpdate {
            partition_name: "boot".to_owned(),
            operations: vec![crate::proto::chromeos_update_engine::InstallOperation {
                dst_extents: vec![
                    Extent {
                        start_block: Some(u64::MAX),
                        num_blocks: Some(1),
                    },
                    Extent {
                        start_block: Some(2),
                        num_blocks: Some(1),
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        };

        super::write_partition_info(temp.path(), &[&partition], 4096).expect("write info");

        let json = std::fs::read_to_string(temp.path().join("partitions_info.json"))
            .expect("read partition info");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(value[0]["size_in_blocks"], 3);
        assert_eq!(value[0]["size_in_bytes"], 12_288);
    }

    #[test]
    fn diff_mode_extracts_full_only_partition_without_old_image() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let output_path = temp.path().join("boot.img");
        let partition = PartitionUpdate {
            partition_name: "boot".to_owned(),
            operations: vec![InstallOperation {
                r#type: Type::Zero as i32,
                dst_extents: vec![Extent {
                    start_block: Some(0),
                    num_blocks: Some(1),
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let config = crate::cli::Config {
            payloadfile: "payload.bin".to_owned(),
            out: temp.path().to_path_buf(),
            diff: true,
            old: temp.path().join("missing-old"),
            partitions: Vec::new(),
            workers: 1,
            list: false,
            metadata: false,
            headers: Vec::new(),
        };
        let metadata = crate::payload::PayloadMetadata {
            manifest: crate::proto::chromeos_update_engine::DeltaArchiveManifest {
                block_size: Some(4096),
                partitions: vec![partition],
                ..Default::default()
            },
            block_size: 4096,
            data_offset: 0,
            metadata_signature: Vec::new(),
        };
        let dumper = super::Dumper::new(config, Arc::new(EmptyReader), 0, None, metadata);

        dumper
            .run()
            .expect("full-only partition extracts without old image");

        assert_eq!(
            std::fs::read(&output_path).expect("read output"),
            vec![0; 4096]
        );
    }

    #[test]
    fn diff_mode_missing_old_image_does_not_clobber_existing_output_for_diff_partition() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let output_path = temp.path().join("boot.img");
        std::fs::write(&output_path, b"keep").expect("write existing output");
        let partition = PartitionUpdate {
            partition_name: "boot".to_owned(),
            operations: vec![InstallOperation {
                r#type: Type::SourceCopy as i32,
                src_extents: vec![Extent {
                    start_block: Some(0),
                    num_blocks: Some(1),
                }],
                dst_extents: vec![Extent {
                    start_block: Some(0),
                    num_blocks: Some(1),
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let config = crate::cli::Config {
            payloadfile: "payload.bin".to_owned(),
            out: temp.path().to_path_buf(),
            diff: true,
            old: temp.path().join("missing-old"),
            partitions: Vec::new(),
            workers: 1,
            list: false,
            metadata: false,
            headers: Vec::new(),
        };
        let metadata = crate::payload::PayloadMetadata {
            manifest: crate::proto::chromeos_update_engine::DeltaArchiveManifest {
                block_size: Some(4096),
                partitions: vec![partition],
                ..Default::default()
            },
            block_size: 4096,
            data_offset: 0,
            metadata_signature: Vec::new(),
        };
        let dumper = super::Dumper::new(config, Arc::new(EmptyReader), 0, None, metadata);

        let error = dumper.run().expect_err("missing old image fails");

        assert!(matches!(error, crate::error::Error::Io { .. }));
        assert_eq!(std::fs::read(&output_path).expect("read output"), b"keep");
    }

    #[test]
    fn operation_blob_range_cannot_exceed_payload_zip_entry() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let config = crate::cli::Config {
            payloadfile: "payload.bin".to_owned(),
            out: temp.path().to_path_buf(),
            diff: false,
            old: temp.path().join("old"),
            partitions: Vec::new(),
            workers: 1,
            list: false,
            metadata: false,
            headers: Vec::new(),
        };
        let metadata = crate::payload::PayloadMetadata {
            manifest: Default::default(),
            block_size: 4096,
            data_offset: 24,
            metadata_signature: Vec::new(),
        };
        let dumper = super::Dumper::new(
            config,
            Arc::new(MemoryReader {
                bytes: vec![0; 128],
            }),
            32,
            Some(40),
            metadata,
        );
        let operation = InstallOperation {
            data_offset: Some(8),
            data_length: Some(9),
            ..Default::default()
        };

        let error = dumper
            .read_operation_data(&operation)
            .expect_err("operation crossing payload entry is rejected");

        assert!(matches!(
            error,
            crate::error::Error::Dumper(
                crate::error::DumperError::OperationDataExceedsPayloadEntry { .. }
            )
        ));
    }

    #[test]
    fn list_mode_writes_partition_info_json() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let partition = PartitionUpdate {
            partition_name: "boot".to_owned(),
            operations: vec![crate::proto::chromeos_update_engine::InstallOperation {
                dst_extents: vec![Extent {
                    start_block: Some(0),
                    num_blocks: Some(1),
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let config = crate::cli::Config {
            payloadfile: "payload.bin".to_owned(),
            out: temp.path().to_path_buf(),
            diff: false,
            old: temp.path().join("old"),
            partitions: Vec::new(),
            workers: 1,
            list: true,
            metadata: false,
            headers: Vec::new(),
        };
        let metadata = crate::payload::PayloadMetadata {
            manifest: crate::proto::chromeos_update_engine::DeltaArchiveManifest {
                block_size: Some(4096),
                partitions: vec![partition],
                ..Default::default()
            },
            block_size: 4096,
            data_offset: 0,
            metadata_signature: Vec::new(),
        };
        let dumper = super::Dumper::new(config, Arc::new(EmptyReader), 0, None, metadata);

        dumper.run().expect("list mode succeeds");

        assert!(temp.path().join("partitions_info.json").exists());
    }

    #[test]
    fn missing_requested_partition_names_are_returned_for_warning_output() {
        let manifest = [partition("boot"), partition("vendor")];
        let requested = vec!["system".to_owned(), "boot".to_owned()];

        let missing = super::missing_requested_partitions(&manifest, &requested);

        assert_eq!(missing, ["system"]);
    }
}
