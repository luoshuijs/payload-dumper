use crate::error::ZipError;
use crate::reader::ReadAt;

const EOCD_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
const ZIP64_EOCD_SIGNATURE: &[u8; 4] = b"PK\x06\x06";
const ZIP64_LOCATOR_SIGNATURE: &[u8; 4] = b"PK\x06\x07";
const CENTRAL_DIRECTORY_SIGNATURE: &[u8; 4] = b"PK\x01\x02";
const LOCAL_FILE_HEADER_SIGNATURE: &[u8; 4] = b"PK\x03\x04";
const EOCD_MIN_SIZE: u64 = 22;
const ZIP64_LOCATOR_SIZE: u64 = 20;
const ZIP64_EOCD_MIN_SIZE: usize = 56;
const CENTRAL_DIRECTORY_HEADER_SIZE: usize = 46;
const LOCAL_FILE_HEADER_SIZE: usize = 30;
const MAX_COMMENT_SIZE: u64 = 65_535;
const ZIP64_EXTRA_ID: u16 = 0x0001;
const STORED_METHOD: u16 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredEntry {
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy)]
struct Eocd {
    offset: u64,
    central_directory_offset: u64,
    central_directory_size: u64,
    entries: u64,
    needs_zip64: bool,
}

#[derive(Debug, Clone, Copy)]
struct Zip64Locator {
    eocd_offset: u64,
}

#[derive(Debug, Clone, Copy)]
struct Zip64Eocd {
    central_directory_offset: u64,
    central_directory_size: u64,
    entries: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Zip64Extra {
    uncompressed_size: Option<u64>,
    compressed_size: Option<u64>,
    local_header_offset: Option<u64>,
    disk_number_start: Option<u32>,
}

pub fn find_stored_entry(reader: &dyn ReadAt, name: &str) -> crate::error::Result<StoredEntry> {
    let len = reader.len()?;
    let eocd = find_eocd(reader, len)?;
    tracing::debug!(offset = eocd.offset, "found ZIP EOCD");

    let (central_directory_offset, central_directory_size, entries) = if eocd.needs_zip64 {
        let locator = read_zip64_locator(reader, eocd.offset)?;
        tracing::debug!(
            zip64_eocd_offset = locator.eocd_offset,
            "found ZIP64 EOCD locator"
        );
        let zip64 = read_zip64_eocd(reader, locator.eocd_offset)?;
        tracing::debug!(
            central_directory_offset = zip64.central_directory_offset,
            central_directory_size = zip64.central_directory_size,
            entries = zip64.entries,
            "using ZIP64 central directory metadata"
        );
        (
            zip64.central_directory_offset,
            zip64.central_directory_size,
            zip64.entries,
        )
    } else {
        (
            eocd.central_directory_offset,
            eocd.central_directory_size,
            eocd.entries,
        )
    };

    tracing::debug!(
        central_directory_offset,
        central_directory_size,
        entries,
        "reading ZIP central directory"
    );
    let central_directory_end = checked_add(
        central_directory_offset,
        central_directory_size,
        "central directory range",
    )?;
    if central_directory_end > len {
        tracing::error!(
            central_directory_offset,
            central_directory_size,
            len,
            "ZIP central directory range is outside input"
        );
        return Err(ZipError::BadCentralDirectory {
            reason: "central directory range is outside input",
        }
        .into());
    }
    let central_directory = reader.read_at(
        central_directory_offset,
        to_usize(central_directory_size, "central directory size")?,
    )?;

    let local = find_central_directory_entry(&central_directory, name)?;
    let data_offset = read_local_file_data_offset(reader, local.local_header_offset)?;
    let data_end = checked_add(data_offset, local.size, "ZIP entry data range")?;
    if data_end > len {
        tracing::error!(
            name,
            offset = data_offset,
            size = local.size,
            len,
            "ZIP entry data range is outside input"
        );
        return Err(ZipError::BadLocalHeader {
            reason: "entry data range is outside input",
        }
        .into());
    }
    tracing::info!(
        name,
        offset = data_offset,
        size = local.size,
        "found stored zip entry"
    );

    Ok(StoredEntry {
        offset: data_offset,
        size: local.size,
    })
}

#[derive(Debug, Clone, Copy)]
struct CentralDirectoryEntry {
    local_header_offset: u64,
    size: u64,
}

fn find_eocd(reader: &dyn ReadAt, len: u64) -> crate::error::Result<Eocd> {
    if len < EOCD_MIN_SIZE {
        tracing::error!(len, "ZIP input too small for EOCD");
        return Err(ZipError::TooSmall { len }.into());
    }

    let window_len = len.min(EOCD_MIN_SIZE + MAX_COMMENT_SIZE);
    let window_offset = len - window_len;
    let bytes = reader.read_at(window_offset, to_usize(window_len, "EOCD search window")?)?;
    let Some(index) = find_eocd_index(&bytes) else {
        tracing::warn!(len, "ZIP EOCD signature not found");
        return Err(ZipError::EocdNotFound.into());
    };

    let eocd_offset = checked_add(window_offset, index as u64, "EOCD offset")?;
    let eocd = &bytes[index..];
    if eocd.len() < EOCD_MIN_SIZE as usize {
        tracing::error!(offset = eocd_offset, "truncated ZIP EOCD");
        return Err(ZipError::EocdNotFound.into());
    }

    let comment_len = read_u16(eocd, 20, ZipContext::Eocd)? as usize;
    if eocd.len() < EOCD_MIN_SIZE as usize + comment_len {
        tracing::error!(
            offset = eocd_offset,
            comment_len,
            "truncated ZIP EOCD comment"
        );
        return Err(ZipError::EocdNotFound.into());
    }

    let disk_number = read_u16(eocd, 4, ZipContext::Eocd)?;
    let central_directory_disk = read_u16(eocd, 6, ZipContext::Eocd)?;
    if disk_number != 0 || central_directory_disk != 0 {
        tracing::error!(
            disk_number,
            central_directory_disk,
            "multi-disk ZIP is unsupported"
        );
        return Err(ZipError::BadCentralDirectory {
            reason: "multi-disk ZIP is unsupported",
        }
        .into());
    }

    let entries_on_disk = read_u16(eocd, 8, ZipContext::Eocd)?;
    let entries_total = read_u16(eocd, 10, ZipContext::Eocd)?;
    let central_directory_size = read_u32(eocd, 12, ZipContext::Eocd)?;
    let central_directory_offset = read_u32(eocd, 16, ZipContext::Eocd)?;
    if entries_on_disk != entries_total {
        tracing::error!(
            entries_on_disk,
            entries_total,
            "split ZIP central directory is unsupported"
        );
        return Err(ZipError::BadCentralDirectory {
            reason: "split ZIP central directory is unsupported",
        }
        .into());
    }

    Ok(Eocd {
        offset: eocd_offset,
        central_directory_offset: central_directory_offset as u64,
        central_directory_size: central_directory_size as u64,
        entries: entries_total as u64,
        needs_zip64: entries_total == u16::MAX
            || central_directory_size == u32::MAX
            || central_directory_offset == u32::MAX,
    })
}

fn read_zip64_locator(reader: &dyn ReadAt, eocd_offset: u64) -> crate::error::Result<Zip64Locator> {
    if eocd_offset < ZIP64_LOCATOR_SIZE {
        tracing::error!(eocd_offset, "ZIP64 EOCD locator cannot precede EOCD");
        return Err(ZipError::Zip64Required.into());
    }
    let locator_offset = eocd_offset - ZIP64_LOCATOR_SIZE;
    let bytes = reader.read_at(locator_offset, ZIP64_LOCATOR_SIZE as usize)?;
    if &bytes[0..4] != ZIP64_LOCATOR_SIGNATURE {
        tracing::error!(locator_offset, "ZIP64 EOCD locator signature missing");
        return Err(ZipError::Zip64Required.into());
    }
    let zip64_eocd_start_disk = read_u32(&bytes, 4, ZipContext::Zip64Locator)?;
    let total_disks = read_u32(&bytes, 16, ZipContext::Zip64Locator)?;
    if zip64_eocd_start_disk != 0 || total_disks != 1 {
        tracing::error!(
            zip64_eocd_start_disk,
            total_disks,
            "multi-disk ZIP64 is unsupported"
        );
        return Err(ZipError::BadZip64Locator {
            reason: "multi-disk ZIP64 is unsupported",
        }
        .into());
    }

    Ok(Zip64Locator {
        eocd_offset: read_u64(&bytes, 8, ZipContext::Zip64Locator)?,
    })
}

fn read_zip64_eocd(reader: &dyn ReadAt, offset: u64) -> crate::error::Result<Zip64Eocd> {
    let bytes = reader.read_at(offset, ZIP64_EOCD_MIN_SIZE)?;
    parse_zip64_eocd(&bytes)
}

fn parse_zip64_eocd(bytes: &[u8]) -> crate::error::Result<Zip64Eocd> {
    if bytes.len() < ZIP64_EOCD_MIN_SIZE {
        return Err(ZipError::BadZip64Eocd {
            reason: "record is truncated",
        }
        .into());
    }
    if &bytes[0..4] != ZIP64_EOCD_SIGNATURE {
        return Err(ZipError::BadZip64Eocd {
            reason: "signature is missing",
        }
        .into());
    }
    let record_size = read_u64(bytes, 4, ZipContext::Zip64Eocd)?;
    if record_size < 44 {
        return Err(ZipError::BadZip64Eocd {
            reason: "record size is too small",
        }
        .into());
    }
    let disk_number = read_u32(bytes, 16, ZipContext::Zip64Eocd)?;
    let central_directory_disk = read_u32(bytes, 20, ZipContext::Zip64Eocd)?;
    if disk_number != 0 || central_directory_disk != 0 {
        return Err(ZipError::BadZip64Eocd {
            reason: "multi-disk ZIP64 is unsupported",
        }
        .into());
    }
    let entries_on_disk = read_u64(bytes, 24, ZipContext::Zip64Eocd)?;
    let entries_total = read_u64(bytes, 32, ZipContext::Zip64Eocd)?;
    if entries_on_disk != entries_total {
        return Err(ZipError::BadZip64Eocd {
            reason: "split ZIP64 central directory is unsupported",
        }
        .into());
    }

    Ok(Zip64Eocd {
        entries: entries_total,
        central_directory_size: read_u64(bytes, 40, ZipContext::Zip64Eocd)?,
        central_directory_offset: read_u64(bytes, 48, ZipContext::Zip64Eocd)?,
    })
}

fn find_central_directory_entry(
    bytes: &[u8],
    target_name: &str,
) -> crate::error::Result<CentralDirectoryEntry> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < CENTRAL_DIRECTORY_HEADER_SIZE {
            tracing::error!(offset, "truncated ZIP central directory header");
            return Err(ZipError::BadCentralDirectory {
                reason: "entry header is truncated",
            }
            .into());
        }
        let entry = &bytes[offset..];
        if &entry[0..4] != CENTRAL_DIRECTORY_SIGNATURE {
            tracing::error!(offset, "bad ZIP central directory signature");
            return Err(ZipError::BadCentralDirectory {
                reason: "entry signature is invalid",
            }
            .into());
        }

        let method = read_u16(entry, 10, ZipContext::CentralDirectory)?;
        let compressed_size_32 = read_u32(entry, 20, ZipContext::CentralDirectory)?;
        let uncompressed_size_32 = read_u32(entry, 24, ZipContext::CentralDirectory)?;
        let file_name_len = read_u16(entry, 28, ZipContext::CentralDirectory)? as usize;
        let extra_len = read_u16(entry, 30, ZipContext::CentralDirectory)? as usize;
        let comment_len = read_u16(entry, 32, ZipContext::CentralDirectory)? as usize;
        let disk_number_start_16 = read_u16(entry, 34, ZipContext::CentralDirectory)?;
        let local_header_offset_32 = read_u32(entry, 42, ZipContext::CentralDirectory)?;
        let variable_end = CENTRAL_DIRECTORY_HEADER_SIZE
            .checked_add(file_name_len)
            .and_then(|value| value.checked_add(extra_len))
            .and_then(|value| value.checked_add(comment_len))
            .ok_or(ZipError::OffsetOverflow {
                context: "central directory entry length",
            })?;
        if entry.len() < variable_end {
            tracing::error!(offset, "truncated ZIP central directory variable fields");
            return Err(ZipError::BadCentralDirectory {
                reason: "entry variable fields are truncated",
            }
            .into());
        }

        let name_bytes =
            &entry[CENTRAL_DIRECTORY_HEADER_SIZE..CENTRAL_DIRECTORY_HEADER_SIZE + file_name_len];
        let file_name =
            std::str::from_utf8(name_bytes).map_err(|_| ZipError::BadCentralDirectory {
                reason: "entry name is not UTF-8",
            })?;
        tracing::debug!(file_name, "checking ZIP central directory candidate");

        if file_name == target_name {
            if method != STORED_METHOD {
                tracing::warn!(file_name, method, "target ZIP entry is compressed");
                return Err(ZipError::EntryCompressed {
                    name: target_name.to_owned(),
                    method,
                }
                .into());
            }
            let extra = &entry[CENTRAL_DIRECTORY_HEADER_SIZE + file_name_len
                ..CENTRAL_DIRECTORY_HEADER_SIZE + file_name_len + extra_len];
            let zip64 = parse_zip64_extra(
                extra,
                uncompressed_size_32 == u32::MAX,
                compressed_size_32 == u32::MAX,
                local_header_offset_32 == u32::MAX,
                disk_number_start_16 == u16::MAX,
            )?;
            let disk_number_start = resolve_zip64_disk_number_start(disk_number_start_16, zip64)?;
            if disk_number_start != 0 {
                tracing::error!(
                    file_name,
                    disk_number_start,
                    "multi-disk ZIP entry is unsupported"
                );
                return Err(ZipError::BadCentralDirectory {
                    reason: "multi-disk ZIP entry is unsupported",
                }
                .into());
            }
            let uncompressed_size = resolve_zip64_value(
                "uncompressed size",
                uncompressed_size_32,
                zip64.uncompressed_size,
            )?;
            let compressed_size =
                resolve_zip64_value("compressed size", compressed_size_32, zip64.compressed_size)?;
            if compressed_size != uncompressed_size {
                tracing::error!(
                    file_name,
                    compressed_size,
                    uncompressed_size,
                    "stored ZIP entry sizes differ"
                );
                return Err(ZipError::BadCentralDirectory {
                    reason: "stored entry compressed and uncompressed sizes differ",
                }
                .into());
            }
            let local_header_offset = resolve_zip64_value(
                "local header offset",
                local_header_offset_32,
                zip64.local_header_offset,
            )?;
            return Ok(CentralDirectoryEntry {
                local_header_offset,
                size: uncompressed_size,
            });
        }

        offset = offset
            .checked_add(variable_end)
            .ok_or(ZipError::OffsetOverflow {
                context: "central directory scan",
            })?;
    }

    tracing::warn!(name = target_name, "ZIP entry not found");
    Err(ZipError::EntryNotFound {
        name: target_name.to_owned(),
    }
    .into())
}

fn read_local_file_data_offset(reader: &dyn ReadAt, offset: u64) -> crate::error::Result<u64> {
    let bytes = reader.read_at(offset, LOCAL_FILE_HEADER_SIZE)?;
    if &bytes[0..4] != LOCAL_FILE_HEADER_SIGNATURE {
        tracing::error!(offset, "bad ZIP local file header signature");
        return Err(ZipError::BadLocalHeader {
            reason: "signature is invalid",
        }
        .into());
    }
    let file_name_len = read_u16(&bytes, 26, ZipContext::LocalHeader)? as u64;
    let extra_len = read_u16(&bytes, 28, ZipContext::LocalHeader)? as u64;
    checked_add(
        checked_add(
            offset,
            LOCAL_FILE_HEADER_SIZE as u64,
            "local file header data offset",
        )?,
        file_name_len + extra_len,
        "local file header data offset",
    )
}

fn parse_zip64_extra(
    extra: &[u8],
    need_uncompressed_size: bool,
    need_compressed_size: bool,
    need_local_header_offset: bool,
    need_disk_number_start: bool,
) -> crate::error::Result<Zip64Extra> {
    let mut offset = 0usize;
    while offset < extra.len() {
        if extra.len() - offset < 4 {
            return Err(ZipError::BadZip64Extra {
                reason: "extra field header is truncated",
            }
            .into());
        }
        let header_id = read_u16(extra, offset, ZipContext::Zip64Extra)?;
        let data_size = read_u16(extra, offset + 2, ZipContext::Zip64Extra)? as usize;
        let data_start = offset + 4;
        let data_end = data_start
            .checked_add(data_size)
            .ok_or(ZipError::OffsetOverflow {
                context: "ZIP64 extra field length",
            })?;
        if data_end > extra.len() {
            return Err(ZipError::BadZip64Extra {
                reason: "extra field data is truncated",
            }
            .into());
        }
        if header_id == ZIP64_EXTRA_ID {
            return parse_zip64_extended_info(
                &extra[data_start..data_end],
                need_uncompressed_size,
                need_compressed_size,
                need_local_header_offset,
                need_disk_number_start,
            );
        }
        offset = data_end;
    }

    if need_uncompressed_size
        || need_compressed_size
        || need_local_header_offset
        || need_disk_number_start
    {
        return Err(ZipError::BadZip64Extra {
            reason: "ZIP64 extended information extra field is missing",
        }
        .into());
    }

    Ok(Zip64Extra::default())
}

fn parse_zip64_extended_info(
    data: &[u8],
    need_uncompressed_size: bool,
    need_compressed_size: bool,
    need_local_header_offset: bool,
    need_disk_number_start: bool,
) -> crate::error::Result<Zip64Extra> {
    let mut offset = 0usize;
    let mut parsed = Zip64Extra::default();
    if need_uncompressed_size {
        parsed.uncompressed_size = Some(read_next_zip64_extra_u64(data, &mut offset)?);
    }
    if need_compressed_size {
        parsed.compressed_size = Some(read_next_zip64_extra_u64(data, &mut offset)?);
    }
    if need_local_header_offset {
        parsed.local_header_offset = Some(read_next_zip64_extra_u64(data, &mut offset)?);
    }
    if need_disk_number_start {
        parsed.disk_number_start = Some(read_next_zip64_extra_u32(data, &mut offset)?);
    }
    Ok(parsed)
}

fn read_next_zip64_extra_u64(data: &[u8], offset: &mut usize) -> crate::error::Result<u64> {
    let value = read_u64(data, *offset, ZipContext::Zip64Extra)?;
    *offset = offset.checked_add(8).ok_or(ZipError::OffsetOverflow {
        context: "ZIP64 extra field value",
    })?;
    Ok(value)
}

fn read_next_zip64_extra_u32(data: &[u8], offset: &mut usize) -> crate::error::Result<u32> {
    let value = read_u32(data, *offset, ZipContext::Zip64Extra)?;
    *offset = offset.checked_add(4).ok_or(ZipError::OffsetOverflow {
        context: "ZIP64 extra field value",
    })?;
    Ok(value)
}

fn resolve_zip64_value(
    field: &'static str,
    value_32: u32,
    value_64: Option<u64>,
) -> crate::error::Result<u64> {
    if value_32 == u32::MAX {
        value_64.ok_or_else(|| {
            ZipError::BadZip64Extra {
                reason: "required ZIP64 value is missing",
            }
            .into()
        })
    } else {
        let value = value_32 as u64;
        tracing::debug!(field, value, "using ZIP32 central directory value");
        Ok(value)
    }
}

fn resolve_zip64_disk_number_start(value_16: u16, zip64: Zip64Extra) -> crate::error::Result<u32> {
    if value_16 == u16::MAX {
        zip64.disk_number_start.ok_or_else(|| {
            ZipError::BadZip64Extra {
                reason: "required ZIP64 disk number start is missing",
            }
            .into()
        })
    } else {
        Ok(value_16 as u32)
    }
}

#[derive(Clone, Copy)]
enum ZipContext {
    Eocd,
    Zip64Locator,
    Zip64Eocd,
    CentralDirectory,
    LocalHeader,
    Zip64Extra,
}

fn read_u16(bytes: &[u8], offset: usize, context: ZipContext) -> crate::error::Result<u16> {
    let slice = read_fixed::<2>(bytes, offset, context)?;
    Ok(u16::from_le_bytes(slice))
}

fn read_u32(bytes: &[u8], offset: usize, context: ZipContext) -> crate::error::Result<u32> {
    let slice = read_fixed::<4>(bytes, offset, context)?;
    Ok(u32::from_le_bytes(slice))
}

fn read_u64(bytes: &[u8], offset: usize, context: ZipContext) -> crate::error::Result<u64> {
    let slice = read_fixed::<8>(bytes, offset, context)?;
    Ok(u64::from_le_bytes(slice))
}

fn read_fixed<const N: usize>(
    bytes: &[u8],
    offset: usize,
    context: ZipContext,
) -> crate::error::Result<[u8; N]> {
    let end = offset.checked_add(N).ok_or(ZipError::OffsetOverflow {
        context: "ZIP field read",
    })?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| context.truncated_error())?;
    Ok(slice.try_into().expect("slice length checked"))
}

impl ZipContext {
    fn truncated_error(self) -> crate::error::Error {
        match self {
            Self::Eocd => ZipError::EocdNotFound.into(),
            Self::Zip64Locator => ZipError::BadZip64Locator {
                reason: "locator is truncated",
            }
            .into(),
            Self::Zip64Eocd => ZipError::BadZip64Eocd {
                reason: "record is truncated",
            }
            .into(),
            Self::CentralDirectory => ZipError::BadCentralDirectory {
                reason: "entry header is truncated",
            }
            .into(),
            Self::LocalHeader => ZipError::BadLocalHeader {
                reason: "header is truncated",
            }
            .into(),
            Self::Zip64Extra => ZipError::BadZip64Extra {
                reason: "extra field is truncated",
            }
            .into(),
        }
    }
}

fn to_usize(value: u64, field: &'static str) -> crate::error::Result<usize> {
    usize::try_from(value).map_err(|_| ZipError::ValueTooLarge { field, value }.into())
}

fn checked_add(left: u64, right: u64, context: &'static str) -> crate::error::Result<u64> {
    left.checked_add(right)
        .ok_or_else(|| ZipError::OffsetOverflow { context }.into())
}

fn find_eocd_index(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < EOCD_MIN_SIZE as usize {
        return None;
    }

    for index in (0..=bytes.len() - 4).rev() {
        if &bytes[index..index + 4] != EOCD_SIGNATURE {
            continue;
        }
        if bytes.len() - index < EOCD_MIN_SIZE as usize {
            continue;
        }
        let comment_len = u16::from_le_bytes([bytes[index + 20], bytes[index + 21]]) as usize;
        if bytes.len() - index == EOCD_MIN_SIZE as usize + comment_len {
            return Some(index);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use crate::error::{Error, ZipError};
    use crate::reader::ReadAt;

    struct MemoryReader {
        bytes: Vec<u8>,
    }

    impl MemoryReader {
        fn new(bytes: Vec<u8>) -> Self {
            Self { bytes }
        }
    }

    impl ReadAt for MemoryReader {
        fn len(&self) -> crate::error::Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn read_at(&self, offset: u64, len: usize) -> crate::error::Result<Vec<u8>> {
            let start = usize::try_from(offset).expect("offset fits fixture");
            let end = start.checked_add(len).expect("range fits fixture");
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

    fn push_u16(bytes: &mut Vec<u8>, value: u16) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn central_directory_offset(zip: &[u8]) -> usize {
        zip.windows(4)
            .position(|window| window == super::CENTRAL_DIRECTORY_SIGNATURE)
            .expect("central directory signature")
    }

    fn eocd_offset(zip: &[u8]) -> usize {
        zip.windows(4)
            .rposition(|window| window == super::EOCD_SIGNATURE)
            .expect("EOCD signature")
    }

    fn patch_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn patch_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn zip_with_method(name: &str, payload: &[u8], method: u16) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let mut bytes = Vec::new();

        let local_header_offset = bytes.len() as u32;
        bytes.extend_from_slice(b"PK\x03\x04");
        push_u16(&mut bytes, 20);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, method);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, payload.len() as u32);
        push_u32(&mut bytes, payload.len() as u32);
        push_u16(&mut bytes, name_bytes.len() as u16);
        push_u16(&mut bytes, 0);
        bytes.extend_from_slice(name_bytes);
        bytes.extend_from_slice(payload);

        let central_directory_offset = bytes.len() as u32;
        bytes.extend_from_slice(b"PK\x01\x02");
        push_u16(&mut bytes, 20);
        push_u16(&mut bytes, 20);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, method);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, payload.len() as u32);
        push_u32(&mut bytes, payload.len() as u32);
        push_u16(&mut bytes, name_bytes.len() as u16);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, local_header_offset);
        bytes.extend_from_slice(name_bytes);
        let central_directory_size = bytes.len() as u32 - central_directory_offset;

        bytes.extend_from_slice(b"PK\x05\x06");
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 1);
        push_u32(&mut bytes, central_directory_size);
        push_u32(&mut bytes, central_directory_offset);
        push_u16(&mut bytes, 0);

        bytes
    }

    fn stored_zip(name: &str, payload: &[u8]) -> Vec<u8> {
        zip_with_method(name, payload, 0)
    }

    fn with_zip_comment(mut zip: Vec<u8>, comment: &[u8]) -> Vec<u8> {
        let comment_len_offset = zip.len() - 2;
        zip[comment_len_offset..].copy_from_slice(&(comment.len() as u16).to_le_bytes());
        zip.extend_from_slice(comment);
        zip
    }

    fn insert_central_directory_extra(mut zip: Vec<u8>, extra: &[u8]) -> Vec<u8> {
        let cd_offset = central_directory_offset(&zip);
        let name_len = u16::from_le_bytes([zip[cd_offset + 28], zip[cd_offset + 29]]) as usize;
        let eocd_offset = eocd_offset(&zip);
        patch_u16(&mut zip, cd_offset + 30, extra.len() as u16);
        zip.splice(
            cd_offset + super::CENTRAL_DIRECTORY_HEADER_SIZE + name_len
                ..cd_offset + super::CENTRAL_DIRECTORY_HEADER_SIZE + name_len,
            extra.iter().copied(),
        );
        let new_eocd_offset = eocd_offset + extra.len();
        let cd_size = u32::from_le_bytes([
            zip[new_eocd_offset + 12],
            zip[new_eocd_offset + 13],
            zip[new_eocd_offset + 14],
            zip[new_eocd_offset + 15],
        ]);
        patch_u32(&mut zip, new_eocd_offset + 12, cd_size + extra.len() as u32);
        zip
    }

    #[test]
    fn finds_stored_entry_and_returns_payload_range() {
        let payload = b"payload bytes";
        let zip = stored_zip("payload.bin", payload);
        let reader = MemoryReader::new(zip);

        let entry = super::find_stored_entry(&reader, "payload.bin").expect("entry found");
        let actual = reader
            .read_at(entry.offset, entry.size as usize)
            .expect("payload range reads");

        assert_eq!(actual, payload);
    }

    #[test]
    fn finds_eocd_when_comment_contains_signature_bytes() {
        let payload = b"payload bytes";
        let zip = with_zip_comment(stored_zip("payload.bin", payload), b"noise PK\x05\x06");
        let reader = MemoryReader::new(zip);

        let entry = super::find_stored_entry(&reader, "payload.bin").expect("entry found");
        let actual = reader
            .read_at(entry.offset, entry.size as usize)
            .expect("payload range reads");

        assert_eq!(actual, payload);
    }

    #[test]
    fn missing_entry_returns_typed_error() {
        let reader = MemoryReader::new(stored_zip("payload.bin", b"payload bytes"));

        let error = super::find_stored_entry(&reader, "missing.bin").expect_err("missing fails");

        assert!(matches!(
            error,
            Error::Zip(ZipError::EntryNotFound { name }) if name == "missing.bin"
        ));
    }

    #[test]
    fn non_zip_returns_typed_error() {
        let reader = MemoryReader::new(b"not a zip".to_vec());

        let error = super::find_stored_entry(&reader, "payload.bin").expect_err("non-zip fails");

        assert!(matches!(error, Error::Zip(ZipError::TooSmall { .. })));
    }

    #[test]
    fn compressed_target_entry_returns_typed_error() {
        let reader = MemoryReader::new(zip_with_method("payload.bin", b"payload bytes", 8));

        let error = super::find_stored_entry(&reader, "payload.bin").expect_err("compressed fails");

        assert!(matches!(
            error,
            Error::Zip(ZipError::EntryCompressed { name, method })
                if name == "payload.bin" && method == 8
        ));
    }

    #[test]
    fn central_directory_range_out_of_bounds_returns_typed_error() {
        let mut zip = stored_zip("payload.bin", b"payload bytes");
        let eocd_offset = eocd_offset(&zip);
        let invalid_offset = zip.len() as u32 - 1;
        patch_u32(&mut zip, eocd_offset + 16, invalid_offset);
        let reader = MemoryReader::new(zip);

        let error = super::find_stored_entry(&reader, "payload.bin").expect_err("range fails");

        assert!(matches!(
            error,
            Error::Zip(ZipError::BadCentralDirectory { .. })
        ));
    }

    #[test]
    fn entry_data_range_out_of_bounds_returns_typed_error() {
        let mut zip = stored_zip("payload.bin", b"payload bytes");
        let cd_offset = central_directory_offset(&zip);
        patch_u32(&mut zip, cd_offset + 20, 1_000);
        patch_u32(&mut zip, cd_offset + 24, 1_000);
        let reader = MemoryReader::new(zip);

        let error = super::find_stored_entry(&reader, "payload.bin").expect_err("range fails");

        assert!(matches!(error, Error::Zip(ZipError::BadLocalHeader { .. })));
    }

    #[test]
    fn zip64_locator_rejects_nonzero_start_disk() {
        let mut bytes = vec![0; 8];
        bytes.extend_from_slice(b"PK\x06\x07");
        push_u32(&mut bytes, 1);
        bytes.extend_from_slice(&0u64.to_le_bytes());
        push_u32(&mut bytes, 1);
        let reader = MemoryReader::new(bytes);

        let error = super::read_zip64_locator(&reader, 28).expect_err("start disk fails");

        assert!(matches!(
            error,
            Error::Zip(ZipError::BadZip64Locator { .. })
        ));
    }

    #[test]
    fn central_directory_rejects_nonzero_disk_number_start() {
        let mut zip = stored_zip("payload.bin", b"payload bytes");
        let cd_offset = central_directory_offset(&zip);
        patch_u16(&mut zip, cd_offset + 34, 1);
        let reader = MemoryReader::new(zip);

        let error = super::find_stored_entry(&reader, "payload.bin").expect_err("disk fails");

        assert!(matches!(
            error,
            Error::Zip(ZipError::BadCentralDirectory { .. })
        ));
    }

    #[test]
    fn central_directory_rejects_zip64_nonzero_disk_number_start() {
        let mut extra = Vec::new();
        push_u16(&mut extra, 0x0001);
        push_u16(&mut extra, 28);
        extra.extend_from_slice(&13u64.to_le_bytes());
        extra.extend_from_slice(&13u64.to_le_bytes());
        extra.extend_from_slice(&0u64.to_le_bytes());
        push_u32(&mut extra, 1);
        let mut zip =
            insert_central_directory_extra(stored_zip("payload.bin", b"payload bytes"), &extra);
        let cd_offset = central_directory_offset(&zip);
        patch_u32(&mut zip, cd_offset + 20, u32::MAX);
        patch_u32(&mut zip, cd_offset + 24, u32::MAX);
        patch_u32(&mut zip, cd_offset + 42, u32::MAX);
        patch_u16(&mut zip, cd_offset + 34, u16::MAX);
        let reader = MemoryReader::new(zip);

        let error = super::find_stored_entry(&reader, "payload.bin").expect_err("disk fails");

        assert!(matches!(
            error,
            Error::Zip(ZipError::BadCentralDirectory { .. })
        ));
    }

    #[test]
    fn parses_zip64_extra_field_values_for_maxed_central_directory_fields() {
        let mut extra = Vec::new();
        push_u16(&mut extra, 0x0001);
        push_u16(&mut extra, 24);
        extra.extend_from_slice(&9u64.to_le_bytes());
        extra.extend_from_slice(&9u64.to_le_bytes());
        extra.extend_from_slice(&123u64.to_le_bytes());

        let parsed =
            super::parse_zip64_extra(&extra, true, true, true, false).expect("ZIP64 extra parses");

        assert_eq!(parsed.uncompressed_size, Some(9));
        assert_eq!(parsed.compressed_size, Some(9));
        assert_eq!(parsed.local_header_offset, Some(123));
    }

    #[test]
    fn parses_zip64_eocd_locator_and_record() {
        let mut bytes = vec![0; 8];
        let zip64_eocd_offset = bytes.len() as u64;
        bytes.extend_from_slice(b"PK\x06\x06");
        bytes.extend_from_slice(&44u64.to_le_bytes());
        push_u16(&mut bytes, 45);
        push_u16(&mut bytes, 45);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        bytes.extend_from_slice(&2u64.to_le_bytes());
        bytes.extend_from_slice(&2u64.to_le_bytes());
        bytes.extend_from_slice(&88u64.to_le_bytes());
        bytes.extend_from_slice(&123u64.to_le_bytes());
        let locator_offset = bytes.len() as u64;
        bytes.extend_from_slice(b"PK\x06\x07");
        push_u32(&mut bytes, 0);
        bytes.extend_from_slice(&zip64_eocd_offset.to_le_bytes());
        push_u32(&mut bytes, 1);
        let reader = MemoryReader::new(bytes);

        let locator =
            super::read_zip64_locator(&reader, locator_offset + 20).expect("ZIP64 locator parses");
        let record =
            super::read_zip64_eocd(&reader, locator.eocd_offset).expect("ZIP64 EOCD parses");

        assert_eq!(locator.eocd_offset, zip64_eocd_offset);
        assert_eq!(record.entries, 2);
        assert_eq!(record.central_directory_size, 88);
        assert_eq!(record.central_directory_offset, 123);
    }
}
