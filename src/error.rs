pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error while {context}")]
    Io {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("parse error: {0}")]
    Parse(#[from] ParseError),

    #[error("ZIP error: {0}")]
    Zip(#[from] ZipError),

    #[error("operation error: {0}")]
    Operation(#[from] OperationError),

    #[error("patch error: {0}")]
    Patch(#[from] PatchError),

    #[error("dumper error: {0}")]
    Dumper(#[from] DumperError),

    #[error("JSON error while {context}")]
    Json {
        context: &'static str,
        #[source]
        source: serde_json::Error,
    },

    #[error("failed to build worker pool")]
    WorkerPool {
        #[source]
        source: rayon::ThreadPoolBuildError,
    },

    #[error("invalid CLI arguments: {0}")]
    Cli(String),

    #[error("short read at offset {offset}: expected {expected} bytes, got {actual} bytes")]
    ShortRead {
        offset: u64,
        expected: usize,
        actual: usize,
    },

    #[error("HTTP error while {context}")]
    Http {
        context: &'static str,
        #[source]
        source: reqwest::Error,
    },

    #[error("invalid HTTP header name {name}")]
    InvalidHttpHeaderName {
        name: String,
        #[source]
        source: reqwest::header::InvalidHeaderName,
    },

    #[error("invalid HTTP header value for {name}")]
    InvalidHttpHeaderValue {
        name: String,
        #[source]
        source: reqwest::header::InvalidHeaderValue,
    },

    #[error("missing HTTP header {header} while {context}")]
    MissingHttpHeader {
        header: &'static str,
        context: &'static str,
    },

    #[error("invalid HTTP header {header} while {context}")]
    InvalidHttpHeaderUtf8 {
        header: &'static str,
        context: &'static str,
        #[source]
        source: reqwest::header::ToStrError,
    },

    #[error("invalid Content-Length {value:?} while {context}")]
    InvalidContentLength {
        value: String,
        context: &'static str,
        #[source]
        source: std::num::ParseIntError,
    },

    #[error("HTTP range end overflow at offset {offset} with length {len}")]
    HttpRangeOverflow { offset: u64, len: usize },

    #[error("remote does not support byte ranges: {url}")]
    HttpRangesUnsupported { url: String },

    #[error("HTTP range request returned {actual}, expected {expected}")]
    HttpStatusMismatch {
        actual: reqwest::StatusCode,
        expected: reqwest::StatusCode,
    },

    #[error("HTTP range Content-Length mismatch: expected {expected} bytes, got {actual} bytes")]
    ContentLengthMismatch { expected: u64, actual: u64 },

    #[error("invalid Content-Range {value:?}: {reason}")]
    InvalidContentRange { value: String, reason: &'static str },

    #[error("invalid Content-Range {field} number in {value:?}")]
    InvalidContentRangeNumber {
        value: String,
        field: &'static str,
        #[source]
        source: std::num::ParseIntError,
    },

    #[error(
        "Content-Range {value:?} does not match requested bytes {expected_start}-{expected_end}"
    )]
    ContentRangeMismatch {
        value: String,
        actual_start: u64,
        actual_end: u64,
        actual_total: Option<u64>,
        expected_start: u64,
        expected_end: u64,
        expected_total: Option<u64>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum DumperError {
    #[error("arithmetic overflow while {context}")]
    ArithmeticOverflow { context: &'static str },

    #[error(
        "payload metadata length {metadata_len} exceeds payload.bin ZIP entry size {entry_size}"
    )]
    MetadataExceedsPayloadEntry { metadata_len: u64, entry_size: u64 },

    #[error("payload metadata ends at {metadata_end}, beyond input length {input_len}")]
    MetadataExceedsInput { metadata_end: u64, input_len: u64 },

    #[error(
        "operation data range {operation_data_end} exceeds payload.bin ZIP entry size {entry_size}"
    )]
    OperationDataExceedsPayloadEntry {
        operation_data_end: u64,
        entry_size: u64,
    },

    #[error("length {value} is too large while {context}")]
    LengthTooLarge {
        context: &'static str,
        value: u64,
        #[source]
        source: std::num::TryFromIntError,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum OperationError {
    #[error("extent length mismatch: expected {expected} bytes, got {actual} bytes")]
    ExtentLengthMismatch { expected: u64, actual: u64 },

    #[error("SHA-256 mismatch while applying operation to partition {partition}")]
    HashMismatch {
        partition: String,
        expected: Vec<u8>,
        actual: Vec<u8>,
    },

    #[error("unsupported operation type {op_type} for partition {partition}")]
    Unsupported { op_type: i32, partition: String },

    #[error("decompression failed while {context}")]
    Decompression {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("extent block math overflow while {context}")]
    ExtentOverflow {
        context: &'static str,
        start_block: u64,
        num_blocks: u64,
        block_size: u32,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum PatchError {
    #[error("patch is too short: {len} bytes")]
    ShortPatch { len: usize },

    #[error("unsupported patch magic")]
    BadMagic,

    #[error(
        "patch contains a negative length: control={control_len}, diff={diff_len}, output={output_len}"
    )]
    NegativeLength {
        control_len: i64,
        diff_len: i64,
        output_len: i64,
    },

    #[error("patch control entry contains a negative length: add={add_len}, copy={copy_len}")]
    NegativeControl { add_len: i64, copy_len: i64 },

    #[error("unknown BSDF2 compression algorithm {algorithm}")]
    UnknownCompression { algorithm: u8 },

    #[error("failed to decompress BSDF2 section with algorithm {algorithm}")]
    SectionDecompress {
        algorithm: u8,
        #[source]
        source: std::io::Error,
    },

    #[error("BSDF2 {section} section is too large: cap {cap} bytes, got {actual} bytes")]
    SectionTooLarge {
        section: &'static str,
        cap: usize,
        actual: usize,
    },

    #[error("failed to apply bsdiff patch")]
    Apply {
        #[source]
        source: std::io::Error,
    },

    #[error("corrupt bsdiff control data")]
    CorruptControl,

    #[error("patched output length mismatch: expected {expected} bytes, got {actual} bytes")]
    OutputLengthMismatch { expected: usize, actual: usize },

    #[error("patch length overflow while {context}")]
    LengthOverflow { context: &'static str },
}

#[derive(Debug, thiserror::Error)]
pub enum ZipError {
    #[error("ZIP input is too small: {len} bytes")]
    TooSmall { len: u64 },

    #[error("ZIP end of central directory was not found")]
    EocdNotFound,

    #[error("ZIP64 metadata is required but missing")]
    Zip64Required,

    #[error("bad ZIP central directory: {reason}")]
    BadCentralDirectory { reason: &'static str },

    #[error("bad ZIP local file header: {reason}")]
    BadLocalHeader { reason: &'static str },

    #[error("ZIP entry {name:?} is compressed with method {method}")]
    EntryCompressed { name: String, method: u16 },

    #[error("ZIP entry {name:?} was not found")]
    EntryNotFound { name: String },

    #[error("bad ZIP64 EOCD locator: {reason}")]
    BadZip64Locator { reason: &'static str },

    #[error("bad ZIP64 EOCD record: {reason}")]
    BadZip64Eocd { reason: &'static str },

    #[error("bad ZIP64 extra field: {reason}")]
    BadZip64Extra { reason: &'static str },

    #[error("ZIP value {field} is too large: {value}")]
    ValueTooLarge { field: &'static str, value: u64 },

    #[error("ZIP offset overflow while calculating {context}")]
    OffsetOverflow { context: &'static str },
}

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("payload header is too short: {len} bytes")]
    ShortHeader { len: usize },

    #[error("bad payload magic: {found:?}")]
    BadMagic { found: [u8; 4] },

    #[error("unsupported payload version: {0}")]
    UnsupportedVersion(u64),

    #[error("payload metadata is too short: needed {needed} bytes, got {actual} bytes")]
    ShortMetadata { needed: usize, actual: usize },

    #[error("payload {field} size is too large: {value} bytes")]
    SizeTooLarge {
        field: &'static str,
        value: u64,
        #[source]
        source: std::num::TryFromIntError,
    },

    #[error("payload metadata size overflow while calculating {context}")]
    SizeOverflow { context: &'static str },

    #[error("failed to parse protobuf manifest")]
    Proto {
        #[source]
        source: prost::DecodeError,
    },
}
