# payload-dumper

Rust CLI for extracting Android OTA `payload.bin` partitions.

It supports raw `payload.bin` files, OTA zip archives containing a stored `payload.bin`, and HTTP/HTTPS URLs with Range requests.

## Features

- Extract all partitions or selected partitions.
- Read from local `payload.bin`, local OTA zip, or HTTP Range URL.
- List partition metadata to `partitions_info.json`.
- Extract `META-INF/com/android/metadata` from OTA zips.
- Support full OTA operations: `REPLACE`, `REPLACE_BZ`, `REPLACE_XZ`, `ZERO`, `DISCARD`, `ZSTD`.
- Support differential OTA operations: `SOURCE_COPY`, `SOURCE_BSDIFF`, `BROTLI_BSDIFF`.

## Build

```bash
cargo build --release
```

## Usage

Extract all partitions:

```bash
payload-dumper payload.bin
```

Extract selected partitions:

```bash
payload-dumper --partitions boot,init_boot,vbmeta ota.zip
```

Extract from a URL:

```bash
payload-dumper --partitions boot https://example.com/ota.zip
```

List partitions:

```bash
payload-dumper --list ota.zip
```

Extract OTA metadata:

```bash
payload-dumper --metadata ota.zip
```

Apply a differential OTA using old images from `old/`:

```bash
payload-dumper --diff --old old payload.bin
```

## Thanks

This project references [5ec1cff/payload-dumper](https://github.com/5ec1cff/payload-dumper).