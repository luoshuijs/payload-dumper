fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = prost_build::Config::new();
    config.disable_comments(["."]);
    config.compile_protos(&["proto/update_metadata.proto"], &["proto"])?;
    println!("cargo:rerun-if-changed=proto/update_metadata.proto");
    Ok(())
}
