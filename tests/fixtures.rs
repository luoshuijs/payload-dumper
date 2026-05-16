#[test]
fn binary_help_mentions_core_flags() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_payload-dumper"))
        .arg("--help")
        .output()
        .expect("binary runs");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout is utf8");
    assert!(stdout.contains("--partitions"));
    assert!(stdout.contains("--metadata"));
    assert!(stdout.contains("--header"));
}
