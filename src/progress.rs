pub fn progress_style() -> indicatif::ProgressStyle {
    indicatif::ProgressStyle::with_template("{prefix:.bold} {bar:40.cyan/blue} {pos}/{len} {msg}")
        .expect("progress template is valid")
}
