use std::process::Command;

fn veritas() -> Command {
    Command::new(env!("CARGO_BIN_EXE_veritas"))
}

#[test]
fn displays_help() {
    let output = veritas()
        .arg("--help")
        .output()
        .expect("execute veritas");

    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("VERITAS-RS"));
    assert!(stdout.contains("archive"));
}

#[test]
fn displays_version() {
    let output = veritas()
        .arg("--version")
        .output()
        .expect("execute veritas");

    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("veritas"));
}

#[test]
fn archive_help_is_available() {
    let output = veritas()
        .args(["archive", "--help"])
        .output()
        .expect("execute veritas");

    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("audit"));
}

#[test]
fn audit_help_is_available() {
    let output = veritas()
        .args(["archive", "audit", "--help"])
        .output()
        .expect("execute veritas");

    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.contains("--strict-gaps"));
    assert!(stdout.contains("--first-generation"));
    assert!(stdout.contains("--format"));
    assert!(stdout.contains("--fail-on-warning"));
}

#[test]
fn missing_archive_directory_returns_error() {
    let output = veritas()
        .args([
            "archive",
            "audit",
            "veritas-nonexistent-archive-directory",
        ])
        .output()
        .expect("execute veritas");

    assert!(!output.status.success());
}

#[test]
fn unsupported_output_format_is_rejected() {
    let output = veritas()
        .args([
            "archive",
            "audit",
            "some-archive",
            "--format",
            "xml",
        ])
        .output()
        .expect("execute veritas");

    assert!(!output.status.success());
}
