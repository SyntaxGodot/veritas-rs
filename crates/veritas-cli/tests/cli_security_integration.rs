#[path = "../src/cli_security_options.rs"]
mod cli_security_options;

#[path = "../src/cli_archive_verify_command.rs"]
mod cli_archive_verify_command;

#[path = "../src/cli_archive_inspect_command.rs"]
mod cli_archive_inspect_command;

#[path = "../src/cli_audit_command.rs"]
mod cli_audit_command;

#[path = "../src/cli_reproducibility_command.rs"]
mod cli_reproducibility_command;

use clap::{Parser, Subcommand};

use cli_archive_inspect_command::CliArchiveInspectCommand;
use cli_archive_verify_command::CliArchiveVerifyCommand;
use cli_audit_command::CliAuditCommand;
use cli_reproducibility_command::CliReproducibilityCommand;

/// Test-only CLI harness that combines the command configurations.
#[derive(Debug, Parser)]
#[command(name = "veritas-test")]
struct TestCli {
    #[command(subcommand)]
    command: TestCommand,
}

#[derive(Debug, Subcommand)]
enum TestCommand {
    #[command(name = "archive-verify")]
    ArchiveVerify(CliArchiveVerifyCommand),

    #[command(name = "archive-inspect")]
    ArchiveInspect(CliArchiveInspectCommand),

    #[command(name = "audit")]
    Audit(CliAuditCommand),

    #[command(name = "reproducibility")]
    Reproducibility(CliReproducibilityCommand),
}

#[test]
fn parses_archive_verify_with_shared_security_options() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "archive-verify",
        "experiment.vrs",
        "--require-signature",
        "--reject-hidden-entries",
        "--max-archive-size",
        "1048576",
    ])
    .expect("archive verify arguments should parse");

    let TestCommand::ArchiveVerify(command) = parsed.command else {
        panic!("expected archive verify command");
    };

    let resolved = command.resolve().expect("valid command");

    assert!(resolved.security.require_signature);
    assert!(resolved.security.reject_hidden_entries);
    assert_eq!(resolved.security.max_archive_size, Some(1_048_576));
}

#[test]
fn rejects_trusted_signer_without_signature_requirement() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "archive-verify",
        "experiment.vrs",
        "--require-trusted-signer",
        "--trusted-keys",
        "trusted.json",
    ])
    .expect("arguments should parse before semantic validation");

    let TestCommand::ArchiveVerify(command) = parsed.command else {
        panic!("expected archive verify command");
    };

    assert!(command.resolve().is_err());
}

#[test]
fn parses_archive_inspection_options() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "archive-inspect",
        "experiment.vrs",
        "--format",
        "json",
        "--show-entries",
        "--entry-limit",
        "25",
        "--show-digests",
    ])
    .expect("archive inspect arguments should parse");

    let TestCommand::ArchiveInspect(command) = parsed.command else {
        panic!("expected archive inspect command");
    };

    let resolved = command.resolve().expect("valid inspection options");

    assert!(resolved.show_entries);
    assert!(resolved.show_digests);
    assert_eq!(resolved.entry_limit, 25);
}

#[test]
fn rejects_zero_entry_limit_for_archive_inspection() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "archive-inspect",
        "experiment.vrs",
        "--show-entries",
        "--entry-limit",
        "0",
    ])
    .expect("arguments should parse before semantic validation");

    let TestCommand::ArchiveInspect(command) = parsed.command else {
        panic!("expected archive inspect command");
    };

    assert!(command.resolve().is_err());
}

#[test]
fn parses_audit_checkpoint_requirements() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "audit",
        "audit.jsonl",
        "--checkpoint",
        "checkpoint.json",
        "--require-checkpoint",
        "--format",
        "json",
    ])
    .expect("audit arguments should parse");

    let TestCommand::Audit(command) = parsed.command else {
        panic!("expected audit command");
    };

    let resolved = command.resolve().expect("valid audit configuration");

    assert!(resolved.require_checkpoint);
    assert_eq!(
        resolved.checkpoint.as_deref(),
        Some(std::path::Path::new("checkpoint.json"))
    );
}

#[test]
fn rejects_missing_required_audit_checkpoint() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "audit",
        "audit.jsonl",
        "--require-checkpoint",
    ])
    .expect("arguments should parse before semantic validation");

    let TestCommand::Audit(command) = parsed.command else {
        panic!("expected audit command");
    };

    assert!(command.resolve().is_err());
}

#[test]
fn parses_reproducibility_comparison_options() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "reproducibility",
        "reference.json",
        "candidate.json",
        "--format",
        "json",
        "--exact",
        "--fail-on-difference",
    ])
    .expect("reproducibility arguments should parse");

    let TestCommand::Reproducibility(command) = parsed.command else {
        panic!("expected reproducibility command");
    };

    let resolved = command
        .resolve()
        .expect("valid reproducibility configuration");

    assert!(resolved.exact);
    assert!(resolved.fail_on_difference);
}

#[test]
fn rejects_reproducibility_output_overwriting_an_input() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "reproducibility",
        "reference.json",
        "candidate.json",
        "--output",
        "reference.json",
    ])
    .expect("arguments should parse before semantic validation");

    let TestCommand::Reproducibility(command) = parsed.command else {
        panic!("expected reproducibility command");
    };

    assert!(command.resolve().is_err());
}

#[test]
fn strict_security_profile_is_applied_during_resolution() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "archive-verify",
        "experiment.vrs",
        "--security-profile",
        "strict",
    ])
    .expect("strict profile arguments should parse");

    let TestCommand::ArchiveVerify(command) = parsed.command else {
        panic!("expected archive verify command");
    };

    let resolved = command.resolve().expect("strict profile");

    assert!(resolved.security.require_signature);
    assert!(resolved.security.reject_hidden_entries);
    assert!(resolved.security.reject_unsafe_paths);
    assert!(resolved.security.reject_duplicate_entries);
    assert!(resolved.security.deny_warnings);
}

#[test]
fn paranoid_profile_requires_trusted_key_configuration() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "archive-verify",
        "experiment.vrs",
        "--security-profile",
        "paranoid",
    ])
    .expect("paranoid profile arguments should parse");

    let TestCommand::ArchiveVerify(command) = parsed.command else {
        panic!("expected archive verify command");
    };

    assert!(command.resolve().is_err());
}

#[test]
fn paranoid_profile_accepts_signature_and_trusted_keys() {
    let parsed = TestCli::try_parse_from([
        "veritas-test",
        "archive-verify",
        "experiment.vrs",
        "--security-profile",
        "paranoid",
        "--require-signature",
        "--require-trusted-signer",
        "--trusted-keys",
        "trusted.json",
    ])
    .expect("paranoid profile arguments should parse");

    let TestCommand::ArchiveVerify(command) = parsed.command else {
        panic!("expected archive verify command");
    };

    let resolved = command.resolve().expect("valid paranoid configuration");

    assert!(resolved.security.require_signature);
    assert!(resolved.security.require_trusted_signer);
    assert!(resolved.security.deny_warnings);
    assert!(resolved.security.collect_all_findings);
}
