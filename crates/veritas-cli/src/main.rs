use clap::{Parser, Subcommand};
mod archive_cli_reporting;
mod archive_cli_validation;
mod archive_cli_config;
mod archive_cli_config;
mod archive_cli_snapshot;
mod archive_exit_codes;
mod archive_cli_diff;
mod archive_json;
mod archive_output;
mod archive_cli_fingerprint;
mod archive_cli_errors;
mod archive_cli_verification;
mod archive_cli_security;
mod archive_canonical;
mod archive_sha256;




#[derive(Parser)]
#[command(name = "veritas")]
#[command(about = "VERITAS-RS ML verification engine")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Init,
    Inspect,
    Verify,
    Diagnose,
    Benchmark,
    Report,
    Security,
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init => println!("Initializing VERITAS-RS..."),
        Commands::Inspect => println!("Inspecting experiment..."),
        Commands::Verify => println!("Running verification..."),
        Commands::Diagnose => println!("Running diagnostics..."),
        Commands::Benchmark => println!("Running benchmarks..."),
        Commands::Report => println!("Generating report..."),
        Commands::Security => println!("Running security checks..."),
    }
}

mod archive_trust_policy;

mod archive_key_metadata;

mod archive_key_validation;

mod archive_signature_envelope;

mod archive_signature_verification;

mod archive_integrity_policy;

mod archive_integrity_report;

mod archive_tamper_detection;

mod audit_event;

mod audit_event_validation;

mod audit_chain_checkpoint;

mod reproducibility_fingerprint;

mod reproducibility_comparison;

mod reproducibility_report;

mod deterministic_seed_policy;

mod environment_snapshot;

mod dependency_lock_audit;

mod execution_attestation;

mod attestation_validation;

mod policy_rule;

mod policy_rule_validation;

mod policy_bundle;

mod verification_gate;

mod verification_gate_report;

mod archive_import_validation;

mod archive_export_validation;

mod cli_security_options;

mod cli_archive_verify_command;

mod cli_archive_inspect_command;

mod cli_audit_command;

mod cli_reproducibility_command;
