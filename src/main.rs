use std::process::ExitCode;

use clap::Parser;
use cleanforge::cli::{commands::Cli, run};

fn main() -> ExitCode {
    run(&Cli::parse())
}
