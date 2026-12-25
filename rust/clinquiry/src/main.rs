// Copyright 2026 Roy Woods
use clap::Parser;
use clinquiry::cli::{run, Cli};

#[tokio::main]
async fn main() {
    let code = run(Cli::parse()).await;
    std::process::exit(code);
}
