#[macro_use]
extern crate log;

use crate::flow::{FlowParams, run_oauth2_flow};
use crate::shared::cli::Opt;
use clap::Parser;
use env_logger::{Builder, Env};
use wazuh_cert_oauth2_model::models::errors::AppResult;

mod flow;
mod services;
pub mod shared;

/// Entry point: configures logging and runs the app workflow.
#[tokio::main]
async fn main() {
    Builder::from_env(Env::default().default_filter_or("info")).init();

    info!("starting up");

    match app().await {
        Ok(_) => {
            info!("Done!");
        }
        Err(e) => {
            error!("An error occurred during execution: {}", e);
            // Ensure callers and wrappers can detect enrollment failure
            // from the process exit code.
            std::process::exit(1);
        }
    }
}

/// Orchestrates the Wazuh 5 enrollment flow: stop agent, obtain token, validate
/// claims, request an enrollment token, update ossec.conf, save the token, and
/// restart the agent to perform native enrollment.
async fn app() -> AppResult<()> {
    match Opt::try_parse() {
        Ok(opt) => {
            let params = FlowParams::from(opt);
            run_oauth2_flow(&params).await?;

            Ok(())
        }
        Err(e) => {
            e.exit();
        }
    }
}

// flow moved to `flow.rs`
