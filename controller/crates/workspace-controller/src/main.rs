//! Process entry point for `workspace-controller`.
//!
//! Feature: WS4a

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

use workspace_controller::check::{run_check, run_render_scheduler_overlay, write_report};
use workspace_controller::cli::{Command, OutputFormat, USAGE_TEXT, parse_args};
use workspace_controller::error::ControllerError;
use workspace_controller::logging::init_stderr_json_logging;
use workspace_controller::serve::run_serve_in_cluster;
use workspace_model::config::{ControllerConfig, LogLevel};

/// Bounded wait for background blocking tasks when shutting down the Tokio runtime.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

fn main() -> ExitCode {
    let command = match parse_args(env::args_os().skip(1)) {
        Ok(cmd) => cmd,
        Err(err) => {
            init_stderr_json_logging(LogLevel::Error);
            tracing::error!(
                event = "cli_parse_failed",
                error_code = err.code(),
                error_class = err.class().as_str(),
                detail = %err,
            );
            let _ = io::stderr().write_all(USAGE_TEXT.as_bytes());
            return ExitCode::from(2);
        }
    };

    match command {
        Command::Help => {
            let _ = io::stdout().write_all(USAGE_TEXT.as_bytes());
            ExitCode::SUCCESS
        }
        Command::Version => {
            let line = format!("workspace-controller {}\n", env!("CARGO_PKG_VERSION"));
            let _ = io::stdout().write_all(line.as_bytes());
            ExitCode::SUCCESS
        }
        Command::Check(args) => {
            // Completely offline: no Tokio runtime, no Kubernetes client, no network I/O.
            // Exit codes: 0 = valid, 1 = declaration findings, 2 = tool / invocation error.
            match run_check(&args) {
                Ok(report) => {
                    let mut stdout = io::stdout().lock();
                    if let Err(err) = write_report(&report, args.format, &mut stdout) {
                        init_stderr_json_logging(LogLevel::Error);
                        tracing::error!(
                            event = "check_output_failed",
                            error_code = err.code(),
                            error_class = err.class().as_str(),
                        );
                        return ExitCode::from(2);
                    }
                    if report.is_ok() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(err) => {
                    init_stderr_json_logging(LogLevel::Error);
                    tracing::error!(
                        event = "check_failed",
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    ExitCode::from(2)
                }
            }
        }
        Command::RenderSchedulerOverlay(args) => match run_render_scheduler_overlay(&args) {
            Ok(Ok(overlay)) => {
                let mut stdout = io::stdout().lock();
                if serde_json::to_writer_pretty(&mut stdout, &overlay).is_err()
                    || stdout.write_all(b"\n").is_err()
                {
                    init_stderr_json_logging(LogLevel::Error);
                    tracing::error!(
                        event = "scheduler_overlay_output_failed",
                        error_code = "io-error",
                    );
                    return ExitCode::from(2);
                }
                ExitCode::SUCCESS
            }
            Ok(Err(report)) => {
                let mut stderr = io::stderr().lock();
                let _ = write_report(&report, OutputFormat::Json, &mut stderr);
                ExitCode::FAILURE
            }
            Err(err) => {
                init_stderr_json_logging(LogLevel::Error);
                tracing::error!(
                    event = "scheduler_overlay_failed",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                ExitCode::from(2)
            }
        },
        Command::Serve(args) => {
            let yaml_content = match args.config {
                Some(ref path) => match fs::read_to_string(path) {
                    Ok(content) => Some(content),
                    Err(io_err) => {
                        init_stderr_json_logging(LogLevel::Error);
                        let err = if io_err.kind() == io::ErrorKind::NotFound {
                            ControllerError::ConfigFileNotFound
                        } else {
                            ControllerError::Io {
                                context: "reading controller configuration file",
                            }
                        };
                        tracing::error!(
                            event = "config_read_failed",
                            error_code = err.code(),
                            error_class = err.class().as_str(),
                        );
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };

            let config = match ControllerConfig::from_yaml_and_env(yaml_content.as_deref(), |key| {
                env::var(key).ok()
            }) {
                Ok(cfg) => cfg,
                Err(err) => {
                    init_stderr_json_logging(LogLevel::Error);
                    tracing::error!(
                        event = "config_invalid",
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    return ExitCode::FAILURE;
                }
            };

            init_stderr_json_logging(config.log_level);

            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => {
                    let err = ControllerError::RuntimeInitFailed;
                    tracing::error!(
                        event = "runtime_init_failed",
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                    );
                    return ExitCode::FAILURE;
                }
            };

            let result = runtime.block_on(run_serve_in_cluster(config));
            runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);

            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    tracing::error!(
                        event = "serve_failed",
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    ExitCode::FAILURE
                }
            }
        }
    }
}
