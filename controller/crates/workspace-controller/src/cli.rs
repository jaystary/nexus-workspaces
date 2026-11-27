//! Command-line argument parser for `workspace-controller`.
//!
//! Feature: WS4a, WS4b

use std::ffi::OsString;
use std::path::PathBuf;

use crate::error::ControllerError;

/// Output encoding for the offline `check` subcommand.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OutputFormat {
    #[default]
    Json,
    Text,
}

/// Arguments for `workspace-controller check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckArgs {
    pub base: PathBuf,
    pub head: PathBuf,
    pub format: OutputFormat,
    /// Optional path to a strict-YAML `U18` Kubernetes compatibility matrix
    /// (defaults to the embedded `charts/pins/vcluster-ring-defaults.yaml` matrix).
    pub u18_matrix: Option<PathBuf>,
    /// Optional host Kubernetes minor version (`MAJOR.MINOR`) checked against the U18 matrix.
    pub host_k8s_minor: Option<String>,
}

/// Arguments for `workspace-controller serve`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServeArgs {
    pub config: Option<PathBuf>,
}

/// Arguments for `workspace-controller render-scheduler-overlay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderSchedulerOverlayArgs {
    pub head: PathBuf,
}

/// Top-level CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Check(CheckArgs),
    Serve(ServeArgs),
    RenderSchedulerOverlay(RenderSchedulerOverlayArgs),
    Help,
    Version,
}

/// Usage text written when `--help` is requested.
pub const USAGE_TEXT: &str = "\
workspace-controller

USAGE:
  workspace-controller check --base <dir> --head <dir> [--format json|text] [--u18-matrix <path>] [--host-k8s-minor <X.Y>]
  workspace-controller render-scheduler-overlay --head <dir>
  workspace-controller serve [--config <path>]
  workspace-controller --help
  workspace-controller --version
";

/// Parses process arguments (excluding argv[0]) into a typed [`Command`].
pub fn parse_args<I>(args: I) -> Result<Command, ControllerError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Err(ControllerError::CliUsage {
            detail: "missing subcommand (expected `check` or `serve`)",
        });
    };

    let Some(subcommand) = first.to_str() else {
        return Err(ControllerError::CliUsage {
            detail: "subcommand must be valid UTF-8",
        });
    };

    match subcommand {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" => Ok(Command::Version),
        "check" => parse_check_args(iter),
        "render-scheduler-overlay" => parse_render_scheduler_overlay_args(iter),
        "serve" => parse_serve_args(iter),
        _ => Err(ControllerError::CliUsage {
            detail: "unknown subcommand (expected `check`, `render-scheduler-overlay`, or `serve`)",
        }),
    }
}

fn parse_check_args<I>(mut iter: I) -> Result<Command, ControllerError>
where
    I: Iterator<Item = OsString>,
{
    let mut base: Option<PathBuf> = None;
    let mut head: Option<PathBuf> = None;
    let mut format: Option<OutputFormat> = None;
    let mut u18_matrix: Option<PathBuf> = None;
    let mut host_k8s_minor: Option<String> = None;

    while let Some(arg) = iter.next() {
        let Some(flag) = arg.to_str() else {
            return Err(ControllerError::CliUsage {
                detail: "CLI flags must be valid UTF-8",
            });
        };
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "--base" => {
                if base.is_some() {
                    return Err(ControllerError::CliUsage {
                        detail: "`--base` may only be specified once",
                    });
                }
                let value = iter.next().ok_or(ControllerError::CliUsage {
                    detail: "`--base` requires a directory argument",
                })?;
                base = Some(PathBuf::from(value));
            }
            "--head" => {
                if head.is_some() {
                    return Err(ControllerError::CliUsage {
                        detail: "`--head` may only be specified once",
                    });
                }
                let value = iter.next().ok_or(ControllerError::CliUsage {
                    detail: "`--head` requires a directory argument",
                })?;
                head = Some(PathBuf::from(value));
            }
            "--format" => {
                if format.is_some() {
                    return Err(ControllerError::CliUsage {
                        detail: "`--format` may only be specified once",
                    });
                }
                let value = iter.next().ok_or(ControllerError::CliUsage {
                    detail: "`--format` requires `json` or `text`",
                })?;
                match value.to_str() {
                    Some("json") => format = Some(OutputFormat::Json),
                    Some("text") => format = Some(OutputFormat::Text),
                    _ => {
                        return Err(ControllerError::CliUsage {
                            detail: "`--format` must be `json` or `text`",
                        });
                    }
                }
            }
            "--u18-matrix" => {
                if u18_matrix.is_some() {
                    return Err(ControllerError::CliUsage {
                        detail: "`--u18-matrix` may only be specified once",
                    });
                }
                let value = iter.next().ok_or(ControllerError::CliUsage {
                    detail: "`--u18-matrix` requires a file path argument",
                })?;
                u18_matrix = Some(PathBuf::from(value));
            }
            "--host-k8s-minor" => {
                if host_k8s_minor.is_some() {
                    return Err(ControllerError::CliUsage {
                        detail: "`--host-k8s-minor` may only be specified once",
                    });
                }
                let value = iter.next().ok_or(ControllerError::CliUsage {
                    detail: "`--host-k8s-minor` requires a MAJOR.MINOR version argument",
                })?;
                let Some(minor_str) = value.to_str() else {
                    return Err(ControllerError::CliUsage {
                        detail: "`--host-k8s-minor` must be valid UTF-8",
                    });
                };
                host_k8s_minor = Some(minor_str.to_owned());
            }
            _ => {
                return Err(ControllerError::CliUsage {
                    detail: "unexpected argument to `check`",
                });
            }
        }
    }

    let base = base.ok_or(ControllerError::CliUsage {
        detail: "`check` requires `--base <dir>`",
    })?;
    let head = head.ok_or(ControllerError::CliUsage {
        detail: "`check` requires `--head <dir>`",
    })?;

    Ok(Command::Check(CheckArgs {
        base,
        head,
        format: format.unwrap_or_default(),
        u18_matrix,
        host_k8s_minor,
    }))
}

fn parse_serve_args<I>(mut iter: I) -> Result<Command, ControllerError>
where
    I: Iterator<Item = OsString>,
{
    let mut config: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        let Some(flag) = arg.to_str() else {
            return Err(ControllerError::CliUsage {
                detail: "CLI flags must be valid UTF-8",
            });
        };
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "--config" => {
                if config.is_some() {
                    return Err(ControllerError::CliUsage {
                        detail: "`--config` may only be specified once",
                    });
                }
                let value = iter.next().ok_or(ControllerError::CliUsage {
                    detail: "`--config` requires a file path",
                })?;
                config = Some(PathBuf::from(value));
            }
            _ => {
                return Err(ControllerError::CliUsage {
                    detail: "unexpected argument to `serve`",
                });
            }
        }
    }

    Ok(Command::Serve(ServeArgs { config }))
}

fn parse_render_scheduler_overlay_args<I>(mut iter: I) -> Result<Command, ControllerError>
where
    I: Iterator<Item = OsString>,
{
    let mut head: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        let Some(flag) = arg.to_str() else {
            return Err(ControllerError::CliUsage {
                detail: "CLI flags must be valid UTF-8",
            });
        };
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "--head" => {
                if head.is_some() {
                    return Err(ControllerError::CliUsage {
                        detail: "`--head` may only be specified once",
                    });
                }
                let value = iter.next().ok_or(ControllerError::CliUsage {
                    detail: "`--head` requires a directory argument",
                })?;
                head = Some(PathBuf::from(value));
            }
            _ => {
                return Err(ControllerError::CliUsage {
                    detail: "unexpected argument to `render-scheduler-overlay`",
                });
            }
        }
    }

    let head = head.ok_or(ControllerError::CliUsage {
        detail: "`render-scheduler-overlay` requires `--head <dir>`",
    })?;

    Ok(Command::RenderSchedulerOverlay(
        RenderSchedulerOverlayArgs { head },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_check_and_serve_subcommands() {
        let cmd = parse_args(os_args(&[
            "check",
            "--base",
            "dir-a",
            "--head",
            "dir-b",
            "--format",
            "text",
            "--u18-matrix",
            "pins.yaml",
            "--host-k8s-minor",
            "1.35",
        ]))
        .unwrap();
        assert_eq!(
            cmd,
            Command::Check(CheckArgs {
                base: PathBuf::from("dir-a"),
                head: PathBuf::from("dir-b"),
                format: OutputFormat::Text,
                u18_matrix: Some(PathBuf::from("pins.yaml")),
                host_k8s_minor: Some("1.35".to_owned()),
            })
        );

        let serve = parse_args(os_args(&["serve", "--config", "cfg.yaml"])).unwrap();
        assert_eq!(
            serve,
            Command::Serve(ServeArgs {
                config: Some(PathBuf::from("cfg.yaml")),
            })
        );

        assert_eq!(
            parse_args(os_args(&["serve"])).unwrap(),
            Command::Serve(ServeArgs::default())
        );
        assert_eq!(parse_args(os_args(&["--help"])).unwrap(), Command::Help);
        assert_eq!(
            parse_args(os_args(&["--version"])).unwrap(),
            Command::Version
        );
    }

    #[test]
    fn rejects_invalid_arguments() {
        assert_eq!(parse_args(os_args(&[])).unwrap_err().code(), "cli-usage");
        assert_eq!(
            parse_args(os_args(&["unknown"])).unwrap_err().code(),
            "cli-usage"
        );
        assert_eq!(
            parse_args(os_args(&["check", "--base", "a"]))
                .unwrap_err()
                .code(),
            "cli-usage"
        );
        assert_eq!(
            parse_args(os_args(&[
                "check", "--base", "a", "--head", "b", "--format", "xml"
            ]))
            .unwrap_err()
            .code(),
            "cli-usage"
        );
        assert_eq!(
            parse_args(os_args(&["serve", "--bogus"]))
                .unwrap_err()
                .code(),
            "cli-usage"
        );
        assert_eq!(
            parse_args(os_args(&[
                "check", "--base", "a", "--base", "b", "--head", "c"
            ]))
            .unwrap_err()
            .code(),
            "cli-usage"
        );
        assert_eq!(
            parse_args(os_args(&[
                "check", "--base", "a", "--head", "b", "--format", "json", "--format", "text"
            ]))
            .unwrap_err()
            .code(),
            "cli-usage"
        );
        assert_eq!(
            parse_args(os_args(&["serve", "--config", "a", "--config", "b"]))
                .unwrap_err()
                .code(),
            "cli-usage"
        );
    }
}
