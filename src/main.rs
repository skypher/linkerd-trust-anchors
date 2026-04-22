#![forbid(unsafe_code)]

mod proxy;

use linkerd_trust_anchors::{inspect, PinSet, Report};
use std::{
    env,
    error::Error,
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    process::ExitCode,
};

const USAGE: &str = "Usage:
  linkerd-trust-anchors inspect [--json] [--pins <allowlist>] <bundle.pem|->
  linkerd-trust-anchors inspect [--json] --env
  linkerd-trust-anchors run -- <proxy-executable> [proxy-args...]

Inspect a PEM trust bundle and print its SHA-256 pins. Pass - to read stdin.
--pins takes a comma-separated list of sha256:<hex> pins.
--env reads the trust bundle and required pins from the proxy's environment.
run validates that environment before executing the proxy on Unix.";

enum Command {
    Help,
    Inspect {
        source: Source,
        json: bool,
    },
    Run {
        program: OsString,
        args: Vec<OsString>,
    },
}

enum Source {
    Bundle { path: PathBuf, pins: Option<PinSet> },
    Environment,
}

impl Command {
    fn parse(args: impl Iterator<Item = OsString>) -> Result<Self, String> {
        let mut args = args.peekable();
        match args.peek().and_then(|arg| arg.to_str()) {
            Some("--help" | "-h" | "help") => Ok(Self::Help),
            Some("run") => {
                args.next();
                if !args.next().is_some_and(|arg| arg == "--") {
                    return Err("run requires -- followed by a proxy executable".into());
                }
                let program = args.next().ok_or("missing proxy executable after --")?;
                if program.is_empty() {
                    return Err("proxy executable must be nonempty".into());
                }
                Ok(Self::Run {
                    program,
                    args: args.collect(),
                })
            }
            Some("inspect") => {
                args.next();
                Self::parse_inspect(args)
            }
            _ => Self::parse_inspect(args),
        }
    }

    fn parse_inspect(mut args: impl Iterator<Item = OsString>) -> Result<Self, String> {
        let mut path = None;
        let mut pins = None;
        let mut json = false;
        let mut environment = false;
        let mut after_separator = false;

        while let Some(arg) = args.next() {
            let option = if after_separator { None } else { arg.to_str() };
            match option {
                Some("--help" | "-h") => return Ok(Self::Help),
                Some("--") => after_separator = true,
                Some("--env") => environment = true,
                Some("--json") => json = true,
                Some("--pins") => {
                    if pins.is_some() {
                        return Err("--pins may only be supplied once".into());
                    }
                    let value = args.next().ok_or("--pins requires an allowlist")?;
                    let value = value.to_str().ok_or("--pins requires a UTF-8 allowlist")?;
                    pins = Some(value.parse::<PinSet>().map_err(|error| error.to_string())?);
                }
                Some(flag) if flag.starts_with('-') && flag != "-" => {
                    return Err(format!("unknown option {flag}"));
                }
                _ => {
                    if path.is_some() {
                        return Err("expected one PEM bundle".into());
                    }
                    path = Some(PathBuf::from(arg));
                }
            }
        }

        let source = if environment {
            if path.is_some() || pins.is_some() {
                return Err("--env cannot be combined with a bundle path or --pins".into());
            }
            Source::Environment
        } else {
            Source::Bundle {
                path: path.ok_or("a PEM bundle is required")?,
                pins,
            }
        };
        Ok(Self::Inspect { source, json })
    }

    fn execute(self) -> Result<(), Box<dyn Error>> {
        match self {
            Self::Help => {
                writeln!(io::stdout().lock(), "{USAGE}")?;
            }
            Self::Run { program, args } => proxy::run(program, args)?,
            Self::Inspect { source, json } => {
                let report = source.inspect()?;
                write_report(&report, json, io::stdout().lock())?;
            }
        }
        Ok(())
    }
}

impl Source {
    fn inspect(self) -> Result<Report, Box<dyn Error>> {
        let Self::Bundle { path, pins } = self else {
            return Ok(proxy::Bundle::from_env()?.inspect()?);
        };

        let pem = if path.as_os_str() == "-" {
            let mut buf = Vec::new();
            io::stdin().lock().read_to_end(&mut buf)?;
            buf
        } else {
            fs::read(&path)
                .map_err(|error| format!("could not read {}: {error}", path.display()))?
        };
        Ok(inspect(&pem, pins.as_ref())?)
    }
}

fn write_report(report: &Report, json: bool, mut stdout: impl Write) -> Result<(), Box<dyn Error>> {
    if json {
        serde_json::to_writer(&mut stdout, report)?;
    } else {
        for (index, pin) in report.loaded().enumerate() {
            if index != 0 {
                write!(stdout, ",")?;
            }
            write!(stdout, "{pin}")?;
        }
    }
    writeln!(stdout)?;
    stdout.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    let command = match Command::parse(env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("{error}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = command.execute() {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
