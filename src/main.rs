#![forbid(unsafe_code)]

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

Inspect a PEM trust bundle and print its SHA-256 pins. Pass - to read stdin.
--pins takes a comma-separated list of sha256:<hex> pins.";

enum Command {
    Help,
    Inspect {
        path: PathBuf,
        pins: Option<PinSet>,
        json: bool,
    },
}

impl Command {
    fn parse(args: impl Iterator<Item = OsString>) -> Result<Self, String> {
        let mut args = args.peekable();
        match args.peek().and_then(|arg| arg.to_str()) {
            Some("--help" | "-h" | "help") => Ok(Self::Help),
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
        let mut after_separator = false;

        while let Some(arg) = args.next() {
            let option = if after_separator { None } else { arg.to_str() };
            match option {
                Some("--help" | "-h") => return Ok(Self::Help),
                Some("--") => after_separator = true,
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

        let path = path.ok_or("a PEM bundle is required")?;
        Ok(Self::Inspect { path, pins, json })
    }

    fn execute(self) -> Result<(), Box<dyn Error>> {
        match self {
            Self::Help => {
                writeln!(io::stdout().lock(), "{USAGE}")?;
            }
            Self::Inspect { path, pins, json } => {
                let report = inspect_bundle(path, pins)?;
                write_report(&report, json, io::stdout().lock())?;
            }
        }
        Ok(())
    }
}

fn inspect_bundle(path: PathBuf, pins: Option<PinSet>) -> Result<Report, Box<dyn Error>> {
    let pem = if path.as_os_str() == "-" {
        let mut buf = Vec::new();
        io::stdin().lock().read_to_end(&mut buf)?;
        buf
    } else {
        fs::read(&path).map_err(|error| format!("could not read {}: {error}", path.display()))?
    };
    Ok(inspect(&pem, pins.as_ref())?)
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
