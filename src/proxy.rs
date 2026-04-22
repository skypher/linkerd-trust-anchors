use linkerd_trust_anchors::{inspect, LoadError, PinSet, Report};
use std::{env, error::Error, ffi::OsString};

const ROOTS_ENV: &str = "LINKERD2_PROXY_IDENTITY_TRUST_ANCHORS";
const PINS_ENV: &str = "LINKERD2_PROXY_IDENTITY_TRUST_ANCHOR_SHA256_PINS";

pub(super) struct Bundle {
    pem: String,
    pins: PinSet,
}

impl Bundle {
    pub(super) fn from_env() -> Result<Self, String> {
        let pins = required_env(PINS_ENV)?
            .parse()
            .map_err(|error| format!("{PINS_ENV}: {error}"))?;
        let pem = required_env(ROOTS_ENV)?;
        Ok(Self { pem, pins })
    }

    pub(super) fn inspect(&self) -> Result<Report, LoadError> {
        inspect(self.pem.as_bytes(), Some(&self.pins))
    }
}

fn required_env(key: &str) -> Result<String, String> {
    env::var(key).map_err(|error| match error {
        env::VarError::NotPresent => format!("{key} must be set"),
        env::VarError::NotUnicode(_) => format!("{key} must contain valid UTF-8"),
    })
}

#[cfg(unix)]
pub(super) fn run(program: OsString, args: Vec<OsString>) -> Result<(), Box<dyn Error>> {
    use std::{os::unix::process::CommandExt, process::Command};

    let bundle = Bundle::from_env()?;
    bundle.inspect()?;

    // Pass the exact PEM we just checked.
    let error = Command::new(&program)
        .args(args)
        .env(ROOTS_ENV, bundle.pem)
        .exec();
    Err(format!("could not execute {}: {error}", program.to_string_lossy()).into())
}

#[cfg(not(unix))]
pub(super) fn run(_: OsString, _: Vec<OsString>) -> Result<(), Box<dyn Error>> {
    Err("the proxy launcher requires Unix".into())
}
