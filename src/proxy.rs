use linkerd_trust_anchors::{inspect, LoadError, PinSet, Report};
use std::env;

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
