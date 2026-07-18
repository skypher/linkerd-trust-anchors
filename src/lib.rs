//! Check mesh TLS trust bundles against independently configured SHA-256 fingerprints.

#![forbid(unsafe_code)]

use aws_lc_rs::digest::{digest, SHA256};
use rustls::{
    pki_types::{pem, pem::PemObject as _, CertificateDer},
    RootCertStore,
};
use serde::{Serialize, Serializer};
use std::{collections::BTreeSet, fmt, str::FromStr};
use thiserror::Error;

#[cfg(test)]
mod tests;

const PIN_PREFIX: &str = "sha256:";

/// SHA-256 of a complete DER-encoded X.509 certificate.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CertificatePin([u8; 32]);

/// A nonempty allowlist of trust anchor certificate pins.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct PinSet(BTreeSet<CertificatePin>);

#[derive(Debug, Error, Eq, PartialEq)]
#[error("pin must be 'sha256:' followed by 64 hexadecimal digits")]
pub struct InvalidPin;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum InvalidPinSet {
    #[error("at least one trust anchor pin is required")]
    Empty,
    #[error("invalid trust anchor pin at position {position}: {source}")]
    Invalid { position: usize, source: InvalidPin },
}

/// The fingerprints in a trust bundle and the allowlist used to check them, if any.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    loaded: BTreeSet<CertificatePin>,
    allowed: Option<PinSet>,
}

#[derive(Debug, Error)]
pub enum LoadError {
    #[error("invalid trust anchor PEM: {0}")]
    Pem(#[from] pem::Error),
    #[error("no trust anchor certificates in PEM bundle")]
    Empty,
    #[error("invalid trust anchor certificate {position}: {source}")]
    InvalidCertificate {
        position: usize,
        source: rustls::Error,
    },
    #[error("trust anchor certificate {position} has an unapproved fingerprint {pin}")]
    Unapproved {
        position: usize,
        pin: CertificatePin,
    },
}

impl CertificatePin {
    fn new(cert: &CertificateDer<'_>) -> Self {
        let mut bytes = [0; 32];
        bytes.copy_from_slice(digest(&SHA256, cert.as_ref()).as_ref());
        Self(bytes)
    }
}

impl FromStr for CertificatePin {
    type Err = InvalidPin;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0; 32];
        let hex = s.strip_prefix(PIN_PREFIX).ok_or(InvalidPin)?;
        hex::decode_to_slice(hex, &mut bytes).map_err(|_| InvalidPin)?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for CertificatePin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PIN_PREFIX}")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for CertificatePin {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl FromStr for PinSet {
    type Err = InvalidPinSet;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.trim().is_empty() {
            return Err(InvalidPinSet::Empty);
        }

        let mut pins = BTreeSet::new();
        for (index, entry) in s.split(',').enumerate() {
            let pin = entry
                .trim()
                .parse()
                .map_err(|source| InvalidPinSet::Invalid {
                    position: index + 1,
                    source,
                })?;
            pins.insert(pin);
        }
        Ok(Self(pins))
    }
}

impl Report {
    /// Unique fingerprints of certificates loaded into the trust store, in digest order.
    pub fn loaded(&self) -> impl ExactSizeIterator<Item = &CertificatePin> {
        self.loaded.iter()
    }
}

/// Inspect a PEM bundle, optionally requiring every certificate to match an allowed pin.
pub fn inspect(pem: &[u8], pins: Option<&PinSet>) -> Result<Report, LoadError> {
    load(pem, pins).map(|(_, report)| report)
}

/// Load X.509 roots into a Rustls trust store and report their certificate fingerprints.
///
/// An allowlist must cover every certificate in `pem` and may include extra pins.
pub fn load(pem: &[u8], pins: Option<&PinSet>) -> Result<(RootCertStore, Report), LoadError> {
    let mut roots = RootCertStore::empty();
    let mut loaded = BTreeSet::new();
    for (index, cert) in CertificateDer::pem_slice_iter(pem).enumerate() {
        let cert = cert?;
        let position = index + 1;
        let pin = CertificatePin::new(&cert);

        if let Some(pins) = pins {
            if !pins.0.contains(&pin) {
                return Err(LoadError::Unapproved { position, pin });
            }
        }

        if loaded.insert(pin) {
            roots
                .add(cert)
                .map_err(|source| LoadError::InvalidCertificate { position, source })?;
        }
    }

    if loaded.is_empty() {
        return Err(LoadError::Empty);
    }

    let report = Report {
        loaded,
        allowed: pins.cloned(),
    };
    Ok((roots, report))
}
