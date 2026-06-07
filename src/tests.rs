use super::*;

const CA1: &[u8] = include_bytes!("../tests/fixtures/ca1.pem");
const CA2: &[u8] = include_bytes!("../tests/fixtures/ca2.pem");

// Independent vectors from `openssl x509 -outform DER | sha256sum`.
const CA1_PIN: &str = "sha256:aef7ca73321a07c0a06e049dd846527d4ea093991246d0368679daff14e1f8fb";
const CA2_PIN: &str = "sha256:ed1d07ffc1ba494c5b28b36888801d9e1687089d13b584c441cd32f22e742b80";
const INVALID_DER: &[u8] = b"-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n";

fn bundle(certs: &[&[u8]]) -> Vec<u8> {
    certs.join(&b'\n')
}

#[test]
fn der_sha256_vectors() {
    let report = inspect(&bundle(&[CA2, CA1]), None).expect("both anchors should load");
    assert_eq!(
        report.loaded().map(ToString::to_string).collect::<Vec<_>>(),
        [CA1_PIN, CA2_PIN]
    );
}

#[test]
fn fingerprint_is_independent_of_pem_formatting() {
    let original = std::str::from_utf8(CA1).unwrap();
    let mut lines = original.lines();
    let header = lines.next().unwrap();
    let footer = lines.next_back().unwrap();
    let data = lines.collect::<String>();
    let short_lines = data
        .as_bytes()
        .chunks(48)
        .map(|chunk| std::str::from_utf8(chunk).expect("PEM data is ASCII"));
    let reformatted = format!(
        "CA certificate\r\n{header}\r\n{}\r\n{footer}\r\n",
        short_lines.collect::<Vec<_>>().join("\r\n")
    );

    let pins = CA1_PIN.parse().unwrap();
    let report = inspect(reformatted.as_bytes(), Some(&pins)).unwrap();
    assert_eq!(report.loaded().next().unwrap().to_string(), CA1_PIN);
}

#[test]
fn reissued_root_with_same_key_needs_a_new_pin() {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.serial_number = Some(rcgen::SerialNumber::from(1_u64));
    let original = params.self_signed(&key).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from(2_u64));
    let renewed = params.self_signed(&key).unwrap();

    let original_pin = CertificatePin::new(original.der());
    let renewed_pin = CertificatePin::new(renewed.der());
    assert_ne!(original_pin, renewed_pin);
    let allowed = original_pin.to_string().parse().unwrap();
    assert!(matches!(
        inspect(renewed.pem().as_bytes(), Some(&allowed)),
        Err(LoadError::Unapproved { pin, .. }) if pin == renewed_pin
    ));
}

#[test]
fn pin_set_normalization() {
    let upper = format!("sha256:{}", CA2_PIN[PIN_PREFIX.len()..].to_uppercase());
    let pins: PinSet = format!("  {upper} , {CA1_PIN},  {CA2_PIN}\n")
        .parse()
        .unwrap();
    assert_eq!(
        serde_json::to_value(pins).unwrap(),
        serde_json::json!([CA1_PIN, CA2_PIN])
    );
}

#[test]
fn rejects_invalid_pin_syntax() {
    let hex = &CA1_PIN[PIN_PREFIX.len()..];
    for invalid in [
        hex.to_string(),
        format!("SHA256:{hex}"),
        format!("sha256:{}", &hex[..63]),
        format!("sha256:{hex}0"),
        format!("sha256:z{}", &hex[1..]),
        format!("sha256: {}", &hex[1..]),
    ] {
        assert_eq!(
            invalid.parse::<CertificatePin>(),
            Err(InvalidPin),
            "{invalid:?}"
        );
    }
}

#[test]
fn invalid_allowlists() {
    for empty in ["", "\t\n "] {
        assert_eq!(empty.parse::<PinSet>(), Err(InvalidPinSet::Empty));
    }
    for (input, position) in [
        (format!(",{CA1_PIN}"), 1),
        (format!("{CA1_PIN},"), 2),
        (format!("{CA1_PIN},,{CA2_PIN}"), 2),
        (format!("{CA1_PIN},{CA2_PIN},bogus"), 3),
    ] {
        assert_eq!(
            input.parse::<PinSet>(),
            Err(InvalidPinSet::Invalid {
                position,
                source: InvalidPin
            })
        );
    }
}

#[test]
fn rejects_unapproved_second_certificate() {
    let pins = CA1_PIN.parse().unwrap();
    let pem = bundle(&[CA1, CA2]);
    let error = inspect(&pem, Some(&pins)).unwrap_err();
    assert!(matches!(
        error,
        LoadError::Unapproved { position: 2, pin } if pin.to_string() == CA2_PIN
    ));
}

#[test]
fn rotation_overlap() {
    let pins = format!("{CA1_PIN},{CA2_PIN}").parse().unwrap();
    let mixed = bundle(&[CA1, CA2]);
    for (pem, loaded) in [
        (CA1, vec![CA1_PIN]),
        (&mixed, vec![CA1_PIN, CA2_PIN]),
        (CA2, vec![CA2_PIN]),
    ] {
        let (roots, report) = load(pem, Some(&pins)).unwrap();
        assert_eq!(roots.len(), loaded.len());
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            serde_json::json!({"loaded": loaded, "allowed": [CA1_PIN, CA2_PIN]})
        );
    }
}

#[test]
fn duplicate_anchors() {
    let pem = bundle(&[CA1, CA1]);
    let pins = CA1_PIN.parse().unwrap();
    let (roots, report) = load(&pem, Some(&pins)).unwrap();
    assert_eq!(roots.len(), 1);
    assert_eq!(report.loaded().len(), 1);
}

#[test]
fn empty_bundle() {
    let pins = CA1_PIN.parse().unwrap();
    for pem in [b"".as_slice(), b"a comment without any PEM blocks"] {
        assert!(matches!(inspect(pem, Some(&pins)), Err(LoadError::Empty)));
    }
}

#[test]
fn malformed_pem_after_a_valid_certificate_is_rejected() {
    let pins = CA1_PIN.parse().unwrap();
    for bad_pem in [
        b"-----BEGIN CERTIFICATE-----\nAA==\n".as_slice(),
        b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
    ] {
        let pem = bundle(&[CA1, bad_pem]);
        assert!(matches!(inspect(&pem, Some(&pins)), Err(LoadError::Pem(_))));
    }
}

#[test]
fn rejects_pinned_invalid_der() {
    let invalid = CertificateDer::from_pem_slice(INVALID_DER).unwrap();
    let invalid_pin = CertificatePin::new(&invalid);
    let pins = format!("{CA1_PIN},{invalid_pin}").parse().unwrap();
    let pem = bundle(&[CA1, INVALID_DER]);
    assert!(matches!(
        inspect(&pem, Some(&pins)),
        Err(LoadError::InvalidCertificate { position: 2, .. })
    ));
    assert!(matches!(
        inspect(&pem, None),
        Err(LoadError::InvalidCertificate { position: 2, .. })
    ));
}
