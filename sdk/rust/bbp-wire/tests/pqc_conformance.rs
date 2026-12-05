use bbp_wire::{
    PqcEnvelopeRef, PqcError, PQC_ALG_ED25519, PQC_ALG_ML_DSA_44, PQC_SUITE_ED25519_ML_DSA_44,
    PQC_SUITE_ML_DSA_44,
};

const PURE: &str = include_str!("vectors/pqc-ml-envelope.hex");
const HYBRID: &str = include_str!("vectors/pqc-hybrid-envelope.hex");

fn decode(text: &str) -> Vec<u8> {
    let value = text.trim();
    assert_eq!(value.len() % 2, 0);
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            fn digit(value: u8) -> u8 {
                match value {
                    b'0'..=b'9' => value - b'0',
                    b'a'..=b'f' => value - b'a' + 10,
                    _ => panic!("non-hex canonical vector"),
                }
            }
            digit(pair[0]) << 4 | digit(pair[1])
        })
        .collect()
}

#[test]
fn pure_envelope_exposes_exact_authenticated_extents() {
    let bytes = decode(PURE);
    let envelope = PqcEnvelopeRef::parse(&bytes).unwrap();
    assert_eq!(envelope.suite(), PQC_SUITE_ML_DSA_44);
    assert_eq!(envelope.rollback_index(), 42);
    assert_eq!(envelope.context(), b"rust-test");
    assert_eq!(
        envelope.payload(),
        b"BBP PQC Rust framing test\x00\x01\x02"
            .repeat(17)
            .as_slice()
    );
    assert_eq!(envelope.key_count(), 1);
    assert_eq!(envelope.signature_count(), 1);
    let key = envelope.key(0).unwrap();
    assert_eq!(key.algorithm(), PQC_ALG_ML_DSA_44);
    assert_eq!(key.key().len(), 1312);
    assert_eq!(
        key.key_id(),
        &[
            0x1e, 0xea, 0x25, 0xc7, 0xbb, 0x02, 0x09, 0x7b, 0xa4, 0x83, 0x83, 0x01, 0x93, 0xbc,
            0x22, 0x47, 0xa9, 0x64, 0xbb, 0x0b, 0xaa, 0x5a, 0xf1, 0x62, 0x44, 0xf4, 0x3b, 0xc8,
            0xd3, 0x59, 0x1a, 0xdd,
        ]
    );
    assert_eq!(envelope.signature(0).unwrap().signature().len(), 2420);

    let mut signed = Vec::new();
    envelope.for_each_signed_part(|part| signed.extend_from_slice(part));
    assert_eq!(signed.len(), bytes.len() - 2420);
    assert_eq!(
        &signed[signed.len() - 16..],
        &bytes[bytes.len() - 2420 - 16..bytes.len() - 2420]
    );
}

#[test]
fn hybrid_envelope_requires_both_component_extents() {
    let bytes = decode(HYBRID);
    let envelope = PqcEnvelopeRef::parse(&bytes).unwrap();
    assert_eq!(envelope.suite(), PQC_SUITE_ED25519_ML_DSA_44);
    assert_eq!(envelope.key_count(), 2);
    assert_eq!(envelope.signature_count(), 2);
    let ed = envelope.key(0).unwrap();
    let ml = envelope.key(1).unwrap();
    assert_eq!(ed.algorithm(), PQC_ALG_ED25519);
    assert_eq!(ed.key().len(), 32);
    assert_eq!(ml.algorithm(), PQC_ALG_ML_DSA_44);
    assert_eq!(ml.key().len(), 1312);
    assert_eq!(envelope.signature(0).unwrap().algorithm(), PQC_ALG_ED25519);
    assert_eq!(envelope.signature(0).unwrap().signature().len(), 64);
    assert_eq!(
        envelope.signature(1).unwrap().algorithm(),
        PQC_ALG_ML_DSA_44
    );
    assert_eq!(envelope.signature(1).unwrap().signature().len(), 2420);

    let mut signed = Vec::new();
    envelope.for_each_signed_part(|part| signed.extend_from_slice(part));
    assert_eq!(signed.len(), bytes.len() - 64 - 2420);
}

#[test]
fn malformed_framing_and_truncation_are_rejected() {
    let bytes = decode(PURE);
    assert!(matches!(
        PqcEnvelopeRef::parse(&bytes[..63]),
        Err(PqcError::Truncated)
    ));
    assert!(PqcEnvelopeRef::parse(&bytes[..bytes.len() - 1]).is_err());

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        PqcEnvelopeRef::parse(&trailing),
        Err(PqcError::InvalidExtent)
    ));

    let mut bad_suite = bytes.clone();
    bad_suite[12] = 0xff;
    bad_suite[13] = 0xff;
    assert!(matches!(
        PqcEnvelopeRef::parse(&bad_suite),
        Err(PqcError::UnknownSuite)
    ));

    let mut bad_flags = bytes.clone();
    bad_flags[16] = 1;
    assert!(matches!(
        PqcEnvelopeRef::parse(&bad_flags),
        Err(PqcError::InvalidFormat)
    ));

    let mut bad_payload = bytes;
    bad_payload[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        PqcEnvelopeRef::parse(&bad_payload),
        Err(PqcError::PayloadTooLarge)
    ));
}

#[test]
fn deterministic_malformed_slices_never_panic() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut bytes = [0_u8; 512];
    for len in 0..=bytes.len() {
        for byte in &mut bytes[..len] {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (state >> 56) as u8;
        }
        let _ = PqcEnvelopeRef::parse(&bytes[..len]);
    }
}
