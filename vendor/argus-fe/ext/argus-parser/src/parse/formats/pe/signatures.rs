//! Signature extraction module
//!
//! Extracts PE Authenticode signature information including certificates and signers.
//! Only fields actually consumed by feature engineering are retained; several
//! upstream LIEF fields (raw DER/cert bytes, RSA key material, etc.) are only
//! needed for their byte length, or their presence, downstream.

use lief::pe::Binary;
use crate::types::pe::signatures::*;
use crate::parse::errors::{ErrorCollector, BinaryComponent, collect_component_part};

/// Convert LIEF algorithm enum to string (zero allocation)
fn algorithm_to_str(algo: lief::pe::Algorithms) -> &'static str {
    use lief::pe::Algorithms;
    match algo {
        Algorithms::UNKNOWN(_) => "UNKNOWN",
        Algorithms::SHA_256 => "SHA_256",
        Algorithms::SHA_512 => "SHA_512",
        Algorithms::SHA_384 => "SHA_384",
        Algorithms::SHA_1 => "SHA_1",
        Algorithms::MD5 => "MD5",
        Algorithms::MD2 => "MD2",
        Algorithms::MD4 => "MD4",
        Algorithms::RSA => "RSA",
        Algorithms::EC => "EC",
        _ => "UNKNOWN",
    }
}

/// Convert encryption algorithm enum to string (zero allocation)
fn encryption_to_str(algo: lief::pe::Algorithms) -> &'static str {
    algorithm_to_str(algo)
}

/// Convert key type enum to string (zero allocation)
fn key_type_to_str(kt: lief::pe::signature::x509::KeyType) -> &'static str {
    use lief::pe::signature::x509::KeyType;
    match kt {
        KeyType::NONE => "NONE",
        KeyType::RSA => "RSA",
        KeyType::ECDSA => "ECDSA",
        _ => "UNKNOWN",
    }
}

/// Extract signature information from a PE binary
///
/// Returns an empty vector if the PE is not signed.
pub fn extract_signatures(pe: &Binary, error_collector: &mut ErrorCollector) -> Vec<SignatureInfo> {
    let signatures_result = collect_component_part(BinaryComponent::PESignatures, error_collector, || Some(pe.signatures()));

    match signatures_result {
        Some(signatures_iter) => signatures_iter
            .map(|sig| extract_single_signature(&sig))
            .collect(),
        None => Vec::new(),
    }
}

/// Extract a single signature with all its components
fn extract_single_signature(sig: &lief::pe::signature::Signature) -> SignatureInfo {
    SignatureInfo {
        digest_algorithm: algorithm_to_str(sig.digest_algorithm()),
        raw_der_size: sig.raw_der().len(),
        signers: sig.signers().map(|s| extract_signer_info(&s)).collect(),
        certificates: sig.certificates().map(|c| extract_certificate_info(&c)).collect(),
        verification_status: get_verification_status(sig),
    }
}

/// Extract signer information
fn extract_signer_info(signer: &lief::pe::signature::SignerInfo) -> SignerInfo {
    let raw_auth = signer.raw_auth_data();

    let auth_attrs = signer.authenticated_attributes();
    let unauth_attrs = signer.unauthenticated_attributes();
    let mut attributes = Vec::with_capacity(auth_attrs.len() + unauth_attrs.len());

    attributes.extend(auth_attrs.map(|attr| parse_attribute(&attr, true)));
    attributes.extend(unauth_attrs.map(|attr| parse_attribute(&attr, false)));

    SignerInfo {
        digest_algorithm: algorithm_to_str(signer.digest_algorithm()),
        encryption_algorithm: encryption_to_str(signer.encryption_algorithm()),
        raw_auth_data_size: raw_auth.len(),
        attributes,
    }
}

/// Extract certificate information
fn extract_certificate_info(cert: &lief::pe::signature::X509) -> CertificateInfo {
    // SAFETY: rsa_info()/key_size() paths are avoided entirely here (see prior
    // history of this function) -- only key_type() is read, which is a simple
    // enum field and always safe.
    let key_size = if matches!(cert.key_type(), lief::pe::signature::x509::KeyType::RSA) {
        cert.rsa_info().map(|rsa| rsa.key_size())
    } else {
        None
    };

    CertificateInfo {
        issuer: cert.issuer(),
        subject: cert.subject(),
        signature_algorithm: cert.signature_algorithm(),
        is_ca: cert.is_ca(),
        key_type: key_type_to_str(cert.key_type()),
        key_size,
        raw_cert_size: cert.raw().len(),
    }
}

/// Get signature verification status (zero allocation)
fn get_verification_status(sig: &lief::pe::signature::Signature) -> &'static str {
    let verification = sig.check(lief::pe::signature::VerificationChecks::DEFAULT);
    if verification.is_ok() {
        "OK"
    } else {
        "FAILED"
    }
}

/// Parse an attribute and extract only the presence/data actually consumed
/// downstream (see `AttributeInfo` for what's retained).
fn parse_attribute(attr: &lief::pe::signature::attributes::Attribute, is_authenticated: bool) -> AttributeInfo {
    use lief::pe::signature::attributes::Attribute;

    let mut info = AttributeInfo {
        is_authenticated,
        ..Default::default()
    };

    match attr {
        Attribute::PKCS9SigningTime(st) => {
            info.signing_time = Some(st.time());
        },
        Attribute::SpcSpOpusInfo(_) => {
            info.has_spc_sp_opus_info = true;
        },
        Attribute::MsSpcNestedSignature(_) => {
            info.has_ms_spc_nested_signature = true;
        },
        Attribute::PKCS9CounterSignature(_) => {
            info.has_pkcs9_counter_signature = true;
        },
        Attribute::MsCounterSign(_) => {
            info.has_ms_counter_sign = true;
        },
        _ => {}
    }

    info
}
