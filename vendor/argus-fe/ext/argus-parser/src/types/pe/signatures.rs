//! PE Authenticode signature types
//!
//! Contains all structures related to PE signatures, signers, and attributes.

use serde::{Deserialize, Serialize};

/// Signature information
#[derive(Debug, Serialize, Default)]
pub struct SignatureInfo {
    /// Digest algorithm used (from Signature)
    pub digest_algorithm: &'static str,

    /// Size of raw signature in bytes
    pub raw_der_size: usize,

    /// List of signers
    pub signers: Vec<SignerInfo>,

    /// Certificate chain
    pub certificates: Vec<CertificateInfo>,

    /// Verification result
    pub verification_status: &'static str,
}

/// Signer information
#[derive(Debug, Serialize)]
pub struct SignerInfo {
    /// Digest algorithm
    pub digest_algorithm: &'static str,

    /// Encryption algorithm (public-key algorithm)
    pub encryption_algorithm: &'static str,

    /// Size of raw authenticated data
    pub raw_auth_data_size: usize,

    /// All attributes (both authenticated and unauthenticated)
    /// Use is_authenticated field to distinguish between them
    pub attributes: Vec<AttributeInfo>,
}

/// Certificate information
#[derive(Debug, Serialize, Deserialize)]
pub struct CertificateInfo {
    /// Issuer DN
    pub issuer: String,

    /// Subject DN
    pub subject: String,

    /// Signature algorithm
    pub signature_algorithm: String,

    /// Is CA certificate
    pub is_ca: bool,

    /// Public key type
    pub key_type: &'static str,

    /// Key size in bits
    pub key_size: Option<u32>,

    /// Size of raw certificate in bytes
    pub raw_cert_size: usize,
}

/// Attribute Information (authenticated or unauthenticated)
#[derive(Default, Debug, Serialize)]
pub struct AttributeInfo {
    /// Whether this attribute is authenticated (signed) or unauthenticated
    pub is_authenticated: bool,

    /// Signing time (for PKCS9SigningTime) - (year, month, day, hour, minute, second)
    pub signing_time: Option<(u64, u64, u64, u64, u64, u64)>,

    /// Whether an SpcSpOpusInfo attribute is present
    pub has_spc_sp_opus_info: bool,

    /// Whether a Microsoft counter signature (MsCounterSign) is present
    pub has_ms_counter_sign: bool,

    /// Whether a PKCS9 counter signature (PKCS9CounterSignature) is present
    pub has_pkcs9_counter_signature: bool,

    /// Whether a nested signature (MsSpcNestedSignature) is present
    pub has_ms_spc_nested_signature: bool,
}
