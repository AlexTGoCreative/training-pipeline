//! PE Authenticode Signature feature extraction
//!
//! Replicates the Python implementation exactly.
//! Extracts features from PE digital signatures (authenticode verification).

use crate::extractor::FeatureVector;
use argus_parser::PEData;
use argus_parser::toolkit::{encoding, stats, math};
use std::collections::HashSet;

const NUM_MURMURHASH_BINS: u32 = 16;

/// Map verification status string to numeric code (matches Python VERIFICATION_STATUS_MAP)
fn verification_status_to_code(status: &str) -> f64 {
    let status_upper = status.to_uppercase();
    match status_upper.as_str() {
        "OK" => 0.0,
        "INVALID" => 1.0,
        "BAD_DIGEST" => 2.0,
        "BAD_SIGNATURE" => 3.0,
        "NO_SIGNATURE" => 4.0,
        "CERT_EXPIRED" => 5.0,
        "CERT_FUTURE" => 6.0,
        _ => 7.0, // Unknown status
    }
}

/// Extract signature features from PE data
pub fn extract(pe_data: &PEData) -> FeatureVector {
    let mut features = FeatureVector::with_capacity(47);
    
    extract_certificate_info(pe_data, &mut features);
    extract_signature_table_info(pe_data, &mut features);
    extract_signer_attribute_info(pe_data, &mut features);
    
    features
}

/// Extract signature-level counts, verification, and digest info
fn extract_signature_table_info(pe_data: &PEData, features: &mut FeatureVector) {
    let signatures = &pe_data.signatures;
    let num_sigs = signatures.len();
    
    // Single pass: aggregate counts and collect digest algorithms
    let mut total_signers = 0;
    let mut total_certs = 0;
    let mut total_der_size = 0;
    let mut digest_algos = HashSet::with_capacity(num_sigs);
    
    for sig in signatures {
        total_signers += sig.signers.len();
        total_certs += sig.certificates.len();
        total_der_size += sig.raw_der_size;
        
        let algo = sig.digest_algorithm.trim().to_uppercase();
        if !algo.is_empty() {
            digest_algos.insert(algo);
        }
    }
    
    // Primary signature verification status (use first signature if present)
    let (verification_status, is_verified, digest_bin) = if let Some(primary) = signatures.first() {
        let status_str = primary.verification_status.trim();
        let verification_status = verification_status_to_code(status_str);
        let is_verified = if status_str.to_uppercase() == "OK" { 1.0 } else { 0.0 };
        
        // Digest algorithm binning (primary)
        let primary_algo = primary.digest_algorithm.trim();
        let digest_bin = if !primary_algo.is_empty() {
            encoding::murmurhash_str(primary_algo, NUM_MURMURHASH_BINS) as f64
        } else {
            0.0
        };
        
        (verification_status, is_verified, digest_bin)
    } else {
        // No signatures: NO_SIGNATURE status
        (4.0, 0.0, 0.0)
    };
    
    let has_multiple_algos = if digest_algos.len() > 1 { 1.0 } else { 0.0 };

    let total_der_log = math::log_f64((total_der_size  + 1) as f64, 10.0);
    
    // Push in alphabetical order
    features.push("signatures.signature_table_info.digest_algorithm_bin", digest_bin);
    features.push("signatures.signature_table_info.has_multiple_digest_algorithms", has_multiple_algos);
    features.push("signatures.signature_table_info.has_signatures", if num_sigs > 0 { 1.0 } else { 0.0 });
    features.push("signatures.signature_table_info.is_verified", is_verified);
    features.push("signatures.signature_table_info.num_signatures", num_sigs as f64);
    features.push("signatures.signature_table_info.total_certificates", total_certs as f64);
    features.push("signatures.signature_table_info.total_raw_der_size", total_der_size as f64);
    features.push("signatures.signature_table_info.total_raw_der_size_log", total_der_log);
    features.push("signatures.signature_table_info.total_signers", total_signers as f64);
    features.push("signatures.signature_table_info.verification_status", verification_status);
}

/// Extract certificate chain analysis across all signatures
fn extract_certificate_info(pe_data: &PEData, features: &mut FeatureVector) {
    let signatures = &pe_data.signatures;
    
    // Collect all certificates
    let all_certs: Vec<_> = signatures.iter()
        .flat_map(|s| &s.certificates)
        .collect();
    
    let num_certs = all_certs.len();
    
    // Single pass: collect all stats
    let mut ca_count = 0;
    let mut leaf_count = 0;
    let mut key_sizes = Vec::with_capacity(num_certs);
    let mut rsa_count = 0;
    let mut ec_count = 0;
    let mut unknown_key_type_count = 0;
    let mut cert_sizes = Vec::with_capacity(num_certs);
    let mut issuers = HashSet::with_capacity(num_certs);
    let mut self_signed = 0;
    let mut sig_algos = Vec::with_capacity(num_certs);
    
    const KNOWN_KEY_TYPES: &[&str] = &["RSA", "EC", "DSA", "ED25519", "ED448", "DH"];
    
    for cert in &all_certs {
        // CA vs leaf
        if cert.is_ca {
            ca_count += 1;
        } else {
            leaf_count += 1;
        }
        
        // Key size
        if let Some(key_size) = cert.key_size {
            key_sizes.push(key_size as i64);
        }
        
        // Key type
        let key_type = cert.key_type.trim().to_uppercase();
        if key_type == "RSA" {
            rsa_count += 1;
        } else if key_type == "EC" {
            ec_count += 1;
        } else if !key_type.is_empty() && !KNOWN_KEY_TYPES.contains(&key_type.as_str()) {
            unknown_key_type_count += 1;
        }
        
        // Cert size
        if cert.raw_cert_size > 0 {
            cert_sizes.push(cert.raw_cert_size as i64);
        }
        
        // Issuer / self-signed detection
        let issuer = cert.issuer.trim().to_lowercase();
        let subject = cert.subject.trim().to_lowercase();
        
        if !issuer.is_empty() {
            issuers.insert(issuer.clone());
        }
        
        if !issuer.is_empty() && !subject.is_empty() && issuer == subject {
            self_signed += 1;
        }
        
        // Signature algorithm
        if !cert.signature_algorithm.is_empty() {
            sig_algos.push(cert.signature_algorithm.trim().to_uppercase());
        }
    }
    
    let avg_key_size = if !key_sizes.is_empty() {
        stats::avg_i64(&key_sizes)
    } else {
        0.0
    };
    
    let min_key_size = key_sizes.iter().min().copied().unwrap_or(0);
    let max_key_size = key_sizes.iter().max().copied().unwrap_or(0);
    
    let avg_cert_size = if !cert_sizes.is_empty() {
        stats::avg_i64(&cert_sizes)
    } else {
        0.0
    };
    
    let max_cert_size = cert_sizes.iter().max().copied().unwrap_or(0);
    
    let sig_algo_bin = if !sig_algos.is_empty() {
        encoding::murmurhash_str(&sig_algos[0], NUM_MURMURHASH_BINS) as f64
    } else {
        0.0
    };
    
    // NOTE: The following validity/expiration features are declared in Python but never actually computed.
    // They are only set to 0 in the fallback when there are no certificates.
    // We include them here as 0.0 to maintain exact feature parity with Python's output.
    // Push in alphabetical order
    features.push("signatures.certificate_info.avg_cert_age_days", 0.0);
    features.push("signatures.certificate_info.avg_cert_size", avg_cert_size);
    features.push("signatures.certificate_info.avg_key_size", avg_key_size);
    features.push("signatures.certificate_info.avg_validity_days", 0.0);
    features.push("signatures.certificate_info.ca_count", ca_count as f64);
    features.push("signatures.certificate_info.ec_count", ec_count as f64);
    features.push("signatures.certificate_info.expired_cert_count", 0.0);
    features.push("signatures.certificate_info.future_cert_count", 0.0);
    features.push("signatures.certificate_info.has_expired_cert", 0.0);
    features.push("signatures.certificate_info.has_future_cert", 0.0);
    features.push("signatures.certificate_info.leaf_count", leaf_count as f64);
    features.push("signatures.certificate_info.long_validity_count", 0.0);
    features.push("signatures.certificate_info.max_cert_age_days", 0.0);
    features.push("signatures.certificate_info.max_cert_size", max_cert_size as f64);
    features.push("signatures.certificate_info.max_key_size", max_key_size as f64);
    features.push("signatures.certificate_info.max_validity_days", 0.0);
    features.push("signatures.certificate_info.min_cert_age_days", 0.0);
    features.push("signatures.certificate_info.min_key_size", min_key_size as f64);
    features.push("signatures.certificate_info.min_validity_days", 0.0);
    features.push("signatures.certificate_info.num_certificates", num_certs as f64);
    features.push("signatures.certificate_info.rsa_count", rsa_count as f64);
    features.push("signatures.certificate_info.self_signed_count", self_signed as f64);
    features.push("signatures.certificate_info.short_validity_count", 0.0);
    features.push("signatures.certificate_info.signature_algorithm_bin", sig_algo_bin);
    features.push("signatures.certificate_info.unique_issuers", issuers.len() as f64);
    features.push("signatures.certificate_info.unknown_key_type_count", unknown_key_type_count as f64);
}

/// Extract signer and attribute-level features
fn extract_signer_attribute_info(pe_data: &PEData, features: &mut FeatureVector) {
    let signatures = &pe_data.signatures;
    
    // Collect all signers
    let all_signers: Vec<_> = signatures.iter()
        .flat_map(|s| &s.signers)
        .collect();
    
    let num_signers = all_signers.len();
    
    // Single pass: collect all stats
    let mut total_attrs = 0;
    let mut auth_count = 0;
    let mut unauth_count = 0;
    let mut has_counter = false;
    let mut has_nested = false;
    let mut has_opus = false;
    let mut has_signing_time = false;
    let mut auth_data_sizes = Vec::with_capacity(num_signers);
    let mut digest_algos = Vec::with_capacity(num_signers);
    let mut enc_algos = Vec::with_capacity(num_signers);
    
    for signer in &all_signers {
        // Auth data size
        if signer.raw_auth_data_size > 0 {
            auth_data_sizes.push(signer.raw_auth_data_size as i64);
        }
        
        // Algorithms
        let digest = signer.digest_algorithm.trim().to_uppercase();
        if !digest.is_empty() {
            digest_algos.push(digest);
        }
        
        let enc = signer.encryption_algorithm.trim().to_uppercase();
        if !enc.is_empty() {
            enc_algos.push(enc);
        }
        
        // Attributes
        for attr in &signer.attributes {
            total_attrs += 1;
            
            if attr.is_authenticated {
                auth_count += 1;
            } else {
                unauth_count += 1;
            }
            
            if !has_counter && (attr.has_ms_counter_sign || attr.has_pkcs9_counter_signature) {
                has_counter = true;
            }

            if !has_nested && attr.has_ms_spc_nested_signature {
                has_nested = true;
            }

            if !has_opus && attr.has_spc_sp_opus_info {
                has_opus = true;
            }
            
            if !has_signing_time && attr.signing_time.is_some() {
                has_signing_time = true;
            }
        }
    }
    
    let avg_auth_data_size = if !auth_data_sizes.is_empty() {
        stats::avg_i64(&auth_data_sizes)
    } else {
        0.0
    };
    
    let digest_bin = if !digest_algos.is_empty() {
        encoding::murmurhash_str(&digest_algos[0], NUM_MURMURHASH_BINS) as f64
    } else {
        0.0
    };
    
    let enc_bin = if !enc_algos.is_empty() {
        encoding::murmurhash_str(&enc_algos[0], NUM_MURMURHASH_BINS) as f64
    } else {
        0.0
    };
    
    // Push in alphabetical order
    features.push("signatures.signer_attribute_info.authenticated_attr_count", auth_count as f64);
    features.push("signatures.signer_attribute_info.avg_raw_auth_data_size", avg_auth_data_size);
    features.push("signatures.signer_attribute_info.has_counter_signature", if has_counter { 1.0 } else { 0.0 });
    features.push("signatures.signer_attribute_info.has_nested_signature", if has_nested { 1.0 } else { 0.0 });
    features.push("signatures.signer_attribute_info.has_opus_info", if has_opus { 1.0 } else { 0.0 });
    features.push("signatures.signer_attribute_info.has_signing_time", if has_signing_time { 1.0 } else { 0.0 });
    features.push("signatures.signer_attribute_info.num_signers", num_signers as f64);
    features.push("signatures.signer_attribute_info.signer_digest_algorithm_bin", digest_bin);
    features.push("signatures.signer_attribute_info.signer_encryption_algorithm_bin", enc_bin);
    features.push("signatures.signer_attribute_info.total_attributes", total_attrs as f64);
    features.push("signatures.signer_attribute_info.unauthenticated_attr_count", unauth_count as f64);
}
