// Copyright (C) 2026, Fluendo S.A.
//      Author: Diego Nieto <dnieto@fluendo.com>
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// <https://mozilla.org/MPL/2.0/>.
//
// SPDX-License-Identifier: MPL-2.0

//! Hashing, RSA signatures and certificate/trust helpers.

use std::io::Cursor;

use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use rustls_pemfile::certs;
use sha1::{Digest as _, Sha1};
use sha2::{Sha224, Sha256, Sha384, Sha512};
use x509_parser::prelude::*;

use crate::common::HashMethod;

/// Streaming digest over the selected hash method.
pub(crate) enum Hasher {
    Sha1(Sha1),
    Sha224(Sha224),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hasher {
    pub(crate) fn new(method: HashMethod) -> Self {
        match method {
            HashMethod::Sha1 => Hasher::Sha1(Sha1::new()),
            HashMethod::Sha224 => Hasher::Sha224(Sha224::new()),
            HashMethod::Sha256 => Hasher::Sha256(Sha256::new()),
            HashMethod::Sha384 => Hasher::Sha384(Sha384::new()),
            HashMethod::Sha512 => Hasher::Sha512(Sha512::new()),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha1(hasher) => hasher.update(data),
            Hasher::Sha224(hasher) => hasher.update(data),
            Hasher::Sha256(hasher) => hasher.update(data),
            Hasher::Sha384(hasher) => hasher.update(data),
            Hasher::Sha512(hasher) => hasher.update(data),
        }
    }

    pub(crate) fn finalize(self) -> Vec<u8> {
        match self {
            Hasher::Sha1(hasher) => hasher.finalize().to_vec(),
            Hasher::Sha224(hasher) => hasher.finalize().to_vec(),
            Hasher::Sha256(hasher) => hasher.finalize().to_vec(),
            Hasher::Sha384(hasher) => hasher.finalize().to_vec(),
            Hasher::Sha512(hasher) => hasher.finalize().to_vec(),
        }
    }
}

pub(crate) fn digest(method: HashMethod, data: &[u8]) -> Vec<u8> {
    let mut hasher = Hasher::new(method);
    hasher.update(data);
    hasher.finalize()
}

/// Creates a PKCS#1 v1.5 signature over a pre-computed digest.
pub(crate) fn rsa_sign_digest(
    method: HashMethod,
    key: &RsaPrivateKey,
    digest: &[u8],
) -> Result<Vec<u8>, String> {
    let padding = match method {
        HashMethod::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
        HashMethod::Sha224 => Pkcs1v15Sign::new::<Sha224>(),
        HashMethod::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
        HashMethod::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
        HashMethod::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
    };
    key.sign(padding, digest)
        .map(|signature| signature.to_vec())
        .map_err(|err| format!("RSA signing failed: {err}"))
}

/// Verifies a PKCS#1 v1.5 RSA signature over a pre-computed digest.
pub(crate) fn rsa_verify_digest(
    method: HashMethod,
    key: &RsaPublicKey,
    digest: &[u8],
    signature: &[u8],
) -> bool {
    let padding = match method {
        HashMethod::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
        HashMethod::Sha224 => Pkcs1v15Sign::new::<Sha224>(),
        HashMethod::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
        HashMethod::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
        HashMethod::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
    };
    key.verify(padding, digest, signature).is_ok()
}

pub(crate) fn parse_private_key_pem(pem: &str) -> Result<RsaPrivateKey, String> {
    RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
        .map_err(|err| {
            format!("failed to parse private key (expected PKCS#8 or PKCS#1 PEM): {err}")
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CertStatus {
    #[default]
    Unverified,
    Verified,
    Untrusted,
}

impl CertStatus {
    pub(crate) fn name(self) -> &'static str {
        match self {
            CertStatus::Verified => "Verified",
            CertStatus::Untrusted => "Untrusted",
            CertStatus::Unverified => "Unverified",
        }
    }
}

/// Extracts the RSA public key from the leaf certificate of a PEM chain.
pub(crate) fn load_public_key_from_cert_chain_pem(pem_chain: &str) -> Result<RsaPublicKey, String> {
    let mut cursor = Cursor::new(pem_chain.as_bytes());
    let Some(item) = certs(&mut cursor).next() else {
        return Err("certificate chain contains no X.509 certificate".to_string());
    };
    let der = item.map_err(|err| format!("failed to parse certificate chain: {err}"))?;
    let (_, cert) = parse_x509_certificate(&der)
        .map_err(|err| format!("failed to parse leaf X.509 certificate: {err}"))?;
    RsaPublicKey::from_public_key_der(cert.public_key().raw)
        .map_err(|err| format!("failed to extract RSA public key from certificate: {err}"))
}

/// Extracts the Common Name from the leaf certificate of a PEM chain.
pub(crate) fn signer_cn_from_chain(pem_chain: Option<&str>) -> String {
    let Some(chain) = pem_chain else {
        return String::new();
    };
    let mut cursor = Cursor::new(chain.as_bytes());
    let Some(Ok(der)) = certs(&mut cursor).next() else {
        return String::new();
    };
    let Ok((_, cert)) = parse_x509_certificate(&der) else {
        return String::new();
    };
    cert.subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(|cn| cn.to_string())
        .unwrap_or_default()
}

fn verify_certificate_against_trust_pem(
    cert: &X509Certificate<'_>,
    trust_store_pem: &[u8],
) -> CertStatus {
    if trust_store_pem.is_empty() {
        return CertStatus::Unverified;
    }

    let mut cursor = Cursor::new(trust_store_pem);
    let issuer = cert.issuer();
    for item in certs(&mut cursor) {
        let Ok(ca_der) = item else {
            continue;
        };
        let Ok((_, ca_cert)) = parse_x509_certificate(&ca_der) else {
            continue;
        };
        if ca_cert.subject() == issuer && cert.verify_signature(Some(ca_cert.public_key())).is_ok()
        {
            return CertStatus::Verified;
        }
    }

    CertStatus::Untrusted
}

/// Loads a public key or certificate from bytes and validates a certificate
/// against a PEM trust bundle.
pub(crate) fn load_public_key_from_bytes(
    data: &[u8],
    trust_store_pem: Option<&[u8]>,
) -> Result<(RsaPublicKey, CertStatus), String> {
    let mut cursor = Cursor::new(data);
    if let Some(item) = certs(&mut cursor).next() {
        let der = item.map_err(|err| format!("failed to parse PEM certificate: {err}"))?;
        let (_, cert) = parse_x509_certificate(&der)
            .map_err(|err| format!("failed to parse X.509 certificate: {err}"))?;
        let status = trust_store_pem
            .map(|pem| verify_certificate_against_trust_pem(&cert, pem))
            .unwrap_or(CertStatus::Unverified);
        let key = RsaPublicKey::from_public_key_der(cert.public_key().raw)
            .map_err(|err| format!("failed to extract RSA public key from certificate: {err}"))?;
        return Ok((key, status));
    }

    let pem = std::str::from_utf8(data)
        .map_err(|_| "public key is neither a PEM certificate chain nor UTF-8 PEM".to_string())?;
    let key = RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .map_err(|err| format!("failed to parse public key PEM: {err}"))?;
    Ok((key, CertStatus::Unverified))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_methods_match_sizes() {
        for (method, size) in [
            (HashMethod::Sha1, 20),
            (HashMethod::Sha224, 28),
            (HashMethod::Sha256, 32),
            (HashMethod::Sha384, 48),
            (HashMethod::Sha512, 64),
        ] {
            assert_eq!(digest(method, b"abc").len(), size);
            assert_eq!(
                HashMethod::from_auth_hash_type(method.auth_hash_type()),
                Some(method)
            );
        }
    }

    #[test]
    fn rsa_sign_verify_roundtrip() {
        use rsa::pkcs8::{EncodePrivateKey, LineEnding};
        use rsa::rand_core::OsRng;

        let key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let public = key.to_public_key();
        let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let parsed = parse_private_key_pem(&pem).unwrap();
        assert_eq!(parsed.to_public_key(), public);

        let method = HashMethod::Sha256;
        let message = b"media authenticity";
        let message_digest = digest(method, message);
        let signature = rsa_sign_digest(method, &key, &message_digest).unwrap();
        assert!(rsa_verify_digest(
            method,
            &public,
            &message_digest,
            &signature
        ));
        let mut tampered = message_digest.clone();
        tampered[0] ^= 1;
        assert!(!rsa_verify_digest(method, &public, &tampered, &signature));
    }
}
