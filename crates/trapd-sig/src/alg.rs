use std::fmt;

use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::Error;

/// Signature algorithm with a **stable numeric id** (the id is what goes on
/// the wire and into key fingerprints; never renumber).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigAlg {
    /// RFC 8032 Ed25519, strict verification.
    Ed25519,
    /// FIPS 204 ML-DSA-65 (pure, empty FIPS context, randomized signing).
    MlDsa65,
    /// FIPS 204 ML-DSA-87.
    MlDsa87,
    /// FIPS 205 SLH-DSA-SHAKE-192s (pure, empty FIPS context). Verify only.
    SlhDsaShake192s,
}

impl SigAlg {
    pub const ALL: [SigAlg; 4] = [
        SigAlg::Ed25519,
        SigAlg::MlDsa65,
        SigAlg::MlDsa87,
        SigAlg::SlhDsaShake192s,
    ];

    pub const fn id(self) -> u16 {
        match self {
            SigAlg::Ed25519 => 1,
            SigAlg::MlDsa65 => 2,
            SigAlg::MlDsa87 => 3,
            SigAlg::SlhDsaShake192s => 4,
        }
    }

    pub fn from_id(id: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|a| u64::from(a.id()) == id)
    }

    pub const fn name(self) -> &'static str {
        match self {
            SigAlg::Ed25519 => "Ed25519",
            SigAlg::MlDsa65 => "ML-DSA-65",
            SigAlg::MlDsa87 => "ML-DSA-87",
            SigAlg::SlhDsaShake192s => "SLH-DSA-SHAKE-192s",
        }
    }

    /// Raw public key length (FIPS 204 / 205 encodings, RFC 8032).
    pub const fn public_key_len(self) -> usize {
        match self {
            SigAlg::Ed25519 => 32,
            SigAlg::MlDsa65 => 1952,
            SigAlg::MlDsa87 => 2592,
            SigAlg::SlhDsaShake192s => 48,
        }
    }

    /// Exact signature length.
    pub const fn signature_len(self) -> usize {
        match self {
            SigAlg::Ed25519 => 64,
            SigAlg::MlDsa65 => 3309,
            SigAlg::MlDsa87 => 4627,
            SigAlg::SlhDsaShake192s => 16224,
        }
    }

    /// Verify `sig` over `msg` with the raw public key `pk`.
    pub(crate) fn verify(self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        if pk.len() != self.public_key_len() || sig.len() != self.signature_len() {
            return Err(Error::BadSignature(self));
        }
        let bad = |_| Error::BadSignature(self);
        match self {
            SigAlg::Ed25519 => {
                let pk: [u8; 32] = pk.try_into().map_err(|_| Error::BadSignature(self))?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(&pk)
                    .map_err(|_| Error::BadSignature(self))?;
                let sig: [u8; 64] = sig.try_into().map_err(|_| Error::BadSignature(self))?;
                key.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&sig))
                    .map_err(|_| Error::BadSignature(self))
            }
            SigAlg::MlDsa65 | SigAlg::MlDsa87 => {
                let alg = if self == SigAlg::MlDsa65 {
                    &aws_lc_rs::signature::ML_DSA_65
                } else {
                    &aws_lc_rs::signature::ML_DSA_87
                };
                aws_lc_rs::signature::UnparsedPublicKey::new(alg, pk)
                    .verify(msg, sig)
                    .map_err(bad)
            }
            SigAlg::SlhDsaShake192s => verify_slh_dsa(pk, msg, sig),
        }
    }
}

#[cfg(feature = "slh-dsa")]
fn verify_slh_dsa(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    use slh_dsa::{Shake192s, Signature, VerifyingKey};
    let bad = |_| Error::BadSignature(SigAlg::SlhDsaShake192s);
    let key = VerifyingKey::<Shake192s>::try_from(pk).map_err(bad)?;
    let sig = Signature::<Shake192s>::try_from(sig).map_err(bad)?;
    key.try_verify_with_context(msg, b"", &sig).map_err(bad)
}

#[cfg(not(feature = "slh-dsa"))]
fn verify_slh_dsa(_pk: &[u8], _msg: &[u8], _sig: &[u8]) -> Result<(), Error> {
    Err(Error::AlgorithmUnavailable(SigAlg::SlhDsaShake192s))
}

impl fmt::Display for SigAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Serialize for SigAlg {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u16(self.id())
    }
}

impl<'de> Deserialize<'de> for SigAlg {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let id = u64::deserialize(d)?;
        SigAlg::from_id(id).ok_or_else(|| serde::de::Error::custom(format!("unknown alg id {id}")))
    }
}

pub(crate) fn b64_decode(s: &str, what: &'static str) -> Result<Vec<u8>, Error> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|_| Error::Malformed(what))
}

pub(crate) fn b64_encode(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}
