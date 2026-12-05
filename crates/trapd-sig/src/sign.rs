use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair};
use serde::Serialize;

use crate::envelope::signed_message;
use crate::trust::key_id_for;
use crate::ENVELOPE_VERSION;
use crate::{Context, Error, Protected, Scope, SigAlg, SignedEnvelope, TrustedKey};

/// One signing key for one algorithm. Implementations may keep the private
/// key in memory (file backend), in a TPM or behind PKCS#11; the envelope
/// code only needs these three methods.
pub trait PartSigner: Send + Sync {
    fn alg(&self) -> SigAlg;
    /// Raw public key (RFC 8032 / FIPS 204 / FIPS 205 encoding).
    fn public_key(&self) -> Vec<u8>;
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error>;
}

/// Ed25519 signer from a 32-byte seed.
pub struct Ed25519Signer(ed25519_dalek::SigningKey);

impl Ed25519Signer {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Ed25519Signer(ed25519_dalek::SigningKey::from_bytes(seed))
    }
}

impl PartSigner for Ed25519Signer {
    fn alg(&self) -> SigAlg {
        SigAlg::Ed25519
    }
    fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        use ed25519_dalek::Signer as _;
        Ok(self.0.sign(msg).to_bytes().to_vec())
    }
}

/// ML-DSA signer on aws-lc-rs. Signing is randomized ("hedged"), which BSI
/// TR-02102-1 recommends over the deterministic variant.
pub struct MlDsaSigner {
    alg: SigAlg,
    key: PqdsaKeyPair,
}

impl MlDsaSigner {
    fn algorithm(
        alg: SigAlg,
    ) -> Result<&'static aws_lc_rs::signature::PqdsaSigningAlgorithm, Error> {
        match alg {
            SigAlg::MlDsa65 => Ok(&aws_lc_rs::signature::ML_DSA_65_SIGNING),
            SigAlg::MlDsa87 => Ok(&aws_lc_rs::signature::ML_DSA_87_SIGNING),
            _ => Err(Error::Key("not an ML-DSA algorithm")),
        }
    }

    /// Fresh key pair.
    pub fn generate(alg: SigAlg) -> Result<Self, Error> {
        let key = PqdsaKeyPair::generate(Self::algorithm(alg)?)
            .map_err(|_| Error::Key("ML-DSA keygen"))?;
        Ok(MlDsaSigner { alg, key })
    }

    /// Key pair from the 32-byte FIPS 204 seed (the storage format the file
    /// backend uses; RFC 9964 also mandates seed-only private keys).
    pub fn from_seed(alg: SigAlg, seed: &[u8; 32]) -> Result<Self, Error> {
        let key = PqdsaKeyPair::from_seed(Self::algorithm(alg)?, seed)
            .map_err(|_| Error::Key("ML-DSA seed"))?;
        Ok(MlDsaSigner { alg, key })
    }

    /// PKCS#8 (seed or expanded form, as produced by OpenSSL >= 3.5 or
    /// aws-lc-rs).
    pub fn from_pkcs8(alg: SigAlg, der: &[u8]) -> Result<Self, Error> {
        let key = PqdsaKeyPair::from_pkcs8(Self::algorithm(alg)?, der)
            .map_err(|_| Error::Key("ML-DSA pkcs8"))?;
        Ok(MlDsaSigner { alg, key })
    }
}

impl PartSigner for MlDsaSigner {
    fn alg(&self) -> SigAlg {
        self.alg
    }
    fn public_key(&self) -> Vec<u8> {
        self.key.public_key().as_ref().to_vec()
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sig = vec![0u8; self.alg.signature_len()];
        let n = self
            .key
            .sign(msg, &mut sig)
            .map_err(|_| Error::Key("ML-DSA sign"))?;
        sig.truncate(n);
        Ok(sig)
    }
}

/// A composite (hybrid) signing key: one [`PartSigner`] per algorithm, all
/// signing the same message. Its id is the [`key_id_for`] of the public keys,
/// so the verifier's [`TrustedKey`] gets the same id.
/// SLH-DSA-SHAKE-192s signer for **dev/test roots and interop checks only**
/// (feature `slh-dsa-sign`). Production root keys never touch this code: they
/// sign offline with OpenSSL >= 3.5 (`deploy/ROOT-CEREMONY.md`). Pure
/// SLH-DSA with an empty context string, matching the verifier and OpenSSL's
/// default.
#[cfg(feature = "slh-dsa-sign")]
pub struct SlhDsaSigner(slh_dsa::SigningKey<slh_dsa::Shake192s>);

#[cfg(feature = "slh-dsa-sign")]
impl SlhDsaSigner {
    /// Deterministic key from three 24-byte seeds (FIPS 205 `slh_keygen_internal`).
    pub fn from_seeds(sk_seed: &[u8; 24], sk_prf: &[u8; 24], pk_seed: &[u8; 24]) -> Self {
        SlhDsaSigner(slh_dsa::SigningKey::slh_keygen_internal(
            sk_seed, sk_prf, pk_seed,
        ))
    }

    /// Raw FIPS 205 private key (`SK.seed || SK.prf || PK.seed || PK.root`,
    /// 96 bytes), the same layout OpenSSL exports as the raw private key.
    pub fn from_raw_private(raw: &[u8]) -> Result<Self, Error> {
        slh_dsa::SigningKey::try_from(raw)
            .map(SlhDsaSigner)
            .map_err(|_| Error::Key("SLH-DSA private key"))
    }
}

#[cfg(feature = "slh-dsa-sign")]
impl PartSigner for SlhDsaSigner {
    fn alg(&self) -> SigAlg {
        SigAlg::SlhDsaShake192s
    }
    fn public_key(&self) -> Vec<u8> {
        let vk: &slh_dsa::VerifyingKey<slh_dsa::Shake192s> = self.0.as_ref();
        vk.to_bytes().to_vec()
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.0
            .try_sign_with_context(msg, b"", None)
            .map(|s| s.to_bytes().to_vec())
            .map_err(|_| Error::Key("SLH-DSA sign"))
    }
}

pub struct CompositeSigner {
    key_id: String,
    parts: Vec<Box<dyn PartSigner>>,
}

impl CompositeSigner {
    pub fn new(parts: Vec<Box<dyn PartSigner>>) -> Result<Self, Error> {
        if parts.is_empty() {
            return Err(Error::Key("no key parts"));
        }
        let mut algs: Vec<SigAlg> = parts.iter().map(|p| p.alg()).collect();
        algs.sort();
        algs.dedup();
        if algs.len() != parts.len() {
            return Err(Error::Key("duplicate algorithm"));
        }
        let pks: Vec<(SigAlg, Vec<u8>)> = parts.iter().map(|p| (p.alg(), p.public_key())).collect();
        Ok(CompositeSigner {
            key_id: key_id_for(&pks),
            parts,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The matching trusted key, restricted to `contexts`.
    pub fn trusted_key(
        &self,
        contexts: impl IntoIterator<Item = Context>,
        not_after: Option<i64>,
    ) -> Result<TrustedKey, Error> {
        TrustedKey::new(
            self.parts
                .iter()
                .map(|p| (p.alg(), p.public_key()))
                .collect(),
            contexts,
            not_after,
        )
    }

    /// Sign `payload` for `context` and `scope`. The JSON produced here is the
    /// exact signed byte string; it is never re-serialised by the verifier.
    pub fn sign<T: Serialize>(
        &self,
        context: Context,
        scope: Scope,
        issued_at: i64,
        expires_at: Option<i64>,
        payload: &T,
    ) -> Result<SignedEnvelope, Error> {
        let payload = serde_json::to_value(payload).map_err(|_| Error::Malformed("payload"))?;
        let body = Protected {
            v: ENVELOPE_VERSION,
            context,
            key_id: self.key_id.clone(),
            scope,
            issued_at,
            expires_at,
            payload,
        };
        let protected = serde_json::to_vec(&body).map_err(|_| Error::Malformed("protected"))?;
        self.sign_protected_bytes(context, &protected)
    }

    /// Sign pre-built protected bytes (golden vectors, other-language
    /// interop tests). The bytes must be a valid [`Protected`] for `context`.
    pub fn sign_protected_bytes(
        &self,
        context: Context,
        protected: &[u8],
    ) -> Result<SignedEnvelope, Error> {
        let msg = signed_message(context, &self.key_id, protected);
        let sigs = self
            .parts
            .iter()
            .map(|p| p.sign(&msg).map(|s| (p.alg(), s)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(SignedEnvelope::assemble(
            self.key_id.clone(),
            protected,
            sigs,
        ))
    }
}
