use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::{Context, Error, SigAlg};

/// Deterministic key id of a (composite) public key: `k1-` + 32 hex chars of
/// `SHA-256("trapd-sig/keyid/v1\0" || for each part sorted by alg id:
/// u16be(alg) || u32be(len) || pk)`. Signer and verifier derive the same id
/// independently, so no registry is needed to agree on it.
pub fn key_id_for(parts: &[(SigAlg, Vec<u8>)]) -> String {
    let mut sorted: Vec<&(SigAlg, Vec<u8>)> = parts.iter().collect();
    sorted.sort_by_key(|(a, _)| a.id());
    let mut h = Sha256::new();
    h.update(b"trapd-sig/keyid/v1\0");
    for (alg, pk) in sorted {
        h.update(alg.id().to_be_bytes());
        h.update((pk.len() as u32).to_be_bytes());
        h.update(pk);
    }
    let digest = h.finalize();
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("k1-{hex}")
}

/// Valid key id: `[A-Za-z0-9._:-]{1,64}` (never contains the NUL separator).
pub(crate) fn valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// One trusted (possibly composite) public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    key_id: String,
    parts: BTreeMap<SigAlg, Vec<u8>>,
    contexts: BTreeSet<Context>,
    /// Unix seconds after which the key is no longer accepted.
    not_after: Option<i64>,
}

impl TrustedKey {
    /// Build a trusted key from raw public keys. The id is derived with
    /// [`key_id_for`]. Each algorithm may appear once; lengths are checked.
    pub fn new(
        parts: Vec<(SigAlg, Vec<u8>)>,
        contexts: impl IntoIterator<Item = Context>,
        not_after: Option<i64>,
    ) -> Result<Self, Error> {
        if parts.is_empty() {
            return Err(Error::Key("no key parts"));
        }
        let key_id = key_id_for(&parts);
        let mut map = BTreeMap::new();
        for (alg, pk) in parts {
            if pk.len() != alg.public_key_len() {
                return Err(Error::Key("public key length"));
            }
            if map.insert(alg, pk).is_some() {
                return Err(Error::Key("duplicate algorithm"));
            }
        }
        let contexts: BTreeSet<Context> = contexts.into_iter().collect();
        if contexts.is_empty() {
            return Err(Error::Key("no contexts"));
        }
        Ok(TrustedKey {
            key_id,
            parts: map,
            contexts,
            not_after,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key(&self, alg: SigAlg) -> Option<&[u8]> {
        self.parts.get(&alg).map(Vec::as_slice)
    }

    pub fn algorithms(&self) -> impl Iterator<Item = SigAlg> + '_ {
        self.parts.keys().copied()
    }

    pub fn allows(&self, c: Context) -> bool {
        self.contexts.contains(&c)
    }

    pub fn not_after(&self) -> Option<i64> {
        self.not_after
    }
}

/// Set of trusted keys, looked up by id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustStore {
    keys: BTreeMap<String, TrustedKey>,
}

impl TrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: TrustedKey) {
        self.keys.insert(key.key_id.clone(), key);
    }

    pub fn get(&self, key_id: &str) -> Option<&TrustedKey> {
        self.keys.get(key_id)
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}
