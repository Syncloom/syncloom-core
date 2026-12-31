//! Primitive operations: XChaCha20-Poly1305 sealing, X25519 sealed boxes (v1) and
//! hybrid X25519 + ML-KEM-768 sealed boxes (v2, post-quantum).
use crate::error::{Error, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768, MlKem768Params, B32};
use x25519_dalek::{PublicKey, StaticSecret};

pub type Key = [u8; 32];
const NONCE_LEN: usize = 24;

pub fn random_key() -> Key {
    let mut k = [0u8; 32];
    OsRng.fill_bytes(&mut k);
    k
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    OsRng.fill_bytes(&mut v);
    v
}

/// Returns `nonce || ciphertext`.
pub fn seal(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    seal_with(key, nonce, plaintext, aad)
}

/// Like [`seal`], but the same key, data and `aad` always give the same bytes, so an interrupted upload can
/// skip the chunks the server already has. The nonce is a keyed hash of the input: it only repeats when the
/// whole input repeats. The price: the server can see which chunks of one file are unchanged between versions.
pub fn seal_deterministic(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut h = blake3::Hasher::new_keyed(&blake3::derive_key("syncloom chunk nonce v1", key));
    h.update(&(aad.len() as u64).to_le_bytes());
    h.update(aad);
    h.update(plaintext);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&h.finalize().as_bytes()[..NONCE_LEN]);
    seal_with(key, nonce, plaintext, aad)
}

fn seal_with(key: &Key, nonce: [u8; NONCE_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::Crypto("encryption failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open(key: &Key, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(Error::Crypto("ciphertext too short".into()));
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| Error::Crypto("decryption failed (wrong key or corrupted data)".into()))
}

pub fn key_from_slice(b: &[u8]) -> Result<Key> {
    b.try_into().map_err(|_| Error::Crypto("key must be 32 bytes".into()))
}

pub fn wrap_key(parent: &Key, key: &Key, aad: &[u8]) -> Result<Vec<u8>> {
    seal(parent, key, aad)
}

pub fn unwrap_key(parent: &Key, wrapped: &[u8], aad: &[u8]) -> Result<Key> {
    key_from_slice(&open(parent, wrapped, aad)?)
}

fn sealed_box_key(shared: &[u8], eph_pub: &[u8], recipient: &[u8]) -> Result<Key> {
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(eph_pub);
    salt.extend_from_slice(recipient);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut out = [0u8; 32];
    hk.expand(b"syncloom-sealed-box-v1", &mut out)
        .map_err(|_| Error::Crypto("hkdf".into()))?;
    Ok(out)
}

/// Encrypt `data` so that only the holder of the private key for `recipient` can read it.
/// Output: `ephemeral_public(32) || sealed`.
pub fn seal_to_public(recipient: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let eph = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph);
    let shared = eph.diffie_hellman(&PublicKey::from(*recipient));
    let key = sealed_box_key(shared.as_bytes(), eph_pub.as_bytes(), recipient)?;
    let mut out = eph_pub.as_bytes().to_vec();
    out.extend(seal(&key, data, aad)?);
    Ok(out)
}

pub fn open_sealed(secret: &[u8; 32], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 32 {
        return Err(Error::Crypto("sealed box too short".into()));
    }
    let (eph_pub, sealed) = blob.split_at(32);
    let sk = StaticSecret::from(*secret);
    let my_pub = PublicKey::from(&sk);
    let eph: [u8; 32] = eph_pub.try_into().unwrap();
    let shared = sk.diffie_hellman(&PublicKey::from(eph));
    let key = sealed_box_key(shared.as_bytes(), eph_pub, my_pub.as_bytes())?;
    open(&key, sealed, aad)
}

pub fn new_keypair() -> ([u8; 32], [u8; 32]) {
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    (sk.to_bytes(), *pk.as_bytes())
}

pub fn public_from_secret(secret: &[u8; 32]) -> [u8; 32] {
    *PublicKey::from(&StaticSecret::from(*secret)).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrip_and_tamper() {
        let k = random_key();
        let ct = seal(&k, b"hello", b"aad").unwrap();
        assert_eq!(open(&k, &ct, b"aad").unwrap(), b"hello");
        assert!(open(&k, &ct, b"other").is_err());
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open(&k, &bad, b"aad").is_err());
        assert!(open(&random_key(), &ct, b"aad").is_err());
    }

    #[test]
    fn sealed_box_roundtrip() {
        let (sk, pk) = new_keypair();
        let blob = seal_to_public(&pk, b"secret key", b"share").unwrap();
        assert_eq!(open_sealed(&sk, &blob, b"share").unwrap(), b"secret key");
        let (sk2, _) = new_keypair();
        assert!(open_sealed(&sk2, &blob, b"share").is_err());
    }
}

/// Random (v4) UUID in canonical form, without needing a uuid dependency.
pub fn new_uuid() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

// ---------- hybrid post-quantum sealed box (v2) ----------
//
// Wire format: `MAGIC(4) || x25519_ephemeral_public(32) || mlkem768_ciphertext(1088) || sealed`.
// The AEAD key is HKDF-SHA256 over `x25519_shared || mlkem_shared`, so an attacker has to break
// BOTH X25519 and ML-KEM-768 to read a share.
//
// The ML-KEM key pair is derived from the user's *master key* (symmetric, so it survives a
// quantum attacker) and NOT from the X25519 secret, which Shor's algorithm can recover from the
// public key. Nothing extra has to be stored or synced: only the public encapsulation key is
// published.

pub const PQ_PUBLIC_LEN: usize = 1184;
const PQ_CT_LEN: usize = 1088;
const SEALED_V2_MAGIC: &[u8; 4] = b"SLH2";

pub type PqDecapsulationKey = DecapsulationKey<MlKem768Params>;
pub type PqEncapsulationKey = EncapsulationKey<MlKem768Params>;

/// Deterministically derives the ML-KEM-768 key pair from the master key.
pub fn pq_keypair_from_master(master: &Key) -> (PqDecapsulationKey, PqEncapsulationKey) {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut seed = [0u8; 64];
    hk.expand(b"syncloom-mlkem768-seed-v1", &mut seed).expect("64 bytes is a valid HKDF length");
    let d = B32::try_from(&seed[..32]).expect("32 bytes");
    let z = B32::try_from(&seed[32..]).expect("32 bytes");
    let pair = MlKem768::generate_deterministic(&d, &z);
    seed.fill(0);
    pair
}

/// The encapsulation key to publish for a master key.
pub fn pq_public_from_master(master: &Key) -> Vec<u8> {
    pq_keypair_from_master(master).1.as_bytes().to_vec()
}

fn sealed_box_key_v2(x_shared: &[u8], pq_shared: &[u8], eph_pub: &[u8], recipient_x: &[u8], pq_ct: &[u8], recipient_pq: &[u8]) -> Result<Key> {
    let mut ikm = Vec::with_capacity(x_shared.len() + pq_shared.len());
    ikm.extend_from_slice(x_shared);
    ikm.extend_from_slice(pq_shared);
    let mut salt = Vec::new();
    salt.extend_from_slice(eph_pub);
    salt.extend_from_slice(recipient_x);
    salt.extend_from_slice(pq_ct);
    salt.extend_from_slice(&<Sha256 as sha2::Digest>::digest(recipient_pq));
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut out = [0u8; 32];
    hk.expand(b"syncloom-sealed-box-v2-x25519-mlkem768", &mut out).map_err(|_| Error::Crypto("hkdf".into()))?;
    ikm.fill(0);
    Ok(out)
}

/// Hybrid (X25519 + ML-KEM-768) variant of [`seal_to_public`].
pub fn seal_to_public_hybrid(recipient: &[u8; 32], recipient_pq: &[u8], data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let enc: &ml_kem::Encoded<PqEncapsulationKey> = recipient_pq.try_into().map_err(|_| Error::Crypto("bad post-quantum public key".into()))?;
    let ek = PqEncapsulationKey::from_bytes(enc);
    let eph = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph);
    let x_shared = eph.diffie_hellman(&PublicKey::from(*recipient));
    let (pq_ct, pq_shared) = ek.encapsulate(&mut OsRng).map_err(|_| Error::Crypto("ml-kem encapsulation failed".into()))?;
    let key = sealed_box_key_v2(x_shared.as_bytes(), pq_shared.as_slice(), eph_pub.as_bytes(), recipient, pq_ct.as_slice(), recipient_pq)?;
    let mut out = SEALED_V2_MAGIC.to_vec();
    out.extend_from_slice(eph_pub.as_bytes());
    out.extend_from_slice(pq_ct.as_slice());
    out.extend(seal(&key, data, aad)?);
    Ok(out)
}

/// Opens a v2 blob. `master` yields the ML-KEM key, `secret` is the X25519 secret.
pub fn open_sealed_hybrid(master: &Key, secret: &[u8; 32], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 4 + 32 + PQ_CT_LEN || &blob[..4] != SEALED_V2_MAGIC {
        return Err(Error::Crypto("not a hybrid sealed box".into()));
    }
    let eph_pub = &blob[4..36];
    let pq_ct_bytes = &blob[36..36 + PQ_CT_LEN];
    let sealed = &blob[36 + PQ_CT_LEN..];
    let sk = StaticSecret::from(*secret);
    let my_pub = PublicKey::from(&sk);
    let eph: [u8; 32] = eph_pub.try_into().unwrap();
    let x_shared = sk.diffie_hellman(&PublicKey::from(eph));
    let (dk, ek) = pq_keypair_from_master(master);
    let ct: &Ciphertext<MlKem768> = pq_ct_bytes.try_into().map_err(|_| Error::Crypto("bad ml-kem ciphertext".into()))?;
    let pq_shared = dk.decapsulate(ct).map_err(|_| Error::Crypto("ml-kem decapsulation failed".into()))?;
    let key = sealed_box_key_v2(x_shared.as_bytes(), pq_shared.as_slice(), eph_pub, my_pub.as_bytes(), pq_ct_bytes, ek.as_bytes().as_slice())?;
    open(&key, sealed, aad)
}

#[cfg(test)]
mod pq_tests {
    use super::*;

    #[test]
    fn hybrid_roundtrip_and_isolation() {
        let master = random_key();
        let (sk, pk) = new_keypair();
        let pq_pub = pq_public_from_master(&master);
        assert_eq!(pq_pub.len(), PQ_PUBLIC_LEN);
        assert_eq!(pq_pub, pq_public_from_master(&master), "derivation must be deterministic");
        let blob = seal_to_public_hybrid(&pk, &pq_pub, b"node key", b"share").unwrap();
        assert_eq!(&blob[..4], SEALED_V2_MAGIC);
        assert_eq!(open_sealed_hybrid(&master, &sk, &blob, b"share").unwrap(), b"node key");
        // wrong aad, wrong X25519 secret, wrong master (ML-KEM half) all fail
        assert!(open_sealed_hybrid(&master, &sk, &blob, b"other").is_err());
        assert!(open_sealed_hybrid(&master, &new_keypair().0, &blob, b"share").is_err());
        assert!(open_sealed_hybrid(&random_key(), &sk, &blob, b"share").is_err());
        let mut bad = blob.clone();
        bad[40] ^= 1;
        assert!(open_sealed_hybrid(&master, &sk, &bad, b"share").is_err());
    }
}
