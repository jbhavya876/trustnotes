#![forbid(unsafe_code)]
#![warn(clippy::all)]
//! Hybrid Post-Quantum Key Encapsulation (X-Wing: ML-KEM-768 + X25519).
//!
//! Conforms to `draft-connolly-cfrg-xwing-kem` and `docs/CRYPTO.md`:
//! - 32-byte decapsulation seed expanded via `SHAKE256(sk, 96)`.
//! - Wire encodings:
//!   - Public encapsulation key (`pk`): `pk_M (1184B) || pk_X (32B)` (1216 bytes)
//!   - Ciphertext (`ct`): `ct_M (1088B) || ct_X (32B)` (1120 bytes)
//! - Combiner:
//!   `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)`
//!   where `XWING_LABEL = 0x5c2e2f2f5e5c` (`\.//^\`).

use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use serde::{Deserialize, Serialize};
use sha3::digest::{Digest as Sha3Digest, ExtendableOutput, Update, XofReader};
use sha3::Sha3_256;
use shake::Shake256;
use tn_types::TnError;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Official 6-byte domain separation label for X-Wing (`draft-connolly-cfrg-xwing-kem` §5.3).
/// ASCII: `\.//^\`, Hex: `5c2e2f2f5e5c`.
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// Length of an X-Wing encapsulation (public) key in bytes (`1184 + 32`).
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;

/// Length of an X-Wing ciphertext in bytes (`1088 + 32`).
pub const XWING_CIPHERTEXT_LEN: usize = 1120;

/// Hybrid public transport key (DTK-Pub) conforming to X-Wing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    /// 32-byte classical X25519 public key (`pk_X`).
    pub x25519: [u8; 32],
    /// 1184-byte ML-KEM-768 encapsulation key (`pk_M`, FIPS 203).
    pub ml_kem: Vec<u8>,
}

impl HybridKemPublicKey {
    /// Serializes to standard X-Wing wire bytes: `pk_M (1184B) || pk_X (32B)` (1216B total).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.ml_kem.len() + 32);
        out.extend_from_slice(&self.ml_kem);
        out.extend_from_slice(&self.x25519);
        out
    }

    /// Deserializes from standard X-Wing wire bytes: `pk_M (1184B) || pk_X (32B)` (1216B total).
    ///
    /// # Errors
    /// Returns `TnError::Internal` if byte length is not 1216 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TnError> {
        if bytes.len() != XWING_PUBLIC_KEY_LEN {
            return Err(TnError::Internal(
                "Invalid HybridKemPublicKey byte length".into(),
            ));
        }
        let ml_kem = bytes[..1184].to_vec();
        let mut x25519 = [0u8; 32];
        x25519.copy_from_slice(&bytes[1184..]);
        Ok(Self { x25519, ml_kem })
    }
}

/// Hybrid private transport key (DTK-Priv).
pub struct HybridKemPrivateKey {
    pub(crate) x25519: StaticSecret,
    pub(crate) ml_kem: DecapsulationKey<MlKem768>,
}

/// Hybrid ciphertext produced by X-Wing encapsulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridCiphertext {
    /// 32-byte ephemeral X25519 public key (`ct_X`).
    pub x25519_ephemeral: [u8; 32],
    /// 1088-byte ML-KEM-768 ciphertext (`ct_M`).
    pub ml_kem_ct: Vec<u8>,
}

impl HybridCiphertext {
    /// Serializes to standard X-Wing ciphertext bytes: `ct_M (1088B) || ct_X (32B)` (1120B total).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.ml_kem_ct.len() + 32);
        out.extend_from_slice(&self.ml_kem_ct);
        out.extend_from_slice(&self.x25519_ephemeral);
        out
    }

    /// Deserializes from standard X-Wing ciphertext bytes: `ct_M (1088B) || ct_X (32B)` (1120B total).
    ///
    /// # Errors
    /// Returns `TnError::Internal` if byte length is not 1120 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TnError> {
        if bytes.len() != XWING_CIPHERTEXT_LEN {
            return Err(TnError::Internal(
                "Invalid HybridCiphertext byte length".into(),
            ));
        }
        let ml_kem_ct = bytes[..1088].to_vec();
        let mut x25519_ephemeral = [0u8; 32];
        x25519_ephemeral.copy_from_slice(&bytes[1088..]);
        Ok(Self {
            x25519_ephemeral,
            ml_kem_ct,
        })
    }
}

/// Keypair for X-Wing hybrid key encapsulation.
pub struct HybridKemKeyPair {
    /// Public key for encapsulation (`pk`).
    pub public_key: HybridKemPublicKey,
    /// Private key for decapsulation (`sk`).
    pub private_key: HybridKemPrivateKey,
}

impl HybridKemKeyPair {
    /// Generates a fresh X-Wing hybrid keypair using the OS CSPRNG.
    ///
    /// # Errors
    /// Returns `TnError::Internal` if entropy generation fails.
    pub fn generate() -> Result<Self, TnError> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed)
            .map_err(|e| TnError::Internal(format!("Entropy failure: {e}")))?;
        let kp = Self::from_seed(&seed);
        seed.zeroize();
        kp
    }

    /// Deterministically derives an X-Wing hybrid keypair from a 32-byte seed (`GenerateKeyPairDerand`).
    ///
    /// Follows `draft-connolly-cfrg-xwing-kem` §5.2:
    /// `expanded = SHAKE256(seed, 96)` -> ML-KEM-768 `from_seed(expanded[0..64])`, X25519 `expanded[64..96]`.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, TnError> {
        let mut hasher = Shake256::default();
        Update::update(&mut hasher, seed);
        let mut expanded = [0u8; 96];
        hasher.finalize_xof().read(&mut expanded);

        let mut ml_seed = [0u8; 64];
        ml_seed.copy_from_slice(&expanded[0..64]);
        let mut x_seed = [0u8; 32];
        x_seed.copy_from_slice(&expanded[64..96]);
        expanded.zeroize();

        // Post-Quantum ML-KEM-768 keypair
        let ml_priv = DecapsulationKey::<MlKem768>::from_seed(ml_seed.into());
        ml_seed.zeroize();
        let ml_pub_bytes = ml_priv.encapsulation_key().to_bytes().to_vec();

        // Classical X25519 keypair
        let x_priv = StaticSecret::from(x_seed);
        x_seed.zeroize();
        let x_pub = X25519PublicKey::from(&x_priv);

        Ok(Self {
            public_key: HybridKemPublicKey {
                x25519: *x_pub.as_bytes(),
                ml_kem: ml_pub_bytes,
            },
            private_key: HybridKemPrivateKey {
                x25519: x_priv,
                ml_kem: ml_priv,
            },
        })
    }
}

/// Official X-Wing combiner (`draft-connolly-cfrg-xwing-kem` §5.3):
/// `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)`.
fn xwing_combiner(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    ct_x25519: &[u8; 32],
    pk_x25519: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    Sha3Digest::update(&mut hasher, ss_mlkem);
    Sha3Digest::update(&mut hasher, ss_x25519);
    Sha3Digest::update(&mut hasher, ct_x25519);
    Sha3Digest::update(&mut hasher, pk_x25519);
    Sha3Digest::update(&mut hasher, XWING_LABEL);
    hasher.finalize().into()
}

/// Encapsulates a fresh 32-byte shared secret to a recipient's X-Wing public key.
///
/// # Errors
/// Returns `TnError::Internal` if entropy fails or the public key format is invalid.
pub fn encapsulate(
    recipient_pk: &HybridKemPublicKey,
) -> Result<([u8; 32], HybridCiphertext), TnError> {
    let mut eseed = [0u8; 64];
    getrandom::getrandom(&mut eseed)
        .map_err(|e| TnError::Internal(format!("Entropy failure: {e}")))?;
    let res = encapsulate_deterministic(recipient_pk, &eseed);
    eseed.zeroize();
    res
}

/// Derandomized X-Wing encapsulation from a 64-byte seed (`EncapsulateDerand`, §5.4.1).
///
/// Uses `eseed[0..32]` for ML-KEM-768 and `eseed[32..64]` for ephemeral X25519.
/// Intended for Known-Answer Tests (KATs) against `draft-connolly-cfrg-xwing-kem`.
///
/// # Errors
/// Returns `TnError::Internal` if the recipient public key format is invalid.
pub fn encapsulate_deterministic(
    recipient_pk: &HybridKemPublicKey,
    eseed: &[u8; 64],
) -> Result<([u8; 32], HybridCiphertext), TnError> {
    // 1. Classical X25519 ephemeral Diffie-Hellman (ek_X = eseed[32..64])
    let mut ek_x = [0u8; 32];
    ek_x.copy_from_slice(&eseed[32..64]);
    let x_ephemeral = StaticSecret::from(ek_x);
    ek_x.zeroize();

    let x_ephemeral_pub = X25519PublicKey::from(&x_ephemeral);
    let ct_x: [u8; 32] = *x_ephemeral_pub.as_bytes();
    let x_recipient = X25519PublicKey::from(recipient_pk.x25519);
    let mut ss_x25519 = x_ephemeral.diffie_hellman(&x_recipient).to_bytes();

    // 2. Post-quantum ML-KEM-768 encapsulation (m = eseed[0..32])
    if recipient_pk.ml_kem.len() != 1184 {
        ss_x25519.zeroize();
        return Err(TnError::Internal(
            "Invalid ML-KEM-768 public key length".into(),
        ));
    }
    let ml_ek_array = Array::try_from(recipient_pk.ml_kem.as_slice())
        .map_err(|_| TnError::Internal("Invalid ML-KEM-768 public key size".into()))?;
    let ml_ek = EncapsulationKey::<MlKem768>::new(&ml_ek_array)
        .map_err(|_| TnError::Internal("Invalid ML-KEM-768 public key".into()))?;

    let mut m = [0u8; 32];
    m.copy_from_slice(&eseed[0..32]);
    let (ml_ct, ml_ss) = ml_ek.encapsulate_deterministic(&m.into());
    m.zeroize();

    let ml_ct_bytes = ml_ct.to_vec();
    let mut ss_mlkem = [0u8; 32];
    ss_mlkem.copy_from_slice(ml_ss.as_slice());

    // 3. X-Wing SHA3-256 Combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || label)
    let combined_ss = xwing_combiner(&ss_mlkem, &ss_x25519, &ct_x, &recipient_pk.x25519);

    ss_x25519.zeroize();
    ss_mlkem.zeroize();

    let ciphertext = HybridCiphertext {
        x25519_ephemeral: ct_x,
        ml_kem_ct: ml_ct_bytes,
    };

    Ok((combined_ss, ciphertext))
}

/// Decapsulates a 32-byte shared secret from an X-Wing ciphertext using the private key.
///
/// # Errors
/// Returns `TnError::Internal` if ciphertext format is invalid.
pub fn decapsulate(
    private_key: &HybridKemPrivateKey,
    public_key: &HybridKemPublicKey,
    ciphertext: &HybridCiphertext,
) -> Result<[u8; 32], TnError> {
    // 1. Classical X25519 Diffie-Hellman
    let x_ephemeral = X25519PublicKey::from(ciphertext.x25519_ephemeral);
    let mut ss_x25519 = private_key.x25519.diffie_hellman(&x_ephemeral).to_bytes();

    // 2. Post-quantum ML-KEM-768 decapsulation
    if ciphertext.ml_kem_ct.len() != 1088 {
        ss_x25519.zeroize();
        return Err(TnError::Internal(
            "Invalid ML-KEM-768 ciphertext length".into(),
        ));
    }
    let ml_ct_array = Array::try_from(ciphertext.ml_kem_ct.as_slice())
        .map_err(|_| TnError::Internal("Invalid ML-KEM-768 ciphertext size".into()))?;
    let ml_ss = private_key.ml_kem.decapsulate(&ml_ct_array);
    let mut ss_mlkem = [0u8; 32];
    ss_mlkem.copy_from_slice(ml_ss.as_slice());

    // 3. X-Wing SHA3-256 Combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || label)
    let combined_ss = xwing_combiner(
        &ss_mlkem,
        &ss_x25519,
        &ciphertext.x25519_ephemeral,
        &public_key.x25519,
    );

    ss_x25519.zeroize();
    ss_mlkem.zeroize();

    Ok(combined_ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hybrid_kem_roundtrip() {
        let keypair = HybridKemKeyPair::generate().unwrap();

        let (ss_sender, ct) = encapsulate(&keypair.public_key).unwrap();
        let ss_receiver = decapsulate(&keypair.private_key, &keypair.public_key, &ct).unwrap();

        assert_eq!(ss_sender, ss_receiver);

        let pk_bytes = keypair.public_key.to_bytes();
        assert_eq!(pk_bytes.len(), XWING_PUBLIC_KEY_LEN);
        assert_eq!(
            HybridKemPublicKey::from_bytes(&pk_bytes).unwrap(),
            keypair.public_key
        );

        let ct_bytes = ct.to_bytes();
        assert_eq!(ct_bytes.len(), XWING_CIPHERTEXT_LEN);
        assert_eq!(HybridCiphertext::from_bytes(&ct_bytes).unwrap(), ct);
    }

    #[test]
    fn test_hybrid_kem_tampered_x25519_fails() {
        let keypair = HybridKemKeyPair::generate().unwrap();
        let (ss_sender, mut ct) = encapsulate(&keypair.public_key).unwrap();

        // Tamper with classical ephemeral key
        ct.x25519_ephemeral[0] ^= 0xFF;
        let ss_receiver = decapsulate(&keypair.private_key, &keypair.public_key, &ct).unwrap();

        // Must derive completely different shared secret!
        assert_ne!(ss_sender, ss_receiver);
    }

    #[test]
    fn test_hybrid_kem_tampered_mlkem_fails() {
        let keypair = HybridKemKeyPair::generate().unwrap();
        let (ss_sender, mut ct) = encapsulate(&keypair.public_key).unwrap();

        // Tamper with post-quantum ciphertext
        ct.ml_kem_ct[0] ^= 0xFF;
        let ss_receiver = decapsulate(&keypair.private_key, &keypair.public_key, &ct).unwrap();

        // ML-KEM implicit rejection produces divergent shared secret
        assert_ne!(ss_sender, ss_receiver);
    }
}
