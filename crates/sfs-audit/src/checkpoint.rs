use base64::Engine;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sfs_common::Hash32;

use crate::{sign_bytes, verify_bytes};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub seq_end: u64,
    pub tail_hash: Hash32,
    pub root_seq: u64,
    pub snapshot_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub checkpoint: Checkpoint,
    pub key_id: String,
    pub signature_b64: String,
    pub public_key_b64: String,
}

impl SignedCheckpoint {
    pub fn sign(cp: Checkpoint, key: &SigningKey) -> sfs_common::Result<Self> {
        let msg = serde_json::to_vec(&cp)
            .map_err(|e| sfs_common::SentinelError::Serialize(e.to_string()))?;
        let sig = sign_bytes(key, &msg);
        let pub_bytes = key.verifying_key().to_bytes();
        let key_id = hex::encode(&blake3::hash(&pub_bytes).as_bytes()[..8]);
        Ok(Self {
            checkpoint: cp,
            key_id,
            signature_b64: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
            public_key_b64: base64::engine::general_purpose::STANDARD.encode(pub_bytes),
        })
    }

    pub fn verify(&self) -> sfs_common::Result<bool> {
        let msg = serde_json::to_vec(&self.checkpoint)
            .map_err(|e| sfs_common::SentinelError::Serialize(e.to_string()))?;
        let pkb = base64::engine::general_purpose::STANDARD
            .decode(&self.public_key_b64)
            .map_err(|e| sfs_common::SentinelError::InvalidData(e.to_string()))?;
        let sigb = base64::engine::general_purpose::STANDARD
            .decode(&self.signature_b64)
            .map_err(|e| sfs_common::SentinelError::InvalidData(e.to_string()))?;
        let pkarr: [u8; 32] = pkb
            .try_into()
            .map_err(|_| sfs_common::SentinelError::InvalidData("pk len".into()))?;
        let sigarr: [u8; 64] = sigb
            .try_into()
            .map_err(|_| sfs_common::SentinelError::InvalidData("sig len".into()))?;
        let pk = VerifyingKey::from_bytes(&pkarr)
            .map_err(|e| sfs_common::SentinelError::InvalidData(e.to_string()))?;
        let sig = Signature::from_bytes(&sigarr);
        Ok(verify_bytes(&pk, &msg, &sig))
    }

    pub fn verify_against_keyring(&self, keyring: &[VerifyingKey]) -> sfs_common::Result<bool> {
        let msg = serde_json::to_vec(&self.checkpoint)
            .map_err(|e| sfs_common::SentinelError::Serialize(e.to_string()))?;
        let sigb = base64::engine::general_purpose::STANDARD
            .decode(&self.signature_b64)
            .map_err(|e| sfs_common::SentinelError::InvalidData(e.to_string()))?;
        let sigarr: [u8; 64] = sigb
            .try_into()
            .map_err(|_| sfs_common::SentinelError::InvalidData("sig len".into()))?;
        let sig = Signature::from_bytes(&sigarr);
        Ok(keyring.iter().any(|k| verify_bytes(k, &msg, &sig)))
    }
}
