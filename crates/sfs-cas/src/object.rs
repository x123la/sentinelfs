use serde::{Deserialize, Serialize};
use sfs_common::{Hash32, Result, SentinelError};

pub const MAGIC: &[u8; 7] = b"SFSOBJ1";
pub const VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum ObjectType {
    Chunk = 1,
    Manifest = 2,
    Aux = 3,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub file_len: u64,
    pub chunk_size: u32,
    pub chunks: Vec<Hash32>,
    pub created_at: String,
    pub mime_hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ObjectRecord {
    pub kind: ObjectType,
    pub payload: Vec<u8>,
}

pub fn encode_object(kind: ObjectType, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + 1 + 1 + 8 + payload.len() + 4);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(kind as u8);
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&out[7..]);
    let crc = hasher.finalize();
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

pub fn decode_object(bytes: &[u8]) -> Result<ObjectRecord> {
    if bytes.len() < 7 + 1 + 1 + 8 + 4 {
        return Err(SentinelError::InvalidData("short object".into()));
    }
    if &bytes[0..7] != MAGIC {
        return Err(SentinelError::InvalidData("bad magic".into()));
    }
    let version = bytes[7];
    if version != VERSION {
        return Err(SentinelError::InvalidData("bad version".into()));
    }
    let kind = match bytes[8] {
        1 => ObjectType::Chunk,
        2 => ObjectType::Manifest,
        3 => ObjectType::Aux,
        _ => return Err(SentinelError::InvalidData("bad type".into())),
    };
    let mut len_b = [0_u8; 8];
    len_b.copy_from_slice(&bytes[9..17]);
    let payload_len = u64::from_le_bytes(len_b) as usize;
    let need = 7 + 1 + 1 + 8 + payload_len + 4;
    if bytes.len() != need {
        return Err(SentinelError::InvalidData("payload len mismatch".into()));
    }
    let payload = bytes[17..17 + payload_len].to_vec();
    let mut crc_b = [0_u8; 4];
    crc_b.copy_from_slice(&bytes[17 + payload_len..need]);
    let crc_stored = u32::from_le_bytes(crc_b);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&bytes[7..17 + payload_len]);
    let crc_calc = hasher.finalize();
    if crc_stored != crc_calc {
        return Err(SentinelError::InvalidData("crc mismatch".into()));
    }
    Ok(ObjectRecord { kind, payload })
}

pub fn hash_payload(payload: &[u8]) -> Hash32 {
    let h = blake3::hash(payload);
    Hash32(*h.as_bytes())
}
