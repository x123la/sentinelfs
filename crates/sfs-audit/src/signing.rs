use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub fn generate_keypair() -> SigningKey {
    let seed: [u8; 32] = rand::random();
    SigningKey::from_bytes(&seed)
}

pub fn sign_bytes(signing: &SigningKey, msg: &[u8]) -> Signature {
    signing.sign(msg)
}

pub fn verify_bytes(verify: &VerifyingKey, msg: &[u8], sig: &Signature) -> bool {
    verify.verify(msg, sig).is_ok()
}
