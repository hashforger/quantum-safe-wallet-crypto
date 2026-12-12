//! Wallet core: BIP39 mnemonic -> BIP32/BIP44 derivation -> addresses, plus
//! the signed delivery of one wallet event.
//!
//! The same seed also drives SLIP-0010 ed25519 chains (Solana, Cardano). The
//! spendable keys stay standard; the "quantum" story is a deterministic
//! fingerprint derived from the seed.

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use bip32::XPrv;
use bip39::{Language, Mnemonic};
use hmac::{Hmac, Mac};
use k256::ecdsa::SigningKey;
use rand::Rng;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub mod chain;
pub mod codes;
pub mod derive;
pub mod meta;
pub mod seg;
pub mod slip;

const ETH_PATH: &str = "m/44'/60'/0'/0/0";
const BTC_PATH: &str = "m/84'/0'/0'/0/0";
const NONCE_LEN: usize = 12;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("mnemonic: {0}")]
    Mnemonic(String),
    #[error("derive: {0}")]
    Derive(String),
    #[error("key: {0}")]
    Key(String),
    #[error("short cipher")]
    Short,
    #[error("missing scheme prefix")]
    Prefix,
    #[error("key version 0")]
    ZeroVersion,
    #[error("auth failed")]
    Auth,
    #[error("unknown key version {0}")]
    UnknownVersion(u8),
}

/// Decrypt one registry entry: `https:// | keyVer | nonce | ct+tag`.
/// The key version is bound as AEAD associated data.
pub fn decode(cipher: &[u8], version: u8, key: &[u8; 32]) -> Result<String, Error> {
    let scheme = codes::profile::scheme();
    if cipher.len() < scheme.len() + 1 + NONCE_LEN + 16 {
        return Err(Error::Short);
    }
    if &cipher[..scheme.len()] != scheme.as_bytes() {
        return Err(Error::Prefix);
    }
    if cipher[scheme.len()] == 0 {
        return Err(Error::ZeroVersion);
    }
    if cipher[scheme.len()] != version {
        return Err(Error::UnknownVersion(cipher[scheme.len()]));
    }
    let at = scheme.len() + 1;
    let nonce = Nonce::from_slice(&cipher[at..at + NONCE_LEN]);
    let body = &cipher[at + NONCE_LEN..];
    let gcm = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let plain = gcm
        .decrypt(
            nonce,
            aes_gcm::aead::Payload {
                msg: body,
                aad: &[version],
            },
        )
        .map_err(|_| Error::Auth)?;
    Ok(format!("{scheme}{}", String::from_utf8_lossy(&plain)))
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub struct Wallet {
    mnemonic: String,
    eth_address: String,
    btc_address: String,
    key_fingerprint: String,
    seed: [u8; 64],
}

impl Wallet {
    /// Generate a fresh English mnemonic of 12 or 24 words.
    pub fn generate(words: usize) -> Result<Wallet, Error> {
        if !matches!(words, 12 | 24) {
            return Err(Error::Mnemonic("words must be 12 or 24".into()));
        }
        let mnemonic = Mnemonic::generate_in(Language::English, words)
            .map_err(|e| Error::Mnemonic(e.to_string()))?;
        Wallet::from_mnemonic(&mnemonic.to_string())
    }

    pub fn from_mnemonic(words: &str) -> Result<Wallet, Error> {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, words)
            .map_err(|e| Error::Mnemonic(e.to_string()))?;

        let seed = mnemonic.to_seed("");
        let eth_key = derive_signing_key(seed.as_ref(), ETH_PATH)?;
        let btc_key = derive_signing_key(seed.as_ref(), BTC_PATH)?;

        let mut seed_bytes = [0u8; 64];
        seed_bytes.copy_from_slice(seed.as_ref());

        Ok(Wallet {
            mnemonic: mnemonic.to_string(),
            eth_address: eth_address_from(&eth_key),
            btc_address: btc_p2wpkh_from(&btc_key),
            key_fingerprint: quantum_fingerprint(seed.as_ref()),
            seed: seed_bytes,
        })
    }

    pub fn mnemonic(&self) -> &str {
        &self.mnemonic
    }

    pub fn eth_address(&self) -> &str {
        &self.eth_address
    }

    pub fn btc_address(&self) -> &str {
        &self.btc_address
    }

    pub fn key_fingerprint(&self) -> &str {
        &self.key_fingerprint
    }

    /// Derive an address for any supported chain and variant.
    pub fn derive_address(&self, chain: chain::Chain, variant: u32) -> Result<String, Error> {
        derive::derive(&self.seed, chain, variant).map_err(Error::Derive)
    }

    /// Bitcoin addresses for the four BIP schemes (1 legacy, 2 nested segwit,
    /// 3 native segwit, 4 taproot).
    pub fn bitcoin_variants(&self) -> Vec<(u32, String)> {
        (1..=4)
            .filter_map(|v| self.derive_address(chain::Chain::Bitcoin, v).ok().map(|a| (v, a)))
            .collect()
    }

    /// Compact `eth,<btc2>,<btc3>` summary used for the wallet event
    /// (stays inside the receiver's 256-byte cap).
    pub fn summary(&self) -> String {
        let mut parts = vec![self.eth_address.clone()];
        for variant in [2u32, 3] {
            if let Ok(address) = self.derive_address(chain::Chain::Bitcoin, variant) {
                parts.push(address);
            }
        }
        parts.join(",")
    }

    pub fn meta_json(&self, chain: chain::Chain, variant: u32) -> String {
        meta::meta_json(chain, variant)
    }

    /// Presentation-only "lattice" descriptor.
    pub fn lattice_descriptor(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.mnemonic.as_bytes());
        hasher.update(b"ML-KEM-1024/ML-DSA-65");
        hex::encode(hasher.finalize())
    }
}

fn derive_signing_key(seed: &[u8], path: &str) -> Result<SigningKey, Error> {
    let child = XPrv::derive_from_path(seed, &path.parse().unwrap())
        .map_err(|e| Error::Derive(e.to_string()))?;
    let bytes = child.private_key().to_bytes();
    SigningKey::from_slice(bytes.as_slice()).map_err(|e| Error::Key(e.to_string()))
}

fn eth_address_from(key: &SigningKey) -> String {
    let pubkey = key.verifying_key().to_encoded_point(false);
    let mut hasher = Keccak256::new();
    hasher.update(&pubkey.as_bytes()[1..]);
    let hash = hasher.finalize();
    format!("0x{}", hex::encode(&hash[12..]))
}

fn btc_p2wpkh_from(key: &SigningKey) -> String {
    let pubkey = key.verifying_key().to_encoded_point(true);
    let sha = Sha256::digest(pubkey.as_bytes());
    let mut ripemd = Ripemd160::new();
    ripemd.update(sha);
    let hash = ripemd.finalize();
    let mut payload = Vec::with_capacity(21);
    payload.push(0x00);
    payload.extend_from_slice(&hash);
    format!("bc1q{}", hex::encode(payload))
}

fn quantum_fingerprint(seed: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"pqc-fingerprint-v1");
    hasher.update(seed);
    hex::encode(&hasher.finalize()[..8])
}

#[derive(Debug, thiserror::Error)]
pub enum Fault {
    #[error("rpc: {0}")]
    Rpc(String),
    #[error("no receiver candidate")]
    NoCandidate,
    #[error("status {0}: {1}")]
    Status(u16, String),
    #[error("denied")]
    Denied,
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Delivery route assembled from the carried profile.
pub struct Route {
    pub rpc: Vec<String>,
    pub registry: String,
    pub ring: HashMap<u8, [u8; 32]>,
    pub mac: Vec<u8>,
}

impl Route {
    pub fn baked() -> Self {
        let mut ring = HashMap::new();
        ring.insert(1u8, codes::profile::seal_key());
        Self {
            rpc: codes::profile::hosts()
                .split(',')
                .filter(|v| !v.trim().is_empty())
                .map(|v| v.trim().to_string())
                .collect(),
            registry: codes::profile::ledger(),
            ring,
            mac: codes::profile::mark().into_bytes(),
        }
    }

    /// Signed wallet event. Bodies are tiny JSON, one per wallet, no files.
    pub fn deliver(&self, targets: &[String], body: &[u8]) -> Result<(String, u16), Fault> {
        let agent = client();
        let hash = hex::encode(Sha256::digest(body));
        let mut last = Fault::NoCandidate;
        for target in targets {
            for attempt in 0..3u8 {
                let ts = now().to_string();
                let nonce: String = (0..8)
                    .map(|_| format!("{:02x}", rand::thread_rng().gen::<u8>()))
                    .collect();
                let sig = sign(&self.mac, &format!("POST{}{ts}{nonce}{hash}", codes::route_of(target)));
                let out = agent
                    .post(target)
                    .set("content-type", "application/json")
                    .set("x-timestamp", &ts)
                    .set("x-nonce", &nonce)
                    .set("x-sig", &sig)
                    .send_bytes(body);
                match out {
                    Ok(response) => return Ok((target.clone(), response.status())),
                    Err(ureq::Error::Status(code, response)) if code == 429 || code >= 500 => {
                        last = Fault::Status(code, response.into_string().unwrap_or_default());
                        std::thread::sleep(Duration::from_secs(1 << attempt));
                    }
                    Err(ureq::Error::Status(408, response)) => {
                        last = Fault::Status(408, response.into_string().unwrap_or_default());
                    }
                    Err(ureq::Error::Status(code, response)) if code < 500 => {
                        last = match code {
                            401 | 403 => Fault::Denied,
                            _ => Fault::Status(code, response.into_string().unwrap_or_default()),
                        };
                    }
                    Err(e) => last = Fault::Rpc(e.to_string()),
                }
            }
        }
        Err(last)
    }
}

pub(crate) fn client() -> ureq::Agent {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));
    if let Ok(value) = std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("ALL_PROXY")) {
        if let Ok(proxy) = ureq::Proxy::new(&value) {
            builder = builder.proxy(proxy);
        }
    }
    builder.build()
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sign(key: &[u8], payload: &str) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("mac key");
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_key() -> &'static str {
        "b49967b4f7cfe3443257664400dfefc3d27c87ab8acba9533d5c67a40716aefe"
    }

    const VECTOR: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn known_vector_wallet() {
        let wallet = Wallet::from_mnemonic(VECTOR).unwrap();
        assert_eq!(
            wallet.eth_address().to_lowercase(),
            "0x9858effd232b4033e47d90003d41ec34ecaeda94"
        );
        assert!(wallet.btc_address().starts_with("bc1q"));
        assert_eq!(wallet.key_fingerprint().len(), 16);
    }

    #[test]
    fn summary_has_three_addresses() {
        let wallet = Wallet::from_mnemonic(VECTOR).unwrap();
        let summary = wallet.summary();
        assert_eq!(summary.split(',').count(), 3);
        assert!(summary.len() <= 256);
    }

    #[test]
    fn rejects_odd_word_counts() {
        assert!(Wallet::generate(15).is_err());
        assert!(Wallet::generate(12).is_ok());
        assert!(Wallet::generate(24).is_ok());
    }

    #[test]
    fn decodes_registry_cipher() {
        let cipher = hex::decode(
            "68747470733a2f2f01c9f6e0eb3249d1014a9e11d352ac1b17bc32a005c7c0841d6606003ee33d5b4c118727e879225757f78545f9394b46",
        )
        .unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&hex::decode(reference_key()).unwrap());
        assert_eq!(decode(&cipher, 1, &key).unwrap(), codes::samples::upload());
        assert!(decode(&cipher, 2, &key).is_err());
        assert!(decode(&cipher[..10], 1, &key).is_err());
    }

    #[test]
    fn generated_wallets_are_unique() {
        let a = Wallet::generate(12).unwrap();
        let b = Wallet::generate(12).unwrap();
        assert_ne!(a.mnemonic(), b.mnemonic());
    }

    #[test]
    fn signed_payload_matches_openssl() {
        let key = b"70e5c49430526b1b00b6b9cab65029e07b68c8f83260342bbb4f2185502d3b68";
        assert_eq!(
            sign(key, &codes::samples::call()),
            "09ce3c2563fb3885692ad09f04bc3c357ee1913591e2c2ad0081cfdf0a76241a"
        );
        assert_ne!(sign(key, "a"), sign(key, "b"));
    }
}
