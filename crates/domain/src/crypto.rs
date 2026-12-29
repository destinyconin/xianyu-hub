//! 应用层静态加密。
//!
//! - 主密钥 `MASTER_KEY`（32 字节，Base64 或 64 位 Hex）只用于 HKDF 派生，不直接参与加密；
//! - 数据密钥：AES-256-GCM，随机 96-bit nonce；
//! - 信封格式：`[version:1][key_id:1][nonce:12][ciphertext||tag]`，头部作为 AAD 的一部分防篡改；
//! - 每个字段使用独立 AAD（如 `accounts.cookie`），防止密文在字段间被挪用；
//! - 盲索引：HMAC-SHA256(blind_key, domain || 0x00 || value)，用于密文场景下的卡密去重；
//! - 支持密钥轮换：`Crypto::with_fallback_keys` 加入旧密钥仅用于解密。

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const ENVELOPE_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 2 + NONCE_LEN;
const TAG_LEN: usize = 16;
const HKDF_SALT: &[u8] = b"xianyu-hub/kdf/v1";

/// 各加密字段的 AAD（关联数据），与数据库字段一一对应。
pub mod aad {
    pub const ACCOUNT_COOKIE: &[u8] = b"accounts.cookie";
    pub const ACCOUNT_PROXY_URL: &[u8] = b"accounts.proxy_url";
    pub const CARD_SECRET: &[u8] = b"card_keys.secret";
    pub const DELIVERY_CONTENT: &[u8] = b"delivery_records.content";
    pub const BINDING_FIXED_CONTENT: &[u8] = b"delivery_bindings.fixed_content";
    pub const BINDING_API_SECRET: &[u8] = b"delivery_bindings.external_api_secret";
    pub const SETTING_VALUE: &[u8] = b"system_settings.value";
    pub const REMOTE_SESSION: &[u8] = b"user_sessions.remote_session";
}

/// 盲索引的域分隔符。
pub mod blind_domain {
    pub const CARD_SECRET: &str = "card_keys.secret";
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("master key missing: environment variable {0} is not set")]
    MissingKey(String),
    #[error("invalid master key: {0}")]
    InvalidKey(String),
    #[error("encryption failed")]
    EncryptFailed,
    #[error("ciphertext malformed")]
    Malformed,
    #[error("unsupported envelope version {0}")]
    UnsupportedVersion(u8),
    #[error("no key available for key id {0}")]
    UnknownKey(u8),
    #[error("decryption failed (wrong key or tampered data)")]
    DecryptFailed,
    #[error("decrypted data is not valid UTF-8")]
    InvalidUtf8,
}

#[derive(Clone)]
struct KeyMaterial {
    id: u8,
    aead: Aes256Gcm,
    blind_key: Zeroizing<[u8; 32]>,
}

impl KeyMaterial {
    fn derive(master: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), master);
        let mut enc = Zeroizing::new([0u8; 32]);
        let mut blind = Zeroizing::new([0u8; 32]);
        let mut id = [0u8; 1];
        hk.expand(b"aes-256-gcm/data", enc.as_mut()).expect("32 bytes is a valid HKDF length");
        hk.expand(b"hmac-sha256/blind-index", blind.as_mut())
            .expect("32 bytes is a valid HKDF length");
        hk.expand(b"key-id", &mut id).expect("1 byte is a valid HKDF length");
        let aead = Aes256Gcm::new_from_slice(enc.as_ref()).expect("32-byte key");
        Self {
            id: id[0],
            aead,
            blind_key: blind,
        }
    }
}

/// 加解密服务（线程安全、可 Clone，内部无可变状态）。
#[derive(Clone)]
pub struct Crypto {
    primary: KeyMaterial,
    fallbacks: Vec<KeyMaterial>,
}

impl std::fmt::Debug for Crypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crypto")
            .field("primary_key_id", &self.primary.id)
            .field("fallback_keys", &self.fallbacks.len())
            .finish()
    }
}

impl Crypto {
    /// 从 32 字节原始主密钥构建。
    pub fn from_master_key(master: &[u8; 32]) -> Self {
        Self {
            primary: KeyMaterial::derive(master),
            fallbacks: Vec::new(),
        }
    }

    /// 从 Base64（标准/URL-safe）或 64 位 Hex 字符串解析主密钥。
    pub fn from_encoded_key(encoded: &str) -> Result<Self, CryptoError> {
        let key = decode_master_key(encoded)?;
        Ok(Self::from_master_key(&key))
    }

    /// 从环境变量读取主密钥。
    pub fn from_env(var: &str) -> Result<Self, CryptoError> {
        let value = Zeroizing::new(
            std::env::var(var).map_err(|_| CryptoError::MissingKey(var.to_owned()))?,
        );
        Self::from_encoded_key(&value)
    }

    /// 追加仅用于解密的旧密钥（密钥轮换期间使用）。
    pub fn with_fallback_keys<'a>(
        mut self,
        encoded_keys: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, CryptoError> {
        for k in encoded_keys {
            let key = decode_master_key(k)?;
            self.fallbacks.push(KeyMaterial::derive(&key));
        }
        Ok(self)
    }

    /// 当前主密钥 ID（写入信封头）。
    pub fn key_id(&self) -> u8 {
        self.primary.id
    }

    /// 生成新的随机主密钥（Base64）。
    pub fn generate_master_key() -> String {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(key.as_mut());
        STANDARD.encode(key.as_ref())
    }

    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let header = [ENVELOPE_VERSION, self.primary.id];
        let full_aad = [header.as_slice(), aad].concat();
        let ct = self
            .primary
            .aead
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &full_aad,
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;
        let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(nonce.as_slice());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn encrypt_str(&self, plaintext: &str, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.encrypt(plaintext.as_bytes(), aad)
    }

    pub fn decrypt(&self, envelope: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if envelope.len() < HEADER_LEN + TAG_LEN {
            return Err(CryptoError::Malformed);
        }
        let version = envelope[0];
        if version != ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedVersion(version));
        }
        let key_id = envelope[1];
        let nonce = Nonce::from_slice(&envelope[2..HEADER_LEN]);
        let full_aad = [&envelope[..2], aad].concat();

        let mut candidates = std::iter::once(&self.primary)
            .chain(self.fallbacks.iter())
            .filter(|k| k.id == key_id)
            .peekable();
        if candidates.peek().is_none() {
            return Err(CryptoError::UnknownKey(key_id));
        }
        for key in candidates {
            if let Ok(pt) = key.aead.decrypt(
                nonce,
                Payload {
                    msg: &envelope[HEADER_LEN..],
                    aad: &full_aad,
                },
            ) {
                return Ok(Zeroizing::new(pt));
            }
        }
        Err(CryptoError::DecryptFailed)
    }

    pub fn decrypt_string(&self, envelope: &[u8], aad: &[u8]) -> Result<String, CryptoError> {
        let bytes = self.decrypt(envelope, aad)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| CryptoError::InvalidUtf8)
    }

    /// 信封是否由当前主密钥加密（用于轮换后的后台重加密任务）。
    pub fn needs_reencrypt(&self, envelope: &[u8]) -> bool {
        envelope.get(1).is_some_and(|id| *id != self.primary.id)
    }

    /// 计算盲索引（Hex）。注意：盲索引绑定主密钥，轮换主密钥后需重算。
    pub fn blind_index(&self, domain: &str, value: &[u8]) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.primary.blind_key.as_ref())
            .expect("HMAC accepts any key length");
        mac.update(domain.as_bytes());
        mac.update(&[0u8]);
        mac.update(value);
        hex::encode(mac.finalize().into_bytes())
    }
}

fn decode_master_key(encoded: &str) -> Result<[u8; 32], CryptoError> {
    let s = encoded.trim();
    if s.is_empty() {
        return Err(CryptoError::InvalidKey("empty".into()));
    }
    let bytes = Zeroizing::new(if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(s).map_err(|e| CryptoError::InvalidKey(e.to_string()))?
    } else {
        STANDARD
            .decode(s)
            .or_else(|_| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')))
            .map_err(|_| CryptoError::InvalidKey("expected base64 or 64-char hex".into()))?
    });
    if bytes.len() != 32 {
        return Err(CryptoError::InvalidKey(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crypto() -> Crypto {
        Crypto::from_master_key(&[7u8; 32])
    }

    #[test]
    fn roundtrip() {
        let c = crypto();
        let ct = c.encrypt_str("cookie2=abc; unb=123", aad::ACCOUNT_COOKIE).unwrap();
        assert_eq!(ct[0], ENVELOPE_VERSION);
        assert_eq!(ct[1], c.key_id());
        assert_eq!(
            c.decrypt_string(&ct, aad::ACCOUNT_COOKIE).unwrap(),
            "cookie2=abc; unb=123"
        );
    }

    #[test]
    fn nonce_is_random() {
        let c = crypto();
        let a = c.encrypt_str("same", aad::CARD_SECRET).unwrap();
        let b = c.encrypt_str("same", aad::CARD_SECRET).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn aad_mismatch_fails() {
        let c = crypto();
        let ct = c.encrypt_str("secret", aad::CARD_SECRET).unwrap();
        assert_eq!(
            c.decrypt(&ct, aad::ACCOUNT_COOKIE).unwrap_err(),
            CryptoError::DecryptFailed
        );
    }

    #[test]
    fn tamper_detected() {
        let c = crypto();
        let mut ct = c.encrypt_str("secret", aad::CARD_SECRET).unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert_eq!(c.decrypt(&ct, aad::CARD_SECRET).unwrap_err(), CryptoError::DecryptFailed);
        assert_eq!(c.decrypt(&ct[..10], aad::CARD_SECRET).unwrap_err(), CryptoError::Malformed);
        let mut bad_ver = c.encrypt_str("x", aad::CARD_SECRET).unwrap();
        bad_ver[0] = 9;
        assert_eq!(
            c.decrypt(&bad_ver, aad::CARD_SECRET).unwrap_err(),
            CryptoError::UnsupportedVersion(9)
        );
    }

    #[test]
    fn wrong_key_fails() {
        let a = crypto();
        let b = Crypto::from_master_key(&[8u8; 32]);
        let ct = a.encrypt_str("secret", aad::CARD_SECRET).unwrap();
        assert!(b.decrypt(&ct, aad::CARD_SECRET).is_err());
    }

    #[test]
    fn key_rotation_with_fallback() {
        let old_b64 = STANDARD.encode([1u8; 32]);
        let new_b64 = STANDARD.encode([2u8; 32]);
        let old = Crypto::from_encoded_key(&old_b64).unwrap();
        let ct_old = old.encrypt_str("legacy", aad::CARD_SECRET).unwrap();

        let rotated = Crypto::from_encoded_key(&new_b64)
            .unwrap()
            .with_fallback_keys([old_b64.as_str()])
            .unwrap();
        assert_eq!(rotated.decrypt_string(&ct_old, aad::CARD_SECRET).unwrap(), "legacy");
        assert!(rotated.needs_reencrypt(&ct_old));
        let ct_new = rotated.encrypt_str("fresh", aad::CARD_SECRET).unwrap();
        assert!(!rotated.needs_reencrypt(&ct_new));
    }

    #[test]
    fn key_parsing() {
        let hex_key = "00".repeat(32);
        assert!(Crypto::from_encoded_key(&hex_key).is_ok());
        let generated = Crypto::generate_master_key();
        assert!(Crypto::from_encoded_key(&generated).is_ok());
        assert!(Crypto::from_encoded_key("short").is_err());
        assert!(Crypto::from_encoded_key("").is_err());
        assert!(Crypto::from_encoded_key(&STANDARD.encode([0u8; 16])).is_err());
    }

    #[test]
    fn blind_index_is_deterministic_and_keyed() {
        let a = crypto();
        let b = Crypto::from_master_key(&[9u8; 32]);
        let h1 = a.blind_index(blind_domain::CARD_SECRET, b"KEY-1");
        let h2 = a.blind_index(blind_domain::CARD_SECRET, b"KEY-1");
        let h3 = a.blind_index(blind_domain::CARD_SECRET, b"KEY-2");
        let h4 = b.blind_index(blind_domain::CARD_SECRET, b"KEY-1");
        let h5 = a.blind_index("other", b"KEY-1");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, h3);
        assert_ne!(h1, h4);
        assert_ne!(h1, h5);
    }
}
