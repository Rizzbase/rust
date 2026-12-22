//! Rizzbase for Rust. Simple version.
//!
//! One encrypted `.rizz` file on your device. No server, no account.
//! Format V1: Brainrot text encoding of an AES 256 GCM envelope,
//! PBKDF2 HMAC SHA256 with 600,000 iterations, exactly as the Go engine.
//!
//! ```no_run
//! use rizzbase::Rizzbase;
//! use serde_json::json;
//!
//! let mut db = Rizzbase::create("notes.rizz", "a strong passphrase", "Notes").unwrap();
//! let lobby = db.create_lobby("general").unwrap();
//! db.insert(&lobby, "welcome", json!({"message": "hello"})).unwrap();
//! db.save().unwrap();
//!
//! let db = Rizzbase::open("notes.rizz", "a strong passphrase").unwrap();
//! let doc = db.get(&lobby, "welcome").unwrap();
//! println!("{doc:?}");
//! ```

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const WORDS: [&str; 16] = [
    "rizz", "skibidi", "gyatt", "sigma", "ohio", "aura", "delulu", "bussin", "yeet", "sus",
    "based", "slay", "drip", "mewing", "goated", "bet",
];
const HEADER_SIZE: usize = 36;
const ITERATIONS: u32 = 600_000;
const MAX_FILE_SIZE: u64 = 64 << 20;

#[derive(Debug)]
pub enum Error {
    InvalidArgument(String),
    NotFound(String),
    AlreadyExists(String),
    AuthenticationFailed,
    InvalidFormat(String),
    UnsupportedSync,
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::AlreadyExists(m) => write!(f, "already exists: {m}"),
            Error::AuthenticationFailed => {
                write!(f, "authentication failed: wrong passphrase or damaged file")
            }
            Error::InvalidFormat(m) => write!(f, "invalid .rizz file: {m}"),
            Error::UnsupportedSync => write!(
                f,
                "project contains a sync extension, which this simple SDK does not support"
            ),
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Json(e) => write!(f, "json error: {e}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Json(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lobby {
    pub id: String,
    pub name: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(default)]
    pub yaps: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Project {
    version: u32,
    #[serde(rename = "projectId", skip_serializing_if = "Option::is_none", default)]
    project_id: Option<String>,
    name: String,
    #[serde(rename = "createdAt")]
    created_at: String,
    #[serde(default)]
    lobbies: BTreeMap<String, Lobby>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    events: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sync: Option<Value>,
}

/// A document returned by get and list. `data` is any JSON value.
#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    pub id: String,
    pub data: Value,
}

pub struct Rizzbase {
    path: PathBuf,
    passphrase: String,
    project: Project,
}

impl Drop for Rizzbase {
    fn drop(&mut self) {
        // Best effort: do not leave the passphrase sitting in freed memory.
        let bytes = unsafe { self.passphrase.as_bytes_mut() };
        bytes.fill(0);
    }
}

fn now_rfc3339() -> String {
    // Seconds precision UTC without a date crate.
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil from days, Howard Hinnant algorithm.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn random_id() -> String {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("operating system random source");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn valid_id(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= 128
}

fn check_path_pass(path: &Path, passphrase: &str) -> Result<()> {
    if path.extension().and_then(|e| e.to_str()) != Some("rizz") {
        return Err(Error::InvalidArgument(
            "project path must end in .rizz".into(),
        ));
    }
    if passphrase.is_empty() {
        return Err(Error::InvalidArgument(
            "passphrase must not be empty".into(),
        ));
    }
    Ok(())
}

fn encode_brainrot(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 12 + 1);
    for (i, b) in data.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(WORDS[(b >> 4) as usize]);
        out.push(' ');
        out.push_str(WORDS[(b & 0x0f) as usize]);
    }
    out.push('\n');
    out
}

#[allow(clippy::manual_is_multiple_of, clippy::chunks_exact_to_as_chunks)]
fn decode_brainrot(text: &str) -> Result<Vec<u8>> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() % 2 != 0 {
        return Err(Error::InvalidFormat("expected pairs of words".into()));
    }
    let nibble = |w: &str| WORDS.iter().position(|&x| x == w).map(|i| i as u8);
    let mut data = Vec::with_capacity(tokens.len() / 2);
    for (i, pair) in tokens.chunks_exact(2).enumerate() {
        let hi = nibble(pair[0])
            .ok_or_else(|| Error::InvalidFormat(format!("invalid word at token {}", i * 2)))?;
        let lo = nibble(pair[1])
            .ok_or_else(|| Error::InvalidFormat(format!("invalid word at token {}", i * 2 + 1)))?;
        data.push((hi << 4) | lo);
    }
    Ok(data)
}

fn derive_key(passphrase: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, ITERATIONS, &mut key);
    key
}

fn seal(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|e| Error::InvalidFormat(e.to_string()))?;
    getrandom::fill(&mut nonce).map_err(|e| Error::InvalidFormat(e.to_string()))?;
    seal_with(plaintext, passphrase, &salt, &nonce)
}

fn seal_with(
    plaintext: &[u8],
    passphrase: &str,
    salt: &[u8; 16],
    nonce: &[u8; 12],
) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(HEADER_SIZE);
    header.extend_from_slice(b"RIZZ");
    header.push(1);
    header.push(1);
    header.extend_from_slice(&[0, 0]);
    header.extend_from_slice(salt);
    header.extend_from_slice(nonce);
    let mut key = derive_key(passphrase, salt);
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(key.as_slice()).expect("32 byte key"));
    key.fill(0);
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| Error::InvalidFormat("encryption failed".into()))?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

fn open_envelope(envelope: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if envelope.len() < HEADER_SIZE + 16 {
        return Err(Error::InvalidFormat("file is truncated".into()));
    }
    if &envelope[0..4] != b"RIZZ" {
        return Err(Error::InvalidFormat("missing RIZZ header".into()));
    }
    if envelope[4] != 1 {
        return Err(Error::InvalidFormat(format!(
            "unsupported format version {}",
            envelope[4]
        )));
    }
    if envelope[5] != 1 {
        return Err(Error::InvalidFormat(format!(
            "unsupported key derivation {}",
            envelope[5]
        )));
    }
    if envelope[6] != 0 || envelope[7] != 0 {
        return Err(Error::InvalidFormat("reserved bytes are not zero".into()));
    }
    let header = &envelope[..HEADER_SIZE];
    let salt = &header[8..24];
    let nonce: [u8; 12] = header[24..36].try_into().expect("12 byte nonce");
    let mut key = derive_key(passphrase, salt);
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(key.as_slice()).expect("32 byte key"));
    key.fill(0);
    cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &envelope[HEADER_SIZE..],
                aad: header,
            },
        )
        .map_err(|_| Error::AuthenticationFailed)
}

impl Rizzbase {
    /// Create a new project file. Fails if the file already exists.
    pub fn create(path: impl AsRef<Path>, passphrase: &str, name: &str) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        check_path_pass(&path, passphrase)?;
        if name.trim().is_empty() || name.len() > 256 {
            return Err(Error::InvalidArgument("invalid project name".into()));
        }
        if path.exists() {
            return Err(Error::AlreadyExists(path.display().to_string()));
        }
        let db = Self {
            path,
            passphrase: passphrase.to_string(),
            project: Project {
                version: 1,
                project_id: None,
                name: name.to_string(),
                created_at: now_rfc3339(),
                lobbies: BTreeMap::new(),
                events: None,
                sync: None,
            },
        };
        db.save_create()?;
        Ok(db)
    }

    /// Open an existing project file.
    pub fn open(path: impl AsRef<Path>, passphrase: &str) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        check_path_pass(&path, passphrase)?;
        // Bounded read: never trust a size checked before the read, the
        // file could grow between metadata and read.
        let mut raw = Vec::new();
        {
            use std::io::Read;
            fs::File::open(&path)?
                .take(MAX_FILE_SIZE + 1)
                .read_to_end(&mut raw)?;
        }
        if raw.len() as u64 > MAX_FILE_SIZE {
            return Err(Error::InvalidFormat("file exceeds 64 MiB limit".into()));
        }
        let text = String::from_utf8(raw)
            .map_err(|_| Error::InvalidFormat("file is not valid text".into()))?;
        let envelope = decode_brainrot(&text)?;
        let plaintext = open_envelope(&envelope, passphrase)?;
        // Reject unknown top level fields and sync, per format V1.
        let raw: Value = serde_json::from_slice(&plaintext)?;
        let obj: &Map<String, Value> = raw
            .as_object()
            .ok_or_else(|| Error::InvalidFormat("project document is not an object".into()))?;
        for key in obj.keys() {
            if ![
                "version",
                "projectId",
                "name",
                "createdAt",
                "lobbies",
                "events",
                "sync",
            ]
            .contains(&key.as_str())
            {
                return Err(Error::InvalidFormat(format!("unknown field {key}")));
            }
        }
        if obj.get("sync").map(|v| !v.is_null()).unwrap_or(false) {
            return Err(Error::UnsupportedSync);
        }
        let project: Project = serde_json::from_slice(&plaintext)?;
        if project.version != 1 {
            return Err(Error::InvalidFormat("unsupported project version".into()));
        }
        if project.name.trim().is_empty() || project.name.len() > 256 {
            return Err(Error::InvalidFormat("invalid project name".into()));
        }
        for (key, lobby) in &project.lobbies {
            if &lobby.id != key {
                return Err(Error::InvalidFormat("lobby id mismatch".into()));
            }
            if lobby.name.trim().is_empty() || lobby.name.len() > 256 {
                return Err(Error::InvalidFormat("invalid lobby name".into()));
            }
        }
        Ok(Self {
            path,
            passphrase: passphrase.to_string(),
            project,
        })
    }

    /// Write the project back to disk. Atomic through a temporary file.
    pub fn save(&self) -> Result<()> {
        self.save_inner(false)
    }
    fn save_create(&self) -> Result<()> {
        self.save_inner(true)
    }
    fn save_inner(&self, create_only: bool) -> Result<()> {
        let plaintext = serde_json::to_vec(&self.project)?;
        let envelope = seal(&plaintext, &self.passphrase)?;
        let text = encode_brainrot(&envelope);
        if text.len() as u64 > MAX_FILE_SIZE {
            return Err(Error::InvalidFormat("file exceeds 64 MiB limit".into()));
        }
        let tmp = self
            .path
            .with_extension(format!("rizz.tmp.{}", random_id()));
        let result = (|| -> Result<()> {
            {
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut f = opts.open(&tmp)?;
                use std::io::Write;
                f.write_all(text.as_bytes())?;
                f.sync_all()?;
            }
            if create_only {
                // Hard link fails if target appeared since the exists check, closing the race.
                match fs::hard_link(&tmp, &self.path) {
                    Ok(()) => {
                        let _ = fs::remove_file(&tmp);
                        Ok(())
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        Err(Error::AlreadyExists(self.path.display().to_string()))
                    }
                    Err(e) => Err(Error::Io(e)),
                }
            } else {
                fs::rename(&tmp, &self.path)?;
                Ok(())
            }
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        } else {
            // Make the rename itself durable, not only the file bytes.
            #[cfg(unix)]
            if let Some(parent) = self.path.parent() {
                if let Ok(dir) = fs::File::open(if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                }) {
                    let _ = dir.sync_all();
                }
            }
        }
        result
    }

    pub fn project_name(&self) -> &str {
        &self.project.name
    }

    /// Create a lobby, a named collection. Returns its id.
    pub fn create_lobby(&mut self, name: &str) -> Result<String> {
        if name.trim().is_empty() || name.len() > 256 {
            return Err(Error::InvalidArgument("invalid lobby name".into()));
        }
        // Never let a random id collision silently replace a lobby.
        let mut id = random_id();
        while self.project.lobbies.contains_key(&id) {
            id = random_id();
        }
        self.project.lobbies.insert(
            id.clone(),
            Lobby {
                id: id.clone(),
                name: name.to_string(),
                created_at: now_rfc3339(),
                yaps: BTreeMap::new(),
            },
        );
        Ok(id)
    }

    pub fn list_lobbies(&self) -> Vec<&Lobby> {
        self.project.lobbies.values().collect()
    }

    pub fn delete_lobby(&mut self, lobby_id: &str) -> Result<()> {
        self.project
            .lobbies
            .remove(lobby_id)
            .map(|_| ())
            .ok_or_else(|| Error::NotFound(format!("lobby {lobby_id}")))
    }

    fn lobby_mut(&mut self, lobby_id: &str) -> Result<&mut Lobby> {
        self.project
            .lobbies
            .get_mut(lobby_id)
            .ok_or_else(|| Error::NotFound(format!("lobby {lobby_id}")))
    }
    fn lobby(&self, lobby_id: &str) -> Result<&Lobby> {
        self.project
            .lobbies
            .get(lobby_id)
            .ok_or_else(|| Error::NotFound(format!("lobby {lobby_id}")))
    }

    /// Insert a document. Fails if the id already exists in the lobby.
    pub fn insert(&mut self, lobby_id: &str, id: &str, data: Value) -> Result<()> {
        if !valid_id(id) {
            return Err(Error::InvalidArgument("invalid document id".into()));
        }
        let lobby = self.lobby_mut(lobby_id)?;
        if lobby.yaps.contains_key(id) {
            return Err(Error::AlreadyExists(format!("document {id}")));
        }
        lobby.yaps.insert(id.to_string(), data);
        Ok(())
    }

    /// Insert or replace a document.
    pub fn put(&mut self, lobby_id: &str, id: &str, data: Value) -> Result<()> {
        if !valid_id(id) {
            return Err(Error::InvalidArgument("invalid document id".into()));
        }
        self.lobby_mut(lobby_id)?.yaps.insert(id.to_string(), data);
        Ok(())
    }

    pub fn get(&self, lobby_id: &str, id: &str) -> Result<Document> {
        let lobby = self.lobby(lobby_id)?;
        lobby
            .yaps
            .get(id)
            .map(|data| Document {
                id: id.to_string(),
                data: data.clone(),
            })
            .ok_or_else(|| Error::NotFound(format!("document {id}")))
    }

    /// List every document in a lobby, ordered by id.
    pub fn list(&self, lobby_id: &str) -> Result<Vec<Document>> {
        let lobby = self.lobby(lobby_id)?;
        Ok(lobby
            .yaps
            .iter()
            .map(|(id, data)| Document {
                id: id.clone(),
                data: data.clone(),
            })
            .collect())
    }

    pub fn delete(&mut self, lobby_id: &str, id: &str) -> Result<()> {
        self.lobby_mut(lobby_id)?
            .yaps
            .remove(id)
            .map(|_| ())
            .ok_or_else(|| Error::NotFound(format!("document {id}")))
    }
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn brainrot_round_trip() {
        let data: Vec<u8> = (0u8..=255).collect();
        assert_eq!(decode_brainrot(&encode_brainrot(&data)).unwrap(), data);
    }

    #[test]
    fn format_vector() {
        // conformance/format-v1.json from the main repo.
        let plaintext = br#"{"version":1,"name":"Format vector","createdAt":"2025-01-02T03:04:05Z","lobbies":{}}"#;
        let salt: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let nonce: [u8; 12] = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];
        let envelope = seal_with(plaintext, "format-conformance-only", &salt, &nonce).unwrap();
        let hex: String = envelope.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "52495a5a01010000000102030405060708090a0b0c0d0e0f101112131415161718191a1be386cd7e89c42923bf7145dd602c6d45f4543919e95a142a2ba12a88ba2aa0cf74977e1cd3b78decbcede9b0d8f84b62fcbdbfb4270ac015086bcb7cc18c85e98f03434ff7fef3e27f390cdba17fb3626c92ccdf8111943ad683ad99b1fe14822db9345d");
        assert_eq!(
            open_envelope(&envelope, "format-conformance-only").unwrap(),
            plaintext
        );
    }

    #[test]
    fn tampered_and_truncated_rejected() {
        let salt = [1u8; 16];
        let nonce = [2u8; 12];
        let mut env = seal_with(b"{}", "pw", &salt, &nonce).unwrap();
        assert!(matches!(
            open_envelope(&env[..20], "pw"),
            Err(Error::InvalidFormat(_))
        ));
        let last = env.len() - 1;
        env[last] ^= 1;
        assert!(matches!(
            open_envelope(&env, "pw"),
            Err(Error::AuthenticationFailed)
        ));
        assert!(matches!(
            open_envelope(&env, "wrong"),
            Err(Error::AuthenticationFailed)
        ));
    }
}
