use crate::crypto;
use crate::entry::Entry;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultData {
    pub version: u32,
    pub entries: Vec<Entry>,
}

impl Default for VaultData {
    fn default() -> Self {
        Self {
            version: 1,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Crypto(crypto::CryptoError),
    Json(serde_json::Error),
    VaultExists,
    VaultNotFound,
    EntryNotFound(String),
    EntryExists(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "IO error: {e}"),
            StoreError::Crypto(e) => write!(f, "Crypto error: {e}"),
            StoreError::Json(e) => write!(f, "JSON error: {e}"),
            StoreError::VaultExists => write!(f, "Vault already exists"),
            StoreError::VaultNotFound => write!(f, "No vault found. Run `vault init` first."),
            StoreError::EntryNotFound(n) => write!(f, "Entry not found: {n}"),
            StoreError::EntryExists(n) => write!(f, "Entry already exists: {n}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}
impl From<crypto::CryptoError> for StoreError {
    fn from(e: crypto::CryptoError) -> Self {
        StoreError::Crypto(e)
    }
}
impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError::Json(e)
    }
}

/// Get the default vault file path.
pub fn default_vault_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("vault")
        .join("vault.enc")
}

/// Create a new empty vault file.
pub fn init_vault(path: &Path, password: &[u8]) -> Result<(), StoreError> {
    if path.exists() {
        return Err(StoreError::VaultExists);
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let data = VaultData::default();
    save_vault(path, &data, password)?;
    Ok(())
}

/// Load and decrypt the vault.
pub fn load_vault(path: &Path, password: &[u8]) -> Result<VaultData, StoreError> {
    if !path.exists() {
        return Err(StoreError::VaultNotFound);
    }
    let encrypted = fs::read(path)?;
    let plaintext = crypto::decrypt(&encrypted, password)?;
    let data: VaultData = serde_json::from_slice(&plaintext)?;
    Ok(data)
}

/// Encrypt and save the vault, creating a backup first.
pub fn save_vault(path: &Path, data: &VaultData, password: &[u8]) -> Result<(), StoreError> {
    // Auto-backup before overwrite
    if path.exists() {
        let backup = path.with_extension("enc.bak");
        fs::copy(path, backup)?;
    }

    let json = serde_json::to_vec(data)?;
    let encrypted = crypto::encrypt(&json, password)?;
    fs::write(path, encrypted)?;
    Ok(())
}

/// Add an entry. Errors if name already exists.
pub fn add_entry(data: &mut VaultData, entry: Entry) -> Result<(), StoreError> {
    if data.entries.iter().any(|e| e.name == entry.name) {
        return Err(StoreError::EntryExists(entry.name.clone()));
    }
    data.entries.push(entry);
    Ok(())
}

/// Get an entry by name (case-insensitive).
pub fn get_entry<'a>(data: &'a VaultData, name: &str) -> Result<&'a Entry, StoreError> {
    data.entries
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| StoreError::EntryNotFound(name.to_string()))
}

/// Remove an entry by name. Returns the removed entry.
pub fn remove_entry(data: &mut VaultData, name: &str) -> Result<Entry, StoreError> {
    let idx = data
        .entries
        .iter()
        .position(|e| e.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| StoreError::EntryNotFound(name.to_string()))?;
    Ok(data.entries.remove(idx))
}

/// List entries, optionally filtered by tag.
pub fn list_entries<'a>(data: &'a VaultData, tag: Option<&str>) -> Vec<&'a Entry> {
    match tag {
        Some(t) => data
            .entries
            .iter()
            .filter(|e| e.tags.iter().any(|et| et.eq_ignore_ascii_case(t)))
            .collect(),
        None => data.entries.iter().collect(),
    }
}

/// Search entries by query.
pub fn search_entries<'a>(data: &'a VaultData, query: &str) -> Vec<&'a Entry> {
    data.entries.iter().filter(|e| e.matches(query)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn test_password() -> &'static [u8] {
        b"test-master-password"
    }

    #[test]
    fn test_init_and_load_vault() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("vault.enc");

        init_vault(&path, test_password()).unwrap();
        assert!(path.exists());

        let data = load_vault(&path, test_password()).unwrap();
        assert_eq!(data.version, 1);
        assert!(data.entries.is_empty());
    }

    #[test]
    fn test_init_vault_already_exists() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("vault.enc");

        init_vault(&path, test_password()).unwrap();
        let result = init_vault(&path, test_password());
        assert!(matches!(result, Err(StoreError::VaultExists)));
    }

    #[test]
    fn test_add_get_remove_entry() {
        let mut data = VaultData::default();
        let entry = Entry::new("github".into(), "user".into(), "pass".into());

        add_entry(&mut data, entry).unwrap();
        assert_eq!(data.entries.len(), 1);

        let found = get_entry(&data, "GitHub").unwrap(); // case-insensitive
        assert_eq!(found.username, "user");

        let removed = remove_entry(&mut data, "github").unwrap();
        assert_eq!(removed.name, "github");
        assert!(data.entries.is_empty());
    }

    #[test]
    fn test_duplicate_entry_fails() {
        let mut data = VaultData::default();
        add_entry(&mut data, Entry::new("test".into(), "u".into(), "p".into())).unwrap();
        let result = add_entry(
            &mut data,
            Entry::new("test".into(), "u2".into(), "p2".into()),
        );
        assert!(matches!(result, Err(StoreError::EntryExists(_))));
    }

    #[test]
    fn test_list_by_tag() {
        let mut data = VaultData::default();
        let mut e1 = Entry::new("a".into(), "u".into(), "p".into());
        e1.tags = vec!["work".into()];
        let e2 = Entry::new("b".into(), "u".into(), "p".into());

        add_entry(&mut data, e1).unwrap();
        add_entry(&mut data, e2).unwrap();

        assert_eq!(list_entries(&data, None).len(), 2);
        assert_eq!(list_entries(&data, Some("work")).len(), 1);
        assert_eq!(list_entries(&data, Some("personal")).len(), 0);
    }

    #[test]
    fn test_search() {
        let mut data = VaultData::default();
        let mut e1 = Entry::new("GitHub".into(), "dev@example.com".into(), "p".into());
        e1.url = "https://github.com".into();
        let e2 = Entry::new("Gmail".into(), "me@gmail.com".into(), "p".into());

        add_entry(&mut data, e1).unwrap();
        add_entry(&mut data, e2).unwrap();

        assert_eq!(search_entries(&data, "git").len(), 1);
        assert_eq!(search_entries(&data, "example").len(), 1);
        assert_eq!(search_entries(&data, "mail").len(), 1);
        assert_eq!(search_entries(&data, "nonexist").len(), 0);
    }

    #[test]
    fn test_save_creates_backup() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("vault.enc");

        init_vault(&path, test_password()).unwrap();

        let mut data = load_vault(&path, test_password()).unwrap();
        add_entry(&mut data, Entry::new("test".into(), "u".into(), "p".into())).unwrap();
        save_vault(&path, &data, test_password()).unwrap();

        assert!(path.with_extension("enc.bak").exists());
    }

    #[test]
    fn test_wrong_password_load() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("vault.enc");

        init_vault(&path, b"correct").unwrap();
        let result = load_vault(&path, b"wrong");
        assert!(result.is_err());
    }
}
