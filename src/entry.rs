use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A single vault entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub username: String,
    #[serde(default)]
    pub password: SensitiveString,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub totp_secret: Option<String>,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
}

/// A string that gets zeroized on drop.
#[derive(Default, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SensitiveString(pub String);

impl std::fmt::Debug for SensitiveString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "***")
    }
}

impl Entry {
    pub fn new(name: String, username: String, password: String) -> Self {
        let now = Utc::now();
        Self {
            name,
            username,
            password: SensitiveString(password),
            url: String::new(),
            notes: String::new(),
            tags: Vec::new(),
            totp_secret: None,
            created_at: now,
            modified_at: now,
        }
    }

    /// Check if entry matches a search query (case-insensitive).
    pub fn matches(&self, query: &str) -> bool {
        let q = query.to_lowercase();
        self.name.to_lowercase().contains(&q)
            || self.username.to_lowercase().contains(&q)
            || self.url.to_lowercase().contains(&q)
            || self.tags.iter().any(|t| t.to_lowercase().contains(&q))
            || self.notes.to_lowercase().contains(&q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entry_creation() {
        let e = Entry::new("github".into(), "user".into(), "pass123".into());
        assert_eq!(e.name, "github");
        assert_eq!(e.username, "user");
        assert_eq!(e.password.0, "pass123");
        assert!(e.tags.is_empty());
    }

    #[test]
    fn test_search_matches() {
        let mut e = Entry::new("GitHub".into(), "myuser".into(), "secret".into());
        e.url = "https://github.com".into();
        e.tags = vec!["dev".into(), "work".into()];

        assert!(e.matches("github"));
        assert!(e.matches("GITHUB"));
        assert!(e.matches("myuser"));
        assert!(e.matches("github.com"));
        assert!(e.matches("dev"));
        assert!(!e.matches("nonexistent"));
    }

    #[test]
    fn test_sensitive_string_debug() {
        let s = SensitiveString("secret".into());
        assert_eq!(format!("{s:?}"), "***");
    }

    #[test]
    fn test_entry_serialization() {
        let e = Entry::new("test".into(), "user".into(), "pass".into());
        let json = serde_json::to_string(&e).unwrap();
        let decoded: Entry = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.name, "test");
        assert_eq!(decoded.password.0, "pass");
    }
}
