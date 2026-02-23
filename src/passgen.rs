use rand::Rng;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()_+-=[]{}|;:,.<>?";

/// Options for password generation.
#[derive(Debug, Clone)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
        }
    }
}

/// Generate a random password with the given options.
pub fn generate_password(opts: &PasswordOptions) -> Result<String, &'static str> {
    let mut charset = Vec::new();
    if opts.lowercase {
        charset.extend_from_slice(LOWERCASE);
    }
    if opts.uppercase {
        charset.extend_from_slice(UPPERCASE);
    }
    if opts.digits {
        charset.extend_from_slice(DIGITS);
    }
    if opts.symbols {
        charset.extend_from_slice(SYMBOLS);
    }

    if charset.is_empty() {
        return Err("At least one character set must be enabled");
    }

    if opts.length == 0 {
        return Err("Password length must be at least 1");
    }

    let mut rng = rand::thread_rng();
    let password: String = (0..opts.length)
        .map(|_| {
            let idx = rng.gen_range(0..charset.len());
            charset[idx] as char
        })
        .collect();

    Ok(password)
}

/// Calculate password entropy in bits.
pub fn entropy_bits(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }

    let mut charset_size: usize = 0;
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| c.is_ascii_punctuation());

    if has_lower {
        charset_size += 26;
    }
    if has_upper {
        charset_size += 26;
    }
    if has_digit {
        charset_size += 10;
    }
    if has_symbol {
        charset_size += 32;
    }
    if charset_size == 0 {
        charset_size = 128; // unicode fallback
    }

    password.len() as f64 * (charset_size as f64).log2()
}

/// Describe entropy strength.
pub fn entropy_strength(bits: f64) -> &'static str {
    if bits < 28.0 {
        "Very Weak"
    } else if bits < 36.0 {
        "Weak"
    } else if bits < 60.0 {
        "Reasonable"
    } else if bits < 80.0 {
        "Strong"
    } else if bits < 128.0 {
        "Very Strong"
    } else {
        "Excellent"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_password_generation() {
        let opts = PasswordOptions::default();
        let pw = generate_password(&opts).unwrap();
        assert_eq!(pw.len(), 20);
    }

    #[test]
    fn test_custom_length() {
        let opts = PasswordOptions {
            length: 50,
            ..Default::default()
        };
        let pw = generate_password(&opts).unwrap();
        assert_eq!(pw.len(), 50);
    }

    #[test]
    fn test_digits_only() {
        let opts = PasswordOptions {
            length: 100,
            uppercase: false,
            lowercase: false,
            digits: true,
            symbols: false,
        };
        let pw = generate_password(&opts).unwrap();
        assert!(pw.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_no_charset_fails() {
        let opts = PasswordOptions {
            length: 10,
            uppercase: false,
            lowercase: false,
            digits: false,
            symbols: false,
        };
        assert!(generate_password(&opts).is_err());
    }

    #[test]
    fn test_zero_length_fails() {
        let opts = PasswordOptions {
            length: 0,
            ..Default::default()
        };
        assert!(generate_password(&opts).is_err());
    }

    #[test]
    fn test_entropy_calculation() {
        let bits = entropy_bits("abc123");
        assert!(bits > 30.0); // lowercase + digits = 36 chars, 6 len
    }

    #[test]
    fn test_entropy_empty() {
        assert_eq!(entropy_bits(""), 0.0);
    }

    #[test]
    fn test_entropy_strength_levels() {
        assert_eq!(entropy_strength(20.0), "Very Weak");
        assert_eq!(entropy_strength(30.0), "Weak");
        assert_eq!(entropy_strength(50.0), "Reasonable");
        assert_eq!(entropy_strength(70.0), "Strong");
        assert_eq!(entropy_strength(100.0), "Very Strong");
        assert_eq!(entropy_strength(130.0), "Excellent");
    }

    #[test]
    fn test_passwords_are_unique() {
        let opts = PasswordOptions::default();
        let p1 = generate_password(&opts).unwrap();
        let p2 = generate_password(&opts).unwrap();
        // Statistically near-impossible they'd match
        assert_ne!(p1, p2);
    }
}
