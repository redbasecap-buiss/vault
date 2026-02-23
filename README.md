# vault 🔐

Secure password manager with CLI and TUI — ChaCha20-Poly1305 encryption, Argon2id KDF, pure Rust.

## Features

- **ChaCha20-Poly1305** AEAD encryption for vault file
- **Argon2id** key derivation (OWASP recommended parameters)
- **Secure memory wiping** via zeroize
- **Password generation** with configurable character sets and entropy calculation
- **CLI** commands: init, add, get, list, search, rm, gen
- **Clipboard integration** with auto-copy
- **Auto-backup** before every write

## Usage

```bash
# Create a new vault
vault init

# Add an entry
vault add github --username myuser --url https://github.com --tags dev,work

# Add with generated password
vault add aws --username admin -g 32

# Get entry (copies password to clipboard)
vault get github

# List all entries
vault list
vault list --tag work

# Search
vault search git

# Generate a standalone password
vault gen --length 30

# Remove entry
vault rm old-service
```

## Security

- Vault file is encrypted as a single blob (ChaCha20-Poly1305)
- Master password → 256-bit key via Argon2id (64 MiB, 3 iterations, 4 parallelism)
- Random salt (32 bytes) and nonce (12 bytes) per encryption
- Sensitive strings zeroized on drop
- Backup created before every write

## Building

```bash
cargo build --release
```

## License

MIT
