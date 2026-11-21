# vault 🔐

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-FFDD00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/redbasecap)

Secure command-line password manager — ChaCha20-Poly1305 encryption, Argon2id KDF, pure Rust.

## Features

- **ChaCha20-Poly1305** AEAD encryption for vault file
- **Argon2id** key derivation (OWASP recommended parameters)
- **Secure memory wiping** via zeroize
- **Password generation** with configurable character sets and entropy calculation
- **CLI** commands: init, add, get, list, search, rm, gen
- **Clipboard integration** with auto-copy
- **Auto-backup** before every write

## Install

```bash
cargo install --git https://github.com/quantumnic/vault
```

The vault file lives in your platform data directory (e.g. `~/Library/Application Support/vault/vault.enc` on macOS, `~/.local/share/vault/vault.enc` on Linux); override it with `--vault <path>`.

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
vault get github --print   # print to stdout instead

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
git clone https://github.com/quantumnic/vault
cd vault
cargo build --release
./target/release/vault --help
```

## License

MIT
