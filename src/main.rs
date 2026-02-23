mod crypto;
mod entry;
mod passgen;
mod store;

use clap::{Parser, Subcommand};
use entry::Entry;
use passgen::{entropy_bits, entropy_strength, generate_password, PasswordOptions};
use std::path::{Path, PathBuf};
use store::{
    add_entry, get_entry, init_vault, list_entries, load_vault, remove_entry, save_vault,
    search_entries,
};

#[derive(Parser)]
#[command(name = "vault", version, about = "Secure password manager")]
struct Cli {
    /// Path to vault file
    #[arg(long, global = true)]
    vault: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new vault
    Init,
    /// Add a new entry
    Add {
        /// Entry name
        name: String,
        /// Username
        #[arg(short, long)]
        username: Option<String>,
        /// URL
        #[arg(long)]
        url: Option<String>,
        /// Tags (comma-separated)
        #[arg(short, long)]
        tags: Option<String>,
        /// Notes
        #[arg(short, long)]
        notes: Option<String>,
        /// Generate password with given length (default 20)
        #[arg(short, long)]
        generate: Option<Option<usize>>,
    },
    /// Get an entry (copies password to clipboard)
    Get {
        /// Entry name
        name: String,
        /// Print password to stdout instead of clipboard
        #[arg(long)]
        print: bool,
    },
    /// List all entries
    List {
        /// Filter by tag
        #[arg(short, long)]
        tag: Option<String>,
    },
    /// Search entries
    Search {
        /// Search query
        query: String,
    },
    /// Remove an entry
    Rm {
        /// Entry name
        name: String,
    },
    /// Generate a password
    Gen {
        /// Password length
        #[arg(short, long, default_value = "20")]
        length: usize,
        /// Disable uppercase
        #[arg(long)]
        no_upper: bool,
        /// Disable lowercase
        #[arg(long)]
        no_lower: bool,
        /// Disable digits
        #[arg(long)]
        no_digits: bool,
        /// Disable symbols
        #[arg(long)]
        no_symbols: bool,
    },
}

fn vault_path(cli: &Cli) -> PathBuf {
    cli.vault.clone().unwrap_or_else(store::default_vault_path)
}

fn read_master_password(prompt: &str) -> String {
    rpassword::prompt_password(prompt).expect("Failed to read password")
}

fn main() {
    let cli = Cli::parse();
    let path = vault_path(&cli);

    let result = match cli.command {
        Commands::Init => cmd_init(&path),
        Commands::Add {
            name,
            username,
            url,
            tags,
            notes,
            generate,
        } => cmd_add(&path, name, username, url, tags, notes, generate),
        Commands::Get { name, print } => cmd_get(&path, &name, print),
        Commands::List { tag } => cmd_list(&path, tag.as_deref()),
        Commands::Search { query } => cmd_search(&path, &query),
        Commands::Rm { name } => cmd_rm(&path, &name),
        Commands::Gen {
            length,
            no_upper,
            no_lower,
            no_digits,
            no_symbols,
        } => cmd_gen(length, no_upper, no_lower, no_digits, no_symbols),
    };

    if let Err(e) = result {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn cmd_init(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let password = read_master_password("New master password: ");
    let confirm = read_master_password("Confirm master password: ");
    if password != confirm {
        return Err("Passwords do not match".into());
    }
    init_vault(path, password.as_bytes())?;
    println!("✓ Vault created at {}", path.display());
    Ok(())
}

fn cmd_add(
    path: &Path,
    name: String,
    username: Option<String>,
    url: Option<String>,
    tags: Option<String>,
    notes: Option<String>,
    generate: Option<Option<usize>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let master = read_master_password("Master password: ");
    let mut data = load_vault(path, master.as_bytes())?;

    let username = username.unwrap_or_default();

    let password = match generate {
        Some(len_opt) => {
            let len = len_opt.unwrap_or(20);
            let opts = PasswordOptions {
                length: len,
                ..Default::default()
            };
            let pw = generate_password(&opts)?;
            println!("Generated password: {pw}");
            pw
        }
        None => read_master_password("Entry password: "),
    };

    let mut entry = Entry::new(name.clone(), username, password);
    if let Some(u) = url {
        entry.url = u;
    }
    if let Some(t) = tags {
        entry.tags = t.split(',').map(|s| s.trim().to_string()).collect();
    }
    if let Some(n) = notes {
        entry.notes = n;
    }

    add_entry(&mut data, entry)?;
    save_vault(path, &data, master.as_bytes())?;
    println!("✓ Added entry '{name}'");
    Ok(())
}

fn cmd_get(path: &Path, name: &str, print: bool) -> Result<(), Box<dyn std::error::Error>> {
    let master = read_master_password("Master password: ");
    let data = load_vault(path, master.as_bytes())?;
    let entry = get_entry(&data, name)?;

    if print {
        println!("{}", entry.password.0);
    } else {
        use copypasta::{ClipboardContext, ClipboardProvider};
        let mut ctx = ClipboardContext::new().map_err(|e| format!("Clipboard error: {e}"))?;
        ctx.set_contents(entry.password.0.clone())
            .map_err(|e| format!("Clipboard error: {e}"))?;
        println!("✓ Password for '{}' copied to clipboard", entry.name);
        println!("  Username: {}", entry.username);
        if !entry.url.is_empty() {
            println!("  URL: {}", entry.url);
        }
    }
    Ok(())
}

fn cmd_list(path: &Path, tag: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    let master = read_master_password("Master password: ");
    let data = load_vault(path, master.as_bytes())?;
    let entries = list_entries(&data, tag);

    if entries.is_empty() {
        println!("No entries found.");
    } else {
        println!("{:<25} {:<30} TAGS", "NAME", "USERNAME");
        println!("{}", "-".repeat(70));
        for e in entries {
            let tags = if e.tags.is_empty() {
                String::new()
            } else {
                e.tags.join(", ")
            };
            println!("{:<25} {:<30} {}", e.name, e.username, tags);
        }
    }
    Ok(())
}

fn cmd_search(path: &Path, query: &str) -> Result<(), Box<dyn std::error::Error>> {
    let master = read_master_password("Master password: ");
    let data = load_vault(path, master.as_bytes())?;
    let results = search_entries(&data, query);

    if results.is_empty() {
        println!("No entries matching '{query}'.");
    } else {
        println!("Found {} result(s):", results.len());
        for e in results {
            println!("  • {} ({})", e.name, e.username);
        }
    }
    Ok(())
}

fn cmd_rm(path: &Path, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let master = read_master_password("Master password: ");
    let mut data = load_vault(path, master.as_bytes())?;
    remove_entry(&mut data, name)?;
    save_vault(path, &data, master.as_bytes())?;
    println!("✓ Removed entry '{name}'");
    Ok(())
}

fn cmd_gen(
    length: usize,
    no_upper: bool,
    no_lower: bool,
    no_digits: bool,
    no_symbols: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let opts = PasswordOptions {
        length,
        uppercase: !no_upper,
        lowercase: !no_lower,
        digits: !no_digits,
        symbols: !no_symbols,
    };
    let password = generate_password(&opts)?;
    let bits = entropy_bits(&password);
    println!("{password}");
    println!("  Entropy: {:.1} bits ({})", bits, entropy_strength(bits));
    Ok(())
}
