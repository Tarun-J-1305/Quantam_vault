#[allow(dead_code)]
#[path = "../ffi.rs"]
mod ffi;

use std::collections::hash_map::DefaultHasher;
use std::env;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::{self, Write};
use std::path::Path;
use std::process::Command;

const KEYS_DIR: &str = "vault_keys";
const STORAGE_DIR: &str = "vault_storage";
const DEFAULT_MOUNT: &str = "/tmp/qvault_mount";

fn hash_password(password: &str) -> String {
    let mut hasher = DefaultHasher::new();
    "QuantumVault-PQC-Salt-2026".hash(&mut hasher);
    password.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

fn generate_all_keys() -> Result<(), String> {
    fs::create_dir_all(KEYS_DIR).map_err(|e| e.to_string())?;
    let kem_pub = format!("{}/kyber_public.key", KEYS_DIR);
    let kem_sec = format!("{}/kyber_secret.key", KEYS_DIR);
    let sig_pub = format!("{}/dilithium_public.key", KEYS_DIR);
    let sig_sec = format!("{}/dilithium_secret.key", KEYS_DIR);

    println!("[PQC] Generating CRYSTALS-Kyber (ML-KEM-768) keypair...");
    ffi::generate_keypair(&kem_pub, &kem_sec)?;

    println!("[PQC] Generating CRYSTALS-Dilithium (ML-DSA-65) keypair...");
    ffi::generate_sig_keypair(&sig_pub, &sig_sec)?;

    println!("[OK] Post-quantum keys saved in {}/", KEYS_DIR);
    Ok(())
}

fn cmd_init() {
    println!("=== QuantumVault Initialization ===");
    if let Err(e) = fs::create_dir_all(STORAGE_DIR) {
        eprintln!("[ERROR] Failed to create {}: {}", STORAGE_DIR, e);
        return;
    }

    print!("Set Vault Master Password: ");
    let _ = io::stdout().flush();
    let mut password = String::new();
    if io::stdin().read_line(&mut password).is_err() || password.trim().is_empty() {
        eprintln!("[ERROR] Master password cannot be empty.");
        return;
    }

    if let Err(e) = fs::create_dir_all(KEYS_DIR) {
        eprintln!("[ERROR] Failed to create {}: {}", KEYS_DIR, e);
        return;
    }

    let hash_path = format!("{}/.master.hash", KEYS_DIR);
    if let Err(e) = fs::write(&hash_path, hash_password(password.trim())) {
        eprintln!("[ERROR] Failed to save master password hash: {}", e);
        return;
    }
    println!("[OK] Master password configured.");

    if let Err(e) = generate_all_keys() {
        eprintln!("[ERROR] Key generation failed: {}", e);
        return;
    }

    println!("[READY] Vault initialized. Run 'qvault mount' to start.");
}

fn cmd_status(mount_dir: &str) {
    println!("=== QuantumVault Status ===");
    let kem_ok = Path::new(&format!("{}/kyber_public.key", KEYS_DIR)).exists()
        && Path::new(&format!("{}/kyber_secret.key", KEYS_DIR)).exists();
    let sig_ok = Path::new(&format!("{}/dilithium_public.key", KEYS_DIR)).exists()
        && Path::new(&format!("{}/dilithium_secret.key", KEYS_DIR)).exists();

    println!("ML-KEM-768 Keys  : {}", if kem_ok { "PRESENT" } else { "MISSING" });
    println!("ML-DSA-65 Keys   : {}", if sig_ok { "PRESENT" } else { "MISSING" });

    let (mut qvault_count, mut sig_count) = (0usize, 0usize);
    if let Ok(entries) = fs::read_dir(STORAGE_DIR) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".qvault") {
                qvault_count += 1;
            } else if name.ends_with(".qvault.sig") {
                sig_count += 1;
            }
        }
    }
    println!("Encrypted Files  : {} (.qvault)", qvault_count);
    println!("Signatures       : {} (.qvault.sig)", sig_count);

    let mounted = Command::new("mountpoint")
        .args(["-q", mount_dir])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    println!("Mountpoint       : {} ({})", mount_dir, if mounted { "MOUNTED" } else { "UNMOUNTED" });
}

fn cmd_mount(mount_dir: &str) {
    let _ = fs::create_dir_all(mount_dir);
    println!("[CLI] Mounting QuantumVault at {}...", mount_dir);
    let status = Command::new("cargo")
        .args(["run", "--bin", "quantumvault_fuse", "--", mount_dir])
        .status();
    if let Err(e) = status {
        eprintln!("[ERROR] Failed to launch FUSE daemon: {}", e);
    }
}

fn cmd_unmount(mount_dir: &str) {
    let status = Command::new("fusermount3").args(["-u", mount_dir]).status();
    match status {
        Ok(s) if s.success() => println!("[OK] Unmounted {}", mount_dir),
        _ => eprintln!("[ERROR] Failed to unmount {} (is it mounted?)", mount_dir),
    }
}

fn print_usage() {
    println!("QuantumVault CLI — Post-Quantum Encrypted Local Filesystem");
    println!("Usage:");
    println!("  qvault init                  Initialize vault, master password, and PQC keys");
    println!("  qvault keygen                Regenerate ML-KEM-768 and ML-DSA-65 keypairs");
    println!("  qvault status [mount_dir]    Display vault key, storage, and mount status");
    println!("  qvault mount [mount_dir]     Mount the encrypted FUSE filesystem");
    println!("  qvault unmount [mount_dir]   Unmount the FUSE filesystem");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return;
    }

    let mount_dir = args.get(2).map(|s| s.as_str()).unwrap_or(DEFAULT_MOUNT);
    match args[1].as_str() {
        "init" => cmd_init(),
        "keygen" => {
            if let Err(e) = generate_all_keys() {
                eprintln!("[ERROR] {}", e);
            }
        }
        "status" => cmd_status(mount_dir),
        "mount" => cmd_mount(mount_dir),
        "unmount" => cmd_unmount(mount_dir),
        _ => print_usage(),
    }
}
