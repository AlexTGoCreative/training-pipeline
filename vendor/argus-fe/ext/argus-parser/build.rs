//! Build script: zip the versioned FTA engine directory and embed it into
//! the binary so `setup.rs` can extract it at runtime with no network access.
//!
//! The engine must be present at `sdk/fta/v7.7.2/linux` (Linux) or
//! `sdk/fta/v7.7.2/win` (Windows) — these directories are committed to
//! version control and require no download step.
//!
//! To override the engine directory set `FTA_ENGINE_DIR` at build time:
//!   FTA_ENGINE_DIR=/my/custom/engine/dir cargo build

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

#[cfg(target_os = "windows")]
const DEFAULT_ENGINE_DIR: &str = "sdk/fta/v7.7.2/win";
#[cfg(target_os = "linux")]
const DEFAULT_ENGINE_DIR: &str = "sdk/fta/v7.7.2/linux";

#[cfg(target_os = "windows")]
const ENGINE_FILENAME: &str = "oms_engine.dll";
#[cfg(target_os = "linux")]
const ENGINE_FILENAME: &str = "oms_engine.so";

fn main() {
    // Only embed the FTA SDK when the `fta` feature is enabled.
    if std::env::var("CARGO_FEATURE_FTA").is_err() {
        return;
    }

    // Re-run this script when the engine dir or override env var changes.
    println!("cargo:rerun-if-env-changed=FTA_ENGINE_DIR");

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let embed_path = out_dir.join("fta_engine_binary");

    let engine_dir = PathBuf::from(
        std::env::var("FTA_ENGINE_DIR").unwrap_or_else(|_| DEFAULT_ENGINE_DIR.to_owned()),
    );

    println!(
        "cargo:rerun-if-changed={}",
        engine_dir.join(ENGINE_FILENAME).display()
    );

    // Verify the engine is present — fail with a clear message if not.
    let engine_path = find_engine(&engine_dir).unwrap_or_else(|| {
        panic!(
            "\n\nFTA engine not found.\n\
             Expected: {dir}/{engine}\n\n\
             The engine is committed to version control at sdk/fta/v7.7.2/.\n\
             Make sure you have cloned the repository fully (including LFS if used).\n\
             To use a different path: FTA_ENGINE_DIR=/path/to/engine cargo build\n",
            dir = engine_dir.display(),
            engine = ENGINE_FILENAME,
        )
    });

    println!("cargo:warning=FTA: engine found at {}", engine_path.display());

    match zip_dir(&engine_dir) {
        Ok(zip_bytes) => {
            println!("cargo:warning=FTA: embedded {} bytes into binary", zip_bytes.len());
            fs::write(&embed_path, &zip_bytes).expect("failed to write embedded engine zip");
        }
        Err(e) => panic!("FTA: failed to zip engine directory '{}': {e}", engine_dir.display()),
    }

    println!("cargo:rustc-env=FTA_ENGINE_BINARY={}", embed_path.display());
}

/// Recursively search `dir` for `ENGINE_FILENAME` and return its path.
fn find_engine(dir: &Path) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_engine(&path) {
                return Some(found);
            }
        } else if path.file_name().and_then(|n| n.to_str()) == Some(ENGINE_FILENAME) {
            return Some(path);
        }
    }
    None
}

/// Recursively zip all files under `dir` into an in-memory zip archive.
/// Entry paths inside the zip are relative to `dir`.
fn zip_dir(dir: &Path) -> Result<Vec<u8>, String> {
    use zip::write::SimpleFileOptions;

    let buf = Vec::new();
    let cursor = Cursor::new(buf);
    let mut zip = zip::ZipWriter::new(cursor);
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    add_dir_to_zip(&mut zip, dir, dir, &options)?;

    let cursor = zip.finish().map_err(|e| e.to_string())?;
    Ok(cursor.into_inner())
}

fn add_dir_to_zip(
    zip: &mut zip::ZipWriter<Cursor<Vec<u8>>>,
    base: &Path,
    current: &Path,
    options: &zip::write::SimpleFileOptions,
) -> Result<(), String> {
    for entry in fs::read_dir(current).map_err(|e| e.to_string())?.flatten() {
        let path = entry.path();
        let rel = path.strip_prefix(base).map_err(|e| e.to_string())?;

        let rel_str = rel.to_string_lossy().replace('\\', "/");

        // On Linux, preserve symlinks so we do not embed the same .so data
        // multiple times (e.g. libcrypto.so -> libcrypto.so.3 -> libcrypto.so.3.x).
        // Symlinks are stored as tiny entries whose content is the link target;
        // setup.rs recreates them at runtime.
        #[cfg(target_os = "linux")]
        {
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).map_err(|e| e.to_string())?;
                let target_str = target.to_string_lossy();
                let symlink_opts = zip::write::SimpleFileOptions::default()
                    .unix_permissions(0o120_777);
                zip.start_file(&rel_str, symlink_opts).map_err(|e| e.to_string())?;
                zip.write_all(target_str.as_bytes()).map_err(|e| e.to_string())?;
                continue;
            }
            if meta.is_dir() {
                zip.add_directory(&rel_str, *options).map_err(|e| e.to_string())?;
                add_dir_to_zip(zip, base, &path, options)?;
                continue;
            }
        }

        if path.is_dir() {
            zip.add_directory(&rel_str, *options).map_err(|e| e.to_string())?;
            add_dir_to_zip(zip, base, &path, options)?;
        } else {
            zip.start_file(&rel_str, *options).map_err(|e| e.to_string())?;
            let contents = fs::read(&path).map_err(|e| e.to_string())?;
            zip.write_all(&contents).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}