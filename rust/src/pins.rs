//! Immutable SHA-256 digest helpers for pinned CLI binaries.

use sha2::{Digest, Sha256};
use std::{fs, path::Path};

/// Returns the lowercase hexadecimal SHA-256 digest of a file.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|error| format!("read pinned CLI {}: {error}", path.display()))?;
    let digest = Sha256::digest(bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::sha256_file;

    /// Verifies digest formatting against a known empty-file SHA-256 value.
    #[test]
    fn hashes_empty_file() {
        let path = std::env::temp_dir().join(format!("nanoswarm-pin-{}", std::process::id()));
        std::fs::write(&path, "").unwrap();
        let digest = sha256_file(&path).unwrap();
        assert_eq!(
            digest,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        std::fs::remove_file(&path).unwrap();
    }
}
