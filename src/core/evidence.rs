use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use super::case_state::EvidenceManifestEntry;

const HASH_BUFFER_SIZE: usize = 64 * 1024;

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

pub fn sha256_file(path: impl AsRef<Path>) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; HASH_BUFFER_SIZE];

    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    Ok(format!("{:x}", hasher.finalize()))
}

pub fn manifest_entry(
    artifact_id: impl Into<String>,
    source_path: impl Into<std::path::PathBuf>,
    extracted_dir: impl Into<std::path::PathBuf>,
) -> io::Result<EvidenceManifestEntry> {
    let source_path = source_path.into();
    let sha256 = sha256_file(&source_path)?;

    Ok(EvidenceManifestEntry {
        artifact_id: artifact_id.into(),
        source_path,
        sha256,
        extracted_dir: extracted_dir.into(),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn hashes_file_contents_with_sha256() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vps-forensic-mcp-hash-test-{}-{nonce}",
            std::process::id()
        ));
        fs::write(&path, b"abc").unwrap();

        let hash = sha256_file(&path).unwrap();

        fs::remove_file(path).unwrap();
        assert_eq!(
            hash,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn returns_error_for_missing_source() {
        let path =
            std::env::temp_dir().join(format!("vps-forensic-mcp-missing-{}", std::process::id()));

        assert!(sha256_file(path).is_err());
    }
}
