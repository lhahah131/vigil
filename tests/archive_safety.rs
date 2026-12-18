use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;
use tar::{Builder, Header};
use vps_forensic_mcp::core::archive::{
    ArchiveError, ArchiveFormat, ExtractionLimits, extract_archive,
};
use vps_forensic_mcp::core::case_state::ExecutionMode;
use vps_forensic_mcp::core::case_vault::CaseVault;
use vps_forensic_mcp::core::init_case::{InitCaseError, InitCaseOptions, init_case};

fn temp_dir(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vps-forensic-mcp-arch-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_tar_gz_with_raw_path(archive_path: &Path, entry_path: &[u8], body: &[u8]) {
    let file = fs::File::create(archive_path).unwrap();
    let encoder = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(encoder);

    let mut header = Header::new_gnu();
    header.set_size(body.len() as u64);
    header.set_mode(0o644);

    // Write raw name bytes into GNU header name field to bypass tar::Builder sanitization.
    let raw = header.as_mut_bytes();
    raw[..100].fill(0);
    let len = entry_path.len().min(100);
    raw[..len].copy_from_slice(&entry_path[..len]);
    header.set_cksum();

    builder.append(&header, body).unwrap();
    builder.finish().unwrap();
}

#[test]
fn rejects_zip_slip_traversal_archive_and_cleans_workspace() {
    let root = temp_dir("zip-slip");
    let archive_path = root.join("malicious.tar.gz");
    write_tar_gz_with_raw_path(&archive_path, b"../escaped.txt", b"pwned");

    let vault = CaseVault::new(root.join("cases"));
    let result = init_case(
        &vault,
        "CASE-BAD-001",
        &archive_path,
        ExecutionMode::Manual,
        InitCaseOptions::default(),
    );

    assert!(matches!(
        result,
        Err(InitCaseError::Archive(ArchiveError::UnsafePath(_)))
    ));
    assert!(!root.join("cases/CASE-BAD-001").exists());
    assert!(!root.join("cases/escaped.txt").exists());

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn safe_archive_extracts_within_artifact_directory() {
    let root = temp_dir("safe");
    let archive_path = root.join("clean.tar.gz");
    write_tar_gz_with_raw_path(&archive_path, b"etc/hostname", b"vps-prod-01\n");

    let extract_dir = root.join("out");
    let extracted_dir = extract_archive(
        &archive_path,
        &extract_dir,
        "ART-01",
        ArchiveFormat::TarGz,
        ExtractionLimits::default(),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(extracted_dir.join("etc/hostname")).unwrap(),
        "vps-prod-01\n"
    );

    fs::remove_dir_all(root).unwrap();
}
