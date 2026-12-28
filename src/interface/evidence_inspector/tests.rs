use std::path::PathBuf;

use super::*;
use crate::interface::binary_inspect::{cached_binary_inspection, extract_printable_strings};
use super::describe::read_file_bounded;
use super::relevance::{extract_prompt_keywords, prompt_relevance_score};

    #[test]
    fn detects_png_magic_bytes_and_extracts_strings() {
        let mut fake_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR".to_vec();
        fake_png.extend_from_slice(b"REDLIMIT_TEST_STR\x00\x01");
        let (kind, exts) = detect_magic_type(&fake_png).unwrap();
        assert_eq!(kind, "PNG image");
        assert_eq!(exts, &["png"]);
        assert!(extract_printable_strings(&fake_png, 6, 256).contains("REDLIMIT_TEST_STR"));
    }

    #[test]
    fn detects_trailing_payload_after_png_iend() {
        let mut png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x00IEND\xAE\x42\x60\x82".to_vec();
        png.extend_from_slice(b"<?php system($_GET['c']); ?>");
        let report = detect_trailing_payload("PNG image", &png).unwrap();
        assert!(report.contains("TRAILING PAYLOAD"));
        assert!(report.contains("SUSPICIOUS"));
        assert!(report.contains("PNG IEND"));
    }

    #[test]
    fn rejects_unsafe_install_targets() {
        assert!(install_operator_target("").is_err());
        assert!(install_operator_target("foo;rm -rf /").is_err());
        assert!(install_operator_target("https://example.com/a|b").is_err());
    }

    #[test]
    fn read_file_bounded_caps_read_and_reports_total_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large.log");
        std::fs::write(&path, vec![b'A'; 4096]).unwrap();

        let (buf, total_size) = read_file_bounded(&path, 256).unwrap();
        assert_eq!(buf.len(), 256);
        assert_eq!(total_size, 4096);
    }

    #[test]
    fn binary_inspect_cache_hits_and_clears() {
        use std::time::UNIX_EPOCH;
        use crate::interface::binary_inspect::{BinaryInspectCacheKey, binary_inspect_cache};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.elf");
        std::fs::write(&path, b"\x7fELF\x02\x01\x01\x00hello_bin").unwrap();
        let req = RequestedBinaryTools::default();

        let first = cached_binary_inspection(&path, 512, req);
        let meta = std::fs::metadata(&path).unwrap();
        let key = BinaryInspectCacheKey {
            path: path.clone(),
            file_len: meta.len(),
            modified_nanos: meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos()),
            max_tool_bytes: 512,
            requested_mask: req.mask(),
        };
        {
            let mut guard = binary_inspect_cache().lock().unwrap();
            let entry = guard.get_mut(&key).expect("expected entry in binary cache");
            entry.report_chunk = "[CACHE_SENTINEL]\n".to_string();
        }

        let second = cached_binary_inspection(&path, 512, req);
        assert_eq!(second.sha256, first.sha256);
        assert_eq!(second.report_chunk, "[CACHE_SENTINEL]\n");

        clear_binary_inspect_cache();
        let third = cached_binary_inspection(&path, 512, req);
        assert_ne!(third.report_chunk, "[CACHE_SENTINEL]\n");
    }

    #[test]
    fn requested_binary_tools_stays_silent_for_plain_triage_and_activates_selectively() {
        let plain = RequestedBinaryTools::from_prompt("cek auth.log dan cari IP pelaku");
        assert!(!plain.binwalk && !plain.objdump && !plain.r2);

        let carve = RequestedBinaryTools::from_prompt("periksa embedded payload pakai binwalk");
        assert!(carve.binwalk && !carve.objdump && !carve.r2);

        let re = RequestedBinaryTools::from_prompt("decompile fungsi main dengan radare2");
        assert!(!re.binwalk && !re.objdump && re.r2);

        let dis = RequestedBinaryTools::from_prompt("lihat disassembly pakai objdump");
        assert!(!dis.binwalk && dis.objdump && !dis.r2);
    }

    #[test]
    fn install_catalog_tool_rejects_unknown_name() {
        let err = install_catalog_tool("not-a-real-vigil-tool").unwrap_err();
        assert!(err.contains("not in the flat install-tools catalog"), "{err}");
    }

    #[test]
    fn read_case_evidence_preview_reads_multiple_manifest_entries() {
        use crate::core::case_state::{EvidenceManifestEntry, ExecutionMode};
        use crate::core::evidence::sha256_bytes;

        let vault = tempfile::tempdir().unwrap();
        let case_id = "CASE-MULTI";
        let dir_a = vault.path().join(case_id).join("ev_a");
        let dir_b = vault.path().join(case_id).join("ev_b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::write(dir_a.join("auth.log"), "alpha auth event").unwrap();
        std::fs::write(dir_b.join("notes.txt"), "beta note event").unwrap();

        let mut case = CaseState::new(case_id, ExecutionMode::Manual, 15).unwrap();
        case.evidence_manifest.push(EvidenceManifestEntry {
            artifact_id: "art-a".to_string(),
            source_path: PathBuf::from("a.tar.gz"),
            sha256: sha256_bytes(b"a"),
            extracted_dir: PathBuf::from("ev_a"),
        });
        case.evidence_manifest.push(EvidenceManifestEntry {
            artifact_id: "art-b".to_string(),
            source_path: PathBuf::from("b.tar.gz"),
            sha256: sha256_bytes(b"b"),
            extracted_dir: PathBuf::from("ev_b"),
        });

        let (preview, _, loaded) =
            read_case_evidence_preview_for_prompt(vault.path(), &case, "", 16, 16_384);
        let text = preview.unwrap();
        assert!(loaded.contains(&"art-a/auth.log".to_string()), "{loaded:?}");
        assert!(loaded.contains(&"art-b/notes.txt".to_string()), "{loaded:?}");
        assert!(text.contains("alpha auth event"), "{text}");
        assert!(text.contains("beta note event"), "{text}");

        // Single-entry case must not prepend artifact_id.
        case.evidence_manifest.truncate(1);
        let (_, _, single_loaded) =
            read_case_evidence_preview_for_prompt(vault.path(), &case, "", 16, 16_384);
        assert_eq!(single_loaded, vec!["auth.log".to_string()]);
    }

    #[test]
    fn relevance_scoring_prioritizes_explicit_path_over_common_words() {
        let keywords = extract_prompt_keywords(
            "analisa var/log/nginx/access.log dan cek semua log yang ada",
        );
        assert!(!keywords.contains(&"var".to_string()));
        assert!(!keywords.contains(&"log".to_string()));
        assert!(!keywords.contains(&"dan".to_string()));
        assert!(!keywords.contains(&"analisa".to_string()));

        let nginx_score = prompt_relevance_score("var/log/nginx/access.log", &keywords);
        let auth_score = prompt_relevance_score("var/log/auth.log", &keywords);
        assert!(
            nginx_score > auth_score,
            "nginx={nginx_score} auth={auth_score} kw={keywords:?}"
        );

        let bin_kw = extract_prompt_keywords("bedah file tmp/.kworker untuk mencari C2");
        assert!(
            prompt_relevance_score("tmp/.kworker", &bin_kw)
                > prompt_relevance_score("var/log/auth.log", &bin_kw)
        );
    }

    #[test]
    fn detects_pcap_and_sqlite_magic_and_routes_to_tshark_and_sqlite3() {
        let dir = tempfile::tempdir().unwrap();
        let pcap_path = dir.path().join("capture.pcap");
        let sqlite_path = dir.path().join("users.sqlite");

        let mut pcap_bytes = vec![0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00];
        pcap_bytes.extend_from_slice(b"GET /beacon HTTP/1.1");
        std::fs::write(&pcap_path, &pcap_bytes).unwrap();

        let mut sqlite_bytes = b"SQLite format 3\0".to_vec();
        sqlite_bytes.extend_from_slice(b"CREATE TABLE users(id INT);");
        std::fs::write(&sqlite_path, &sqlite_bytes).unwrap();

        let mut pending = Vec::new();
        let pcap_report = describe_evidence_file(
            &pcap_path,
            &pcap_bytes,
            pcap_bytes.len() as u64,
            4096,
            RequestedBinaryTools::default(),
            &mut pending,
        );
        assert!(
            pcap_report.contains("[MAGIC BYTES: PCAP/PCAPNG capture"),
            "{pcap_report}"
        );
        assert!(
            pcap_report.contains("[PACKETS via tshark")
                || pcap_report.contains("[TOOL UNAVAILABLE: 'tshark'"),
            "{pcap_report}"
        );

        let sqlite_report = describe_evidence_file(
            &sqlite_path,
            &sqlite_bytes,
            sqlite_bytes.len() as u64,
            4096,
            RequestedBinaryTools::default(),
            &mut pending,
        );
        assert!(
            sqlite_report.contains("[MAGIC BYTES: SQLite database"),
            "{sqlite_report}"
        );
        assert!(
            sqlite_report.contains("[SCHEMA via sqlite3")
                || sqlite_report.contains("[TOOL UNAVAILABLE: 'sqlite3'"),
            "{sqlite_report}"
        );
    }

    #[test]
    fn summarizes_plain_sql_dump_with_dialect_and_keyword_matches() {
        let dir = tempfile::tempdir().unwrap();
        let sql_path = dir.path().join("dump.sql");
        let sql = "-- MySQL dump 10.13\n\
CREATE TABLE flags (id INT AUTO_INCREMENT PRIMARY KEY, val TEXT) ENGINE=InnoDB;\n\
INSERT INTO flags VALUES (1, 'ctf{example_test_flag}');\n";
        std::fs::write(&sql_path, sql).unwrap();

        // Small .sql files fitting in max_bytes are returned verbatim.
        let mut pending = Vec::new();
        let full = describe_evidence_file(
            &sql_path,
            sql.as_bytes(),
            sql.len() as u64,
            4096,
            RequestedBinaryTools::default(),
            &mut pending,
        );
        assert!(full.contains("CREATE TABLE flags"), "{full}");
        assert!(full.contains("ctf{example_test_flag}"), "{full}");
        assert!(!full.contains("[SQL DUMP SUMMARY:"), "{full}");

        // Large .sql files exceeding max_bytes use the dialect + keyword summary.
        let mut big_sql = String::from(
            "-- MySQL dump 10.13\n\
CREATE TABLE flags (id INT AUTO_INCREMENT PRIMARY KEY, val TEXT) ENGINE=InnoDB;\n",
        );
        for i in 0..200 {
            big_sql.push_str(&format!("INSERT INTO logs VALUES ({i}, 'noise');\n"));
        }
        big_sql.push_str("INSERT INTO flags VALUES (1, 'ctf{example_test_flag}');\n");
        let big_path = dir.path().join("big.sql");
        std::fs::write(&big_path, &big_sql).unwrap();

        let report = describe_evidence_file(
            &big_path,
            big_sql.as_bytes(),
            big_sql.len() as u64,
            1024,
            RequestedBinaryTools::default(),
            &mut pending,
        );
        assert!(report.contains("dialect=MySQL/MariaDB dump"), "{report}");
        assert!(report.contains("inserts=201"), "{report}");
        assert!(report.contains("ctf{example_test_flag}"), "{report}");
    }
