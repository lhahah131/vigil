use std::path::Path;

use super::binary_inspect::run_readonly_tool_bounded;
use super::evidence_inspector::{PendingToolRequest, tool_exists};

pub(super) fn inspect_sqlite_database(
    path: &Path,
    max_bytes: usize,
    reason: String,
    report: &mut String,
    pending: &mut Vec<PendingToolRequest>,
) {
            let path_str = path.to_string_lossy();
            let tool_out = run_readonly_tool_bounded(
                "sqlite3",
                &[
                    "-readonly",
                    path_str.as_ref(),
                    "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL;",
                ],
                max_bytes / 2,
            );
            match tool_out {
                Some(text) if !text.trim().is_empty() => {
                    report.push_str("[SCHEMA via sqlite3]\n");
                    report.push_str(text.trim());
                    report.push('\n');
                    if let Some(tables_raw) = run_readonly_tool_bounded(
                        "sqlite3",
                        &[
                            "-readonly",
                            path_str.as_ref(),
                            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';",
                        ],
                        4096,
                    ) {
                        let mut tables: Vec<String> = tables_raw
                            .lines()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect();
                        tables.sort_by_key(|name| {
                            let l = name.to_ascii_lowercase();
                            let prio = if ["flag", "secret", "cred", "key", "token"]
                                .iter()
                                .any(|k| l.contains(k))
                            {
                                0
                            } else if ["user", "admin", "note", "msg", "log"]
                                .iter()
                                .any(|k| l.contains(k))
                            {
                                1
                            } else {
                                2
                            };
                            (prio, l)
                        });
                        let mut query_parts = Vec::new();
                        for tbl in tables.iter().take(6) {
                            let escaped = tbl.replace('"', "\"\"");
                            query_parts.push(format!(
                                "SELECT '[TABLE {escaped}] count=' || COUNT(*) FROM \"{escaped}\"; SELECT * FROM \"{escaped}\" LIMIT 10;"
                            ));
                        }
                        if !query_parts.is_empty() {
                            let batch = query_parts.join(" ");
                            if let Some(rows_out) = run_readonly_tool_bounded(
                                "sqlite3",
                                &["-readonly", "-header", path_str.as_ref(), &batch],
                                max_bytes / 2,
                            ) {
                                let trimmed_rows = rows_out.trim();
                                if !trimmed_rows.is_empty() {
                                    report.push_str("[ROWS via sqlite3 (top tables, LIMIT 10)]\n");
                                    report.push_str(trimmed_rows);
                                    report.push('\n');
                                }
                            }
                        }
                    }
                }
                Some(_) => report.push_str("[SCHEMA via sqlite3: empty schema]\n"),
                None => {
                    if !tool_exists("sqlite3") {
                        pending.push(PendingToolRequest {
                            bin: "sqlite3",
                            apt_pkg: "sqlite3",
                            reason,
                        });
                    }
                    report.push_str(
                        "[TOOL UNAVAILABLE: 'sqlite3' is not installed — install sqlite3 to inspect SQLite databases]\n",
                    );
                }
            }
}

pub(super) fn summarize_sql_dump(path: &Path, total_size: u64, max_bytes: usize) -> Option<String> {
    use std::io::{BufRead, BufReader};
    let file = std::fs::File::open(path).ok()?;
    let reader = BufReader::new(file);

    let mut dialect = "generic SQL";
    let mut create_tables: Vec<String> = Vec::new();
    let mut signal_hits: Vec<String> = Vec::new();
    let mut insert_count: usize = 0;
    let mut copy_count: usize = 0;
    let mut lines_scanned: usize = 0;
    let mut bytes_scanned: u64 = 0;
    const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;
    let hit_keywords = ["flag", "ctf{", "secret", "password", "passwd", "token", "api_key"];

    for line_res in reader.lines().take(250_000) {
        let Ok(line) = line_res else {
            break;
        };
        bytes_scanned += line.len() as u64 + 1;
        lines_scanned += 1;
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        let lower = trimmed.to_ascii_lowercase();

        if dialect == "generic SQL" {
            if lower.contains("mysql dump") || upper.contains("AUTO_INCREMENT") || upper.contains("ENGINE=INNODB") {
                dialect = "MySQL/MariaDB dump";
            } else if lower.contains("postgresql database dump") || upper.starts_with("COPY ") && lower.contains("from stdin") {
                dialect = "PostgreSQL dump";
            } else if upper.starts_with("PRAGMA ") || lower.contains("sqlite") {
                dialect = "SQLite dump";
            } else if upper == "GO" || lower.contains("[dbo].") {
                dialect = "MSSQL script";
            }
        }

        if upper.starts_with("CREATE TABLE") && create_tables.len() < 40 {
            create_tables.push(trimmed.chars().take(160).collect());
        } else if upper.starts_with("INSERT INTO") || upper.starts_with("INSERT OR") {
            insert_count += 1;
        } else if upper.starts_with("COPY ") {
            copy_count += 1;
        }

        if signal_hits.len() < 40 && hit_keywords.iter().any(|k| lower.contains(k)) {
            let preview: String = trimmed.chars().take(220).collect();
            signal_hits.push(format!("L{lines_scanned}: {preview}"));
        }

        if bytes_scanned >= MAX_SCAN_BYTES {
            break;
        }
    }

    let mut report = format!(
        "[SQL DUMP SUMMARY: dialect={dialect}, size={total_size} bytes, scanned_lines={lines_scanned}, inserts={insert_count}, copies={copy_count}]\n"
    );
    if !create_tables.is_empty() {
        report.push_str("[CREATE TABLE]\n");
        for ct in &create_tables {
            report.push_str(ct);
            report.push('\n');
        }
    }
    if !signal_hits.is_empty() {
        report.push_str("[KEYWORD MATCHES]\n");
        for hit in &signal_hits {
            report.push_str(hit);
            report.push('\n');
        }
    }
    if report.len() > max_bytes {
        report.truncate(max_bytes);
        report.push_str("\n[TRUNCATED]\n");
    }
    Some(report)
}

