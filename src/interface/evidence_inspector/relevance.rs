use std::path::Path;

fn is_prompt_stopword(token: &str) -> bool {
    matches!(
        token,
        "var"
            | "log"
            | "logs"
            | "file"
            | "files"
            | "all"
            | "the"
            | "and"
            | "for"
            | "with"
            | "from"
            | "this"
            | "that"
            | "check"
            | "find"
            | "dan"
            | "yang"
            | "untuk"
            | "dari"
            | "ini"
            | "itu"
            | "pada"
            | "atau"
            | "ada"
            | "bisa"
            | "dalam"
            | "juga"
            | "hanya"
            | "mana"
            | "akan"
            | "cek"
            | "cari"
            | "semua"
            | "analisa"
            | "analisis"
            | "periksa"
            | "bedah"
            | "temukan"
            | "sebutkan"
            | "jawab"
            | "bahasa"
            | "indonesia"
            | "pakai"
            | "gunakan"
    )
}

pub(super) fn extract_prompt_keywords(prompt: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in prompt
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '_' | '-' | '/'))
    {
        let token = raw
            .trim_start_matches('@')
            .trim_matches('/')
            .to_ascii_lowercase();
        if token.len() < 3 || is_prompt_stopword(&token) {
            continue;
        }
        if !out.contains(&token) {
            out.push(token);
        }
    }
    out
}

pub(super) fn prompt_relevance_score(display_rel: &str, keywords: &[String]) -> u32 {
    if keywords.is_empty() {
        return 0;
    }
    let rel = display_rel.to_ascii_lowercase().replace('\\', "/");
    let rel_trimmed = rel.trim_start_matches('/');
    let basename = rel_trimmed.rsplit('/').next().unwrap_or(rel_trimmed);
    let mut score = 0u32;
    for kw in keywords {
        let kw_norm = kw.replace('\\', "/");
        if rel_trimmed == kw_norm {
            score += 100;
        } else if basename == kw_norm {
            score += 60;
        } else if kw_norm.contains('/') && rel_trimmed.contains(&kw_norm) {
            score += 50;
        } else if basename.contains(&kw_norm) {
            score += 25;
        } else if rel_trimmed.contains(&kw_norm) {
            score += 10;
        }
    }
    score
}

pub(super) fn clip_head_tail(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes || max_bytes < 64 {
        return text.chars().take(max_bytes).collect();
    }
    let marker = "\n[... middle omitted ...]\n";
    let avail = max_bytes.saturating_sub(marker.len());
    let head_len = (avail * 60) / 100;
    let tail_len = avail.saturating_sub(head_len);
    let head_end = text
        .char_indices()
        .map(|(i, c)| i + c.len_utf8())
        .take_while(|&n| n <= head_len)
        .last()
        .unwrap_or(0);
    let tail_target = text.len().saturating_sub(tail_len);
    let tail_start = text
        .char_indices()
        .map(|(i, _)| i)
        .find(|&i| i >= tail_target)
        .unwrap_or(text.len());
    if head_end >= tail_start {
        return text.to_string();
    }
    format!("{}{marker}{}", &text[..head_end], &text[tail_start..])
}




pub(super) fn evidence_priority(path: &Path) -> u8 {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name == "auth.log" || name == "secure" || name == "access.log" {
        0
    } else if matches!(
        name.as_str(),
        "ld.so.preload" | "authorized_keys" | "passwd" | ".env"
    ) || lower.contains("/cron")
        || lower.contains("/systemd/")
    {
        1
    } else if matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("php" | "sh" | "py" | "pl" | "bin")
    ) || name.starts_with('.')
    {
        2
    } else if name.ends_with(".html") || name.ends_with(".htm") {
        4
    } else {
        3
    }
}

