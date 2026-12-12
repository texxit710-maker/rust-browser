// Менеджер паролей Rust Browser: локальное хранилище (DPAPI), импорт из
// Chromium-браузеров (Login Data + AES-GCM) и из CSV-экспорта.
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::slice;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes256Gcm;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Credential {
    pub host: String,
    pub username: String,
    pub password: String,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub struct Vault {
    pub entries: Vec<Credential>,
}

impl Vault {
    pub fn add_or_update(&mut self, mut c: Credential) -> bool {
        c.host = normalize_host(&c.host);
        if c.host.is_empty() || c.password.is_empty() {
            return false;
        }
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.host == c.host && e.username == c.username)
        {
            e.password = c.password;
            false
        } else {
            self.entries.push(c);
            true
        }
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }

    pub fn for_host(&self, url: &str) -> Vec<Credential> {
        let h = normalize_host(url);
        if h.is_empty() {
            return Vec::new();
        }
        self.entries.iter().filter(|e| e.host == h).cloned().collect()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Хост для сопоставления паролей: без схемы, пути, порта и www.
pub fn normalize_host(url: &str) -> String {
    let s = url.trim();
    let s = s.split("://").nth(1).unwrap_or(s);
    let hostport = s.split(['/', '?', '#']).next().unwrap_or("");
    let host = hostport.split(':').next().unwrap_or("");
    host.trim_start_matches("www.").to_ascii_lowercase()
}

// ── DPAPI (шифрование хранилища и ключа Chrome) ──────────────────────────

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        p_data_in: *const DataBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        p_data_in: *const DataBlob,
        pp_sz_data_descr: *mut *mut u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
}

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 1;

fn blob(data: &[u8]) -> DataBlob {
    DataBlob { cb_data: data.len() as u32, pb_data: data.as_ptr() as *mut u8 }
}

fn dpapi(data: &[u8], encrypt: bool) -> Option<Vec<u8>> {
    unsafe {
        let mut out = DataBlob { cb_data: 0, pb_data: null_mut() };
        let ok = if encrypt {
            CryptProtectData(&blob(data), null(), null(), null_mut(), null_mut(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&blob(data), null_mut(), null(), null_mut(), null_mut(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 || out.pb_data.is_null() {
            return None;
        }
        let res = slice::from_raw_parts(out.pb_data, out.cb_data as usize).to_vec();
        LocalFree(out.pb_data as *mut c_void);
        Some(res)
    }
}

pub fn load_vault(path: &Path) -> Vault {
    std::fs::read(path)
        .ok()
        .and_then(|b| dpapi(&b, false))
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save_vault(path: &Path, vault: &Vault) -> bool {
    serde_json::to_vec(vault)
        .ok()
        .and_then(|b| dpapi(&b, true))
        .map(|b| std::fs::write(path, b).is_ok())
        .unwrap_or(false)
}

// ── Chrome/Edge/Brave/Yandex: ключ и база логинов ───────────────────────

pub fn browser_dirs() -> Vec<(&'static str, &'static str, PathBuf)> {
    let base = std::env::var("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default();
    vec![
        ("chrome", "Google Chrome", base.join(r"Google\Chrome\User Data")),
        ("edge", "Microsoft Edge", base.join(r"Microsoft\Edge\User Data")),
        ("brave", "Brave", base.join(r"BraveSoftware\Brave-Browser\User Data")),
        ("yandex", "Яндекс Браузер", base.join(r"Yandex\YandexBrowser\User Data")),
    ]
}

fn chrome_key(local_state: &Path) -> Option<[u8; 32]> {
    let text = std::fs::read_to_string(local_state).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let b64 = v.pointer("/os_crypt/encrypted_key")?.as_str()?;
    let raw = B64.decode(b64).ok()?;
    let enc = raw.strip_prefix(b"DPAPI")?;
    let key = dpapi(enc, false)?;
    if key.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&key);
    Some(arr)
}

fn decrypt_blob(key: &[u8; 32], blob: &[u8]) -> Option<String> {
    if blob.len() < 15 || (&blob[..3] != b"v10" && &blob[..3] != b"v11") {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let nonce = aes_gcm::Nonce::from_slice(&blob[3..15]);
    let pt = cipher.decrypt(nonce, &blob[15..]).ok()?;
    String::from_utf8(pt).ok()
}

// ── sqlite (winsqlite3.dll из Windows) ──────────────────────────────────

#[link(name = "winsqlite3")]
extern "system" {
    fn sqlite3_open_v2(name: *const i8, db: *mut *mut c_void, flags: i32, vfs: *const i8) -> i32;
    fn sqlite3_prepare_v2(db: *mut c_void, sql: *const i8, n: i32, stmt: *mut *mut c_void, tail: *mut *mut i8) -> i32;
    fn sqlite3_step(stmt: *mut c_void) -> i32;
    fn sqlite3_column_text(stmt: *mut c_void, i: i32) -> *const u8;
    fn sqlite3_column_blob(stmt: *mut c_void, i: i32) -> *const c_void;
    fn sqlite3_column_bytes(stmt: *mut c_void, i: i32) -> i32;
    fn sqlite3_finalize(stmt: *mut c_void) -> i32;
    fn sqlite3_close(db: *mut c_void) -> i32;
}

const SQLITE_OK: i32 = 0;
const SQLITE_ROW: i32 = 100;

pub struct RawLogin {
    pub origin: String,
    pub username: String,
    pub enc: Vec<u8>,
}

fn col_text(stmt: *mut c_void, i: i32) -> String {
    unsafe {
        let p = sqlite3_column_text(stmt, i);
        if p.is_null() {
            return String::new();
        }
        let n = sqlite3_column_bytes(stmt, i).max(0) as usize;
        String::from_utf8_lossy(slice::from_raw_parts(p, n)).into_owned()
    }
}

fn col_blob(stmt: *mut c_void, i: i32) -> Vec<u8> {
    unsafe {
        let p = sqlite3_column_blob(stmt, i);
        if p.is_null() || sqlite3_column_bytes(stmt, i) <= 0 {
            return Vec::new();
        }
        let n = sqlite3_column_bytes(stmt, i) as usize;
        slice::from_raw_parts(p as *const u8, n).to_vec()
    }
}

fn read_logins(db_path: &Path) -> Vec<RawLogin> {
    let mut out = Vec::new();
    let cpath = match std::ffi::CString::new(db_path.to_string_lossy().as_bytes()) {
        Ok(c) => c,
        Err(_) => return out,
    };
    unsafe {
        let mut db: *mut c_void = null_mut();
        // SQLITE_OPEN_READONLY = 0x1
        if sqlite3_open_v2(cpath.as_ptr(), &mut db, 1, null()) != SQLITE_OK || db.is_null() {
            return out;
        }
        let sql = b"SELECT origin_url, username_value, password_value FROM logins\0";
        let mut stmt: *mut c_void = null_mut();
        if sqlite3_prepare_v2(db, sql.as_ptr() as *const i8, -1, &mut stmt, null_mut()) == SQLITE_OK
            && !stmt.is_null()
        {
            while sqlite3_step(stmt) == SQLITE_ROW {
                out.push(RawLogin {
                    origin: col_text(stmt, 0),
                    username: col_text(stmt, 1),
                    enc: col_blob(stmt, 2),
                });
            }
            sqlite3_finalize(stmt);
        }
        sqlite3_close(db);
    }
    out
}

pub struct BrowserImport {
    pub credentials: Vec<Credential>,
    pub skipped: usize,
    pub db_found: bool,
    pub key_missing: bool,
}

/// Импорт из установленного Chromium-браузера. База копируется во временный
/// каталог, чтобы не мешать работающему браузеру и WAL-файлам.
pub fn import_browser(key: &str) -> BrowserImport {
    let dirs = browser_dirs();
    let Some((_, _, user_data)) = dirs.iter().find(|(k, _, _)| *k == key) else {
        return BrowserImport { credentials: vec![], skipped: 0, db_found: false, key_missing: false };
    };
    let db = user_data.join("Default").join("Login Data");
    if !db.exists() {
        return BrowserImport { credentials: vec![], skipped: 0, db_found: false, key_missing: false };
    }
    let key = chrome_key(&user_data.join("Local State"));
    let tmpdir = std::env::temp_dir().join(format!("rb-pw-import-{}-{}", key.is_some() as u8, std::process::id()));
    let _ = std::fs::create_dir_all(&tmpdir);
    let tmp_db = tmpdir.join("Login Data");
    if std::fs::copy(&db, &tmp_db).is_err() {
        let _ = std::fs::remove_dir_all(&tmpdir);
        return BrowserImport { credentials: vec![], skipped: 0, db_found: true, key_missing: key.is_none() };
    }
    let _ = std::fs::copy(db.with_file_name("Login Data-wal"), tmpdir.join("Login Data-wal"));
    let _ = std::fs::copy(db.with_file_name("Login Data-shm"), tmpdir.join("Login Data-shm"));

    let rows = read_logins(&tmp_db);
    let _ = std::fs::remove_dir_all(&tmpdir);

    let mut credentials = Vec::new();
    let mut skipped = 0usize;
    for r in rows {
        if r.username.is_empty() && r.enc.is_empty() {
            continue;
        }
        let host = normalize_host(&r.origin);
        if host.is_empty() {
            continue;
        }
        match key.as_ref().and_then(|k| decrypt_blob(k, &r.enc)) {
            Some(password) => credentials.push(Credential { host, username: r.username, password }),
            None => skipped += 1,
        }
    }
    BrowserImport { credentials, skipped, db_found: true, key_missing: key.is_none() }
}

// ── CSV (экспорт из Chrome/Edge/Brave/Яндекса) ──────────────────────────

fn parse_records(text: &str, delim: char) -> Vec<Vec<String>> {
    let text = text.trim_start_matches('\u{feff}');
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                c if c == delim => record.push(std::mem::take(&mut field)),
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    record.push(std::mem::take(&mut field));
                    if !(record.len() == 1 && record[0].trim().is_empty()) {
                        records.push(std::mem::take(&mut record));
                    } else {
                        record.clear();
                    }
                }
                '\n' => {
                    record.push(std::mem::take(&mut field));
                    if !(record.len() == 1 && record[0].trim().is_empty()) {
                        records.push(std::mem::take(&mut record));
                    } else {
                        record.clear();
                    }
                }
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        if !(record.len() == 1 && record[0].trim().is_empty()) {
            records.push(record);
        }
    }
    records
}

fn looks_like_url(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty() && (s.starts_with("http://") || s.starts_with("https://") || s.contains('.'))
}

/// Импорт из файла паролей: CSV/TXT. Поддерживает запятые, табы, точку с
/// запятой, пробелы; header (name,url,username,password) и без него.
pub fn parse_password_file(text: &str) -> Vec<Credential> {
    let t = text.trim_start_matches('\u{feff}');
    let sample: String = t.lines().take(3).collect::<Vec<_>>().join("\n");
    if sample.contains('\t') {
        return parse_delimited(t, '\t');
    }
    if sample.contains(';') && !sample.contains(',') {
        return parse_delimited(t, ';');
    }
    if sample.contains(',') {
        return parse_delimited(t, ',');
    }
    parse_whitespace(t)
}

fn parse_delimited(text: &str, delim: char) -> Vec<Credential> {
    let records = parse_records(text, delim);
    if records.is_empty() {
        return Vec::new();
    }
    let header: Vec<String> = records[0].iter().map(|s| s.trim().to_ascii_lowercase()).collect();
    let url_i = header
        .iter()
        .position(|h| matches!(h.as_str(), "url" | "origin" | "origin_url" | "website" | "login_uri"));
    let user_i = header
        .iter()
        .position(|h| matches!(h.as_str(), "username" | "login" | "user" | "login_username"));
    let pass_i = header
        .iter()
        .position(|h| matches!(h.as_str(), "password" | "pass" | "login_password"));
    let has_header = url_i.is_some() && pass_i.is_some();
    let start = if has_header { 1 } else { 0 };

    let mut out = Vec::new();
    for r in records.iter().skip(start) {
        if r.len() < 2 {
            continue;
        }
        let pick = |idx: Option<usize>| -> String {
            idx.and_then(|i| r.get(i).cloned()).unwrap_or_default()
        };
        let (url, username, password) = if has_header {
            (pick(url_i), pick(user_i), pick(pass_i))
        } else if r.len() >= 4 && !looks_like_url(&r[0]) {
            // экспорт без заголовка с колонкой name: name,url,username,password
            (r[1].clone(), r.get(2).cloned().unwrap_or_default(), r.get(3).cloned().unwrap_or_default())
        } else {
            (r[0].clone(), r.get(1).cloned().unwrap_or_default(), r.get(2).cloned().unwrap_or_default())
        };
        let host = normalize_host(&url);
        if host.is_empty() || password.trim().is_empty() {
            continue;
        }
        out.push(Credential { host, username: username.trim().to_string(), password });
    }
    out
}

fn third_token_start(line: &str) -> Option<usize> {
    let mut tokens = 0;
    let mut in_token = false;
    for (i, c) in line.char_indices() {
        if c.is_whitespace() {
            if in_token {
                tokens += 1;
                in_token = false;
            }
        } else if !in_token {
            in_token = true;
            if tokens == 2 {
                return Some(i);
            }
        }
    }
    None
}

fn parse_whitespace(text: &str) -> Vec<Credential> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 || !looks_like_url(parts[0]) {
            continue;
        }
        let (username, password) = if parts.len() == 2 {
            (String::new(), parts[1].to_string())
        } else {
            let start = third_token_start(line).unwrap_or_else(|| line.len());
            (parts[1].to_string(), line[start..].trim().to_string())
        };
        let host = normalize_host(parts[0]);
        if host.is_empty() || password.is_empty() {
            continue;
        }
        out.push(Credential { host, username, password });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_normalization() {
        assert_eq!(normalize_host("https://www.Ya.ru/login?x=1"), "ya.ru");
        assert_eq!(normalize_host("ya.ru:8080"), "ya.ru");
        assert_eq!(normalize_host(""), "");
    }

    #[test]
    fn csv_with_header_and_quotes() {
        let csv = "name,url,username,password\nYa,https://ya.ru,me,\"pa,ss\"\nSite,https://site.ru,\"a\"\"b\",secret\n";
        let creds = parse_password_file(csv);
        assert_eq!(creds.len(), 2);
        assert_eq!(creds[0].password, "pa,ss");
        assert_eq!(creds[1].username, "a\"b");
        assert_eq!(creds[1].host, "site.ru");
    }

    #[test]
    fn txt_formats() {
        // табы, без заголовка
        let tabbed = "https://a.ru\tme\tpa ss\nhttps://b.ru\tme2\tsecret\n";
        let c = parse_password_file(tabbed);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].username, "me");
        assert_eq!(c[0].password, "pa ss");

        // пробелы: url username password с пробелами в пароле
        let spaced = "https://c.ru user2 my pass with spaces\nhttps://d.ru user3 p";
        let c2 = parse_password_file(spaced);
        assert_eq!(c2.len(), 2);
        assert_eq!(c2[0].host, "c.ru");
        assert_eq!(c2[0].username, "user2");
        assert_eq!(c2[0].password, "my pass with spaces");

        // точка с запятой с заголовком
        let semi = "url;username;password\nhttps://e.ru;me4;s3m1\n";
        let c3 = parse_password_file(semi);
        assert_eq!(c3.len(), 1);
        assert_eq!(c3[0].password, "s3m1");
    }

    #[test]
    fn vault_merge() {
        let mut v = Vault::default();
        assert!(v.add_or_update(Credential { host: "https://ya.ru".into(), username: "me".into(), password: "1".into() }));
        assert!(!v.add_or_update(Credential { host: "ya.ru".into(), username: "me".into(), password: "2".into() }));
        assert_eq!(v.count(), 1);
        assert_eq!(v.for_host("https://www.ya.ru/x")[0].password, "2");
    }

    #[test]
    fn vault_dpapi_roundtrip() {
        let p = std::env::temp_dir().join(format!("rb-vault-test-{}.bin", std::process::id()));
        let mut v = Vault::default();
        v.add_or_update(Credential {
            host: "https://example.com".into(),
            username: "user".into(),
            password: "s3cret".into(),
        });
        assert!(save_vault(&p, &v));
        let back = load_vault(&p);
        assert_eq!(back.count(), 1);
        assert_eq!(back.for_host("example.com")[0].password, "s3cret");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    #[ignore]
    fn manual_import_probe() {
        use std::ffi::CString;
        for (key, label, dir) in browser_dirs() {
            let db = dir.join("Default").join("Login Data");
            if !db.exists() {
                continue;
            }
            let rows = read_logins(&db);
            for rr in &rows { eprintln!("  row origin={:?} user={:?} enc_len={}", rr.origin, rr.username, rr.enc.len()); }
            let r = import_browser(key);
            // диагностика: реально ли пустая база
            let dbg = unsafe {
                let c = CString::new(db.to_string_lossy().as_bytes()).unwrap();
                let mut d: *mut c_void = null_mut();
                let oc = sqlite3_open_v2(c.as_ptr(), &mut d, 1, null());
                let sql = b"SELECT COUNT(*) FROM logins\0";
                let mut st: *mut c_void = null_mut();
                let pc = sqlite3_prepare_v2(d, sql.as_ptr() as *const i8, -1, &mut st, null_mut());
                let step = if st.is_null() { -1 } else { sqlite3_step(st) };
                let cnt = if step == SQLITE_ROW { col_text(st, 0) } else { "?".into() };
                if !st.is_null() { sqlite3_finalize(st); }
                sqlite3_close(d);
                format!("open={oc} prep={pc} step={step} count={cnt}")
            };
            eprintln!(
                "{label}: creds={} skipped={} key_missing={} db={} [{dbg}]",
                r.credentials.len(),
                r.skipped,
                r.key_missing,
                r.db_found
            );
        }
    }
}
