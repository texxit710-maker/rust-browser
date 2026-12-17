// Rust Browser — локальный браузер: Rust-оболочка + системный WebView2 (Chromium).
// Оболочка (окно, вкладки, адресная строка, навигация, сессия) — на Rust.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod passwords;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::{Window, WindowBuilder};
use wry::{PageLoadEvent, Rect, WebView, WebViewBuilder, WebViewBuilderExtWindows, WebViewExtWindows};

use passwords::{Credential, Vault};

const CHROME_H: f64 = 84.0;
const MAX_RESTORE_TABS: usize = 10;
const DEFAULT_TITLE: &str = "Rust Browser";
// Принудительный русский язык движка (иначе сайты вроде Roblox могут
// отдать арабский/другой язык по своей гео-логике).
const LANG_ARGS: &str = "--lang=ru-RU --accept-lang=ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7 --enable-low-end-device-mode";

const CHROME_HTML: &str = include_str!("../ui/chrome.html");
const START_PAGE: &str = include_str!("../ui/start.html");
const SETTINGS_PAGE: &str = include_str!("../ui/settings.html");
const DOWNLOADS_PAGE: &str = include_str!("../ui/downloads.html");
const DL_BUBBLE_PAGE: &str = include_str!("../ui/dl_bubble.html");

// «Облачко» загрузок: размеры панели (логические px).
const DLB_W: f64 = 384.0;
const DLB_HEAD: f64 = 50.0;
const DLB_FOOT: f64 = 42.0;
const DLB_ROW: f64 = 52.0;
const DLB_EMPTY: f64 = 96.0;
const DLB_MAX_ROWS: usize = 6;
// Рамка (2px) + вертикальные отступы списка (8px).
const DLB_CHROME: f64 = DLB_HEAD + DLB_FOOT + 10.0;
// 64x64 RGBA, сгенерирован tools/make-icon.ps1 — иконка окна/панели задач.
const ICON_64_RGBA: &[u8] = include_bytes!("../assets/icon_64.rgba");

// Скрипт, который живёт в каждой открытой странице: горячие клавиши браузера
// и менеджер паролей (подсказка «заполнить», сохранение после входа).
const CONTENT_INIT_JS: &str = r#"
(function () {
  if (window.__rustBrowserHooked) return;
  window.__rustBrowserHooked = true;
  function send(o) { try { window.ipc.postMessage(JSON.stringify(o)); } catch (e) {} }

  document.addEventListener('keydown', function (e) {
    var k = (e.key || '').toLowerCase();
    var cmd = null;
    if (e.ctrlKey && !e.shiftKey && k === 't') cmd = 'new_tab';
    else if (e.ctrlKey && !e.shiftKey && k === 'w') cmd = 'close_tab';
    else if (e.ctrlKey && k === 'l') cmd = 'focus_addr';
    else if (e.ctrlKey && !e.shiftKey && k === 'j') cmd = 'toggle_dl';
    else if (k === 'f5' || (e.ctrlKey && k === 'r')) cmd = 'reload';
    else if (e.altKey && e.key === 'ArrowLeft') cmd = 'back';
    else if (e.altKey && e.key === 'ArrowRight') cmd = 'forward';
    else if (e.ctrlKey && e.key === 'Tab') cmd = 'cycle_tab';
    else if (e.key === 'F12' || (e.ctrlKey && e.shiftKey && k === 'i')) cmd = 'devtools';
    if (cmd) { e.preventDefault(); e.stopPropagation(); send({ cmd: cmd }); }
  }, true);
  document.addEventListener('auxclick', function (e) {
    if (e.button !== 1) return;
    var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (a) { e.preventDefault(); send({ cmd: 'new_tab', url: a.href }); }
  }, true);
  document.addEventListener('click', function (e) {
    if (!e.ctrlKey) return;
    var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (a) { e.preventDefault(); send({ cmd: 'new_tab', url: a.href }); }
  }, true);
  // Любой клик по странице закрывает «облачко» загрузок.
  document.addEventListener('mousedown', function () {
    send({ cmd: 'page_click' });
  }, true);

  var isTop = false;
  try { isTop = window.top === window; } catch (e) { isTop = false; }
  var http = location.protocol === 'http:' || location.protocol === 'https:';
  if (!http || !isTop) return;

  // Полноэкранный режим видео: разворачиваем окно и прячем панель браузера.
  function fsState() {
    return !!(document.fullscreenElement || document.webkitFullscreenElement);
  }
  document.addEventListener('fullscreenchange', function () {
    send({ cmd: 'page_fullscreen', on: fsState() });
  }, true);
  document.addEventListener('webkitfullscreenchange', function () {
    send({ cmd: 'page_fullscreen', on: fsState() });
  }, true);

  var css = 'position:fixed;z-index:2147483647;font:12px/1.35 Segoe UI,system-ui,sans-serif;color:#e8eaed;background:#1f232b;border:1px solid #3a4150;border-radius:10px;box-shadow:0 10px 28px rgba(0,0,0,.45);user-select:none';
  var creds = [];
  var pill = null, menu = null, fieldMenu = null, chip = null, lastFill = 0, asked = false, moTimer = 0;

  function fields() {
    return [].slice.call(document.querySelectorAll('input[type=password]')).filter(function (el) {
      var r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && !el.disabled;
    });
  }
  function userField(pw) {
    var scope = pw.form || document;
    var list = [].slice.call(scope.querySelectorAll('input')).filter(function (el) {
      var t = (el.getAttribute('type') || 'text').toLowerCase();
      return (t === 'text' || t === 'email' || t === 'tel') &&
        (el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING);
    });
    return list.length ? list[list.length - 1] : null;
  }
  function setVal(el, v) {
    var set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    set.call(el, v);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }
  function hideMenu() { if (menu) { menu.remove(); menu = null; } }
  function hideFieldMenu() { if (fieldMenu) { fieldMenu.remove(); fieldMenu = null; } }

  // Маленький «ключик» у поля пароля — постоянная подсказка автозаполнения.
  function renderChip() {
    if (!creds.length) {
      if (chip) chip.style.display = 'none';
      return;
    }
    var pws = fields();
    if (!pws.length) {
      if (chip) chip.style.display = 'none';
      return;
    }
    var pw = pws[0];
    if (!chip) {
      chip = document.createElement('div');
      chip.textContent = '🔑';
      chip.title = 'Заполнить сохранённый пароль';
      chip.style.cssText = 'position:fixed;z-index:2147483646;width:24px;height:24px;border-radius:7px;background:#1f232b;border:1px solid #3a4150;display:flex;align-items:center;justify-content:center;font-size:13px;cursor:pointer;box-shadow:0 4px 12px rgba(0,0,0,.35)';
      chip.addEventListener('click', function (e) {
        e.preventDefault();
        e.stopPropagation();
        showFieldMenu(pw);
      });
      document.documentElement.appendChild(chip);
    }
    var r = pw.getBoundingClientRect();
    var left = r.right + 6;
    if (left + 26 > window.innerWidth) {
      left = Math.max(2, r.left - 28);
    }
    chip.style.display = 'flex';
    chip.style.top = (r.top + r.height / 2 - 12) + 'px';
    chip.style.left = left + 'px';
  }

  // Подсказка рядом с полем пароля (по фокусу/клику) — как автозаполнение в Chrome.
  function showFieldMenu(anchorEl) {
    hideMenu();
    hideFieldMenu();
    if (!creds.length) return;
    var pw = anchorEl || fields()[0];
    if (!pw) return;
    var rect = pw.getBoundingClientRect();
    var m = document.createElement('div');
    m.style.cssText = css + ';padding:6px;min-width:220px;max-width:340px;max-height:240px;overflow:auto;overscroll-behavior:contain';
    var top = rect.bottom + 6;
    if (top + 260 > window.innerHeight) {
      top = Math.max(8, rect.top - 250);
    }
    m.style.top = top + 'px';
    m.style.left = Math.min(Math.max(8, rect.left), Math.max(8, window.innerWidth - 350)) + 'px';
    m.style.right = 'auto';
    m.style.bottom = 'auto';
    creds.forEach(function (c) {
      var row = document.createElement('div');
      row.style.cssText = 'padding:8px 10px;border-radius:7px;cursor:pointer;font:13px Segoe UI,system-ui;color:#e8eaed;white-space:nowrap;overflow:hidden;text-overflow:ellipsis';
      row.textContent = c.u || '(без имени)';
      row.addEventListener('mouseenter', function () { row.style.background = '#2c313b'; });
      row.addEventListener('mouseleave', function () { row.style.background = ''; });
      row.addEventListener('click', function (e) {
        e.preventDefault();
        e.stopPropagation();
        hideFieldMenu();
        send({ cmd: 'fill_pw', index: c.i });
      });
      m.appendChild(row);
    });
    document.documentElement.appendChild(m);
    fieldMenu = m;
  }

  function ensurePill() {
    if (!pill) {
      pill = document.createElement('div');
      pill.style.cssText = css + ';right:16px;bottom:16px;padding:9px 13px;cursor:pointer;display:none;align-items:center;gap:8px';
      pill.addEventListener('click', function () {
        if (creds.length === 1) send({ cmd: 'fill_pw', index: 0 });
        else showFieldMenu(fields()[0]);
      });
      document.documentElement.appendChild(pill);
    }
    return pill;
  }
  function renderPill() {
    if (!creds.length) {
      if (pill) pill.style.display = 'none';
      if (chip) chip.style.display = 'none';
      hideFieldMenu();
      return;
    }
    renderChip();
    var p = ensurePill();
    if (!fields().length) { p.style.display = 'none'; hideMenu(); return; }
    p.style.display = 'flex';
    p.textContent = '';
    var k = document.createElement('span');
    k.textContent = '🔑';
    var t = document.createElement('span');
    t.textContent = creds.length === 1 ? 'Заполнить пароль' : 'Пароли (' + creds.length + ')';
    p.append(k, t);
  }
  function toggleMenu() {
    if (menu) { hideMenu(); return; }
    if (!creds.length) return;
    menu = document.createElement('div');
    menu.style.cssText = css + ';right:16px;bottom:58px;padding:6px;min-width:190px;max-width:300px;max-height:240px;overflow:auto';
    creds.forEach(function (c) {
      var row = document.createElement('div');
      row.style.cssText = 'padding:7px 10px;border-radius:7px;cursor:pointer;white-space:nowrap;overflow:hidden;text-overflow:ellipsis';
      row.textContent = c.u || '(без имени)';
      row.addEventListener('mouseenter', function () { row.style.background = '#2c313b'; });
      row.addEventListener('mouseleave', function () { row.style.background = ''; });
      row.addEventListener('click', function (e) {
        e.stopPropagation();
        hideMenu();
        send({ cmd: 'fill_pw', index: c.i });
      });
      menu.appendChild(row);
    });
    document.documentElement.appendChild(menu);
  }

  window.__rbPw = {
    show: function (list) { creds = Array.isArray(list) ? list : []; renderPill(); },
    fill: function (username, password) {
      var pw = fields()[0];
      if (!pw) return;
      var u = userField(pw);
      if (u && username) setVal(u, username);
      setVal(pw, password);
      lastFill = Date.now();
      hideMenu();
      hideFieldMenu();
      renderPill();
    }
  };

  function askSave(user, pass) {
    if (asked) return;
    asked = true;
    var card = document.createElement('div');
    card.style.cssText = css + ';right:16px;bottom:16px;padding:14px;width:320px';
    var title = document.createElement('div');
    title.textContent = 'Сохранить пароль для ' + location.hostname + '?';
    title.style.cssText = 'font-weight:600;margin-bottom:8px';
    var name = document.createElement('div');
    name.textContent = user || '(без имени)';
    name.style.cssText = 'color:#9aa1aa;margin-bottom:12px;word-break:break-all';
    var row = document.createElement('div');
    row.style.cssText = 'display:flex;gap:8px;justify-content:flex-end';
    var no = document.createElement('button');
    no.textContent = 'Не надо';
    no.style.cssText = 'background:#2c313b;border:none;color:#cfd4da;border-radius:7px;padding:6px 12px;cursor:pointer';
    var yes = document.createElement('button');
    yes.textContent = 'Сохранить';
    yes.style.cssText = 'background:#fb542b;border:none;color:#fff;border-radius:7px;padding:6px 12px;cursor:pointer;font-weight:600';
    function close() { card.remove(); asked = false; }
    no.addEventListener('click', close);
    yes.addEventListener('click', function () { send({ cmd: 'save_pw', username: user, password: pass }); close(); });
    row.append(no, yes);
    card.append(title, name, row);
    document.documentElement.appendChild(card);
    setTimeout(function () { if (card.isConnected) { card.remove(); asked = false; } }, 20000);
  }

  document.addEventListener('submit', function () {
    var pw = fields()[0];
    if (!pw || !pw.value) return;
    if (Date.now() - lastFill < 5000) return;
    var u = userField(pw);
    askSave(u ? u.value : '', pw.value);
  }, true);

  function boot() {
    if (!document.documentElement) return;
    new MutationObserver(function () {
      clearTimeout(moTimer);
      moTimer = setTimeout(renderPill, 800);
    }).observe(document.documentElement, { childList: true, subtree: true });

    // Фокус/клик в поле пароля → список сохранённых логинов рядом с полем.
    document.addEventListener('focusin', function (e) {
      var el = e.target;
      if (el && el.matches && el.matches('input[type=password]')) {
        setTimeout(function () { showFieldMenu(el); }, 60);
      }
    }, true);
    document.addEventListener('mousedown', function (e) {
      if (fieldMenu && !fieldMenu.contains(e.target)) hideFieldMenu();
    }, true);
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') hideFieldMenu();
    }, true);
    // Скролл страницы закрывает меню, но скролл ВНУТРИ меню — нет.
    document.addEventListener('scroll', function (e) {
      renderChip();
      if (fieldMenu && e.target && fieldMenu.contains(e.target)) return;
      hideFieldMenu();
    }, true);
    window.addEventListener('resize', renderChip);

    send({ cmd: 'creds_info' });
    renderPill();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
"#;

#[derive(Debug)]
enum UserEvent {
    ChromeIpc(String),
    ContentIpc(u64, String),
    Title(u64, String),
    Load(u64, bool, String),
    Nav(u64, String),
    NewWindow(String),
    ChromeReady,
    Tick,
    ExternalOpen(String),
    InstallDone(u64, String, Result<(), String>),
    DownloadStarted(u64, String, String),
    DownloadDone(u64, String, Option<String>, bool),
    DownloadTotal(String, u64),
    DlIpc(String),
    DlTick,
    DlWatchEnd,
    ExitNow,
}

fn instance_addr() -> std::net::SocketAddr {
    use std::hash::{Hash, Hasher};
    let user = std::env::var("USERNAME").unwrap_or_default();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    user.hash(&mut h);
    std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_default()
        .hash(&mut h);
    let port = 39100u16 + (h.finish() % 1800) as u16;
    std::net::SocketAddr::from(([127, 0, 0, 1], port))
}

struct Tab {
    id: u64,
    webview: Option<WebView>,
    init: TabInit,
    title: String,
    url: String,
    loading: bool,
    internal: bool,
    settings: bool,
    downloads: bool,
    pinned: bool,
    last_active: std::time::Instant,
}

#[derive(Clone)]
struct DownloadItem {
    name: String,
    path: String,
    url: String,
    done: bool,
    ok: bool,
    /// Последний известный размер файла на диске (байты).
    size: u64,
    /// Полный размер (Content-Length), если удалось узнать; для % и «из X».
    total: Option<u64>,
    /// Скорость, байт/с (считается по приросту между тиками).
    speed: f64,
    last_at: std::time::Instant,
}

#[derive(Clone)]
enum TabInit {
    Url(String),
    Page(&'static str),
}

struct App {
    window: Window,
    chrome: WebView,
    web_context: wry::WebContext,
    proxy: EventLoopProxy<UserEvent>,
    tabs: Vec<Tab>,
    active: usize,
    next_id: u64,
    chrome_ready: bool,
    search: SearchEngine,
    autofill: bool,
    memory_saver: bool,
    page_fullscreen: bool,
    downloads: Vec<DownloadItem>,
    dl_bubble: Option<WebView>,
    dl_open: bool,
    dl_watching: bool,
    dl_active: Arc<AtomicBool>,
    vault: Vault,
}

fn forward_to_running(addr: &std::net::SocketAddr, url: Option<&str>) -> bool {
    use std::io::{Read, Write};
    let Ok(mut s) = std::net::TcpStream::connect_timeout(addr, std::time::Duration::from_millis(600)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(700)));
    if s.write_all(url.unwrap_or("").as_bytes()).is_err() {
        return false;
    }
    let _ = s.flush();
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut resp = [0u8; 16];
    let n = s.read(&mut resp).unwrap_or(0);
    String::from_utf8_lossy(&resp[..n]).contains("RBOK")
}

fn webview_args() -> String {
    let mut s = LANG_ARGS.to_string();
    if let Ok(extra) = std::env::var("RB_EXTRA_ARGS") {
        if !extra.trim().is_empty() {
            s.push(' ');
            s.push_str(extra.trim());
        }
    }
    s
}

fn make_rect(x: f64, y: f64, w: f64, h: f64) -> Rect {
    Rect {
        position: wry::dpi::LogicalPosition::new(x, y).into(),
        size: wry::dpi::LogicalSize::new(w.max(1.0), h.max(1.0)).into(),
    }
}

fn data_dir() -> PathBuf {
    // RB_DATA_DIR — изолированный профиль для тестовых запусков.
    if let Ok(custom) = std::env::var("RB_DATA_DIR") {
        if !custom.trim().is_empty() {
            let dir = PathBuf::from(custom);
            let _ = std::fs::create_dir_all(&dir);
            return dir;
        }
    }
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)).unwrap_or_default());
    let dir = base.join("RustBrowser");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn session_path() -> PathBuf {
    data_dir().join("session.json")
}

fn vault_path() -> PathBuf {
    data_dir().join("vault.bin")
}

fn downloads_dir() -> String {
    #[repr(C)]
    struct Guid {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const Guid,
            flags: u32,
            token: *mut std::ffi::c_void,
            path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(p: *mut std::ffi::c_void);
    }
    const FOLDERID_DOWNLOADS: Guid = Guid {
        d1: 0x374DE290,
        d2: 0x123F,
        d3: 0x4565,
        d4: [0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B],
    };
    unsafe {
        let mut p: *mut u16 = std::ptr::null_mut();
        if SHGetKnownFolderPath(&FOLDERID_DOWNLOADS, 0, std::ptr::null_mut(), &mut p) == 0
            && !p.is_null()
        {
            let mut len = 0usize;
            while *p.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
            CoTaskMemFree(p as *mut std::ffi::c_void);
            return s;
        }
    }
    std::env::var("USERPROFILE")
        .map(|p| format!("{p}\\Downloads"))
        .unwrap_or_default()
}

fn extensions_dir() -> PathBuf {
    let dir = data_dir().join("extensions");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Размер файла на диске: финальный путь или Chromium-временный `.crdownload`.
fn dl_file_size(path: &str) -> u64 {
    if path.is_empty() {
        return 0;
    }
    if let Ok(m) = std::fs::metadata(path) {
        return m.len();
    }
    if let Ok(m) = std::fs::metadata(format!("{path}.crdownload")) {
        return m.len();
    }
    0
}

// ── История загрузок (переживает перезапуск) ───────────────────────────

#[derive(Serialize, Deserialize)]
struct SavedDownload {
    name: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    total: Option<u64>,
}

const DL_HISTORY_MAX: usize = 40;

fn downloads_store_path() -> PathBuf {
    data_dir().join("downloads.json")
}

fn load_downloads() -> Vec<DownloadItem> {
    let raw = std::fs::read_to_string(downloads_store_path()).unwrap_or_default();
    let raw = raw.trim_start_matches('\u{feff}');
    let list: Vec<SavedDownload> = serde_json::from_str(raw).unwrap_or_default();
    list.into_iter()
        .take(DL_HISTORY_MAX)
        .map(|s| DownloadItem {
            name: s.name,
            path: s.path,
            url: s.url,
            done: true,
            ok: s.ok,
            size: s.size,
            total: s.total.or(Some(s.size)),
            speed: 0.0,
            last_at: std::time::Instant::now(),
        })
        .collect()
}

fn save_downloads(items: &[DownloadItem]) {
    let mut list: Vec<SavedDownload> = items
        .iter()
        .filter(|d| d.done)
        .map(|d| SavedDownload {
            name: d.name.clone(),
            path: d.path.clone(),
            url: d.url.clone(),
            ok: d.ok,
            size: d.size,
            total: d.total,
        })
        .collect();
    if list.len() > DL_HISTORY_MAX {
        list.drain(0..list.len() - DL_HISTORY_MAX);
    }
    if let Ok(s) = serde_json::to_string(&list) {
        let _ = std::fs::write(downloads_store_path(), s);
    }
}

/// Узнаёт полный размер файла по URL (Content-Length): HEAD, затем Range-запрос.
/// Нужен только для процента/«из X»: не вышло — облачко покажет просто байты.
fn probe_content_length(url: &str) -> Option<u64> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return None;
    }
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(4))
        .timeout(std::time::Duration::from_secs(8))
        .redirects(8)
        .build();
    let parse_total = |v: &str| -> Option<u64> {
        v.trim().parse::<u64>().ok().filter(|n| *n > 0)
    };
    if let Ok(resp) = agent.head(url).call() {
        if let Some(n) = resp.header("content-length").and_then(parse_total) {
            return Some(n);
        }
        if let Some(n) = resp
            .header("content-range")
            .and_then(|cr| cr.rsplit('/').next())
            .and_then(parse_total)
        {
            return Some(n);
        }
    }
    // Некоторые серверы не любят HEAD — пробуем один байт через Range.
    if let Ok(resp) = agent.get(url).set("Range", "bytes=0-0").call() {
        if let Some(n) = resp
            .header("content-range")
            .and_then(|cr| cr.rsplit('/').next())
            .and_then(parse_total)
        {
            return Some(n);
        }
    }
    None
}

fn extensions_snapshot() -> Vec<Value> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(extensions_dir()) {
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let ok = p.join("manifest.json").exists();
            out.push(json!({ "name": name, "ok": ok }));
        }
    }
    out.sort_by(|a, b| {
        a["name"]
            .as_str()
            .unwrap_or("")
            .cmp(b["name"].as_str().unwrap_or(""))
    });
    out
}

const EXTENSION_CATALOG: &[(&str, &str, &str)] = &[
    (
        "ddkjiahejlhfcafbddmgiahcphecmpfh",
        "uBlock Origin Lite",
        "Блокировщик рекламы (Manifest V3)",
    ),
    (
        "eimadpbcbfnmbkopoojfekhnkhdbieeh",
        "Dark Reader",
        "Тёмная тема для любых сайтов",
    ),
    (
        "nngceckbapebfimnlniiiahkandclblb",
        "Bitwarden",
        "Менеджер паролей",
    ),
    (
        "mnjggcdmjocbbbhaepdhchncahnbgone",
        "SponsorBlock",
        "Пропуск спонсорских вставок на YouTube",
    ),
    (
        "dhdgffkkebhmkfjojejmpbldmpobfkfo",
        "Tampermonkey",
        "Пользовательские скрипты",
    ),
];

fn copy_dir(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())?.flatten() {
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir(&p, &target)?;
        } else {
            std::fs::copy(&p, &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Скачивает CRX с серверов Google и распаковывает его в `dest`.
fn install_extension_to(id: &str, dest: &std::path::Path) -> Result<PathBuf, String> {
    use std::io::Read;
    let url = format!(
        "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=130.0&acceptformat=crx2,crx3&x=id%3D{id}%26uc"
    );
    let resp = ureq::get(&url)
        .timeout(std::time::Duration::from_secs(90))
        .call()
        .map_err(|e| format!("скачивание: {e}"))?;
    let mut bytes = Vec::new();
    resp.into_reader()
        .read_to_end(&mut bytes)
        .map_err(|e| format!("чтение: {e}"))?;
    if bytes.len() < 16 || &bytes[0..4] != b"Cr24" {
        return Err("ответ не CRX".into());
    }
    let ver = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let zip_start = match ver {
        3 => 12 + u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize,
        2 => {
            let pk = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
            let sig = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
            16 + pk + sig
        }
        _ => return Err(format!("CRX версии {ver} не поддерживается")),
    };
    if zip_start >= bytes.len() {
        return Err("битый CRX".into());
    }
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&bytes[zip_start..]))
        .map_err(|e| format!("zip: {e}"))?;

    let tmp = std::env::temp_dir().join(format!("rb-ext-install-{id}"));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| format!("temp: {e}"))?;

    for i in 0..archive.len() {
        let mut f = archive.by_index(i).map_err(|e| format!("zip entry: {e}"))?;
        let Some(rel) = f.enclosed_name() else { continue };
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            continue;
        }
        let out = tmp.join(rel);
        if f.is_dir() {
            let _ = std::fs::create_dir_all(&out);
            continue;
        }
        if let Some(parent) = out.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut w = std::fs::File::create(&out).map_err(|e| format!("файл: {e}"))?;
        std::io::copy(&mut f, &mut w).map_err(|e| format!("запись: {e}"))?;
    }

    if !tmp.join("manifest.json").exists() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err("в архиве нет manifest.json".into());
    }
    let _ = std::fs::remove_dir_all(dest);
    if let Some(parent) = dest.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::rename(&tmp, dest).is_err() {
        copy_dir(&tmp, dest)?;
        let _ = std::fs::remove_dir_all(&tmp);
    }
    Ok(dest.to_path_buf())
}

fn install_extension_from_store(id: &str) -> Result<PathBuf, String> {
    install_extension_to(id, &extensions_dir().join(id))
}

fn debug_log(msg: &str) {
    use std::io::Write;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = data_dir().join("debug.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "[{ts}] {msg}");
    }
}

// ── Регистрация браузера в Windows (HKCU, без админа) ──────────────────

fn reg_add(args: &[&str]) {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("reg")
        .args(args)
        .creation_flags(0x08000000)
        .status();
}

fn register_as_browser() {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    if exe.is_empty() {
        return;
    }
    let icon = format!("{exe},0");
    let open_cmd = format!("\"{exe}\"");
    let doc_cmd = format!("\"{exe}\" \"%1\"");
    let base = r"HKCU\Software\Clients\StartMenuInternet\RustBrowser";
    let caps = format!("{base}\\Capabilities");

    reg_add(&["add", base, "/ve", "/t", "REG_SZ", "/d", "Rust Browser", "/f"]);
    reg_add(&["add", &format!("{base}\\DefaultIcon"), "/ve", "/t", "REG_SZ", "/d", &icon, "/f"]);
    reg_add(&["add", &format!("{base}\\shell\\open\\command"), "/ve", "/t", "REG_SZ", "/d", &open_cmd, "/f"]);
    reg_add(&["add", &caps, "/v", "ApplicationName", "/t", "REG_SZ", "/d", "Rust Browser", "/f"]);
    reg_add(&[
        "add",
        &caps,
        "/v",
        "ApplicationDescription",
        "/t",
        "REG_SZ",
        "/d",
        "Rust Browser — локальный браузер на Rust и WebView2",
        "/f",
    ]);
    reg_add(&["add", &caps, "/v", "ApplicationIcon", "/t", "REG_SZ", "/d", &icon, "/f"]);
    reg_add(&["add", &format!("{caps}\\URLAssociations"), "/v", "http", "/t", "REG_SZ", "/d", "RustBrowser.html", "/f"]);
    reg_add(&["add", &format!("{caps}\\URLAssociations"), "/v", "https", "/t", "REG_SZ", "/d", "RustBrowser.html", "/f"]);
    reg_add(&["add", &format!("{caps}\\FileAssociations"), "/v", ".html", "/t", "REG_SZ", "/d", "RustBrowser.html", "/f"]);
    reg_add(&["add", &format!("{caps}\\FileAssociations"), "/v", ".htm", "/t", "REG_SZ", "/d", "RustBrowser.html", "/f"]);

    let prog = r"HKCU\Software\Classes\RustBrowser.html";
    reg_add(&["add", prog, "/ve", "/t", "REG_SZ", "/d", "Rust Browser Document", "/f"]);
    reg_add(&["add", &format!("{prog}\\DefaultIcon"), "/ve", "/t", "REG_SZ", "/d", &icon, "/f"]);
    reg_add(&["add", &format!("{prog}\\shell\\open\\command"), "/ve", "/t", "REG_SZ", "/d", &doc_cmd, "/f"]);
    reg_add(&[
        "add",
        r"HKCU\Software\RegisteredApplications",
        "/v",
        "RustBrowser",
        "/t",
        "REG_SZ",
        "/d",
        r"Software\Clients\StartMenuInternet\RustBrowser\Capabilities",
        "/f",
    ]);
}

fn webview_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("RB_DATA_DIR") {
        if !custom.trim().is_empty() {
            let dir = PathBuf::from(custom).join("WebView2");
            let _ = std::fs::create_dir_all(&dir);
            return dir;
        }
    }
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| data_dir());
    let dir = base.join("RustBrowser").join("WebView2");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[derive(Serialize, Deserialize, Default)]
struct SessionData {
    tabs: Vec<SessionTab>,
    active: usize,
    #[serde(default)]
    search: SearchEngine,
    #[serde(default = "default_true")]
    autofill: bool,
    #[serde(default = "default_true")]
    memory_saver: bool,
}

#[derive(Serialize, Debug, Clone)]
struct SessionTab {
    url: String,
    pinned: bool,
}

// Обратная совместимость: старые сессии хранят tabs как массив строк.
impl<'de> Deserialize<'de> for SessionTab {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Str(String),
            Obj {
                url: String,
                #[serde(default)]
                pinned: bool,
            },
        }
        Ok(match Repr::deserialize(d)? {
            Repr::Str(url) => SessionTab { url, pinned: false },
            Repr::Obj { url, pinned } => SessionTab { url, pinned },
        })
    }
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Default, Debug)]
#[serde(rename_all = "lowercase")]
enum SearchEngine {
    Yandex,
    #[default]
    Google,
}

impl SearchEngine {
    fn label(self) -> &'static str {
        match self {
            SearchEngine::Yandex => "yandex",
            SearchEngine::Google => "google",
        }
    }

    fn search_url(self, query: &str) -> String {
        match self {
            SearchEngine::Yandex => format!("https://yandex.ru/search/?text={}", percent_encode(query)),
            SearchEngine::Google => format!("https://www.google.com/search?q={}", percent_encode(query)),
        }
    }
}

fn load_session() -> SessionData {
    std::fs::read_to_string(session_path())
        .ok()
        .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default()
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn is_probably_url(t: &str) -> bool {
    if t.contains(' ') || t.contains('"') {
        return false;
    }
    let host = t.split('/').next().unwrap_or("");
    if host.eq_ignore_ascii_case("localhost") || host.starts_with("localhost:") {
        return true;
    }
    // IPv4 / IPv6 в скобках
    let bare = host.split(':').next().unwrap_or(host);
    if bare.chars().all(|c| c.is_ascii_digit() || c == '.') && bare.matches('.').count() == 3 {
        return true;
    }
    host.contains('.')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':' || c == '[' || c == ']')
        && !host.starts_with('.')
        && !host.ends_with('.')
}

fn resolve_input(raw: &str, engine: SearchEngine) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("file://") || lower.starts_with("about:") {
        return Some(t.to_string());
    }
    if is_probably_url(t) {
        return Some(format!("https://{}", t));
    }
    Some(engine.search_url(t))
}

impl App {
    fn layout(&mut self) {
        let scale = self.window.scale_factor();
        let size = self.window.inner_size();
        let w = (size.width as f64 / scale).max(1.0);
        let h = (size.height as f64 / scale).max(1.0);
        if self.page_fullscreen {
            // Видео на весь экран: панель скрыта, контент занимает всё окно.
            let _ = self.chrome.set_bounds(make_rect(0.0, 0.0, w, 1.0));
            for tab in &self.tabs {
                if let Some(wv) = &tab.webview {
                    let _ = wv.set_bounds(make_rect(0.0, 0.0, w, h));
                }
            }
            return;
        }
        let _ = self.chrome.set_bounds(make_rect(0.0, 0.0, w, CHROME_H));
        let content_h = (h - CHROME_H).max(1.0);
        for tab in &self.tabs {
            if let Some(wv) = &tab.webview {
                let _ = wv.set_bounds(make_rect(0.0, CHROME_H, w, content_h));
            }
        }
        if self.dl_open {
            let (bx, by, bw, bh) = self.dl_bubble_rect();
            if let Some(wv) = &self.dl_bubble {
                let _ = wv.set_bounds(make_rect(bx, by, bw, bh));
            }
            self.style_dl_bubble();
        }
    }

    fn set_page_fullscreen(&mut self, on: bool) {
        if self.page_fullscreen == on {
            return;
        }
        self.page_fullscreen = on;
        if on {
            self.hide_dl_bubble();
            let _ = self.chrome.set_visible(false);
            self.window
                .set_fullscreen(Some(tao::window::Fullscreen::Borderless(None)));
        } else {
            self.window.set_fullscreen(None);
            let _ = self.chrome.set_visible(true);
        }
        self.layout();
    }

    fn tab_mut(&mut self, id: u64) -> Option<&mut Tab> {
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    fn tab(&self, id: u64) -> Option<&Tab> {
        self.tabs.iter().find(|t| t.id == id)
    }

    fn build_webview(&mut self, id: u64, init: &TabInit) -> Option<WebView> {
        let p_ipc = self.proxy.clone();
        let p_title = self.proxy.clone();
        let p_load = self.proxy.clone();
        let p_nav = self.proxy.clone();
        let p_new = self.proxy.clone();
        let p_dl1 = self.proxy.clone();
        let p_dl2 = self.proxy.clone();

        let mut builder = WebViewBuilder::new_with_web_context(&mut self.web_context)
            .with_bounds(make_rect(0.0, CHROME_H, 100.0, 100.0))
            .with_initialization_script(CONTENT_INIT_JS)
            .with_additional_browser_args(webview_args())
            .with_browser_extensions_enabled(true)
            .with_extensions_path(extensions_dir())
            .with_clipboard(true)
            .with_devtools(true)
            .with_ipc_handler(move |req| {
                let _ = p_ipc.send_event(UserEvent::ContentIpc(id, req.body().clone()));
            })
            .with_document_title_changed_handler(move |title| {
                let _ = p_title.send_event(UserEvent::Title(id, title));
            })
            .with_on_page_load_handler(move |ev, url| {
                let finished = matches!(ev, PageLoadEvent::Finished);
                let _ = p_load.send_event(UserEvent::Load(id, finished, url));
            })
            .with_navigation_handler(move |url| {
                let _ = p_nav.send_event(UserEvent::Nav(id, url));
                true
            })
            .with_new_window_req_handler(move |url, _features| {
                let _ = p_new.send_event(UserEvent::NewWindow(url));
                wry::NewWindowResponse::Deny
            })
            .with_download_started_handler(move |url, path| {
                let _ = p_dl1.send_event(UserEvent::DownloadStarted(
                    id,
                    url,
                    path.display().to_string(),
                ));
                true
            })
            .with_download_completed_handler(move |url, path, ok| {
                let _ = p_dl2.send_event(UserEvent::DownloadDone(
                    id,
                    url,
                    path.map(|p| p.display().to_string()),
                    ok,
                ));
            });

        builder = match init {
            TabInit::Url(u) => builder.with_url(u.clone()),
            TabInit::Page(html) => builder.with_html(*html),
        };

        match builder.build_as_child(&self.window) {
            Ok(wv) => {
                let _ = wv.set_visible(false);
                Some(wv)
            }
            Err(e) => {
                eprintln!("[rust-browser] не удалось создать WebView: {e}");
                debug_log(&format!("create webview failed: {e}"));
                None
            }
        }
    }

    fn open_tab(&mut self, init: TabInit, settings: bool, activate: bool) {
        let id = self.next_id;
        self.next_id += 1;
        let internal = matches!(&init, TabInit::Page(_));
        let initial_url = match &init {
            TabInit::Url(u) => u.clone(),
            TabInit::Page(_) => String::new(),
        };
        let webview = self.build_webview(id, &init);

        self.tabs.push(Tab {
            id,
            webview,
            init,
            title: if internal { "Новая вкладка".to_string() } else { String::new() },
            url: initial_url,
            loading: internal,
            internal,
            settings,
            downloads: false,
            pinned: false,
            last_active: std::time::Instant::now(),
        });
        let idx = self.tabs.len() - 1;
        if activate {
            self.activate(idx);
        } else {
            self.layout();
        }
    }

    fn open_settings_tab(&mut self) {
        if let Some(idx) = self.tabs.iter().position(|t| t.settings) {
            self.activate(idx);
            return;
        }
        self.open_tab(TabInit::Page(SETTINGS_PAGE), true, true);
    }

    fn settings_snapshot(&self) -> Value {
        let browsers: Vec<Value> = passwords::browser_dirs()
            .iter()
            .map(|(key, label, dir)| {
                json!({
                    "key": key,
                    "label": label,
                    "found": dir.join("Default").join("Login Data").exists(),
                })
            })
            .collect();
        let vault: Vec<Value> = self
            .vault
            .entries
            .iter()
            .map(|e| json!({ "host": e.host, "username": e.username }))
            .collect();
        json!({
            "search": self.search.label(),
            "autofill": self.autofill,
            "memorySaver": self.memory_saver,
            "vaultCount": self.vault.count(),
            "vault": vault,
            "browsers": browsers,
            "extensions": extensions_snapshot(),
            "extensionsPath": extensions_dir().to_string_lossy().to_string(),
            "catalog": EXTENSION_CATALOG
                .iter()
                .map(|(id, name, desc)| json!({
                    "id": id,
                    "name": name,
                    "desc": desc,
                    "installed": extensions_dir().join(id).join("manifest.json").exists(),
                }))
                .collect::<Vec<_>>(),
            "version": env!("CARGO_PKG_VERSION"),
        })
    }

    fn reply_settings(&self, tab_id: u64) {
        if let Some(wv) = self.tab(tab_id).and_then(|t| t.webview.as_ref()) {
            let payload = self.settings_snapshot();
            let js = format!("window.__rs && window.__rs.apply({payload});");
            let _ = wv.evaluate_script(&js);
        }
    }

    fn reply_settings_result(&self, tab_id: u64, message: &str) {
        if let Some(wv) = self.tab(tab_id).and_then(|t| t.webview.as_ref()) {
            let js = format!(
                "window.__rs && window.__rs.result({});",
                json!({ "message": message })
            );
            let _ = wv.evaluate_script(&js);
        }
    }

    fn downloads_snapshot(&self) -> Value {
        let folder = downloads_dir();
        let items: Vec<Value> = self
            .downloads
            .iter()
            .rev()
            .map(|d| {
                let missing =
                    d.done && d.ok && (d.path.is_empty() || !std::path::Path::new(&d.path).exists());
                json!({
                    "name": d.name,
                    "path": d.path,
                    "url": d.url,
                    "done": d.done,
                    "ok": d.ok,
                    "size": d.size,
                    "total": d.total,
                    "speed": d.speed.round() as u64,
                    "missing": missing,
                })
            })
            .collect();
        json!({ "downloads": items, "folder": folder })
    }

    fn reply_downloads(&self, tab_id: u64) {
        if let Some(wv) = self.tab(tab_id).and_then(|t| t.webview.as_ref()) {
            let payload = self.downloads_snapshot();
            let js = format!("window.__dl && window.__dl.apply({payload});");
            let _ = wv.evaluate_script(&js);
        }
    }

    fn open_downloads_tab(&mut self) {
        if let Some(idx) = self.tabs.iter().position(|t| t.downloads) {
            self.activate(idx);
            return;
        }
        self.open_tab(TabInit::Page(DOWNLOADS_PAGE), false, true);
        if let Some(t) = self.tabs.last_mut() {
            t.downloads = true;
        }
    }

    fn notify_downloads(&self) {
        if let Some(t) = self.tabs.iter().find(|t| t.downloads) {
            self.reply_downloads(t.id);
        }
    }

    // ── «Облачко» загрузок (попап под кнопкой ↓) ───────────────────────

    fn dl_bubble_size(&self) -> (f64, f64) {
        let rows = self.downloads.len().min(DLB_MAX_ROWS);
        let content = if rows == 0 { DLB_EMPTY } else { rows as f64 * DLB_ROW };
        (DLB_W, content + DLB_CHROME)
    }

    fn resize_dl_bubble(&self) {
        if !self.dl_open {
            return;
        }
        let (x, y, w, h) = self.dl_bubble_rect();
        if let Some(wv) = &self.dl_bubble {
            let _ = wv.set_bounds(make_rect(x, y, w, h));
        }
        self.style_dl_bubble();
    }

    fn dl_bubble_rect(&self) -> (f64, f64, f64, f64) {
        let scale = self.window.scale_factor().max(0.1);
        let size = self.window.inner_size();
        let w = (size.width as f64 / scale).max(1.0);
        let (mut bw, bh) = self.dl_bubble_size();
        bw = bw.min((w - 12.0).max(240.0));
        // Правый край — под кнопкой ↓ (справа от неё ещё ⚙ и отступ панели).
        let x = (w - 48.0 - bw).max(6.0);
        (x, CHROME_H + 8.0, bw, bh)
    }

    fn ensure_dl_bubble(&mut self) -> bool {
        if self.dl_bubble.is_some() {
            return true;
        }
        let (x, y, w, h) = self.dl_bubble_rect();
        let proxy = self.proxy.clone();
        let builder = WebViewBuilder::new_with_web_context(&mut self.web_context)
            .with_bounds(make_rect(x, y, w, h))
            .with_html(DL_BUBBLE_PAGE)
            .with_additional_browser_args(webview_args())
            .with_browser_extensions_enabled(true)
            .with_extensions_path(extensions_dir())
            .with_devtools(true)
            .with_ipc_handler(move |req| {
                let _ = proxy.send_event(UserEvent::DlIpc(req.body().clone()));
            });
        match builder.build_as_child(&self.window) {
            Ok(wv) => {
                let _ = wv.set_visible(false);
                self.dl_bubble = Some(wv);
                debug_log("downloads bubble: created");
                true
            }
            Err(e) => {
                debug_log(&format!("downloads bubble: create failed: {e}"));
                false
            }
        }
    }

    /// Скруглённые углы и подъём над контентными webview.
    fn style_dl_bubble(&self) {
        let Some(wv) = &self.dl_bubble else { return };
        #[link(name = "user32")]
        extern "system" {
            fn SetWindowPos(hwnd: *mut std::ffi::c_void, after: *mut std::ffi::c_void, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
            fn SetWindowRgn(hwnd: *mut std::ffi::c_void, rgn: *mut std::ffi::c_void, redraw: i32) -> i32;
        }
        #[link(name = "gdi32")]
        extern "system" {
            fn CreateRoundRectRgn(x1: i32, y1: i32, x2: i32, y2: i32, w: i32, h: i32) -> *mut std::ffi::c_void;
        }
        let scale = self.window.scale_factor().max(0.1);
        let (_, _, bw, bh) = self.dl_bubble_rect();
        let hwnd = wv.hwnd().0 as *mut std::ffi::c_void;
        let pw = (bw * scale).round() as i32;
        let ph = (bh * scale).round() as i32;
        let rad = (24.0 * scale).round() as i32; // диаметр эллипса = радиус 12px
        unsafe {
            let rgn = CreateRoundRectRgn(0, 0, pw + 1, ph + 1, rad, rad);
            if !rgn.is_null() {
                SetWindowRgn(hwnd, rgn, 1);
            }
            // HWND_TOP без изменения позиции/размера.
            SetWindowPos(hwnd, std::ptr::null_mut(), 0, 0, 0, 0, 0x1 | 0x2 | 0x10);
        }
    }

    fn reply_dl_bubble(&self) {
        if let Some(wv) = &self.dl_bubble {
            let payload = self.downloads_snapshot();
            let js = format!("window.__dl && window.__dl.apply({payload});");
            let _ = wv.evaluate_script(&js);
        }
    }

    fn show_dl_bubble(&mut self, focus: bool) {
        if !self.ensure_dl_bubble() {
            return;
        }
        let (x, y, w, h) = self.dl_bubble_rect();
        if let Some(wv) = &self.dl_bubble {
            let _ = wv.set_bounds(make_rect(x, y, w, h));
            let _ = wv.set_visible(true);
        }
        self.dl_open = true;
        self.style_dl_bubble();
        self.reply_dl_bubble();
        if focus {
            if let Some(wv) = &self.dl_bubble {
                let _ = wv.focus();
            }
        }
        self.push_state();
    }

    fn hide_dl_bubble(&mut self) {
        if !self.dl_open {
            return;
        }
        if let Some(wv) = &self.dl_bubble {
            let _ = wv.set_visible(false);
        }
        self.dl_open = false;
        if let Some(wv) = self.tabs.get(self.active).and_then(|t| t.webview.as_ref()) {
            let _ = wv.focus();
        }
        self.push_state();
    }

    fn toggle_dl_bubble(&mut self) {
        if self.dl_open {
            self.hide_dl_bubble();
        } else {
            self.show_dl_bubble(true);
        }
    }

    fn ensure_dl_watcher(&mut self) {
        if self.dl_watching {
            return;
        }
        self.dl_watching = true;
        let proxy = self.proxy.clone();
        let active = self.dl_active.clone();
        std::thread::spawn(move || {
            while active.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(700));
                if proxy.send_event(UserEvent::DlTick).is_err() {
                    return;
                }
            }
            let _ = proxy.send_event(UserEvent::DlWatchEnd);
        });
    }

    /// Обновляет размеры/скорость активных загрузок; true — если ещё качается.
    fn update_dl_sizes(&mut self) -> bool {
        let now = std::time::Instant::now();
        let mut any = false;
        for d in self.downloads.iter_mut().filter(|d| !d.done) {
            any = true;
            let s = dl_file_size(&d.path);
            let dt = now.duration_since(d.last_at).as_secs_f64();
            if dt >= 0.25 {
                if s >= d.size {
                    d.speed = (s - d.size) as f64 / dt;
                }
                d.size = s;
                d.last_at = now;
            }
        }
        any
    }

    fn save_vault(&self) {
        let _ = passwords::save_vault(&vault_path(), &self.vault);
    }

    fn activate(&mut self, idx: usize) {
        if idx >= self.tabs.len() {
            return;
        }
        self.hide_dl_bubble();
        if self.page_fullscreen {
            self.set_page_fullscreen(false);
        }
        self.active = idx;
        // «Спящая» вкладка: пересоздаём webview при возврате.
        if self.tabs[idx].webview.is_none() {
            let id = self.tabs[idx].id;
            let init = self.tabs[idx].init.clone();
            debug_log(&format!("memory_saver: restore tab {id}"));
            let wv = self.build_webview(id, &init);
            self.tabs[idx].webview = wv;
        }
        for (i, tab) in self.tabs.iter().enumerate() {
            if let Some(wv) = &tab.webview {
                let _ = wv.set_visible(i == idx);
            }
        }
        if let Some(wv) = self.tabs.get(idx).and_then(|t| t.webview.as_ref()) {
            let _ = wv.focus();
        }
        self.tabs[idx].last_active = std::time::Instant::now();
        self.layout();
        self.push_state();
        self.sync_title();
        self.save_session();
    }

    /// Периодическая оптимизация памяти: выгружает webview давно неактивных вкладок.
    fn on_tick(&mut self) {
        if !self.memory_saver || self.tabs.len() < 2 {
            return;
        }
        let idle = std::env::var("RB_TAB_IDLE_SECS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map(std::time::Duration::from_secs)
            .unwrap_or_else(|| std::time::Duration::from_secs(600));
        let now = std::time::Instant::now();
        let active = self.active;
        let mut discarded = 0usize;
        for i in 0..self.tabs.len() {
            if i == active {
                continue;
            }
            let tab = &mut self.tabs[i];
            if tab.settings || tab.loading || tab.webview.is_none() {
                continue;
            }
            if now.duration_since(tab.last_active) < idle {
                continue;
            }
            if let Some(wv) = tab.webview.take() {
                let _ = wv.set_visible(false);
                tab.loading = false;
                drop(wv);
                discarded += 1;
            }
        }
        if discarded > 0 {
            debug_log(&format!("memory_saver: discarded {discarded} tab(s)"));
            self.push_state();
        }
    }

    fn close_tab(&mut self, id: Option<u64>) {
        let idx = match id {
            Some(id) => self.tabs.iter().position(|t| t.id == id),
            None => Some(self.active),
        };
        let Some(idx) = idx else { return };
        let tab = self.tabs.remove(idx);
        if let Some(wv) = &tab.webview {
            let _ = wv.set_visible(false);
        }
        drop(tab);
        if self.tabs.is_empty() {
            self.open_tab(TabInit::Page(START_PAGE), false, true);
            return;
        }
        let new_active = if idx < self.active {
            self.active - 1
        } else {
            idx.min(self.tabs.len() - 1)
        };
        self.activate(new_active);
    }

    fn set_pinned(&mut self, id: u64, pinned: bool) {
        let Some(idx) = self.tabs.iter().position(|t| t.id == id) else { return };
        if self.tabs[idx].pinned == pinned {
            return;
        }
        let active_id = self.tabs.get(self.active).map(|t| t.id).unwrap_or(id);
        self.tabs[idx].pinned = pinned;
        let tab = self.tabs.remove(idx);
        // Закреплённые всегда слева: вставляем после блока закреплённых.
        let insert_at = self.tabs.iter().take_while(|t| t.pinned).count();
        self.tabs.insert(insert_at, tab);
        self.active = self.tabs.iter().position(|t| t.id == active_id).unwrap_or(0);
        self.activate(self.active);
    }

    fn duplicate_tab(&mut self, id: u64) {
        let Some(tab) = self.tab(id) else { return };
        if tab.internal || tab.url.is_empty() {
            return;
        }
        let url = tab.url.clone();
        self.open_tab(TabInit::Url(url), false, true);
    }

    fn close_others(&mut self, id: u64) {
        if !self.tabs.iter().any(|t| t.id == id) {
            return;
        }
        // «Закрыть остальные» не трогает закреплённые вкладки.
        self.tabs.retain(|t| t.id == id || t.pinned);
        if let Some(pos) = self.tabs.iter().position(|t| t.id == id) {
            self.activate(pos);
        }
    }

    fn navigate_active(&mut self, url: &str) {
        if let Some(tab) = self.tabs.get_mut(self.active) {
            tab.internal = false;
            tab.url = url.to_string();
            tab.loading = true;
            if let Some(wv) = &tab.webview {
                let _ = wv.load_url(url);
            }
        }
        self.push_state();
        self.save_session();
    }

    fn eval_active(&self, js: &str) {
        if let Some(wv) = self.tabs.get(self.active).and_then(|t| t.webview.as_ref()) {
            let _ = wv.evaluate_script(js);
        }
    }

    fn reload_active(&mut self) {
        if let Some(tab) = self.tabs.get_mut(self.active) {
            tab.loading = true;
            if let Some(wv) = &tab.webview {
                if tab.internal {
                    let _ = wv.load_html(START_PAGE);
                } else {
                    let _ = wv.reload();
                }
            }
        }
        self.push_state();
    }

    fn home_active(&mut self) {
        if let Some(tab) = self.tabs.get_mut(self.active) {
            tab.internal = true;
            tab.url.clear();
            tab.title = "Новая вкладка".to_string();
            tab.loading = true;
            if let Some(wv) = &tab.webview {
                let _ = wv.load_html(START_PAGE);
            }
        }
        self.push_state();
        self.sync_title();
        self.save_session();
    }

    fn cycle_tab(&mut self) {
        if self.tabs.len() > 1 {
            self.activate((self.active + 1) % self.tabs.len());
        }
    }

    fn sync_title(&self) {
        let title = self
            .tabs
            .get(self.active)
            .map(|t| t.title.trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| DEFAULT_TITLE.to_string());
        let full = if title == DEFAULT_TITLE { title } else { format!("{title} — {DEFAULT_TITLE}") };
        self.window.set_title(&full);
    }

    fn save_session(&self) {
        let data = SessionData {
            tabs: self
                .tabs
                .iter()
                .map(|t| SessionTab { url: t.url.clone(), pinned: t.pinned })
                .collect(),
            active: self.active,
            search: self.search,
            autofill: self.autofill,
            memory_saver: self.memory_saver,
        };
        if let Ok(s) = serde_json::to_string(&data) {
            let _ = std::fs::write(session_path(), s);
        }
    }

    fn push_state(&self) {
        if !self.chrome_ready {
            return;
        }
        let tabs: Vec<Value> = self
            .tabs
            .iter()
            .map(|t| {
                json!({
                    "id": t.id,
                    "title": if t.title.is_empty() { "Новая вкладка" } else { t.title.as_str() },
                    "url": t.url,
                    "loading": t.loading,
                    "pinned": t.pinned,
                })
            })
            .collect();
        let active = self.tabs.get(self.active);
        let active_wv = active.and_then(|t| t.webview.as_ref());
        let payload = json!({
            "tabs": tabs,
            "active": self.active,
            "url": active.map(|t| t.url.clone()).unwrap_or_default(),
            "loading": active.map(|t| t.loading).unwrap_or(false),
            "canBack": active_wv.map(|w| w.can_go_back().unwrap_or(false)).unwrap_or(false),
            "canForward": active_wv.map(|w| w.can_go_forward().unwrap_or(false)).unwrap_or(false),
            "search": self.search.label(),
            "dlOpen": self.dl_open,
            "dlActive": self.downloads.iter().any(|d| !d.done),
        });
        let js = format!("window.__rb && window.__rb.apply({payload});");
        let _ = self.chrome.evaluate_script(&js);
    }
}

#[derive(Clone, Copy)]
enum CmdSource {
    Chrome,
    Tab(u64),
    Bubble,
}

fn settings_tab(app: &App, source: CmdSource) -> Option<u64> {
    match source {
        CmdSource::Tab(id) => app.tab(id).filter(|t| t.settings).map(|t| t.id),
        CmdSource::Chrome | CmdSource::Bubble => None,
    }
}

fn page_tab(app: &App, source: CmdSource) -> Option<u64> {
    match source {
        CmdSource::Tab(id) => app.tab(id).filter(|t| !t.internal).map(|t| t.id),
        CmdSource::Chrome | CmdSource::Bubble => None,
    }
}

fn downloads_tab(app: &App, source: CmdSource) -> Option<u64> {
    match source {
        CmdSource::Tab(id) => app.tab(id).filter(|t| t.downloads).map(|t| t.id),
        CmdSource::Chrome | CmdSource::Bubble => None,
    }
}

fn handle_cmd(app: &mut App, v: &Value, source: CmdSource) {
    let cmd = v.get("cmd").and_then(|c| c.as_str()).unwrap_or("");
    match cmd {
        "new_tab" => {
            let u = v.get("url").and_then(|x| x.as_str()).unwrap_or("");
            let url = if u.trim().is_empty() { None } else { resolve_input(u, app.search) };
            match url {
                Some(u) => app.open_tab(TabInit::Url(u), false, true),
                None => app.open_tab(TabInit::Page(START_PAGE), false, true),
            }
        }
        "close_tab" => match source {
            CmdSource::Chrome => {
                let id = v.get("id").and_then(|x| x.as_u64());
                app.close_tab(id);
            }
            // Со страницы можно закрыть только свою (активную) вкладку.
            CmdSource::Tab(_) => app.close_tab(None),
            CmdSource::Bubble => {}
        },
        "pin_tab" => {
            if matches!(source, CmdSource::Chrome) {
                let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                let pinned = v.get("pinned").and_then(|x| x.as_bool()).unwrap_or(false);
                app.set_pinned(id, pinned);
            }
        }
        "duplicate_tab" => {
            if matches!(source, CmdSource::Chrome) {
                let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                app.duplicate_tab(id);
            }
        }
        "close_others" => {
            if matches!(source, CmdSource::Chrome) {
                let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                app.close_others(id);
            }
        }
        "make_default" => {
            if let Some(id) = settings_tab(app, source) {
                register_as_browser();
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new("explorer.exe")
                    .arg("ms-settings:defaultapps")
                    .creation_flags(0x08000000)
                    .spawn();
                app.reply_settings_result(
                    id,
                    "Rust Browser зарегистрирован. Выбери его в «Веб-браузер» в открывшихся настройках Windows",
                );
            }
        }
        "open_extensions_dir" => {
            if let Some(id) = settings_tab(app, source) {
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new("explorer.exe")
                    .arg(extensions_dir())
                    .creation_flags(0x08000000)
                    .spawn();
                app.reply_settings_result(id, "Открыл папку расширений. После установки перезапусти браузер");
            }
        }
        "refresh_extensions" => {
            if let Some(id) = settings_tab(app, source) {
                app.reply_settings(id);
                app.reply_settings_result(id, "Список обновлён (загрузка — при следующем запуске)");
            }
        }
        "install_extension" => {
            if let Some(tab_id) = settings_tab(app, source) {
                let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let known = EXTENSION_CATALOG.iter().find(|(cid, _, _)| *cid == id);
                if let Some((cid, name, _)) = known {
                    let cid = cid.to_string();
                    let name = name.to_string();
                    let proxy = app.proxy.clone();
                    debug_log(&format!("install extension {cid}"));
                    std::thread::spawn(move || {
                        let res = install_extension_from_store(&cid).map(|_| ()).map_err(|e| e);
                        let _ = proxy.send_event(UserEvent::InstallDone(tab_id, name, res));
                    });
                } else {
                    app.reply_settings_result(tab_id, "Неизвестное расширение");
                }
            }
        }
        "restart_app" => {
            if settings_tab(app, source).is_some() {
                let exe = std::env::current_exe()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new("cmd.exe")
                    .arg("/c")
                    .arg(format!("timeout /t 2 /nobreak >nul & start \"\" \"{exe}\""))
                    .creation_flags(0x08000000)
                    .spawn();
                let _ = app.proxy.send_event(UserEvent::ExitNow);
            }
        }
        "switch_tab" => {
            let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
            if let Some(idx) = app.tabs.iter().position(|t| t.id == id) {
                app.activate(idx);
            }
        }
        "navigate" => {
            let text = v.get("url").and_then(|x| x.as_str()).unwrap_or("");
            if let Some(url) = resolve_input(text, app.search) {
                app.navigate_active(&url);
            }
        }
        "back" => app.eval_active("history.back()"),
        "forward" => app.eval_active("history.forward()"),
        "reload" => app.reload_active(),
        "stop" => app.eval_active("window.stop()"),
        "home" => app.home_active(),
        "cycle_tab" => app.cycle_tab(),
        "focus_addr" => {
            let _ = app.chrome.focus();
            let _ = app.chrome.evaluate_script("window.__rb && window.__rb.focusAddr();");
        }
        "open_settings" => app.open_settings_tab(),
        "close_settings" => {
            if let CmdSource::Tab(id) = source {
                app.close_tab(Some(id));
            }
        }
        "get_settings" => {
            if let Some(id) = settings_tab(app, source) {
                app.reply_settings(id);
            }
        }
        "set_autofill" => {
            if let Some(id) = settings_tab(app, source) {
                app.autofill = v.get("on").and_then(|x| x.as_bool()).unwrap_or(app.autofill);
                app.save_session();
                app.reply_settings(id);
                let msg = if app.autofill { "Автозаполнение включено" } else { "Автозаполнение выключено" };
                app.reply_settings_result(id, msg);
            }
        }
        "set_memory_saver" => {
            if let Some(id) = settings_tab(app, source) {
                app.memory_saver = v.get("on").and_then(|x| x.as_bool()).unwrap_or(app.memory_saver);
                app.save_session();
                app.reply_settings(id);
                let msg = if app.memory_saver {
                    "Экономия памяти включена"
                } else {
                    "Экономия памяти выключена"
                };
                app.reply_settings_result(id, msg);
            }
        }
        "import_browser" => {
            if let Some(id) = settings_tab(app, source) {
                let key = v.get("browser").and_then(|x| x.as_str()).unwrap_or("");
                let report = passwords::import_browser(key);
                let total = report.credentials.len();
                let mut added = 0usize;
                for c in report.credentials {
                    if app.vault.add_or_update(c) {
                        added += 1;
                    }
                }
                app.save_vault();
                let message = if !report.db_found {
                    "Профиль браузера не найден".to_string()
                } else if report.key_missing {
                    "Не удалось прочитать ключ шифрования браузера".to_string()
                } else if total == 0 && report.skipped > 0 {
                    format!(
                        "Ничего не расшифровано: {} записей защищены App-Bound (v20). Используйте экспорт CSV",
                        report.skipped
                    )
                } else {
                    format!("Импортировано {} (новых {}), не расшифровано {}", total, added, report.skipped)
                };
                app.reply_settings(id);
                app.reply_settings_result(id, &message);
            }
        }
        "import_csv" => {
            if let Some(id) = settings_tab(app, source) {
                let csv = v.get("csv").and_then(|x| x.as_str()).unwrap_or("");
                let parsed = passwords::parse_password_file(csv);
                let total = parsed.len();
                let mut added = 0usize;
                for c in parsed {
                    if app.vault.add_or_update(c) {
                        added += 1;
                    }
                }
                app.save_vault();
                let message = if total == 0 {
                    "В файле не найдено строк с URL и паролем".to_string()
                } else {
                    format!("Импортировано из файла {} (новых {})", total, added)
                };
                app.reply_settings(id);
                app.reply_settings_result(id, &message);
            }
        }
        "clear_vault" => {
            if let Some(id) = settings_tab(app, source) {
                app.vault.clear();
                app.save_vault();
                app.reply_settings(id);
                app.reply_settings_result(id, "Все сохранённые пароли удалены");
            }
        }
        "list_vault" => {
            if let Some(id) = settings_tab(app, source) {
                app.reply_settings(id);
            }
        }
        "reveal_pw" => {
            if let Some(id) = settings_tab(app, source) {
                let index = v.get("index").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                if let Some(entry) = app.vault.entries.get(index) {
                    let pw = serde_json::to_string(&entry.password).unwrap_or_default();
                    let user = serde_json::to_string(&entry.username).unwrap_or_default();
                    let js = format!("window.__rs && window.__rs.reveal({index}, {user}, {pw});");
                    if let Some(wv) = app.tab(id).and_then(|t| t.webview.as_ref()) {
                        let _ = wv.evaluate_script(&js);
                    }
                }
            }
        }
        "delete_cred" => {
            if let Some(id) = settings_tab(app, source) {
                let index = v.get("index").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                if index < app.vault.entries.len() {
                    let removed = app.vault.entries.remove(index);
                    app.save_vault();
                    app.reply_settings(id);
                    app.reply_settings_result(id, &format!("Пароль для {} удалён", removed.host));
                }
            }
        }
        "add_cred" => {
            if let Some(id) = settings_tab(app, source) {
                let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let username = v.get("username").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let password = v.get("password").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let host = passwords::normalize_host(&host);
                if host.is_empty() || password.is_empty() {
                    app.reply_settings_result(id, "Нужен сайт и пароль");
                } else if app.vault.add_or_update(Credential { host, username, password }) {
                    app.save_vault();
                    app.reply_settings(id);
                    app.reply_settings_result(id, "Пароль добавлен");
                } else {
                    app.save_vault();
                    app.reply_settings(id);
                    app.reply_settings_result(id, "Пароль обновлён");
                }
            }
        }
        "creds_info" => {
            if !app.autofill {
                return;
            }
            if let Some(id) = page_tab(app, source) {
                let Some(url) = app.tab(id).map(|t| t.url.clone()) else { return };
                let creds = app.vault.for_host(&url);
                debug_log(&format!(
                    "creds_info tab={id} url={url} count={}",
                    creds.len()
                ));
                let list: Vec<Value> = creds
                    .iter()
                    .enumerate()
                    .map(|(i, c)| json!({ "u": c.username, "i": i }))
                    .collect();
                if let Some(wv) = app.tab(id).and_then(|t| t.webview.as_ref()) {
                    let js = format!("window.__rbPw && window.__rbPw.show({});", Value::Array(list));
                    let _ = wv.evaluate_script(&js);
                }
            }
        }
        "fill_pw" => {
            if let Some(id) = page_tab(app, source) {
                let index = v.get("index").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                let Some(url) = app.tab(id).map(|t| t.url.clone()) else { return };
                let creds = app.vault.for_host(&url);
                debug_log(&format!("fill_pw tab={id} index={index} found={}", creds.get(index).is_some()));
                if let Some(c) = creds.get(index) {
                    if let Some(wv) = app.tab(id).and_then(|t| t.webview.as_ref()) {
                        let u = serde_json::to_string(&c.username).unwrap_or_default();
                        let p = serde_json::to_string(&c.password).unwrap_or_default();
                        let js = format!("window.__rbPw && window.__rbPw.fill({u}, {p});");
                        let _ = wv.evaluate_script(&js);
                    }
                }
            }
        }
        "save_pw" => {
            if !app.autofill {
                return;
            }
            if let Some(id) = page_tab(app, source) {
                let username = v.get("username").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let password = v.get("password").and_then(|x| x.as_str()).unwrap_or("").to_string();
                if password.is_empty() {
                    return;
                }
                let Some(url) = app.tab(id).map(|t| t.url.clone()) else { return };
                let host = passwords::normalize_host(&url);
                if host.is_empty() {
                    return;
                }
                if app.vault.add_or_update(Credential { host, username, password }) {
                    app.save_vault();
                }
            }
        }
        "set_search" => {
            let engine = match v.get("engine").and_then(|x| x.as_str()) {
                Some("google") => SearchEngine::Google,
                Some("yandex") => SearchEngine::Yandex,
                _ => app.search,
            };
            if engine != app.search {
                app.search = engine;
                app.save_session();
                app.push_state();
                if let Some(id) = settings_tab(app, source) {
                    app.reply_settings(id);
                }
            }
        }
        "page_fullscreen" => {
            if let CmdSource::Tab(_) = source {
                let on = v.get("on").and_then(|x| x.as_bool()).unwrap_or(false);
                app.set_page_fullscreen(on);
            }
        }
        "open_downloads" => {
            // Старое поведение: открыть полную страницу. Кнопка ↓ теперь
            // открывает облачко (toggle_dl), но команду поддерживаем.
            app.open_downloads_tab();
        }
        "toggle_dl" => {
            // ↓ в панели (Chrome) и Ctrl+J со страницы.
            match source {
                CmdSource::Chrome | CmdSource::Tab(_) => app.toggle_dl_bubble(),
                CmdSource::Bubble => {}
            }
        }
        "hide_dl" => app.hide_dl_bubble(),
        "dl_close" => {
            if let CmdSource::Bubble = source {
                app.hide_dl_bubble();
            }
        }
        "dl_ready" => {
            if let CmdSource::Bubble = source {
                app.reply_dl_bubble();
            }
        }
        "open_downloads_page" => {
            if let CmdSource::Bubble = source {
                app.open_downloads_tab();
                app.hide_dl_bubble();
            }
        }
        "page_click" => {
            // Клик по странице — закрыть облачко.
            if let CmdSource::Tab(_) = source {
                app.hide_dl_bubble();
            }
        }
        "get_downloads" => {
            if let Some(id) = downloads_tab(app, source) {
                app.reply_downloads(id);
            }
        }
        "open_download" => {
            if downloads_tab(app, source).is_some() || matches!(source, CmdSource::Bubble) {
                let index = v.get("index").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                let len = app.downloads.len();
                if index < len {
                    let item = app.downloads[len - 1 - index].clone();
                    // Только завершённый и успешный файл: недоскачанное не открываем.
                    if item.done
                        && item.ok
                        && !item.path.is_empty()
                        && std::path::Path::new(&item.path).exists()
                    {
                        let _ = std::process::Command::new(&item.path).spawn();
                        if matches!(source, CmdSource::Bubble) {
                            app.hide_dl_bubble();
                        }
                    }
                }
            }
        }
        "show_download_folder" => {
            // «Показать в папке»: открыть проводник с выделенным файлом.
            if downloads_tab(app, source).is_some() || matches!(source, CmdSource::Bubble) {
                let index = v.get("index").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                let len = app.downloads.len();
                if index < len {
                    let item = app.downloads[len - 1 - index].clone();
                    if !item.path.is_empty() && std::path::Path::new(&item.path).exists() {
                        use std::os::windows::process::CommandExt;
                        let _ = std::process::Command::new("explorer.exe")
                            .arg(format!("/select,\"{}\"", item.path))
                            .creation_flags(0x08000000)
                            .spawn();
                    }
                }
            }
        }
        "retry_download" => {
            // Повторить: открыть URL заново — WebView2 начнёт скачивание снова.
            if downloads_tab(app, source).is_some() || matches!(source, CmdSource::Bubble) {
                let index = v.get("index").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                let len = app.downloads.len();
                if index < len {
                    let item = app.downloads[len - 1 - index].clone();
                    if item.url.starts_with("http://") || item.url.starts_with("https://") {
                        app.open_tab(TabInit::Url(item.url), false, true);
                    }
                }
            }
        }
        "open_downloads_folder" => {
            if downloads_tab(app, source).is_some() || matches!(source, CmdSource::Bubble) {
                use std::os::windows::process::CommandExt;
                let folder = downloads_dir();
                let _ = std::process::Command::new("explorer.exe")
                    .arg(folder)
                    .creation_flags(0x08000000)
                    .spawn();
            }
        }
        "clear_downloads" => {
            if let Some(id) = downloads_tab(app, source) {
                app.downloads.clear();
                save_downloads(&app.downloads);
                app.reply_downloads(id);
                app.push_state();
            } else if matches!(source, CmdSource::Bubble) {
                app.downloads.clear();
                save_downloads(&app.downloads);
                app.reply_dl_bubble();
                app.resize_dl_bubble();
                app.push_state();
            }
        }
        "devtools" => {
            if let Some(wv) = app.tabs.get(app.active).and_then(|t| t.webview.as_ref()) {
                wv.open_devtools();
            }
        }
        _ => {}
    }
}

fn handle_user_event(app: &mut App, ev: UserEvent) {
    match ev {
        UserEvent::ChromeIpc(msg) => {
            if let Ok(v) = serde_json::from_str::<Value>(&msg) {
                handle_cmd(app, &v, CmdSource::Chrome);
            }
        }
        UserEvent::ContentIpc(id, msg) => {
            if let Ok(v) = serde_json::from_str::<Value>(&msg) {
                handle_cmd(app, &v, CmdSource::Tab(id));
            }
        }
        UserEvent::DlIpc(msg) => {
            if let Ok(v) = serde_json::from_str::<Value>(&msg) {
                handle_cmd(app, &v, CmdSource::Bubble);
            }
        }
        UserEvent::Title(id, title) => {
            if let Some(tab) = app.tab_mut(id) {
                tab.title = title;
            }
            app.sync_title();
            app.push_state();
        }
        UserEvent::Load(id, finished, url) => {
            if let Some(tab) = app.tab_mut(id) {
                tab.loading = !finished;
                if finished {
                    if url.is_empty() || url.starts_with("about:") {
                        tab.url.clear();
                        tab.internal = true;
                    } else {
                        tab.url = url;
                        tab.internal = false;
                    }
                }
            }
            app.push_state();
            app.sync_title();
            if finished {
                app.save_session();
            }
        }
        UserEvent::Nav(id, url) => {
            let internal_nav = url.is_empty() || url.starts_with("about:");
            if let Some(tab) = app.tab_mut(id) {
                if internal_nav {
                    tab.url.clear();
                    tab.internal = true;
                } else {
                    tab.url = url;
                    tab.internal = false;
                }
            }
            // about:blank (например, после старта скачивания) — не повод прятать облачко.
            if !internal_nav {
                app.hide_dl_bubble();
            }
            app.push_state();
            app.save_session();
        }
        UserEvent::NewWindow(url) => {
            let url = resolve_input(&url, app.search);
            match url {
                Some(u) => app.open_tab(TabInit::Url(u), false, true),
                None => app.open_tab(TabInit::Page(START_PAGE), false, true),
            }
        }
        UserEvent::ChromeReady => {
            app.chrome_ready = true;
            app.push_state();
        }
        UserEvent::Tick => app.on_tick(),
        UserEvent::InstallDone(tab_id, name, res) => match res {
            Ok(()) => {
                app.reply_settings(tab_id);
                let msg = format!("«{name}» установлено. Нажми «Перезапустить браузер»");
                app.reply_settings_result(tab_id, &msg);
            }
            Err(e) => {
                let msg = format!("Не удалось установить «{name}»: {e}");
                app.reply_settings_result(tab_id, &msg);
            }
        },
        UserEvent::ExitNow => {}
        UserEvent::DownloadStarted(_tab_id, url, path) => {
            let name = std::path::Path::new(&path)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .or_else(|| url.rsplit('/').next().map(|s| s.to_string()))
                .unwrap_or_default();
            debug_log(&format!("download started: {url} -> {path}"));
            // Полный размер (для процента) узнаём в фоне — не блокируя старт.
            {
                let probe_url = url.clone();
                let probe_proxy = app.proxy.clone();
                std::thread::spawn(move || {
                    if let Some(total) = probe_content_length(&probe_url) {
                        let _ = probe_proxy.send_event(UserEvent::DownloadTotal(probe_url, total));
                    }
                });
            }
            app.downloads.push(DownloadItem {
                name,
                path,
                url,
                done: false,
                ok: true,
                size: 0,
                total: None,
                speed: 0.0,
                last_at: std::time::Instant::now(),
            });
            app.dl_active.store(true, Ordering::Relaxed);
            app.ensure_dl_watcher();
            app.show_dl_bubble(false);
            app.notify_downloads();
        }
        UserEvent::DownloadTotal(url, total) => {
            let mut changed = false;
            for d in app.downloads.iter_mut().rev() {
                if d.url == url && !d.done && d.total.is_none() {
                    d.total = Some(total);
                    changed = true;
                    break;
                }
            }
            if changed {
                debug_log(&format!("download total: {url} = {total}"));
                if app.dl_open {
                    app.reply_dl_bubble();
                }
                app.notify_downloads();
            }
        }
        UserEvent::DownloadDone(_tab_id, url, path, ok) => {
            debug_log(&format!("download done: {url} ok={ok} path={path:?}"));
            let mut found = false;
            for d in app.downloads.iter_mut().rev() {
                if d.url == url && !d.done {
                    if let Some(p) = &path {
                        d.path = p.clone();
                        d.name = std::path::Path::new(p)
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| d.name.clone());
                    }
                    d.done = true;
                    d.ok = ok;
                    d.speed = 0.0;
                    d.size = dl_file_size(&d.path);
                    if d.total.is_none() && ok && d.size > 0 {
                        d.total = Some(d.size);
                    }
                    found = true;
                    break;
                }
            }
            if !found {
                if let Some(p) = path {
                    let name = std::path::Path::new(&p)
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    app.downloads.push(DownloadItem {
                        name,
                        path: p,
                        url,
                        done: true,
                        ok,
                        size,
                        total: if ok && size > 0 { Some(size) } else { None },
                        speed: 0.0,
                        last_at: std::time::Instant::now(),
                    });
                }
            }
            save_downloads(&app.downloads);
            if !app.update_dl_sizes() {
                app.dl_active.store(false, Ordering::Relaxed);
            }
            if app.dl_open {
                // Высота облачка зависит от числа записей — перепозиционируем.
                app.resize_dl_bubble();
                app.reply_dl_bubble();
            }
            app.notify_downloads();
            app.push_state();
        }
        UserEvent::DlTick => {
            let active = app.update_dl_sizes();
            if app.dl_open && active {
                app.reply_dl_bubble();
            }
            app.notify_downloads();
            if !active {
                app.dl_active.store(false, Ordering::Relaxed);
            }
        }
        UserEvent::DlWatchEnd => {
            app.dl_watching = false;
            if app.dl_active.load(Ordering::Relaxed) {
                app.ensure_dl_watcher();
            }
        }
        UserEvent::ExternalOpen(url) => {
            debug_log(&format!("external open: {url:?}"));
            if !url.is_empty() {
                if let Some(u) = resolve_input(&url, app.search) {
                    app.open_tab(TabInit::Url(u), false, true);
                }
            }
            let _ = app.window.set_visible(true);
            app.window.set_minimized(false);
            app.window.set_focus();
            if url.is_empty() {
                app.activate(app.active);
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let start_url = args.get(1).cloned().filter(|a| !a.starts_with("--"));

    // Служебный запуск: `RustBrowser.exe --install-ext <id>` — установка из библиотеки.
    if let Some(pos) = args.iter().position(|a| a == "--install-ext") {
        let id = args.get(pos + 1).cloned().unwrap_or_default();
        let res = if id.is_empty() {
            Err("не указан id расширения".to_string())
        } else {
            install_extension_from_store(&id).map(|p| p.display().to_string())
        };
        debug_log(&format!("CLI install {id}: {res:?}"));
        std::process::exit(if res.is_ok() { 0 } else { 1 });
    }

    // Один экземпляр: если порт уже занят нашим процессом — передаём ему URL и выходим.
    let addr = instance_addr();
    debug_log(&format!("instance: bind attempt {addr}"));
    let listener = match std::net::TcpListener::bind(addr) {
        Ok(l) => {
            debug_log("instance: primary");
            Some(l)
        }
        Err(e) => {
            debug_log(&format!("instance: bind failed ({e}), trying forward"));
            if forward_to_running(&addr, start_url.as_deref()) {
                debug_log("instance: forwarded to running, exit");
                std::process::exit(0);
            }
            debug_log("instance: no running instance (or foreign port), continue");
            None
        }
    };

    let mut el_builder = EventLoopBuilder::<UserEvent>::with_user_event();
    let event_loop = el_builder.build();
    let icon = tao::window::Icon::from_rgba(ICON_64_RGBA.to_vec(), 64, 64).ok();
    let window = WindowBuilder::new()
        .with_title(DEFAULT_TITLE)
        .with_window_icon(icon)
        .with_inner_size(LogicalSize::new(1280.0, 800.0))
        .with_min_inner_size(LogicalSize::new(720.0, 480.0))
        .build(&event_loop)
        .expect("не удалось создать окно");
    let proxy = event_loop.create_proxy();

    // Приёмник запросов от повторных запусков (URL / «покажи окно»).
    if let Some(listener) = listener {
        let proxy = proxy.clone();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for stream in listener.incoming().flatten() {
                let mut s = stream;
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = String::new();
                let _ = std::io::Read::take(&mut s, 8192).read_to_string(&mut buf);
                let _ = s.write_all(b"RBOK\n");
                let _ = s.flush();
                let _ = proxy.send_event(UserEvent::ExternalOpen(buf.trim().to_string()));
            }
        });
    }

    // Один общий WebView2-контекст на все webview: один процесс движка,
    // общие куки/сессия и меньше памяти, чем отдельное окружение на вкладку.
    let mut web_context = wry::WebContext::new(Some(webview_data_dir()));

    let p_chrome_ipc = proxy.clone();
    let p_chrome_ready = proxy.clone();
    let chrome = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_bounds(make_rect(0.0, 0.0, 1280.0, CHROME_H))
        .with_html(CHROME_HTML)
        .with_additional_browser_args(webview_args())
        .with_browser_extensions_enabled(true)
        .with_extensions_path(extensions_dir())
        .with_devtools(true)
        .with_ipc_handler(move |req| {
            let _ = p_chrome_ipc.send_event(UserEvent::ChromeIpc(req.body().clone()));
        })
        .with_on_page_load_handler(move |ev, _url| {
            if matches!(ev, PageLoadEvent::Finished) {
                let _ = p_chrome_ready.send_event(UserEvent::ChromeReady);
            }
        })
        .build_as_child(&window)
        .expect("не удалось создать WebView интерфейса");

    let mut app = App {
        window,
        chrome,
        web_context,
        proxy,
        tabs: Vec::new(),
        active: 0,
        next_id: 1,
        chrome_ready: false,
        search: SearchEngine::default(),
        autofill: true,
        memory_saver: true,
        page_fullscreen: false,
        downloads: Vec::new(),
        dl_bubble: None,
        dl_open: false,
        dl_watching: false,
        dl_active: Arc::new(AtomicBool::new(false)),
        vault: Vault::default(),
    };

    app.vault = passwords::load_vault(&vault_path());
    app.downloads = load_downloads();

    // Восстановление сессии или стартовая вкладка.
    let session = if start_url.is_some() { SessionData::default() } else { load_session() };
    app.search = session.search;
    app.autofill = session.autofill;
    app.memory_saver = session.memory_saver;
    if let Some(u) = start_url {
        let url = resolve_input(&u, app.search).unwrap_or(u);
        app.open_tab(TabInit::Url(url), false, true);
    } else if session.tabs.is_empty() {
        app.open_tab(TabInit::Page(START_PAGE), false, true);
    } else {
        for st in session.tabs.into_iter().take(MAX_RESTORE_TABS) {
            let SessionTab { url, pinned } = st;
            if url.trim().is_empty() {
                app.open_tab(TabInit::Page(START_PAGE), false, false);
            } else {
                app.open_tab(TabInit::Url(url), false, false);
            }
            if pinned {
                if let Some(t) = app.tabs.last_mut() {
                    t.pinned = true;
                }
            }
        }
        let idx = session.active.min(app.tabs.len().saturating_sub(1));
        app.activate(idx);
    }
    if args.iter().any(|a| a == "--settings") {
        app.open_settings_tab();
    }
    if args.iter().any(|a| a == "--downloads") {
        app.open_downloads_tab();
    }
    app.layout();
    app.sync_title();

    // Регистрируемся как браузер (появимся в списке «Приложения по умолчанию»).
    register_as_browser();

    // Раз в минуту проверяем, не пора ли выгрузить давно неактивные вкладки.
    {
        let tick_proxy = app.proxy.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            if tick_proxy.send_event(UserEvent::Tick).is_err() {
                break;
            }
        });
    }

    event_loop.run(move |event, _target, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent { event, .. } => match event {
                WindowEvent::CloseRequested => {
                    app.save_session();
                    *control_flow = ControlFlow::Exit;
                }
                WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } => {
                    app.layout();
                }
                WindowEvent::Focused(false) => {
                    app.hide_dl_bubble();
                }
                _ => {}
            },
            Event::UserEvent(UserEvent::ExitNow) => {
                app.save_session();
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(ev) => handle_user_event(&mut app, ev),
            Event::LoopDestroyed => app.save_session(),
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_urls_and_searches() {
        assert_eq!(resolve_input("ya.ru", SearchEngine::Yandex).as_deref(), Some("https://ya.ru"));
        assert_eq!(resolve_input("https://ya.ru/x?q=1", SearchEngine::Yandex).as_deref(), Some("https://ya.ru/x?q=1"));
        assert_eq!(resolve_input("localhost:3000", SearchEngine::Google).as_deref(), Some("https://localhost:3000"));
        assert_eq!(resolve_input("127.0.0.1:8080", SearchEngine::Yandex).as_deref(), Some("https://127.0.0.1:8080"));
        assert_eq!(
            resolve_input("котята видео", SearchEngine::Yandex).as_deref(),
            Some("https://yandex.ru/search/?text=%D0%BA%D0%BE%D1%82%D1%8F%D1%82%D0%B0+%D0%B2%D0%B8%D0%B4%D0%B5%D0%BE")
        );
        assert_eq!(
            resolve_input("rust lang", SearchEngine::Google).as_deref(),
            Some("https://www.google.com/search?q=rust+lang")
        );
        assert_eq!(resolve_input("   ", SearchEngine::Yandex), None);
        assert_eq!(SearchEngine::default(), SearchEngine::Google);
    }
}
