//#![windows_subsystem = "windows"]
slint::include_modules!();

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    slint::android::init(app).unwrap();
    let _ = main(); 
}

use rusqlite::{params, Connection, Result};
use slint::{Model, ModelRc, SharedString, VecModel, Image, SharedPixelBuffer, Rgba8Pixel};
use serde::Deserialize;
use serde_json::json;
use rand::rngs::OsRng;
use rsa::{
    pkcs8::{DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding, DecodePrivateKey},
    Oaep, RsaPrivateKey, RsaPublicKey,
};
use sha2::{Sha256, Digest};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use std::sync::{Arc, Mutex};  
use argon2::{Argon2, PasswordHasher, password_hash::SaltString};
use std::rc::Rc;
use std::path::Path;
use aes_gcm::{Aes256Gcm, Key, Nonce, aead::{Aead, KeyInit}};
use rand::Rng;
use std::io::{Read, Write};
use tungstenite::client::IntoClientRequest;
#[cfg(not(target_os = "android"))]
use native_tls::TlsConnector;
#[cfg(not(target_os = "android"))]
use notify_rust::Notification;
use blurhash::{encode, decode};
use image::GenericImageView;
#[cfg(not(target_os = "android"))]
use gstreamer::prelude::*;

lazy_static::lazy_static! {
    static ref GIF_FRAMES: Arc<Mutex<std::collections::HashMap<i32, Vec<slint::SharedPixelBuffer<slint::Rgba8Pixel>>>>> = 
        Arc::new(Mutex::new(std::collections::HashMap::new()));
        
    // ---> ДОБАВЛЕНО ХРАНИЛИЩЕ ДЛЯ МЫЛА <--
    static ref GIF_BLURHASHES: Arc<Mutex<std::collections::HashMap<String, String>>> = 
        Arc::new(Mutex::new(std::collections::HashMap::new()));

}

#[derive(Deserialize)]
struct ServerUser {
    id: i32,
    username: String,
}

fn decode_image(b64: &str) -> Image {
    if b64.is_empty() { return Image::default(); }
    if let Ok(decoded) = BASE64.decode(b64) {
        if let Ok(img) = image::load_from_memory(&decoded) {
            let rgba = img.into_rgba8();
            let buffer = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
                rgba.as_raw(),
                rgba.width(),
                rgba.height(),
            );
            return Image::from_rgba8(buffer);
        }
    }
    Image::default()
}

// --- СТРУКТУРА ДЛЯ ОТСЛЕЖИВАНИЯ ПРОЦЕНТОВ ЗАГРУЗКИ ---
pub struct UploadProgressReader {
    inner: std::fs::File,
    total: u64,
    current: u64,
    last_reported_percent: u64,
    msg_id: i32,
    db: Arc<Mutex<rusqlite::Connection>>,
    ui_handle: slint::Weak<MessengerWindow>,
    chat_id: i32,
    f_name: String,
    caption: String,
}

impl std::io::Read for UploadProgressReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.current += n as u64;
        if self.total > 0 {
            let percent = (self.current * 100) / self.total;
            
            // Обновляем базу каждые 5%
            if percent >= self.last_reported_percent + 5 {
                self.last_reported_percent = percent;
                
                // СЧИТАЕМ МЕГАБАЙТЫ
                let curr_mb = self.current as f64 / 1_048_576.0;
                let total_mb = self.total as f64 / 1_048_576.0;
                let progress_str = format!("{:.1} / {:.1} МБ", curr_mb, total_mb);
                
                if let Ok(conn) = self.db.lock() {
                    let text = if self.caption.is_empty() {
                        format!("LOADING_FILE:{}|FILENAME|{}", progress_str, self.f_name)
                    } else {
                        format!("LOADING_FILE:{}|FILENAME|{}|CAPTION|{}", progress_str, self.f_name, self.caption)
                    };
                    let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![text, self.msg_id]);
                }
                
                let ui_weak = self.ui_handle.clone();
                let cid = self.chat_id;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_weak.upgrade() {
                        ui.invoke_open_chat(cid);
                    }
                });
            }
        }
        Ok(n)
    }
}

fn init_db(login: &str, password: &str) -> rusqlite::Result<Connection> {
    let db_filename = format!("messenger_{}.db", login);
    let conn = Connection::open(&db_filename)?;

    // Генерируем ключ для SQLCipher через Argon2
    let padded_login = format!("{}_my_super_secure_salt_padding", login);
    let salt_bytes = &padded_login.as_bytes()[..16];
    let salt = SaltString::encode_b64(salt_bytes).unwrap();
    
    let argon2 = Argon2::default();
    let key_hash = argon2.hash_password(password.as_bytes(), &salt).unwrap().to_string();

    conn.pragma_update(None, "key", &key_hash)?;
    
    // Создание таблиц
    conn.execute("CREATE TABLE IF NOT EXISTS my_profile (
        id INTEGER PRIMARY KEY CHECK (id = 1), 
        username TEXT NOT NULL, 
        avatar TEXT, 
        theme_id INTEGER DEFAULT 0, 
        font_id INTEGER DEFAULT 0
    )", [])?;
    conn.execute("CREATE TABLE IF NOT EXISTS contacts (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, avatar TEXT)", [])?;
    // Найди строку создания таблицы messages и замени на эту:
    // 1. Полностью замени создание таблицы messages на это:
    conn.execute("CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT, 
        server_id INTEGER UNIQUE, 
        chat_id INTEGER NOT NULL, 
        text TEXT NOT NULL, 
        is_mine INTEGER NOT NULL, 
        status INTEGER DEFAULT 1, 
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP, -- <-- Добавили время прямо сюда
        FOREIGN KEY (chat_id) REFERENCES contacts (id)
    )", [])?;

    let _ = conn.execute("ALTER TABLE messages ADD COLUMN sender TEXT DEFAULT ''", []);

    conn.execute("CREATE TABLE IF NOT EXISTS my_keys (id INTEGER PRIMARY KEY CHECK (id = 1), private_key TEXT NOT NULL)", [])?;
    conn.execute("CREATE TABLE IF NOT EXISTS notes (profile_id INTEGER PRIMARY KEY, note_text TEXT NOT NULL)", [])?;

    conn.execute("CREATE TABLE IF NOT EXISTS recent_emojis (emoji TEXT PRIMARY KEY, last_used INTEGER)", []).unwrap();
    conn.execute("CREATE TABLE IF NOT EXISTS recent_stickers (file_id TEXT PRIMARY KEY, pack_id TEXT, last_used INTEGER)", []).unwrap();
    conn.execute("CREATE TABLE IF NOT EXISTS my_sticker_packs (pack_id TEXT PRIMARY KEY, name TEXT)", [])?;

    let _ = conn.execute("ALTER TABLE contacts ADD COLUMN is_admin INTEGER DEFAULT 0", []);
    let _ = conn.execute("ALTER TABLE contacts ADD COLUMN aes_key TEXT DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE contacts ADD COLUMN local_name TEXT DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE my_profile ADD COLUMN notification_mode INTEGER DEFAULT 0", []);
    let _ = conn.execute("ALTER TABLE contacts ADD COLUMN notification_mode INTEGER DEFAULT 0", []);
    let _ = conn.execute("ALTER TABLE messages ADD COLUMN is_edited INTEGER DEFAULT 0", []);
    let _ = conn.execute("ALTER TABLE messages ADD COLUMN reply_to_id INTEGER DEFAULT NULL", []);
    let _ = conn.execute("ALTER TABLE messages ADD COLUMN is_pinned INTEGER DEFAULT 0", []);
    
    Ok(conn)
}

fn update_contacts_ui(conn: &rusqlite::Connection, ui_handle: &slint::Weak<MessengerWindow>) {
    // ИСПРАВЛЕНИЕ: Добавили c.notification_mode в конец запроса
    let query = "SELECT c.id, CASE WHEN c.local_name IS NOT NULL AND c.local_name != '' THEN c.local_name ELSE c.username END, IFNULL((SELECT text FROM messages m WHERE m.chat_id = c.id ORDER BY m.id DESC LIMIT 1), 'Нет сообщений'), c.avatar, c.is_admin, c.notification_mode FROM contacts c";
    if let Ok(mut stmt) = conn.prepare(query) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i32>(0)?, 
                r.get::<_, String>(1)?, 
                r.get::<_, String>(2).unwrap_or_else(|_| "Нет сообщений".to_string()), 
                r.get::<_, String>(3).unwrap_or_default(),
                r.get::<_, i32>(4).unwrap_or(0),
                r.get::<_, i32>(5).unwrap_or(0) // <-- Читаем 6-й элемент (режим)
            ))
        }) {
            let raw_contacts = rows.flatten().collect::<Vec<_>>();
            if let Some(ui) = ui_handle.upgrade() {
                let contacts_model = std::rc::Rc::new(slint::VecModel::default());
                // ИСПРАВЛЕНИЕ: Добавили n_mode в распаковку
                for (id, name, msg, b64, is_admin_flag, n_mode) in raw_contacts {
                    contacts_model.push(ContactData {
                        id,
                        username: name.replace("@", "").replace("!", "").into(),
                        last_message: format_preview_message(&msg).into(),
                        avatar: decode_image(&b64),
                        is_admin: is_admin_flag == 1,
                        is_channel: name.starts_with('!'),
                        is_group: name.starts_with('#'),
                        notification_mode: n_mode,
                    });
                }
                ui.set_contacts(slint::ModelRc::from(contacts_model));
            }
        }
    }
}

fn format_preview_message(text_raw: &str) -> String {
    // Вырезаем тег пересылки для превью
    let mut unwrapped_text = text_raw.to_string();
    if unwrapped_text.starts_with("[FWD]") {
        if let Some(end_idx) = unwrapped_text.find("[/FWD]") {
            unwrapped_text = unwrapped_text[end_idx + 6..].to_string();
        }
    }

    // ИСПОЛЬЗУЕМ unwrapped_text ВМЕСТО text_raw
    let parts: Vec<&str> = unwrapped_text.split("|CAPTION|").collect();
    let main_payload = parts[0];
    let caption = if parts.len() > 1 { parts[1] } else { "" };
    
    let is_img = main_payload.starts_with("IMG_BASE64:") || 
                 main_payload.starts_with("UNLOADED_IMG:") || 
                 main_payload.starts_with("LOADING_IMG:") || 
                 main_payload.starts_with("CLOUD_PREP:") || 
                 main_payload.starts_with("CLOUD_IMG:");
                 
    let is_file = main_payload.starts_with("FILE_SAVED:") || 
                  main_payload.starts_with("UNLOADED_FILE:") || 
                  main_payload.starts_with("LOADING_FILE:") || 
                  main_payload.starts_with("CLOUD_PREP_FILE:") || 
                  main_payload.starts_with("CLOUD_FILE:");
                  
    if is_img {
        if caption.is_empty() { "📷 Фотография".to_string() } else { format!("📷 {}", caption) }
    } else if is_file {
        let f_parts: Vec<&str> = main_payload.split("|FILENAME|").collect();
        let fname = if f_parts.len() > 1 { f_parts[1] } else { "Файл" };
        if caption.is_empty() { format!("📄 {}", fname) } else { format!("📄 {} - {}", fname, caption) }
    // ---> ДОБАВЛЕН ЭТОТ БЛОК <---
    } else if main_payload.starts_with("INVITE:") || main_payload.starts_with("SYS:GRP_INVITE") {
        "📩 Приглашение в группу".to_string()
    // -----------------------------
    } else {
        let clean_text = text_raw.replace("SYS:READ_ALL", "");
        if clean_text.chars().count() > 30 {
            format!("{}...", clean_text.chars().take(27).collect::<String>())
        } else {
            clean_text
        }
    }
}

fn refresh_contacts_list(conn: &rusqlite::Connection, ui: &MessengerWindow) {
    // ИСПРАВЛЕНИЕ: Вектор теперь принимает 6 элементов
    let mut raw_contacts: Vec<(i32, String, String, String, i32, i32)> = Vec::new();
    let query = "SELECT c.id, CASE WHEN c.local_name IS NOT NULL AND c.local_name != '' THEN c.local_name ELSE c.username END, IFNULL((SELECT text FROM messages m WHERE m.chat_id = c.id ORDER BY m.id DESC LIMIT 1), 'Нет сообщений'), c.avatar, c.is_admin, c.notification_mode FROM contacts c";
    if let Ok(mut stmt) = conn.prepare(query) {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i32>(0)?, 
                r.get::<_, String>(1)?, 
                r.get::<_, String>(2).unwrap_or_else(|_| "Нет сообщений".to_string()), 
                r.get::<_, String>(3).unwrap_or_default(),
                r.get::<_, i32>(4).unwrap_or(0),
                r.get::<_, i32>(5).unwrap_or(0) // <-- Читаем 6-й элемент
            ))
        }) {
            raw_contacts = rows.flatten().collect();
            
            let contacts_model = std::rc::Rc::new(slint::VecModel::default());
            // ИСПРАВЛЕНИЕ: Добавили n_mode в распаковку
            for (id, name, msg, b64, is_admin_flag, n_mode) in raw_contacts {
                contacts_model.push(ContactData {
                    id,
                    username: name.replace("@", "").replace("!", "").into(),
                    last_message: format_preview_message(&msg).into(),
                    avatar: decode_image(&b64),
                    is_admin: is_admin_flag == 1,
                    is_channel: name.starts_with('!'),
                    is_group: name.starts_with('#'),
                    notification_mode: n_mode,
                });
            }
            ui.set_contacts(slint::ModelRc::from(contacts_model));
        }
    }
}

fn load_chat_messages_from_db(conn: &rusqlite::Connection, chat_id: i32, search_query: &str, only_files: bool) -> Vec<MessageData> {
    let mut result = Vec::new();
    // Магия SQLite: автоматически переводим время сервера в локальное время ПК и форматируем
    let query = "
        SELECT m.id, m.text, m.is_mine, m.status, 
        COALESCE(strftime('%H:%M', datetime(m.created_at, 'localtime')), ''), 
        COALESCE(strftime('%d.%m.%Y', datetime(m.created_at, 'localtime')), ''),
        IFNULL(m.sender, ''),
        IFNULL(m.is_edited, 0),
        IFNULL(m.reply_to_id, 0),
        IFNULL((SELECT CASE WHEN r.is_mine=1 THEN 'Вы' ELSE IFNULL(r.sender, 'Собеседник') END FROM messages r WHERE r.server_id = m.reply_to_id OR r.id = m.reply_to_id LIMIT 1), ''),
        IFNULL((SELECT r.text FROM messages r WHERE r.server_id = m.reply_to_id OR r.id = m.reply_to_id LIMIT 1), ''),
        IFNULL((SELECT r.id FROM messages r WHERE r.server_id = m.reply_to_id OR r.id = m.reply_to_id LIMIT 1), 0),
        IFNULL(m.is_pinned, 0)
        FROM messages m WHERE m.chat_id = ?1 ORDER BY m.id ASC";
    
    let mut raw_msgs = Vec::new();
    if let Ok(mut stmt) = conn.prepare(query) {
        if let Ok(msg_iter) = stmt.query_map(rusqlite::params![chat_id], |row| {
            Ok((
                row.get::<_, i32>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i32>(2)?,
                row.get::<_, i32>(3).unwrap_or(1),
                row.get::<_, String>(4).unwrap_or_default(),
                row.get::<_, String>(5).unwrap_or_default(),
                row.get::<_, String>(6).unwrap_or_default(),
                row.get::<_, i32>(7).unwrap_or(0),
                row.get::<_, i32>(8).unwrap_or(0),       // 8: reply_server_id
                row.get::<_, String>(9).unwrap_or_default(), // 9: reply_sender
                row.get::<_, String>(10).unwrap_or_default(),// 10: reply_raw_text
                row.get::<_, i32>(11).unwrap_or(0),
                row.get::<_, i32>(12).unwrap_or(0),
            ))
        }) {
            for r in msg_iter.flatten() { raw_msgs.push(r); }
        }
    }

    let mut last_date = String::new();

    for (msg_id, text_raw, is_mine_int, status, time_str, date_str, sender_str, is_edited_int, reply_server_id, reply_sender, reply_raw_text, reply_local_id, is_pinned_int) in raw_msgs {

        let mut display_text = text_raw.clone();
        let mut is_forwarded = false;
        let mut forwarded_from = String::new();

        // Ловим тег пересылки
        if display_text.starts_with("[FWD]") {
            if let Some(end_idx) = display_text.find("[/FWD]") {
                is_forwarded = true;
                // Достаем имя отправителя (пропускаем 5 символов "[FWD]")
                forwarded_from = display_text[5..end_idx].to_string();
                // Отрезаем теги, оставляя чистый RAW-контент оригинального сообщения
                display_text = display_text[end_idx + 6..].to_string(); 
            }
        }

        // ВАЖНО: Дальше по коду замени все обращения к text_raw на display_text!
        // Например, if text_raw.starts_with("[FILE]") должно стать if display_text.starts_with("[FILE]")
        let is_mine = is_mine_int == 1;
        
        // Логика группировки по дате (всплывающая плашка)
        let mut date_header = String::new();
        if date_str != last_date {
            date_header = date_str.clone();
            last_date = date_str.clone();
        }

        // ---> РАСПАКОВКА ПЕРЕСЫЛКИ <---
        let mut unwrapped_text = text_raw.clone();
        let mut is_forwarded = false;
        let mut forwarded_from = String::new();
        let mut forwarded_from_username = String::new(); // <--- ДОБАВЛЕНО

        if unwrapped_text.starts_with("[FWD]") {
            if let Some(end_idx) = unwrapped_text.find("[/FWD]") {
                is_forwarded = true;
                let fw_content = &unwrapped_text[5..end_idx];
                
                // Ищем разделитель "|" между логином и именем
                if let Some(sep_idx) = fw_content.find('|') {
                    forwarded_from_username = fw_content[0..sep_idx].to_string();
                    forwarded_from = fw_content[sep_idx + 1..].to_string();
                } else {
                    forwarded_from = fw_content.to_string();
                }
                unwrapped_text = unwrapped_text[end_idx + 6..].to_string(); 
            }
        }

        // Дальше разбиваем уже ОЧИЩЕННЫЙ от пересылки текст
        let parts: Vec<&str> = unwrapped_text.split("|CAPTION|").collect();
        let main_payload = parts[0];
        let mut display_text = if parts.len() > 1 { parts[1].to_string() } else { "".to_string() };

        let f_parts: Vec<&str> = main_payload.split("|FILENAME|").collect();
        let core_payload = f_parts[0];
        let mut file_name = if f_parts.len() > 1 { f_parts[1].to_string() } else { "".to_string() };

        let mut is_video = false;
        let mut is_unloaded_video = false;
        let mut is_loading_video = false;

        let mut is_sticker = false;
        let mut is_loading_sticker = false;

        let mut is_img = false; let mut is_unloaded = false; let mut is_loading = false;
        let mut is_invite = false;
        let mut is_file = false; let mut is_unloaded_file = false; let mut is_loading_file = false;
        let mut img_obj = slint::Image::default();
        let mut raw_data = String::new();
        let mut blur_hash_str = String::new();

        if core_payload.starts_with("IMG_BASE64:") {
            is_img = true; img_obj = decode_image(&core_payload["IMG_BASE64:".len()..]);
        } else if core_payload.starts_with("UNLOADED_IMG:") {
            is_unloaded = true; 
            raw_data = core_payload["UNLOADED_IMG:".len()..].to_string(); // Вырезаем чистую информацию
            let p: Vec<&str> = core_payload.splitn(4, ':').collect();
            if p.len() >= 4 { blur_hash_str = p[3].to_string(); }
        } else if core_payload.starts_with("LOADING_IMG:") {
            is_loading = true; 
            let payload_without_prefix = &core_payload["LOADING_IMG:".len()..];
            let prog_parts: Vec<&str> = payload_without_prefix.split("|PROGRESS|").collect();
            if prog_parts.len() > 1 { raw_data = prog_parts[1].to_string(); } else { raw_data = "0.0 / 0.0 МБ".to_string(); }
            let p: Vec<&str> = prog_parts[0].splitn(3, ':').collect(); 
            if p.len() >= 3 { blur_hash_str = p[2].to_string(); }
            
            // Вытаскиваем прогресс в мегабайтах для UI (или ставим нули по умолчанию)
            if prog_parts.len() > 1 {
                raw_data = prog_parts[1].to_string();
            } else {
                raw_data = "0.0 / 0.0 МБ".to_string(); 
            }
            
        } else if core_payload.starts_with("FILE_SAVED:") {
            is_file = true; raw_data = core_payload["FILE_SAVED:".len()..].to_string();
        } else if core_payload.starts_with("UNLOADED_FILE:") {
            is_unloaded_file = true; 
            raw_data = core_payload["UNLOADED_FILE:".len()..].to_string();
        } else if core_payload.starts_with("UNLOADED_GIF:") {
            is_unloaded = true; 
            raw_data = core_payload.to_string(); 
            if file_name.is_empty() { file_name = "GIF Анимация".to_string(); }
            
            // Вытаскиваем хэш размытия (он теперь лежит под индексом 2)
            let p: Vec<&str> = core_payload.splitn(3, ':').collect();
            if p.len() >= 3 { blur_hash_str = p[2].to_string(); };
        } else if core_payload.starts_with("LOADING_GIF:") {
            is_loading = true; // Режим загрузки картинки
            let content = &core_payload["LOADING_GIF:".len()..];
            let p: Vec<&str> = content.split('|').collect();
            raw_data = p[0].to_string(); // Текст прогресса
        } else if core_payload.starts_with("GIF_PARSED:") {
            let raw_info = core_payload["GIF_PARSED:".len()..].to_string();
            let frames_lock = GIF_FRAMES.lock().unwrap();
            let state_lock = GIF_ANIMATION_STATE.lock().unwrap();
            
            if let Some(frames) = frames_lock.get(&msg_id) {
                is_img = true; // <-- ИСПРАВЛЕНО: Убрали 'let', теперь UI увидит картинку!
                raw_data = "GIF".to_string();
                if !frames.is_empty() {
                    let idx = *state_lock.get(&msg_id).unwrap_or(&0);
                    img_obj = slint::Image::from_rgba8(frames[idx % frames.len()].clone());
                }
            } else {
                // Если мы перезапустили приложение, гифка стерлась из RAM. Возвращаем кнопку скачивания.
                is_unloaded = true; 
                raw_data = raw_info.clone(); 
                file_name = "GIF Анимация".to_string();
                
                // Перезаписываем статус в БД, чтобы он не висел в "распарсенном" состоянии
                let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![format!("UNLOADED_GIF:{}", raw_info), msg_id]);
            }
        } else if core_payload.starts_with("LOADING_FILE:") {
            is_loading_file = true; 
            raw_data = core_payload["LOADING_FILE:".len()..].to_string(); 
        } else if core_payload.starts_with("INVITE:") {
            is_invite = true;
            raw_data = core_payload.replace("SYS:GRP_INVITE|", "INVITE:");
            let parts: Vec<&str> = raw_data.split('|').collect();
            let g_name = parts.get(1).unwrap_or(&"Группа");
            file_name = format!("Приглашение в группу: {}", g_name);
            display_text = format!("INVITE");
            } else if core_payload.starts_with("UNLOADED_STICKER:") {
                is_loading_sticker = true;
                raw_data = core_payload["UNLOADED_STICKER:".len()..].to_string(); // Это file_id в гугле
            } else if core_payload.starts_with("STICKER_SAVED:") {
                is_sticker = true;
                raw_data = core_payload["STICKER_SAVED:".len()..].to_string(); // Это путь к файлу на диске
                
                // Загружаем стикер с диска в память Slint
                if let Ok(bytes) = std::fs::read(&raw_data) {
                    if let Ok(img) = image::load_from_memory(&bytes) {
                        let rgba = img.into_rgba8();
                        let buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
                            rgba.as_raw(), rgba.width(), rgba.height()
                        );
                        img_obj = slint::Image::from_rgba8(buffer);
                    }
                }
        } else if core_payload.starts_with("UNLOADED_VIDEO:") {
            is_unloaded_video = true;
            raw_data = core_payload["UNLOADED_VIDEO:".len()..].to_string();
            if file_name.is_empty() { file_name = "Видео".to_string(); }
        } else if core_payload.starts_with("LOADING_VIDEO:") {
            is_loading_video = true;
            let content = &core_payload["LOADING_VIDEO:".len()..];
            let p: Vec<&str> = content.split('|').collect();
            raw_data = p[0].to_string(); 
        } else if core_payload.starts_with("VIDEO_DOWNLOADED:") {
            is_video = true;
            raw_data = core_payload["VIDEO_DOWNLOADED:".len()..].to_string();
        } else if core_payload.starts_with("STICKER:") {
            let parts: Vec<&str> = core_payload.splitn(3, ':').collect();
            if parts.len() == 3 {
                let pack_id = parts[1].to_string();
                let file_id = parts[2].to_string();
                
                let dl_dir = std::env::current_dir().unwrap().join("stickers");
                let file_path = dl_dir.join(format!("{}.webp", file_id));
                
                // Проверяем, есть ли стикер на диске (никаких долгих загрузок!)
                if let Ok(bytes) = std::fs::read(&file_path) {
                    if let Ok(img) = image::load_from_memory(&bytes) {
                        let rgba = img.into_rgba8();
                        let buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(rgba.as_raw(), rgba.width(), rgba.height());
                        img_obj = slint::Image::from_rgba8(buffer);
                        is_sticker = true;
                    } else { is_loading_sticker = true; }
                } else { is_loading_sticker = true; }
                
                raw_data = pack_id; // Сохраняем pack_id для функции открытия по клику
                file_name = file_id;
            } 
        } else {
            if display_text.is_empty() { display_text = core_payload.to_string(); }
        }

        let mut is_match = false;
        if !search_query.is_empty() {
            let q = search_query.to_lowercase();
            if display_text.to_lowercase().contains(&q) || file_name.to_lowercase().contains(&q) {
                is_match = true;
            }
        }

        let mut keep = true;
        if only_files && !is_img && !is_file && !is_unloaded && !is_unloaded_file && !is_loading && !is_loading_file {
            keep = false;
        }

        if display_text.starts_with("SYS:PIN|") || display_text.starts_with("SYS:UNPIN|") {
            keep = false;
        }
        
        if keep { 
            result.push(MessageData { 
                id: msg_id, text: display_text.into(), image_content: img_obj, 
                is_mine, status, is_image: is_img, is_unloaded_image: is_unloaded, is_loading_image: is_loading,
                is_file, is_unloaded_file, is_loading_file, file_name: file_name.into(), raw_data: raw_data.into(),
                is_search_match: is_match,
                time: time_str.into(),           // Передаем часы и минуты
                date_header: date_header.into(), // Передаем дату (если день сменился)
                is_invite,
                sender_name: sender_str.into(),
                msg_type: 0,
                file_path: "".into(),
                is_loading: false,
                progress_text: "".into(),
                thumbnail: {
                    if !blur_hash_str.is_empty() {
                        decode_blurhash_to_slint(&blur_hash_str)
                    } else if core_payload.starts_with("GIF_PARSED:") {
                        let frames_lock = GIF_FRAMES.lock().unwrap();
                        let state_lock = GIF_ANIMATION_STATE.lock().unwrap();
                        
                        if let Some(frames) = frames_lock.get(&msg_id) {
                            if !frames.is_empty() {
                                let idx = *state_lock.get(&msg_id).unwrap_or(&0);
                                // ИСПРАВЛЕНИЕ: Оборачиваем буфер в Image::from_rgba8
                                slint::Image::from_rgba8(frames[idx % frames.len()].clone())
                            } else { slint::Image::default() }
                        } else { slint::Image::default() }
                    } else {
                        slint::Image::default()
                    }
                },
                is_video,
                is_unloaded_video,
                is_loading_video,
                is_playing_video: false,
                is_paused_video: false,
                is_sticker,
                is_loading_sticker,
                is_edited: is_edited_int == 1,
                reply_to_id: reply_local_id,
                reply_to_sender: reply_sender.into(),
                reply_to_text: format_preview_message(&reply_raw_text).into(), // Чистим текст от тегов IMG_BASE64 и прочего!
                is_forwarded,
                forwarded_from: forwarded_from.into(),
                forwarded_from_username: forwarded_from_username.into(),
                has_reply: reply_server_id != 0 || reply_local_id != 0,
                is_pinned: is_pinned_int == 1,
                is_system_event: false, 
            });
        }
    }
    result
}

#[cfg(target_os = "android")]
fn show_system_notification(_sender: &str, _text: &str, _is_group: bool, _chat_target: &str, _n_mode: i32) {
    println!("Уведомление на Android отключено");
}

#[cfg(not(target_os = "android"))]
// --- ФУНКЦИЯ ДЛЯ ВЫЗОВА УВЕДОМЛЕНИЙ ОС ---
fn show_system_notification(sender: &str, text: &str, is_group: bool, chat_target: &str, n_mode: i32) {
    println!("[УВЕДОМЛЕНИЯ] Запуск: режим {}, от {}", n_mode, sender);
    if n_mode == 2 { return; } // Если уведомления выключены
    
    let clean_body = format_preview_message(text);
    let title = if is_group { format!("{} (в {})", sender, chat_target) } else { sender.to_string() };
    
    std::thread::spawn(move || {
        let mut notif = notify_rust::Notification::new();
        notif.summary(&title).body(&clean_body);
        
        #[cfg(target_os = "windows")]
        {
            if n_mode == 0 {
                notif.sound_name("Default"); // Принудительно ВБИВАЕМ звук Windows
            } else if n_mode == 1 {
                notif.sound_name("None"); // Принудительно ВЫКЛЮЧАЕМ звук
            }
        }
        
        if let Err(e) = notif.show() {
            println!("[ОШИБКА ОС] Не удалось показать уведомление: {}", e);
        }
    });
}

// Декодирует строку BlurHash в формат slint::Image
fn decode_blurhash_to_slint(hash: &str) -> slint::Image {
    let width = 32;
    let height = 32;
    
    match blurhash::decode(hash, width, height, 1.0) {
        Ok(pixels) => {
            let mut buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(width, height);
            let dest = buffer.make_mut_bytes();
            
            // blurhash::decode строго возвращает RGBA (width * height * 4 байт)
            if pixels.len() == dest.len() {
                dest.copy_from_slice(&pixels);
                slint::Image::from_rgba8(buffer)
            } else {
                slint::Image::default()
            }
        },
        Err(_) => slint::Image::default()
    }
}


fn main() -> Result<(), slint::PlatformError> {

    unsafe {
    std::env::set_var("SLINT_RENDERER", "skia");
}

    let ui = MessengerWindow::new()?;
    let ui_handle = ui.as_weak();


    #[cfg(not(target_os = "android"))]
    gstreamer::init().expect("Ошибка инициализации GStreamer!");

    // --- ПАМЯТЬ СЕССИИ ---
    let active_username = Arc::new(Mutex::new(String::new()));
    let active_password = Arc::new(Mutex::new(String::new()));
    let active_token = Arc::new(Mutex::new(String::new()));
    let server_url = "https://193.164.155.130".to_string();
    let pub_keys_cache = Arc::new(Mutex::new(std::collections::HashMap::<String, String>::new()));
    let pending_image_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
    let pending_file_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
    let pending_file_name = Arc::new(Mutex::new(String::new()));
    let pending_file_path = Arc::new(Mutex::new(String::new())); 
    let pending_blurhash = Arc::new(Mutex::new(String::new()));

    let db_conn = std::sync::Arc::new(std::sync::Mutex::new(
    rusqlite::Connection::open_in_memory().unwrap()
    ));

    //колбек для тоаст
    let ui_toast = ui.as_weak();
    ui.on_trigger_toast(move |msg| {
        let ui = ui_toast.unwrap();
        ui.set_toast_message(msg);
        let ui_weak = ui.as_weak();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(3));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_weak.upgrade() { ui_ui.set_toast_message("".into()); }
            });
        });
    });

    // --- ЛОГИКА РЕГИСТРАЦИИ ---
    let ui_handle_reg = ui_handle.clone();
    let db_reg = db_conn.clone();
    let active_username_reg = active_username.clone();
    let active_password_reg = active_password.clone();
    
    // --- ЛОГИКА РЕГИСТРАЦИИ ---
    let ui_handle_reg = ui_handle.clone();
    let db_reg = db_conn.clone();
    let active_username_reg = active_username.clone();
    let active_password_reg = active_password.clone();
    
    ui.on_register_me(move |username, email, password| {
        let ui = ui_handle_reg.unwrap();
        
        // 1. Принудительно приклеиваем @ к логину, если его там нет
        let mut clean_username = username.as_str().trim().to_string();
        if !clean_username.starts_with('@') {
            clean_username = format!("@{}", clean_username);
        }

        let clean_email = email.as_str().trim().to_string();
        let clean_password = password.as_str().trim().to_string();

        // Защита: если ввели только пустую собачку или забыли пароль — прерываем
        if clean_username == "@" || clean_email.is_empty() || clean_password.is_empty() { return; }

        let mut rng = OsRng;
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("Ошибка генерации ключа");
        let pub_key_pem = RsaPublicKey::from(&priv_key).to_public_key_pem(LineEnding::LF).unwrap();
        let priv_key_pem = priv_key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();

        let payload = json!({
            "username": clean_username, // <--- Теперь на сервер летит @login
            "email": clean_email,
            "password": clean_password,
            "device_id": "maxim_pc_tuf", 
            "public_key": pub_key_pem
        });

        let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
        
        // Исправлено: добавлена переменная let и исправлен синтаксис match
        let response = client.post("https://193.164.155.130/register").json(&payload).send();
        match response {
            Ok(res) => {
                println!("Реальный статус от сервера: {}", res.status());
                if res.status().is_success() {
                    println!("Регистрация успешна");
                    if let Ok(real_conn) = init_db(&clean_username, &clean_password) {
        
                        // ---> ДОБАВЛЕНО: Сохраняем приватный ключ в БД <---
                        let _ = real_conn.execute(
                            "INSERT OR REPLACE INTO my_keys (id, private_key) VALUES (1, ?1)", 
                            rusqlite::params![priv_key_pem]
                        );

                        if let Ok(mut conn_guard) = db_reg.lock() {
                            *conn_guard = real_conn;
                        }
                    }
                    ui.set_is_login_screen(true);
                } else {
                    println!("Сервер ответил с ошибкой: {}", res.status());
                }
            }
            Err(e) => println!("Ошибка сети: {:?}", e),
        }
    });

    // --- ЛОГИКА ВХОДА ---
    let ui_handle_login = ui_handle.clone(); 
    let db_login = db_conn.clone();
    let active_username_login = active_username.clone();
    let active_password_login = active_password.clone();
    let active_token_login = active_token.clone(); 
    
    ui.on_login_me(move |login, password| {
        let ui = ui_handle_login.unwrap();
        
        // 1. Умное подставление @
        let mut clean_login = login.as_str().trim().to_string();
        // Если в тексте нет @ (значит это не email), добавляем в начало
        if !clean_login.contains('@') {
            clean_login = format!("@{}", clean_login);
        }

        let clean_password = password.as_str().trim().to_string();

        if clean_login == "@" || clean_password.is_empty() { return; }

        ui.set_is_connecting(true);

        let payload = json!({
            "login": clean_login, // <--- Сервер будет искать именно @login
            "password": clean_password,
            "device_id": "maxim_pc_tuf"
        });

    let db_login_thread = db_login.clone();
    let active_username_thread = active_username_login.clone();
    let active_password_thread = active_password_login.clone();
    let active_token_thread = active_token_login.clone();
    let ui_weak = ui.as_weak();

    std::thread::spawn(move || {
        let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
        
        match client.post("https://193.164.155.130/login").json(&payload).send() {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(json_data) = resp.json::<serde_json::Value>() {
                    if let Some(token) = json_data["access_token"].as_str() {
                        let token_str = token.to_string();
                        
                        // --- НАДЕЖНОЕ ЛОКАЛЬНОЕ СОХРАНЕНИЕ ---
                            let vault_data = format!("{}:{}", clean_login, clean_password);
                            let encoded_vault = BASE64.encode(vault_data);
                            if std::fs::write("session.vault", encoded_vault).is_ok() {
                                println!("[Login] Сессия надежно сохранена в vault.");
                            }
                        
                        if let Ok(real_conn) = init_db(&clean_login, &clean_password) {
                            // Сохраняем сессию
                            if let Ok(mut token_guard) = active_token_thread.lock() { *token_guard = token_str.clone(); }
                            // ВНИМАНИЕ: СТРОЧКА *conn_guard = real_conn; УБРАНА ОТСЮДА
                            *active_password_thread.lock().unwrap() = clean_password.clone();
                            *active_username_thread.lock().unwrap() = clean_login.clone();

                            // ---> ДОБАВЛЕНО: ЧИТАЕМ ВСЕ НАСТРОЙКИ (Уведомления, Тема, Шрифт) <---
                            let _ = real_conn.execute("INSERT OR IGNORE INTO my_profile (id, username) VALUES (1, ?1)", rusqlite::params![clean_login]);
                            let (n_mode, t_id, f_id): (i32, i32, i32) = real_conn.query_row(
                                "SELECT notification_mode, theme_id, font_id FROM my_profile WHERE id = 1", 
                                [], 
                                |r| Ok((r.get(0).unwrap_or(0), r.get(1).unwrap_or(0), r.get(2).unwrap_or(0)))
                            ).unwrap_or((0, 0, 0));

                            // ШАГ 1: Собираем "сырые" данные
                            let mut raw_contacts: Vec<(i32, String, String, String, i32, i32)> = Vec::new(); // <-- Сделали 6 элементов
                            let query = "SELECT c.id, CASE WHEN c.local_name IS NOT NULL AND c.local_name != '' THEN c.local_name ELSE c.username END, IFNULL((SELECT text FROM messages m WHERE m.chat_id = c.id ORDER BY m.id DESC LIMIT 1), 'Нет сообщений'), c.avatar, c.is_admin, c.notification_mode FROM contacts c";
                            if let Ok(mut stmt) = real_conn.prepare(query) {
                                if let Ok(rows) = stmt.query_map([], |r| {
                                    Ok((
                                        r.get::<_, i32>(0)?, 
                                        r.get::<_, String>(1)?, 
                                        r.get::<_, String>(2).unwrap_or_else(|_| "Нет сообщений".to_string()), 
                                        r.get::<_, String>(3).unwrap_or_default(),
                                        r.get::<_, i32>(4).unwrap_or(0),
                                        r.get::<_, i32>(5).unwrap_or(0) // <-- Читаем режим из БД
                                    ))
                                }) {
                                    raw_contacts = rows.flatten().collect();
                                }
                            }

                            // ---> ИСПРАВЛЕНИЕ: ОТДАЕМ ПОДКЛЮЧЕНИЕ ТОЛЬКО ПОСЛЕ ТОГО, КАК ПРОЧИТАЛИ КОНТАКТЫ <---
                            if let Ok(mut conn_guard) = db_login_thread.lock() { *conn_guard = real_conn; }

                            // ШАГ 2: Передаем сырые данные в главный поток
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_weak.upgrade() {
                                    let contacts_model = std::rc::Rc::new(slint::VecModel::default());
                                    
                                    // ИСПРАВЛЕНИЕ: распаковываем 6 переменных и берем c_n_mode
                                    for (id, name, msg, b64, is_admin_flag, c_n_mode) in raw_contacts {
                                        contacts_model.push(ContactData {
                                            id,
                                            username: name.replace("@", "").replace("!", "").into(), 
                                            last_message: format_preview_message(&msg).into(),
                                            avatar: decode_image(&b64),
                                            is_admin: is_admin_flag == 1,
                                            is_channel: name.starts_with('!'),
                                            is_group: name.starts_with('#'),
                                            notification_mode: c_n_mode, // <-- Передаем личный режим контакта!
                                        });
                                    }

                                    ui_ui.set_contacts(slint::ModelRc::from(contacts_model));
                                    ui_ui.set_my_username(clean_login.into());
                                    ui_ui.set_is_login_screen(false);
                                    ui_ui.set_is_connecting(false);
                                    ui_ui.set_notification_mode(n_mode); // Передаем настройку в интерфейс
                                    ui_ui.set_notification_mode(n_mode);
                                    ui_ui.set_theme_id(t_id);
                                    ui_ui.set_font_id(f_id);
                                }
                            });
                        }
                    }
                }
            }
                _ => {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui_ui) = ui_weak.upgrade() {
                            ui_ui.set_is_connecting(false);
                        }
                    });
                }
            }
        });
    });

let ui_handle_preview = ui.as_weak();
    let token_preview = active_token.clone();
    
    ui.on_preview_channel(move |username, avatar| {
        let ui = ui_handle_preview.unwrap();
        
        // ВОТ ГЛАВНОЕ ИСПРАВЛЕНИЕ: Восстанавливаем префикс, если его нет!
        let real_channel_name = if username.starts_with('!') { username.to_string() } else { format!("!{}", username) };

        ui.set_chat_open(true);
        ui.set_is_preview_mode(true);
        ui.set_active_chat_id(0);
        ui.set_is_active_chat_channel(true);
        ui.set_is_active_chat_admin(false);
        // Сохраняем в систему правильное имя (!zxc)
        ui.set_active_chat_username(real_channel_name.clone().into());
        // А на экран выводим красивое (zxc)
        ui.set_active_chat_display_name(username.clone().into());
        ui.set_active_chat_avatar(avatar);
        
        ui.set_current_messages(slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::<MessageData>::default())));

        let tok = token_preview.lock().unwrap().clone();
        let ui_weak = ui_handle_preview.clone();
        
        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            // Делаем запрос по правильному имени (!zxc)
            let url = format!("https://193.164.155.130/messages/{}?limit=20", real_channel_name);
            
            if let Ok(res) = client.get(&url).header("Authorization", format!("Bearer {}", tok)).send() {
                if let Ok(messages) = res.json::<Vec<serde_json::Value>>() {
                    let mut raw_messages: Vec<(i32, String)> = Vec::new();
                    for msg in messages {
                        let text_b64 = msg["text"].as_str().unwrap_or("");
                        
                       // 1. ПРАВИЛЬНЫЙ ПАРСИНГ КАНАЛЬНЫХ ФАЙЛОВ И КАРТИНОК БЕЗ RSA
                        let decrypted_text = if text_b64.starts_with("CLOUD_IMG:") {
                            let split_parts: Vec<&str> = text_b64.split("|CAPTION|").collect();
                            let sys_cmd = split_parts[0];
                            let caption = if split_parts.len() > 1 { format!("|CAPTION|{}", split_parts[1]) } else { "".to_string() };
                            let parts: Vec<&str> = sys_cmd.splitn(4, ':').collect();
                            let blur = if parts.len() > 3 { parts[3] } else { "" }; // <-- Вытягиваем хэш
                            if parts.len() >= 3 { format!("UNLOADED_IMG:{}:{}:{}{}", parts[1], parts[2], blur, caption) } else { "Поврежденная ссылка".to_string() }
                        } else if text_b64.starts_with("CLOUD_FILE:") {
                            let split_parts: Vec<&str> = text_b64.split("|CAPTION|").collect();
                            let sys_cmd = split_parts[0];
                            let caption = if split_parts.len() > 1 { format!("|CAPTION|{}", split_parts[1]) } else { "".to_string() };
                            let f_parts: Vec<&str> = sys_cmd.split("|FILENAME|").collect();
                            let cmd_core = f_parts[0];
                            let fname = if f_parts.len() > 1 { format!("|FILENAME|{}", f_parts[1]) } else { "".to_string() };
                            let cmd_parts: Vec<&str> = cmd_core.splitn(4, ':').collect();
                            let raw_key_nonce_b64 = cmd_parts[1]; 
                            let file_id = cmd_parts[2];
                            let blur = if cmd_parts.len() > 3 { cmd_parts[3] } else { "" };
                            if cmd_parts.len() >= 3 { format!("UNLOADED_FILE:{}:{}{}{}", cmd_parts[1], cmd_parts[2], fname, caption) } else { "Поврежденная ссылка на файл".to_string() }                        } else {
                            String::from_utf8(BASE64.decode(text_b64).unwrap_or_default()).unwrap_or_else(|_| "Ошибка дешифровки".to_string())
                        };

                        let id = msg["id"].as_i64().unwrap_or(0) as i32;
                        raw_messages.push((id, decrypted_text));
                    }
                    
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui_ui) = ui_weak.upgrade() { 
                            let messages_model = std::rc::Rc::new(slint::VecModel::<MessageData>::default());
                            for (id, text_raw) in raw_messages {
                                // 2. ПОЛНОЦЕННЫЙ ПАРСИНГ ПЕРЕМЕННЫХ КАК В ОТКРЫТОМ ЧАТЕ
                                // ---> РАСПАКОВКА ПЕРЕСЫЛКИ <---
                                let mut unwrapped_text = text_raw.clone();
                                let mut is_forwarded = false;
                                let mut forwarded_from = String::new();
                                let mut forwarded_from_username = String::new(); // <--- ДОБАВЛЕНО

                                if unwrapped_text.starts_with("[FWD]") {
                                    if let Some(end_idx) = unwrapped_text.find("[/FWD]") {
                                        is_forwarded = true;
                                        let fw_content = &unwrapped_text[5..end_idx];
                                        
                                        // Ищем разделитель "|" между логином и именем
                                        if let Some(sep_idx) = fw_content.find('|') {
                                            forwarded_from_username = fw_content[0..sep_idx].to_string();
                                            forwarded_from = fw_content[sep_idx + 1..].to_string();
                                        } else {
                                            forwarded_from = fw_content.to_string();
                                        }
                                        unwrapped_text = unwrapped_text[end_idx + 6..].to_string(); 
                                    }
                                }

                                // Дальше разбиваем уже ОЧИЩЕННЫЙ от пересылки текст
                                let parts: Vec<&str> = unwrapped_text.split("|CAPTION|").collect();
                                let main_payload = parts[0];
                                let mut display_text = if parts.len() > 1 { parts[1].to_string() } else { "".to_string() };

                                let f_parts: Vec<&str> = main_payload.split("|FILENAME|").collect();
                                let core_payload = f_parts[0];
                                let mut file_name = if f_parts.len() > 1 { f_parts[1].to_string() } else { "".to_string() };

                                let mut is_img = false; 
                                let mut is_unloaded = false; 
                                let mut is_loading = false;
                                let mut is_file = false; let mut is_unloaded_file = false; 
                                let mut is_loading_file = false;
                                let mut img_obj = slint::Image::default();
                                let mut raw_data = String::new();
                                let mut blur_hash_str = String::new();

                                let mut is_video = false;
                                let mut is_unloaded_video = false;
                                let mut is_loading_video = false;

                                if core_payload.starts_with("IMG_BASE64:") {
                                    is_img = true; img_obj = decode_image(&core_payload["IMG_BASE64:".len()..]);
                                } else if core_payload.starts_with("UNLOADED_IMG:") {
                                    is_unloaded = true; raw_data = main_payload.to_string();
                                    let p: Vec<&str> = core_payload.splitn(4, ':').collect();
                                    if p.len() >= 4 { blur_hash_str = p[3].to_string(); }
                                } else if core_payload.starts_with("LOADING_IMG:") {
                                    is_loading = true; raw_data = main_payload.to_string();
                                    let p: Vec<&str> = core_payload.splitn(4, ':').collect();
                                    if p.len() >= 4 { blur_hash_str = p[3].to_string(); }
                                } else if core_payload.starts_with("FILE_SAVED:") {
                                    is_file = true; raw_data = core_payload["FILE_SAVED:".len()..].to_string();
                                } else if core_payload.starts_with("UNLOADED_FILE:") {
                                    is_unloaded_file = true; raw_data = main_payload.to_string();
                                } else if core_payload.starts_with("LOADING_FILE:") {
                                    is_loading_file = true; 
                                    raw_data = core_payload["LOADING_FILE:".len()..].to_string();
                                } else if core_payload.starts_with("UNLOADED_VIDEO:") {
                                    is_unloaded_video = true;
                                    raw_data = core_payload["UNLOADED_VIDEO:".len()..].to_string();
                                    if file_name.is_empty() { file_name = "Видео".to_string(); }
                                } else if core_payload.starts_with("LOADING_VIDEO:") {
                                    is_loading_video = true;
                                    let content = &core_payload["LOADING_VIDEO:".len()..];
                                    let p: Vec<&str> = content.split('|').collect();
                                    raw_data = p[0].to_string();
                                } else if core_payload.starts_with("VIDEO_DOWNLOADED:") {
                                    is_video = true;
                                    raw_data = core_payload["VIDEO_DOWNLOADED:".len()..].to_string(); 
                                } else {
                                    if display_text.is_empty() { display_text = core_payload.to_string(); }
                                }

                                messages_model.push(MessageData { 
                                    id, text: display_text.into(), image_content: img_obj, 
                                    is_mine: false, status: 1, 
                                    is_image: is_img, is_unloaded_image: is_unloaded, is_loading_image: is_loading,
                                    is_file: is_file, is_unloaded_file: is_unloaded_file, is_loading_file: is_loading_file, 
                                    file_name: file_name.into(), raw_data: raw_data.into(),
                                    is_search_match: false,
                                    time: "".into(),       
                                    date_header: "".into(),
                                    is_invite: false,
                                    sender_name: "".into(),
                                    msg_type: 0,
                                    file_path: "".into(),
                                    is_loading: false,
                                    progress_text: "".into(),
                                    thumbnail: if !blur_hash_str.is_empty() { 
                                        decode_blurhash_to_slint(&blur_hash_str) // ЭТО правильно генерирует "мыло"
                                    } else { 
                                        slint::Image::default() // В случае ошибки - заглушка
                                    },
                                    is_video,
                                    is_unloaded_video,
                                    is_loading_video,
                                    is_playing_video: false,
                                    is_paused_video: false,
                                    is_sticker: false,
                                    is_loading_sticker: false,
                                    is_edited: false,
                                    reply_to_id: 0,
                                    reply_to_sender: "".into(),
                                    reply_to_text: "".into(),
                                    is_forwarded,
                                    forwarded_from: forwarded_from.into(),
                                    forwarded_from_username: forwarded_from_username.into(),
                                    has_reply: false,
                                    is_pinned: false,
                                    is_system_event: false,
                                });
                            }
                            ui_ui.set_current_messages(messages_model.into()); 
                        }
                    });
                }
            }
        });
    });

    let ui_handle_join = ui.as_weak();
    let db_join = db_conn.clone();
    
    ui.on_join_channel(move || {
        let ui = ui_handle_join.unwrap();
        let channel_name = ui.get_active_chat_username().to_string();
        
        if let Ok(conn) = db_join.lock() {
            let _ = conn.execute("INSERT OR IGNORE INTO contacts (username, avatar, is_admin) VALUES (?1, ?2, 0)", rusqlite::params![&channel_name, ""]);
            let real_id: i32 = conn.query_row("SELECT id FROM contacts WHERE username = ?1", rusqlite::params![&channel_name], |row| row.get(0)).unwrap_or(0);
            
            update_contacts_ui(&conn, &ui_handle_join);
            
            ui.set_is_preview_mode(false); // Выключаем предпросмотр
            ui.set_active_chat_id(real_id); // Привязываем к БД
        }
    });

    // --- ЛОГИКА ЧАТОВ (ИСПРАВЛЕННАЯ С ГАЛОЧКАМИ И КАРТИНКАМИ) ---
    let ui_handle_open = ui.as_weak();
    let db_open = db_conn.clone();
    let token_open = active_token.clone();
    let active_token_open = active_token.clone();

    ui.on_open_chat(move |contact_id| {
        let ui = ui_handle_open.unwrap();
        ui.set_chat_open(true);
        ui.set_active_chat_id(contact_id); 
        
        let messages_model = std::rc::Rc::new(slint::VecModel::<MessageData>::default());
        let mut receiver_name = String::new();
        
        if let Ok(conn) = db_open.lock() {
            // ИСПРАВЛЕНИЕ: Читаем local_name, чтобы выводить имя группы, а не Хэш!
            let (receiver_name_db, local_name_db, avatar_b64, is_admin_flag): (String, String, String, i32) = conn.query_row(
                "SELECT username, IFNULL(local_name, ''), avatar, is_admin FROM contacts WHERE id = ?1",
                rusqlite::params![contact_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2).unwrap_or_default(), row.get(3).unwrap_or(0)))
            ).unwrap_or_else(|_| ("Неизвестный".to_string(), "".to_string(), "".to_string(), 0));
            
            receiver_name = receiver_name_db.clone();

            let n_mode: i32 = conn.query_row("SELECT notification_mode FROM contacts WHERE username = ?1", rusqlite::params![receiver_name], |r| r.get(0)).unwrap_or(0);
            ui.set_active_chat_notification_mode(n_mode);
            
            ui.set_is_active_chat_channel(receiver_name.starts_with('!'));
            ui.set_active_chat_avatar(decode_image(&avatar_b64));
            ui.set_is_active_chat_admin(is_admin_flag == 1);

            ui.set_active_chat_username(receiver_name.clone().into()); 
            
            // Если есть локальное имя (это группа) - показываем его. Иначе логин.
            let display_name = if !local_name_db.is_empty() { local_name_db } else { receiver_name.replace("@", "").replace("!", "") };
            ui.set_active_chat_display_name(display_name.into());

           let messages = load_chat_messages_from_db(&conn, contact_id, "", false);

        // СБОР ЗАКРЕПОВ
        let mut pinned_list = Vec::new();
        for msg in &messages { 
            if msg.is_pinned { pinned_list.push(msg.clone()); } 
        }
        ui.set_pinned_messages(slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(pinned_list))));

        for msg in messages { messages_model.push(msg); }
    }
    ui.set_current_messages(messages_model.into());

        let current_token = active_token_open.lock().unwrap().clone();
        let receiver_to_send = receiver_name.clone();
        let profile_url = format!("https://193.164.155.130/users/profile/{}", receiver_to_send);
        let ui_handle_thread = ui_handle_open.clone();
        let db_thread = db_open.clone(); 
        
        if !current_token.is_empty() && !receiver_to_send.is_empty() && receiver_to_send != "Неизвестный" {
            std::thread::spawn(move || {
                let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                // Кодируем спецсимволы здесь тоже
                let encoded_receiver = receiver_to_send.replace("@", "%40").replace("!", "%21");
                let profile_url = format!("https://193.164.155.130/users/profile/{}", encoded_receiver);
                
                if let Ok(res) = client.get(&profile_url).header("Authorization", format!("Bearer {}", current_token)).send() {
                    if let Ok(profile) = res.json::<serde_json::Value>() {
                        let pub_key_pem = profile.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
                        let avatar_b64 = profile.get("avatar").and_then(|v| v.as_str()).unwrap_or("").to_string();

                        if let Ok(conn) = db_thread.lock() {
                            let _ = conn.execute(
                                "UPDATE contacts SET avatar = ?1 WHERE username = ?2",
                                rusqlite::params![&avatar_b64, &receiver_to_send]
                            );

                            // ИСПРАВЛЕННЫЙ ЗАПРОС КОНТАКТОВ В ПОТОКЕ
                            let mut raw_contacts: Vec<(i32, String, String, String, i32, i32)> = Vec::new();
                            let query = "SELECT c.id, CASE WHEN c.local_name IS NOT NULL AND c.local_name != '' THEN c.local_name ELSE c.username END, IFNULL((SELECT text FROM messages m WHERE m.chat_id = c.id ORDER BY m.id DESC LIMIT 1), 'Нет сообщений'), c.avatar, c.is_admin, c.notification_mode FROM contacts c";
                            if let Ok(mut stmt) = conn.prepare(query) {
                                if let Ok(rows) = stmt.query_map([], |r| {
                                    Ok((
                                        r.get::<_, i32>(0)?, 
                                        r.get::<_, String>(1)?, 
                                        r.get::<_, String>(2).unwrap_or_else(|_| "Нет сообщений".to_string()), 
                                        r.get::<_, String>(3).unwrap_or_default(),
                                        r.get::<_, i32>(4).unwrap_or(0),
                                        r.get::<_, i32>(5).unwrap_or(0)
                                    ))
                                }) {
                                    raw_contacts = rows.flatten().collect();
                                }
                            }

                            let avatar_ui = avatar_b64.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_handle_thread.upgrade() {
                                    ui_ui.set_active_chat_avatar(decode_image(&avatar_ui));
                                    
                                    let contacts_model = std::rc::Rc::new(slint::VecModel::default());
                                    // ИСПРАВЛЕНИЕ: распаковываем 5 переменных
                                    for (id, name, msg, b64, is_admin_flag, n_mode) in raw_contacts {
                                        contacts_model.push(ContactData {
                                            id,
                                            username: name.replace("@", "").replace("!", "").into(), 
                                            last_message: format_preview_message(&msg).into(),
                                            avatar: decode_image(&b64),
                                            is_admin: is_admin_flag == 1,
                                            is_channel: name.starts_with('!'),
                                            is_group: name.starts_with('#'),
                                            notification_mode: n_mode,
                                        });
                                    }
                                    ui_ui.set_contacts(slint::ModelRc::from(contacts_model));
                                }
                            });
                        }

                        if !pub_key_pem.is_empty() && pub_key_pem != "TEST_KEY" {
                            if let Ok(receiver_pub_key) = rsa::RsaPublicKey::from_public_key_pem(pub_key_pem) {
                                if let Ok(encrypted_data) = receiver_pub_key.encrypt(&mut rand::rngs::OsRng, rsa::Oaep::new::<sha2::Sha256>(), b"SYS:READ_ALL") {
                                    let final_text = BASE64.encode(encrypted_data);
                                    let _ = client.post("https://193.164.155.130/send")
                                        .header("Authorization", format!("Bearer {}", current_token))
                                        .json(&serde_json::json!({ "receiver": receiver_to_send, "text": final_text }))
                                        .send();
                                }
                            }
                        }
                    }
                }
            });
        }
        // --- ТИХАЯ СИНХРОНИЗАЦИЯ (ИСПРАВЛЕННАЯ) ---
        let db_sync = db_open.clone();
        let ui_sync = ui_handle_open.clone();
        let tok_sync = active_token_open.clone();
        let chat_id_sync = contact_id.clone(); 
        
        std::thread::spawn(move || {
            // Даем небольшую паузу, чтобы сообщения успели загрузиться из сети
            std::thread::sleep(std::time::Duration::from_millis(500));

            let tok = tok_sync.lock().unwrap().clone();
            if tok.is_empty() { return; }
            
            let mut server_ids = Vec::new();
            if let Ok(conn) = db_sync.lock() {
                // Берем только сообщения этого чата с валидным server_id
                let mut stmt = conn.prepare("SELECT server_id FROM messages WHERE chat_id = ?1 AND server_id > 0").unwrap();
                let rows = stmt.query_map(rusqlite::params![chat_id_sync], |row| row.get::<_, i32>(0)).unwrap();
                for r in rows.flatten() { server_ids.push(r); }
            }
            
            if server_ids.is_empty() { return; }

            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            if let Ok(res) = client.post("https://193.164.155.130/messages/check_deleted")
                .header("Authorization", format!("Bearer {}", tok))
                .json(&serde_json::json!({ "server_ids": server_ids }))
                .send() 
            {
                if let Ok(deleted_ids) = res.json::<Vec<i32>>() {
                    if !deleted_ids.is_empty() {
                        let mut need_update = false;
                        if let Ok(conn) = db_sync.lock() {
                            for d_id in deleted_ids {
                                // Сервер подтвердил: этих сообщений у него НЕТ (они были удалены кнопкой)
                                let _ = conn.execute("DELETE FROM messages WHERE server_id = ?1", rusqlite::params![d_id]);
                                need_update = true;
                            }
                        }
                        if need_update {
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_sync.upgrade() {
                                    // Перерисовываем чат, только если пользователь всё еще в нем
                                    if ui_ui.get_active_chat_id() == chat_id_sync {
                                        ui_ui.invoke_open_chat(chat_id_sync); 
                                    }
                                }
                            });
                        }
                    }
                }
            }
        });
        // --- ФОНОВАЯ СИНХРОНИЗАЦИЯ ИЗМЕНЕННЫХ СООБЩЕНИЙ ---
        let mut server_ids = Vec::new();
        if let Ok(conn) = db_open.lock() {
            if let Ok(mut stmt) = conn.prepare("SELECT server_id FROM messages WHERE chat_id = ?1 AND server_id > 0") {
                if let Ok(rows) = stmt.query_map(rusqlite::params![ui.get_active_chat_id()], |row| row.get::<_, i32>(0)) {
                    for r in rows.flatten() { server_ids.push(r); }
                }
            }
        }

        if !server_ids.is_empty() {
            let tok = token_open.lock().unwrap().clone();
            let db_sync = db_open.clone();
            let ui_weak = ui_handle_open.clone();
            
            std::thread::spawn(move || {
                let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                if let Ok(res) = client.post("https://193.164.155.130/messages/sync_edits")
                    .header("Authorization", format!("Bearer {}", tok))
                    .json(&serde_json::json!({ "server_ids": server_ids }))
                    .send() 
                {
                    if let Ok(edits) = res.json::<Vec<serde_json::Value>>() {
                        let mut need_update = false;
                        for edit in edits {
                            let srv_id = edit.get("id").and_then(|id| id.as_i64()).unwrap_or(0) as i32;
                            let encrypted_base64 = edit.get("text").and_then(|t| t.as_str()).unwrap_or("");
                            
                            let mut chat_target = String::new();
                            let mut priv_key_str = String::new(); // <-- ИСПРАВЛЕНИЕ: Берем ключ отсюда

                            if let Ok(conn) = db_sync.lock() {
                                if let Ok(c_un) = conn.query_row("SELECT c.username FROM contacts c JOIN messages m ON c.id = m.chat_id WHERE m.server_id = ?1", rusqlite::params![srv_id], |row| row.get::<_, String>(0)) {
                                    chat_target = c_un;
                                }
                                // ДОСТАЕМ НАСТОЯЩИЙ КЛЮЧ ТЕКУЩЕГО АККАУНТА ИЗ БД!
                                priv_key_str = conn.query_row("SELECT private_key FROM my_keys WHERE id = 1", [], |row| row.get(0)).unwrap_or_default();
                            }
                            
                            if chat_target.is_empty() || priv_key_str.is_empty() { continue; }
                            
                            let mut decrypted_text = String::new();
                            
                            if chat_target.starts_with('#') && encrypted_base64.starts_with("GRP_MSG:") {
                                if let Ok(conn) = db_sync.lock() {
                                    let aes_key_b64: String = conn.query_row("SELECT aes_key FROM contacts WHERE username = ?1", rusqlite::params![chat_target], |row| row.get(0)).unwrap_or_default();
                                    if let Ok(payload) = BASE64.decode(&encrypted_base64[8..]) {
                                        if payload.len() > 12 && !aes_key_b64.is_empty() {
                                            if let Ok(key_bytes) = BASE64.decode(aes_key_b64) {
                                                let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
                                                decrypted_text = String::from_utf8(cipher.decrypt(Nonce::from_slice(&payload[0..12]), &payload[12..]).unwrap_or_default()).unwrap_or_default();
                                            }
                                        }
                                    }
                                }
                            } else if chat_target.starts_with('!') {
                                decrypted_text = String::from_utf8(BASE64.decode(encrypted_base64).unwrap_or_default()).unwrap_or_default();
                            } else {
                                // ИСПОЛЬЗУЕМ КЛЮЧ ИЗ БД
                                if let Ok(priv_key) = rsa::RsaPrivateKey::from_pkcs8_pem(&priv_key_str) {
                                    if let Ok(enc_bytes) = BASE64.decode(encrypted_base64) {
                                        if let Ok(dec_bytes) = priv_key.decrypt(rsa::Oaep::new::<sha2::Sha256>(), &enc_bytes) {
                                            decrypted_text = String::from_utf8(dec_bytes).unwrap_or_default();
                                        }
                                    }
                                }
                            }

                            if !decrypted_text.is_empty() {
                                if let Ok(conn) = db_sync.lock() {
                                    let _ = conn.execute("UPDATE messages SET text = ?1, is_edited = 1 WHERE server_id = ?2", rusqlite::params![decrypted_text, srv_id]);
                                    need_update = true;
                                }
                            }
                        }
                        
                        if need_update {
                            slint::invoke_from_event_loop(move || {
                                if let Some(ui) = ui_weak.upgrade() {
                                    ui.invoke_open_chat(ui.get_active_chat_id());
                                }
                            }).unwrap();
                        }
                    }
                }
            });
        }
    });

    // --- ОТПРАВКА СООБЩЕНИЙ ---
    let ui_handle_send = ui.as_weak();
    let db_send = db_conn.clone();
    let token_send = active_token.clone();
    let pending_img_send = pending_image_bytes.clone(); // <-- ИСПРАВЛЕНИЕ 1: Вернули переменную
    let pending_file_send = pending_file_bytes.clone();
    let pending_fname_send = pending_file_name.clone();
    let pending_fpath_send = pending_file_path.clone();
    let pending_blurhash_send = pending_blurhash.clone();

    ui.on_send_message(move |text| {
        // 1. Сначала получаем доступ к интерфейсу
        let ui_temp = ui_handle_send.unwrap(); 
        
        // 2. Теперь мы можем узнать имя текущего чата
        let current_chat_name = ui_temp.get_active_chat_username().to_string();
        let is_channel_chat = current_chat_name.starts_with('!');

        let fw_sender = ui_temp.get_forwarding_sender().to_string();
        let fw_raw = ui_temp.get_forwarding_raw_text().to_string();
        
        let mut display_text = text.trim().to_string();

        // ИСПРАВЛЕНИЕ 2: Явно указали тип Vec<u8>
        let mut img_bytes: Vec<u8> = Vec::new(); 
        
        if let Ok(mut lock) = pending_img_send.lock() {
            img_bytes = lock.clone();
            *lock = Vec::new(); // Очищаем после взятия
        }

        let mut b_hash = String::new();
        if let Ok(mut lock) = pending_blurhash_send.lock() {
            b_hash = lock.clone();
            *lock = String::new();
        }

        let mut file_bytes: Vec<u8> = Vec::new();
        let mut f_name = String::new();
        let mut f_path = String::new();

        if let Ok(mut lock) = pending_file_send.lock() { file_bytes = lock.clone(); *lock = Vec::new(); }
        if let Ok(mut lock) = pending_fname_send.lock() { f_name = lock.clone(); *lock = String::new(); }
        if let Ok(mut lock) = pending_fpath_send.lock() { f_path = lock.clone(); *lock = String::new(); }

        let tok = token_send.lock().unwrap().clone();
        let ui_thread_upload = ui_handle_send.clone();
        
        // ЕСЛИ ЕСТЬ ФАЙЛ -> Отправляем файл
        let tok = token_send.lock().unwrap().clone();
        let ui_thread_upload = ui_handle_send.clone();
        
        // Получаем chat_id заранее для создания временного сообщения
        let ui_temp = ui_handle_send.unwrap();
        let chat_id_file = ui_temp.get_active_chat_id();

        // ЕСЛИ ЕСТЬ ФАЙЛ -> Отправляем файл
        if !f_path.is_empty() {
            let ui_for_clear = ui_thread_upload.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_for_clear.upgrade() { ui_ui.set_has_file_attachment(false); }
            });

            // 1. Создаем временную заглушку в БД
            let mut temp_msg_id = 0;
            let db_for_temp = db_send.clone();
            if let Ok(conn) = db_for_temp.lock() {
                let temp_text = if display_text.is_empty() {
                    format!("LOADING_FILE:sending|FILENAME|{}", f_name)
                } else {
                    format!("LOADING_FILE:sending|FILENAME|{}|CAPTION|{}", f_name, display_text)
                };
                let _ = conn.execute("INSERT INTO messages (chat_id, text, is_mine, status) VALUES (?1, ?2, 1, 1)", rusqlite::params![chat_id_file, temp_text]);
                temp_msg_id = conn.last_insert_rowid() as i32;
            }

            // 2. Мгновенно обновляем чат, чтобы появились часики ⏳
            let ui_for_refresh = ui_thread_upload.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_for_refresh.upgrade() {
                    ui_ui.invoke_open_chat(chat_id_file);
                }
            });

            let text_caption = display_text.clone();
            let db_thread_file = db_send.clone();

            std::thread::spawn(move || {
                let mut rng = rand::thread_rng();
                let mut key_bytes = [0u8; 32];
                let mut nonce_bytes = [0u8; 12];
                rng.fill(&mut key_bytes);
                rng.fill(&mut nonce_bytes);
                
                let aes_key = Key::<Aes256Gcm>::from_slice(&key_bytes);
                let cipher = Aes256Gcm::new(aes_key);
                
                let temp_enc_path = format!("{}.enc", f_path);
                
                if let Ok(mut source_file) = std::fs::File::open(&f_path) {
                    if let Ok(mut temp_file) = std::fs::File::create(&temp_enc_path) {
                        let mut buffer = vec![0u8; 5 * 1024 * 1024]; 
                        let mut chunk_index: u64 = 0;

                        loop {
                            let bytes_read = source_file.read(&mut buffer).unwrap_or(0);
                            if bytes_read == 0 { break; }

                            let mut chunk_nonce = nonce_bytes.clone();
                            let index_bytes = chunk_index.to_be_bytes();
                            for i in 0..8 { chunk_nonce[4+i] ^= index_bytes[i]; } 
                            let cur_nonce = Nonce::from_slice(&chunk_nonce);

                            if let Ok(encrypted_chunk) = cipher.encrypt(cur_nonce, &buffer[..bytes_read]) {
                                let chunk_size = encrypted_chunk.len() as u32;
                                temp_file.write_all(&chunk_size.to_be_bytes()).unwrap();
                                temp_file.write_all(&encrypted_chunk).unwrap();
                            }
                            chunk_index += 1;
                        }
                    }
                }

                let client = reqwest::blocking::Client::builder()
                    .danger_accept_invalid_certs(true)
                    .timeout(std::time::Duration::from_secs(7200))
                    .build().unwrap();
                    
                let mut is_success = false;
                
                if let Ok(file_to_upload) = std::fs::File::open(&temp_enc_path) {
                    // Создаем клоны для нашего трекера, чтобы не злить Borrow Checker
                    let db_for_reader = db_thread_file.clone();
                    let ui_for_reader = ui_thread_upload.clone();
                    let total_size = file_to_upload.metadata().map(|m| m.len()).unwrap_or(0);
                    
                    // Заворачиваем файл в наш счетчик процентов
                    let progress_reader = UploadProgressReader {
                        inner: file_to_upload,
                        total: total_size,
                        current: 0,
                        last_reported_percent: 0,
                        msg_id: temp_msg_id,
                        db: db_for_reader,
                        ui_handle: ui_for_reader,
                        chat_id: chat_id_file,
                        f_name: f_name.clone(),
                        caption: text_caption.clone(),
                    };
                    
                    // Превращаем трекер в совместимое тело запроса (Body)
                    let body = reqwest::blocking::Body::sized(progress_reader, total_size);

                    let res = client.post("https://193.164.155.130/upload_file")
                        .header("Authorization", format!("Bearer {}", tok))
                        .header("X-Is-Channel", if is_channel_chat { "true" } else { "false" })
                        .body(body) 
                        .send();
                        
                    if let Ok(response) = res {
                        if response.status().is_success() {
                            if let Ok(json) = response.json::<serde_json::Value>() {
                                if let Some(file_id) = json["file_id"].as_str() {
                                    is_success = true;
                                    let mut key_nonce = Vec::new();
                                    key_nonce.extend_from_slice(&key_bytes);
                                    key_nonce.extend_from_slice(&nonce_bytes);
                                    
                                    let payload = BASE64.encode(&key_nonce);
                                    let msg_text = format!("CLOUD_PREP_FILE:{}:{}|FILENAME|{}", payload, file_id, f_name);
                                    let local_text = format!("FILE_SAVED:{}|FILENAME|{}", f_path, f_name);
                                    
                                    // 3. ДОБАВЛЯЕМ СПЕЦИАЛЬНЫЙ ТЕГ ОБНОВЛЕНИЯ ДЛЯ БД
                                    let final_msg = if !text_caption.is_empty() {
                                        format!("{}|CAPTION|{}|UPDATE_MSG:{}|LOCAL|{}|CAPTION|{}", msg_text, text_caption, temp_msg_id, local_text, text_caption)
                                    } else {
                                        format!("{}|UPDATE_MSG:{}|LOCAL|{}", msg_text, temp_msg_id, local_text)
                                    };
                                    
                                    // Создаем клон ссылки специально для успешного исхода
                                    let ui_for_success = ui_thread_upload.clone();
                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(ui_ui) = ui_for_success.upgrade() { ui_ui.invoke_send_message(final_msg.into()); }
                                    });
                                }
                            }
                        }
                    }
                }
                
                let _ = std::fs::remove_file(&temp_enc_path);

                // Если загрузка сорвалась (нет интернета или файл слишком большой для Nginx) - откатываем UI
                if !is_success {
                    if let Ok(conn) = db_thread_file.lock() {
                        let err_text = format!("FILE_SAVED:{}|FILENAME|{} (Ошибка сети)", f_path, f_name);
                        let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![err_text, temp_msg_id]);
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui_ui) = ui_thread_upload.upgrade() { ui_ui.invoke_open_chat(chat_id_file); }
                    });
                }
            });
            return;
        }

        // ЕСЛИ ЕСТЬ КАРТИНКА -> Отправляем картинку с подписью
        if !img_bytes.is_empty() {
            let ui_for_clear = ui_thread_upload.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_for_clear.upgrade() { ui_ui.set_has_attachment(false); }
            });

            let text_caption = display_text.clone();
            std::thread::spawn(move || {
                let mut rng = rand::thread_rng();
                let mut key_bytes = [0u8; 32];
                let mut nonce_bytes = [0u8; 12];
                rng.fill(&mut key_bytes);
                rng.fill(&mut nonce_bytes);
                
                let aes_key = Key::<Aes256Gcm>::from_slice(&key_bytes);
                let nonce = Nonce::from_slice(&nonce_bytes);
                let cipher = Aes256Gcm::new(aes_key);
                
                if let Ok(encrypted_file) = cipher.encrypt(nonce, img_bytes.as_ref()) {
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    let res = client.post("https://193.164.155.130/upload_file")
                        .header("X-Is-Channel", if is_channel_chat { "true" } else { "false" })
                        .header("Authorization", format!("Bearer {}", tok))
                        .body(encrypted_file).send();
                        
                    if let Ok(response) = res {
                        if response.status().is_success() {
                            if let Ok(json) = response.json::<serde_json::Value>() {
                                if let Some(file_id) = json["file_id"].as_str() {
                                    let mut key_nonce = Vec::new();
                                    key_nonce.extend_from_slice(&key_bytes);
                                    key_nonce.extend_from_slice(&nonce_bytes);
                                    
                                    let payload = BASE64.encode(&key_nonce);
                                    let msg_text = format!("CLOUD_PREP:{}:{}:{}", payload, file_id, b_hash);
                                    let local_b64 = BASE64.encode(&img_bytes);
                                    let local_text = format!("IMG_BASE64:{}", local_b64);
                                    
                                    // Формируем гибридную строку (с подписью или без)
                                    let final_msg = if !text_caption.is_empty() {
                                        format!("{}|CAPTION|{}|LOCAL|{}|CAPTION|{}", msg_text, text_caption, local_text, text_caption)
                                    } else {
                                        format!("{}|LOCAL|{}", msg_text, local_text)
                                    };
                                    
                                    // Рекурсивно вызываем отправку уже сформированной технической строки
                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(ui_ui) = ui_thread_upload.upgrade() {
                                            ui_ui.invoke_send_message(final_msg.into());
                                        }
                                    });
                                }
                            }
                        }
                    }
                }
            });
            return; // ПРЕРЫВАЕМ стандартную отправку текста
        }
        
        let mut display_text = text.trim().to_string();
        if display_text.is_empty() { return; }

        let mut local_db_text = display_text.clone();
        let mut update_msg_id = 0;

        // Ищем тег обновления файла (если он пришел от загрузчика)
        if let Some(idx) = display_text.find("|UPDATE_MSG:") {
            let after = &display_text[idx + 12..];
            if let Some(end_idx) = after.find('|') {
                if let Ok(id) = after[..end_idx].parse::<i32>() {
                    update_msg_id = id;
                }
                display_text = format!("{}{}", &display_text[..idx], &after[end_idx..]);
            }
        }

        if display_text.contains("|LOCAL|") {
            let parts: Vec<String> = display_text.split("|LOCAL|").map(|s| s.to_string()).collect();
            if parts.len() == 2 {
                display_text = parts[0].clone(); 
                local_db_text = parts[1].clone();
            }
        }

        let ui = ui_handle_send.unwrap();
        let chat_id = ui.get_active_chat_id();
        let receiver_username = ui.get_active_chat_username().to_string();
        let tok = token_send.lock().unwrap().clone();

        if chat_id == 0 || receiver_username.is_empty() || tok.is_empty() { return; }

        let ui = ui_handle_send.unwrap();
        let chat_id = ui.get_active_chat_id();
        let receiver_username = ui.get_active_chat_username().to_string();
        let tok = token_send.lock().unwrap().clone();

        if chat_id == 0 || receiver_username.is_empty() || tok.is_empty() { return; }

        // ---> ИСПРАВЛЕНИЕ: ДОСТАЕМ ID ОТВЕТА ВНЕ БЛОКА БАЗЫ <---
        let replying_local_id = ui.get_replying_to_local_id();
        let mut reply_server_id = 0;

        if replying_local_id != -1 {
            if let Ok(conn) = db_send.lock() {
                reply_server_id = conn.query_row(
                    "SELECT IFNULL(server_id, 0) FROM messages WHERE id = ?1", 
                    rusqlite::params![replying_local_id], 
                    |row| row.get(0)
                ).unwrap_or(0);
            }
        }
        ui.set_replying_to_local_id(-1); // Сбрасываем UI после отправки
        // -----------------------------------------------------

        // ==========================================
        // 1. ОПТИМИСТИЧНЫЙ UI: ВСТАВКА В БД ДО СЕТИ
        // ==========================================
        let mut temp_msg_id = update_msg_id;
        if temp_msg_id == 0 {
            if let Ok(conn) = db_send.lock() {
                // Статус 1 означает, что сообщение на этапе отправки (одна галочка)
                let _ = conn.execute(
                    "INSERT INTO messages (chat_id, text, is_mine, status, reply_to_id) VALUES (?1, ?2, 1, 1, ?3)", 
                    rusqlite::params![chat_id, local_db_text, if reply_server_id > 0 { Some(reply_server_id) } else { None }]
                );
                temp_msg_id = conn.last_insert_rowid() as i32;
            }
        }

        // Мгновенно триггерим UI на перерисовку! 
        // Сообщение тут же появится в чате, пока сеть еще даже не начала работу.
        ui.invoke_open_chat(chat_id);
        ui.invoke_scroll_to_y(999999.0);

        let ui_handle_thread = ui_handle_send.clone();
        let db_thread = db_send.clone();

        // ==========================================
        // 2. ФОНОВАЯ ОТПРАВКА НА СЕРВЕР
        // ==========================================
        std::thread::spawn(move || {
            // ... дальше идет твой старый код reqwest
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();

            // Функция-помощник для отката UI при ошибке сети
            let mark_as_failed = |status_code: &str| {
                if let Ok(conn) = db_thread.lock() {
                    let err_txt = format!("{} ⚠️ (Ошибка: {})", local_db_text, status_code);
                    let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![err_txt, temp_msg_id]);
                }
                let ui_for_err = ui_handle_thread.clone();
                let cid = chat_id;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui_ui) = ui_for_err.upgrade() { ui_ui.invoke_open_chat(cid); }
                });
            };

            // --- ЛОГИКА ОТПРАВКИ В E2EE ГРУППУ ---
            if receiver_username.starts_with('#') {
                // 1. Достаем ключ группы
                let aes_key_b64: String = {
                    let conn = db_thread.lock().unwrap();
                    conn.query_row("SELECT aes_key FROM contacts WHERE username = ?1", rusqlite::params![receiver_username], |row| row.get(0)).unwrap_or_default()
                };

                if aes_key_b64.is_empty() { return; } 

                // 2. Шифруем AES-256-GCM
                let key_bytes = BASE64.decode(aes_key_b64).unwrap();
                let aes_key = Key::<Aes256Gcm>::from_slice(&key_bytes);
                
                let mut nonce_bytes = [0u8; 12];
                rand::thread_rng().fill(&mut nonce_bytes);
                let nonce = Nonce::from_slice(&nonce_bytes);
                let cipher = Aes256Gcm::new(aes_key);

                let text_to_encrypt = if display_text.starts_with("CLOUD_PREP:") || display_text.starts_with("CLOUD_PREP_FILE:") {
                    let parts: Vec<&str> = display_text.split("|CAPTION|").collect();
                    let sys_cmd = parts[0];
                    let caption = if parts.len() > 1 { format!("|CAPTION|{}", parts[1]) } else { "".to_string() };
                    
                    let f_parts: Vec<&str> = sys_cmd.split("|FILENAME|").collect();
                    let cmd_core = f_parts[0];
                    let fname = if f_parts.len() > 1 { format!("|FILENAME|{}", f_parts[1]) } else { "".to_string() };
                    
                    let cmd_parts: Vec<&str> = cmd_core.splitn(4, ':').collect();
                    let raw_key_nonce_b64 = cmd_parts[1]; 
                    let file_id = cmd_parts[2];
                    let blur = if cmd_parts.len() > 3 { cmd_parts[3] } else { "" }; // <-- ДОСТАЕМ ХЭШ

                    if display_text.starts_with("CLOUD_PREP:") {
                        // ПРОКИДЫВАЕМ ХЭШ В CLOUD_IMG
                        format!("CLOUD_IMG:{}:{}:{}{}", raw_key_nonce_b64, file_id, blur, caption)
                    } else {
                        format!("CLOUD_FILE:{}:{}{}{}", raw_key_nonce_b64, file_id, fname, caption)
                    }
                } else {
                    display_text.clone()
                };
                
                if let Ok(encrypted_data) = cipher.encrypt(nonce, text_to_encrypt.as_bytes()) {
                    let mut final_payload = nonce_bytes.to_vec();
                    final_payload.extend(encrypted_data);
                    let final_text = format!("GRP_MSG:{}", BASE64.encode(final_payload));

                    let req_body = if reply_server_id > 0 {
                        serde_json::json!({ "receiver": receiver_username, "text": final_text, "reply_to_id": reply_server_id })
                    } else {
                        serde_json::json!({ "receiver": receiver_username, "text": final_text })
                    };

                    match client.post("https://193.164.155.130/send").header("Authorization", format!("Bearer {}", tok)).json(&req_body).send() {
                        Ok(post_res) if post_res.status().is_success() => {
                            // ---> СОХРАНЯЕМ ВЫДАННЫЙ СЕРВЕРОМ ID <---
                            if let Ok(json) = post_res.json::<serde_json::Value>() {
                                if let Some(srv_id) = json["message_id"].as_i64() {
                                    if let Ok(conn) = db_thread.lock() {
                                        let _ = conn.execute("UPDATE messages SET server_id = ?1, status = 1 WHERE id = ?2", rusqlite::params![srv_id as i32, temp_msg_id]);
                                    }
                                }
                            }
                        },
                        Ok(res) => mark_as_failed(&res.status().to_string()),
                        Err(_) => mark_as_failed("Нет сети"), 
                    }
                }
            } 
            // --- ЛОГИКА ОТПРАВКИ В КАНАЛ ---
            else if receiver_username.starts_with('!') {
                let final_text = if display_text.starts_with("CLOUD_PREP:") || display_text.starts_with("CLOUD_PREP_FILE:") {
                    let parts: Vec<&str> = display_text.split("|CAPTION|").collect();
                    let sys_cmd = parts[0];
                    let caption = if parts.len() > 1 { format!("|CAPTION|{}", parts[1]) } else { "".to_string() };
                    
                    let f_parts: Vec<&str> = sys_cmd.split("|FILENAME|").collect();
                    let cmd_core = f_parts[0];
                    let fname = if f_parts.len() > 1 { format!("|FILENAME|{}", f_parts[1]) } else { "".to_string() };
                    
                    let cmd_parts: Vec<&str> = cmd_core.splitn(4, ':').collect();
                    let raw_key_nonce_b64 = cmd_parts[1]; 
                    let file_id = cmd_parts[2];
                    let blur = if cmd_parts.len() > 3 { cmd_parts[3] } else { "" }; // <-- ДОСТАЕМ ХЭШ

                    if display_text.starts_with("CLOUD_PREP:") {
                        // ПРОКИДЫВАЕМ ХЭШ В CLOUD_IMG
                        format!("CLOUD_IMG:{}:{}:{}{}", raw_key_nonce_b64, file_id, blur, caption)
                    } else {
                        format!("CLOUD_FILE:{}:{}{}{}", raw_key_nonce_b64, file_id, fname, caption)
                    }
                } else {
                    BASE64.encode(display_text.as_bytes())
                };

                let req_body = if reply_server_id > 0 {
                    serde_json::json!({ "receiver": receiver_username, "text": final_text, "reply_to_id": reply_server_id })
                } else {
                    serde_json::json!({ "receiver": receiver_username, "text": final_text })
                };

                match client.post("https://193.164.155.130/send").header("Authorization", format!("Bearer {}", tok)).json(&req_body).send() {
                        Ok(post_res) if post_res.status().is_success() => {
                            // ---> СОХРАНЯЕМ ВЫДАННЫЙ СЕРВЕРОМ ID <---
                            if let Ok(json) = post_res.json::<serde_json::Value>() {
                                if let Some(srv_id) = json["message_id"].as_i64() {
                                    if let Ok(conn) = db_thread.lock() {
                                        let _ = conn.execute("UPDATE messages SET server_id = ?1, status = 1 WHERE id = ?2", rusqlite::params![srv_id as i32, temp_msg_id]);
                                    }
                                }
                            }
                        },
                        Ok(res) => mark_as_failed(&res.status().to_string()),
                        Err(_) => mark_as_failed("Нет сети"), 
                    }
            } 
            // --- ЛИЧНАЯ ОТПРАВКА (С RSA) ---
            else {
                let encoded_receiver = receiver_username.replace("@", "%40");
                let profile_url = format!("https://193.164.155.130/users/profile/{}", encoded_receiver);

                match client.get(&profile_url).header("Authorization", format!("Bearer {}", tok)).send() {
                    Ok(res) if res.status().is_success() => {
                        if let Ok(profile) = res.json::<serde_json::Value>() {
                            let pub_key_str = profile.get("public_key").and_then(|v| v.as_str()).unwrap_or("");

                            if pub_key_str.is_empty() || pub_key_str == "TEST_KEY" { 
                                mark_as_failed("Ключ недоступен");
                                return; 
                            }

                            if let Ok(receiver_pub_key) = rsa::RsaPublicKey::from_public_key_pem(pub_key_str) {
                                let final_text = if display_text.starts_with("CLOUD_PREP:") {
                                    let parts: Vec<&str> = display_text.split("|CAPTION|").collect();
                                    let sys_cmd = parts[0];
                                    let caption = if parts.len() > 1 { parts[1] } else { "" };
                                    
                                    let cmd_parts: Vec<&str> = sys_cmd.splitn(4, ':').collect();
                                    let raw_key_nonce_b64 = cmd_parts[1]; 
                                    let file_id = cmd_parts[2];
                                    let blur = if cmd_parts.len() > 3 { cmd_parts[3] } else { "" };

                                    
                                    let key_nonce_bytes = BASE64.decode(raw_key_nonce_b64).unwrap_or_default();
                                    let padding = rsa::Oaep::new::<sha2::Sha256>();
                                    let enc_key_nonce = receiver_pub_key.encrypt(&mut rand::rngs::OsRng, padding, &key_nonce_bytes).unwrap_or_default();
                                    
                                    let enc_cmd = format!("CLOUD_IMG:{}:{}:{}", BASE64.encode(enc_key_nonce), file_id, blur);
                                    if caption.is_empty() { enc_cmd } else { format!("{}|CAPTION|{}", enc_cmd, caption) }
                                } else if display_text.starts_with("CLOUD_PREP_FILE:") {
                                    let parts: Vec<&str> = display_text.split("|CAPTION|").collect();
                                    let sys_cmd = parts[0];
                                    let caption = if parts.len() > 1 { parts[1] } else { "" };
                                    
                                    let f_parts: Vec<&str> = sys_cmd.split("|FILENAME|").collect();
                                    let cmd_core = f_parts[0];
                                    let fname = if f_parts.len() > 1 { f_parts[1] } else { "" };
                                    
                                    let cmd_parts: Vec<&str> = cmd_core.splitn(4, ':').collect();
                                    let raw_key_nonce_b64 = cmd_parts[1]; 
                                    let file_id = cmd_parts[2];
                                    let blur = if cmd_parts.len() > 3 { cmd_parts[3] } else { "" };
                                    
                                    let key_nonce_bytes = BASE64.decode(raw_key_nonce_b64).unwrap_or_default();
                                    let padding = rsa::Oaep::new::<sha2::Sha256>();
                                    let enc_key_nonce = receiver_pub_key.encrypt(&mut rand::rngs::OsRng, padding, &key_nonce_bytes).unwrap_or_default();
                                    
                                    let enc_cmd = format!("CLOUD_FILE:{}:{}|FILENAME|{}", BASE64.encode(enc_key_nonce), file_id, fname);
                                    if caption.is_empty() { enc_cmd } else { format!("{}|CAPTION|{}", enc_cmd, caption) }
                                } else {
                                    let padding = rsa::Oaep::new::<sha2::Sha256>();
                                    let encrypted_data = receiver_pub_key.encrypt(&mut rand::rngs::OsRng, padding, display_text.as_bytes()).unwrap_or_default();
                                    BASE64.encode(encrypted_data)
                                };

                                let req_body = if reply_server_id > 0 {
                                    serde_json::json!({ "receiver": receiver_username, "text": final_text, "reply_to_id": reply_server_id })
                                } else {
                                    serde_json::json!({ "receiver": receiver_username, "text": final_text })
                                };

                                match client.post("https://193.164.155.130/send").header("Authorization", format!("Bearer {}", tok)).json(&req_body).send() {
                                    Ok(post_res) if post_res.status().is_success() => {
                                        // ---> СОХРАНЯЕМ ВЫДАННЫЙ СЕРВЕРОМ ID <---
                                        if let Ok(json) = post_res.json::<serde_json::Value>() {
                                            if let Some(srv_id) = json["message_id"].as_i64() {
                                                if let Ok(conn) = db_thread.lock() {
                                                    let _ = conn.execute("UPDATE messages SET server_id = ?1, status = 1 WHERE id = ?2", rusqlite::params![srv_id as i32, temp_msg_id]);
                                                }
                                            }
                                        }
                                    },
                                    Ok(res) => mark_as_failed(&res.status().to_string()),
                                    Err(_) => mark_as_failed("Нет сети"), 
                                }
                            }
                        }
                    },
                    Ok(res) => mark_as_failed(&res.status().to_string()),
                    Err(_) => mark_as_failed("Собеседник не найден"),
                }
            }
        });
    });

    let ui_handle_add = ui.as_weak();
    let db_add = db_conn.clone();
    let token_add = active_token.clone();

    ui.on_add_new_contact(move |new_username, is_channel, is_creating| {
        let mut final_name = new_username.trim().to_string();
        if final_name.is_empty() { return; }

        // Приклеиваем нужный символ
        if is_channel {
            if !final_name.starts_with('!') { final_name = format!("!{}", final_name); }
        } else {
            if !final_name.starts_with('@') { final_name = format!("@{}", final_name); }
        }

        let tok = token_add.lock().unwrap().clone();
        let ui_handle_thread = ui_handle_add.clone();
        let db_thread = db_add.clone();

        std::thread::spawn(move || {
            if is_channel {
                // --- ЛОГИКА СОЗДАНИЯ И ДОБАВЛЕНИЯ КАНАЛА ---
                
                // Если мы СОЗДАЕМ канал (через модальное окно), нужно зарегистрировать его на сервере
                if is_creating {
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    let mut rng = rand::thread_rng();
                    let random_num: u32 = rng.r#gen();
                    
                    // Генерируем фейковые данные для канала, чтобы сервер добавил его в БД
                    let payload = serde_json::json!({
                        "username": final_name,
                        "email": format!("{}@channel.local", random_num),
                        "password": "channel_password_stub_123",
                        "device_id": "channel_node",
                        "public_key": "TEST_KEY"
                    });
                    
                    // Отправляем запрос на сервер
                    let _ = client.post("https://193.164.155.130/register").json(&payload).send();
                }

                if let Ok(conn) = db_thread.lock() {
                    // Тот, кто создает - админ. Тот, кто нашел в поиске - читатель.
                    let admin_flag = if is_creating { 1 } else { 0 };
                    
                    let _ = conn.execute("INSERT OR IGNORE INTO contacts (username, avatar, is_admin) VALUES (?1, ?2, ?3)", rusqlite::params![&final_name, "", admin_flag]);
                    
                    let real_id: i32 = conn.query_row(
                        "SELECT id FROM contacts WHERE username = ?1", rusqlite::params![&final_name], |row| row.get(0)
                    ).unwrap_or(0);

                    update_contacts_ui(&conn, &ui_handle_thread);

                    if real_id != 0 { 
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_handle_thread.upgrade() { ui.invoke_open_chat(real_id); }
                        });
                    }
                }
            } else {
                // --- ПОИСК ПОЛЬЗОВАТЕЛЯ НА СЕРВЕРЕ ---
                let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                
                match client.get(format!("https://193.164.155.130/users/profile/{}", final_name))
                    .header("Authorization", format!("Bearer {}", tok)).send() 
                {
                    Ok(res) if res.status().is_success() => {
                        if let Ok(profile) = res.json::<serde_json::Value>() {
                            let avatar_b64 = profile.get("avatar").and_then(|v| v.as_str()).unwrap_or("");
                            if let Ok(conn) = db_thread.lock() {
                                let _ = conn.execute("INSERT OR IGNORE INTO contacts (username, avatar, is_admin) VALUES (?1, ?2, 0)", rusqlite::params![&final_name, avatar_b64]);
                                let real_id: i32 = conn.query_row("SELECT id FROM contacts WHERE username = ?1", rusqlite::params![&final_name], |row| row.get(0)).unwrap_or(0);
                                
                                update_contacts_ui(&conn, &ui_handle_thread);

                                if real_id != 0 { 
                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(ui) = ui_handle_thread.upgrade() { ui.invoke_open_chat(real_id); }
                                    });
                                }
                            }
                        }
                    },
                    _ => println!("Пользователь не найден"),
                }
            }
        });
    });

    // --- ЛОГИКА ПРОФИЛЯ ---
    let ui_handle_profile = ui.as_weak();
    let db_profile = db_conn.clone();
    let token_profile = active_token.clone(); // <-- Добавлено
    let active_username_profile = active_username.clone();

    ui.on_open_profile(move |id| {
        let ui = ui_handle_profile.unwrap();
        ui.set_profile_id(id);
        let mut note = String::new();
        
        if id != 0 {
            if let Ok(conn) = db_profile.lock() {
                if let Ok(mut stmt) = conn.prepare("SELECT note_text FROM notes WHERE profile_id = ?1") {
                    note = stmt.query_row(rusqlite::params![id], |r| r.get(0)).unwrap_or_default();
                }
                
                // ИСПРАВЛЕНИЕ: Достаем IFNULL(local_name, '') и is_admin
                if let Ok((name, local_name, avatar_b64, is_admin_flag)) = conn.query_row(
                    "SELECT username, IFNULL(local_name, ''), avatar, is_admin FROM contacts WHERE id = ?1", 
                    rusqlite::params![id], 
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2).unwrap_or_default(), r.get::<_, i32>(3).unwrap_or(0)))
                ) {
                    let is_group = name.starts_with('#');
                    ui.set_is_group_profile(is_group);
                    ui.set_active_chat_username(name.clone().into()); 
                    ui.set_is_active_chat_admin(is_admin_flag == 1);
                    
                    // ЕСЛИ ГРУППА - ПОКАЗЫВАЕМ ЕЁ РЕАЛЬНОЕ ИМЯ
                    let display_name = if is_group && !local_name.is_empty() {
                        local_name.clone()
                    } else {
                        name.replace("@", "").replace("!", "")
                    };
                    
                    ui.set_active_chat_display_name(display_name.into());
                    ui.set_active_chat_avatar(decode_image(&avatar_b64));

                    // ЕСЛИ ГРУППА - СКАЧИВАЕМ УЧАСТНИКОВ
                    if is_group {
                        let tok = token_profile.lock().unwrap().clone();
                        let group_id = name.clone();
                        let ui_thread = ui_handle_profile.clone();
                        let db_profile_inner = db_profile.clone(); // <--- ИСПРАВЛЕНИЕ: Добавили клон БД для потока
                        let value = active_username_profile.clone();

                        std::thread::spawn(move || {
                            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                            let url = format!("https://193.164.155.130/groups/{}/members", group_id.replace("#", "%23"));
                            
                            if let Ok(res) = client.get(&url).header("Authorization", format!("Bearer {}", tok)).send() {
                                if let Ok(members) = res.json::<Vec<serde_json::Value>>() {
                                    
                                    // 1. ИЩЕМ СЕБЯ И СВОЙ СТАТУС АДМИНА
                                    let my_username = value.lock().unwrap().clone();
                                    let mut am_i_admin = false;
                                    for m in &members {
                                        let un = m["username"].as_str().unwrap_or("");
                                        let role = m["role"].as_str().unwrap_or("");
                                        if un == my_username && role == "admin" {
                                            am_i_admin = true;
                                        }
                                    }
                                    
                                    // 2. СОХРАНЯЕМ СТАТУС В ЛОКАЛЬНУЮ БД
                                    if let Ok(conn) = db_profile_inner.lock() {
                                        let admin_flag = if am_i_admin { 1 } else { 0 };
                                        // ИСПРАВЛЕНИЕ: Явно указали тип usize и добавили unwrap_or(0)
                                        let _: usize = conn.execute("UPDATE contacts SET is_admin = ?1 WHERE username = ?2", rusqlite::params![admin_flag, group_id]).unwrap_or(0);
                                    }

                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(ui_ui) = ui_thread.upgrade() {
                                            // 3. ОТКРЫВАЕМ АДМИНСКИЕ ФУНКЦИИ В ИНТЕРФЕЙСЕ
                                            ui_ui.set_is_active_chat_admin(am_i_admin);
                                            
                                            let model = std::rc::Rc::new(slint::VecModel::default());
                                            for m in members {
                                                let un = m["username"].as_str().unwrap_or("").to_string();
                                                let role = m["role"].as_str().unwrap_or("member").to_string();
                                                let status = m["status"].as_str().unwrap_or("pending").to_string();
                                                
                                                model.push(GroupMember { 
                                                    username: un.into(), role: role.into(), status: status.into()
                                                });
                                            }
                                            ui_ui.set_group_members(model.into());
                                        }
                                    });
                                }
                            }
                        });
                    }
                }
            }
        }
        
        ui.set_contact_notes(note.into());
        ui.set_profile_open(true);
    });

    // --- ЛОГИКА ЗАКРЫТИЯ ПРОФИЛЯ ---
    let ui_handle_profile_close = ui_handle.clone(); // Клон 2
    ui.on_close_profile(move || {
        ui_handle_profile_close.unwrap().set_profile_open(false);
    });

    // --- ЛОГИКА СОХРАНЕНИЯ ЗАМЕТОК ---
    let db_save_note = db_conn.clone();
    ui.on_save_contact_note(move |profile_id, note| {
        if profile_id != 0 { 
            if let Ok(conn) = db_save_note.lock() {
                let _: rusqlite::Result<usize> = conn.execute(
                    "INSERT OR REPLACE INTO notes (profile_id, note_text) VALUES (?1, ?2)",
                    rusqlite::params![profile_id, note.as_str()],
                );
            }
        }
    });

// ====================================================================
    // 1. WEBSOCKET РАДАР (МГНОВЕННАЯ ДОСТАВКА ЛИЧНЫХ СООБЩЕНИЙ)
    // ====================================================================
    let ui_handle_ws = ui.as_weak();
    let active_username_ws = active_username.clone();
    let active_token_ws = active_token.clone();
    let db_ws = db_conn.clone();


    #[cfg(not(target_os = "android"))]
    std::thread::spawn(move || {
        let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();

        loop {
            std::thread::sleep(std::time::Duration::from_secs(2)); 
            
            let current_user = active_username_ws.lock().unwrap().clone();
            let current_token = active_token_ws.lock().unwrap().clone();
            if current_user.is_empty() || current_token.is_empty() { continue; }

            // НАСТРОЙКА WEBSOCKET СОЕДИНЕНИЯ С ИГНОРИРОВАНИЕМ СЕРТИФИКАТОВ
            let ws_url = "wss://193.164.155.130/ws";
            let mut request = match tungstenite::client::IntoClientRequest::into_client_request(ws_url) {
                Ok(req) => req,
                Err(_) => continue,
            };
            
            // Зашиваем JWT токен прямо в заголовки рукопожатия (Handshake)
            request.headers_mut().insert(
                "Authorization", 
                format!("Bearer {}", current_token).parse().unwrap()
            );

            // Игнорируем проверку SSL (так как у нас самоподписанный сертификат IP-адреса)
            let connector = native_tls::TlsConnector::builder().danger_accept_invalid_certs(true).build().unwrap();
            
            // 1. Создаем сокет БЕЗ таймаута (обычный блокирующий)
            let tcp_stream = match std::net::TcpStream::connect("193.164.155.130:443") {
                Ok(s) => s, 
                Err(_) => continue,
            };
            
            // 2. Устанавливаем шифрование TLS
            let tls_stream = match connector.connect("193.164.155.130", tcp_stream) {
                Ok(s) => s, Err(_) => continue,
            };

            // 3. Совершаем WebSocket рукопожатие
            let (mut socket, _) = match tungstenite::client::client(request, tungstenite::stream::MaybeTlsStream::NativeTls(tls_stream)) {
                Ok(res) => {
                    let ui_weak = ui_handle_ws.clone();
                    let _ = slint::invoke_from_event_loop(move || { if let Some(ui) = ui_weak.upgrade() { ui.set_is_connecting(false); } });
                    println!("[WS] Защищенное соединение установлено!");
                    res
                },
                Err(e) => {
                    println!("[WS] Ошибка подключения: {}", e);
                    continue;
                }
            };

            // ---> НОВОЕ: ПЕРЕВОДИМ ГОТОВЫЙ СОКЕТ В НЕБЛОКИРУЮЩИЙ РЕЖИМ <---
            if let tungstenite::stream::MaybeTlsStream::NativeTls(tls) = socket.get_mut() {
                let _ = tls.get_ref().set_nonblocking(true);
            }

            let mut idle_counter = 0;

            // ВНУТРЕННИЙ ЦИКЛ ЧТЕНИЯ СООБЩЕНИЙ ИЗ СОКЕТА
            loop {
                // 1. Быстрая проверка на выход из аккаунта
                let check_user = active_username_ws.lock().unwrap().clone();
                if check_user.is_empty() || check_user != current_user {
                    println!("[WS] Смена аккаунта. Закрываем сокет.");
                    let _ = socket.close(None);
                    break;
                }

                // 2. Читаем данные из сокета
                let msg = match socket.read() {
                    Ok(m) => m,
                    Err(tungstenite::Error::Io(ref err)) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        // Сообщений пока нет. Спим 100 миллисекунд (не грузим процессор)
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        idle_counter += 1;
                        
                        // 3. ПИНГОВКА NGINX (Каждые 30 секунд отправляем пинг, чтобы сервер не оборвал связь)
                        // 300 раз по 100 мс = 30 секунд
                        if idle_counter >= 300 {
                            let _ = socket.send(tungstenite::Message::Ping(vec![].into()));
                            idle_counter = 0;
                        }
                        continue;
                    }
                    Err(e) => {
                        println!("[WS] Обрыв связи: {}. Переподключение...", e);
                        let ui_weak = ui_handle_ws.clone();
                        let _ = slint::invoke_from_event_loop(move || { if let Some(ui) = ui_weak.upgrade() { ui.set_is_connecting(true); } });
                        break;
                    }
                };

                // Сбрасываем счетчик бездействия при получении любых данных (включая ответы на Ping)
                idle_counter = 0;

                if let tungstenite::Message::Text(text) = msg {
                    if let Ok(messages) = serde_json::from_str::<Vec<serde_json::Value>>(&text) {
                        if messages.is_empty() { continue; }

                        let mut need_ui_update = false;
                        let mut all_ack_ids = Vec::new();

                        if let Ok(conn) = db_ws.lock() {
                            let priv_key_str: String = conn.query_row("SELECT private_key FROM my_keys WHERE id = 1", [], |row| row.get(0)).unwrap_or_default();
                            
                            if let Ok(priv_key) = rsa::RsaPrivateKey::from_pkcs8_pem(&priv_key_str) {
                                for msg in messages {

                                    let action = msg.get("action").and_then(|v| v.as_str()).unwrap_or("new");
                                    let msg_id = msg["id"].as_i64().unwrap_or(0) as i32;

                                    if action == "delete" {
                                        // Собеседник удалил сообщение! Стираем его у себя локально.
                                        let _ = conn.execute("DELETE FROM messages WHERE server_id = ?1", rusqlite::params![msg_id]);
                                        need_ui_update = true;
                                        continue; // Пропускаем остальную логику
                                    }

                                    if action == "edit" {
                                        let encrypted_base64 = msg["text"].as_str().unwrap_or("");
                                        let mut chat_target = String::new();
                                        
                                        // 1. Ищем чат, которому принадлежит это сообщение
                                        if let Ok(c_un) = conn.query_row(
                                            "SELECT c.username FROM contacts c JOIN messages m ON c.id = m.chat_id WHERE m.server_id = ?1",
                                            rusqlite::params![msg_id], |row| row.get::<_, String>(0)
                                        ) { chat_target = c_un; }
                                        
                                        if chat_target.is_empty() { continue; } // Сообщения у нас нет
                                        
                                        let is_group = chat_target.starts_with('#');
                                        let mut decrypted_text = String::new();

                                        // 2. Расшифровываем так же, как обычные сообщения
                                        if is_group && encrypted_base64.starts_with("GRP_MSG:") {
                                            let payload = BASE64.decode(&encrypted_base64[8..]).unwrap_or_default();
                                            let aes_key_b64: String = conn.query_row("SELECT aes_key FROM contacts WHERE username = ?1", rusqlite::params![chat_target], |row| row.get(0)).unwrap_or_default();
                                            if payload.len() > 12 && !aes_key_b64.is_empty() {
                                                let key_bytes = BASE64.decode(aes_key_b64).unwrap();
                                                let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
                                                decrypted_text = String::from_utf8(cipher.decrypt(Nonce::from_slice(&payload[0..12]), &payload[12..]).unwrap_or_default()).unwrap_or_default();
                                            }
                                        } else if chat_target.starts_with('!') {
                                            decrypted_text = String::from_utf8(BASE64.decode(encrypted_base64).unwrap_or_default()).unwrap_or_default();
                                        } else {
                                            if let Ok(enc_bytes) = BASE64.decode(encrypted_base64) {
                                                if let Ok(dec_bytes) = priv_key.decrypt(rsa::Oaep::new::<sha2::Sha256>(), &enc_bytes) {
                                                    decrypted_text = String::from_utf8(dec_bytes).unwrap_or_default();
                                                }
                                            }
                                        }

                                        // --- ПЕРЕХВАТ ЗАКРЕПЛЕНИЯ ---
                                    let mut is_system_pin = false;
                                    if decrypted_text.starts_with("SYS:PIN|") {
                                        if let Ok(srv_id) = decrypted_text[8..].parse::<i32>() {
                                            let _ = conn.execute("UPDATE messages SET is_pinned = 1 WHERE server_id = ?1", rusqlite::params![srv_id]);
                                        }
                                        is_system_pin = true;
                                    } else if decrypted_text.starts_with("SYS:UNPIN|") {
                                        if let Ok(srv_id) = decrypted_text[10..].parse::<i32>() {
                                            let _ = conn.execute("UPDATE messages SET is_pinned = 0 WHERE server_id = ?1", rusqlite::params![srv_id]);
                                        }
                                        is_system_pin = true;
                                    }

                                        // 3. Обновляем БД (ID не меняется!)
                                        if !decrypted_text.is_empty() {
                                            let _ = conn.execute("UPDATE messages SET text = ?1, is_edited = 1 WHERE server_id = ?2", rusqlite::params![decrypted_text, msg_id]);
                                            need_ui_update = true;
                                        }
                                        continue; // Пропускаем логику вставки нового сообщения
                                    }

                                    let sender = msg["sender"].as_str().unwrap_or("");
                                    let receiver = msg["receiver"].as_str().unwrap_or(""); 
                                    let encrypted_base64 = msg["text"].as_str().unwrap_or("");
                                    let reply_to_id = msg.get("reply_to_id").and_then(|v| v.as_i64()).map(|v| v as i32);

                                    let is_group = receiver.starts_with('#');
                                    let chat_target = if is_group { receiver.to_string() } else { format!("@{}", sender.replace("@", "")) };

                                    let padding = rsa::Oaep::new::<sha2::Sha256>();
                                    let mut decrypted_text = String::new();

                                    // --- 1. ЛОГИКА ГРУПП (AES-256-GCM) ---
                                    if is_group && encrypted_base64.starts_with("GRP_MSG:") {
                                        let payload = BASE64.decode(&encrypted_base64[8..]).unwrap_or_default();
                                        let aes_key_b64: String = conn.query_row("SELECT aes_key FROM contacts WHERE username = ?1", rusqlite::params![chat_target], |row| row.get(0)).unwrap_or_default();
                                        
                                        if payload.len() > 12 && !aes_key_b64.is_empty() {
                                            if let Ok(key_bytes) = BASE64.decode(aes_key_b64) {
                                                let aes_key = Key::<Aes256Gcm>::from_slice(&key_bytes);
                                                let nonce = Nonce::from_slice(&payload[0..12]);
                                                let cipher = Aes256Gcm::new(aes_key);
                                                decrypted_text = String::from_utf8(cipher.decrypt(nonce, &payload[12..]).unwrap_or_default()).unwrap_or_else(|_| "Ошибка дешифровки AES".into());
                                            if decrypted_text.starts_with("CLOUD_IMG:") {
                                                decrypted_text = decrypted_text.replacen("CLOUD_IMG:", "UNLOADED_IMG:", 1);
                                            } else if decrypted_text.starts_with("CLOUD_FILE:") {
                                                decrypted_text = decrypted_text.replacen("CLOUD_FILE:", "UNLOADED_FILE:", 1);
                                            }
                                        }
                                    } else {
                                        decrypted_text = format!("{}: [Ошибка ключа группы]", sender);
                                    }
                                }
                                    // --- 2. ЛИЧНАЯ ЛОГИКА (RSA / ФАЙЛЫ) ---
                                    else {
                                        decrypted_text = if encrypted_base64.starts_with("CLOUD_IMG:") {
                                            let parts: Vec<&str> = encrypted_base64.split("|CAPTION|").collect();
                                            let sys_cmd = parts[0];
                                            let caption = if parts.len() > 1 { format!("|CAPTION|{}", parts[1]) } else { "".to_string() };
                                            let cmd_parts: Vec<&str> = sys_cmd.splitn(4, ':').collect();
                                            if cmd_parts.len() >= 3 {
                                                let enc_key_nonce = BASE64.decode(cmd_parts[1]).unwrap_or_default();
                                                let blur = if cmd_parts.len() > 3 { cmd_parts[3] } else { "" };
                                                if let Ok(key_nonce) = priv_key.decrypt(rsa::Oaep::new::<sha2::Sha256>(), &enc_key_nonce) {
                                                    format!("UNLOADED_IMG:{}:{}:{}{}", BASE64.encode(key_nonce), cmd_parts[2], blur, caption)
                                                } else { "Ошибка дешифровки картинки".into() }
                                            } else { "Поврежденная ссылка".into() }
                                        } else if encrypted_base64.starts_with("CLOUD_FILE:") {
                                            let parts: Vec<&str> = encrypted_base64.split("|CAPTION|").collect();
                                            let sys_cmd = parts[0];
                                            let caption = if parts.len() > 1 { format!("|CAPTION|{}", parts[1]) } else { "".to_string() };
                                            let f_parts: Vec<&str> = sys_cmd.split("|FILENAME|").collect();
                                            let cmd_core = f_parts[0];
                                            let fname = if f_parts.len() > 1 { format!("|FILENAME|{}", f_parts[1]) } else { "".to_string() };
                                            let cmd_parts: Vec<&str> = cmd_core.splitn(4, ':').collect();
                                            let raw_key_nonce_b64 = cmd_parts[1]; 
                                            let file_id = cmd_parts[2];
                                            let blur = if cmd_parts.len() > 3 { cmd_parts[3] } else { "" };
                                            if cmd_parts.len() >= 3 {
                                                let enc_key_nonce = BASE64.decode(cmd_parts[1]).unwrap_or_default();
                                                if let Ok(key_nonce) = priv_key.decrypt(rsa::Oaep::new::<sha2::Sha256>(), &enc_key_nonce) {
                                                    format!("UNLOADED_FILE:{}:{}{}{}", BASE64.encode(key_nonce), cmd_parts[2], fname, caption)
                                                } else { "Ошибка дешифровки файла".into() }
                                            } else { "Поврежденная ссылка на файл".into() }
                                        } else {
                                            if let Ok(enc_bytes) = BASE64.decode(encrypted_base64) {
                                                if let Ok(dec_bytes) = priv_key.decrypt(rsa::Oaep::new::<sha2::Sha256>(), &enc_bytes) {
                                                    let mut dec_str = String::from_utf8(dec_bytes).unwrap_or_else(|_| "Ошибка кодировки".into());
                                                    if dec_str.starts_with("SYS:GRP_INVITE|") {
                                                        dec_str = dec_str.replace("SYS:GRP_INVITE|", "INVITE:");
                                                    }
                                                    dec_str
                                                } else { "Ошибка дешифровки".into() }
                                            } else { "Ошибка Base64".into() }
                                        };
                                    }

                                    // Сохранение в БД
                                    let chat_id: i32 = match conn.query_row("SELECT id FROM contacts WHERE username = ?1", rusqlite::params![&chat_target], |row| row.get(0)) {
                                        Ok(id) => id,
                                        Err(_) => {
                                            let _ = conn.execute("INSERT INTO contacts (username) VALUES (?1)", rusqlite::params![&chat_target]);
                                            conn.last_insert_rowid() as i32
                                        }
                                    };

                                    let my_un = current_user.clone();

                                    if decrypted_text == "SYS:READ_ALL" {
                                        let _ = conn.execute("UPDATE messages SET status = 2 WHERE chat_id = ?1 AND is_mine = 1", rusqlite::params![chat_id]);
                                    } else {
                                        // Если сообщение наше собственное — синхронизируем (обновляем server_id и ставим 2 галочки)
                                        let my_un = current_user.clone();
                                        if sender == my_un {
                                            let _ = conn.execute(
                                                "UPDATE messages SET server_id = ?1, status = 2 WHERE chat_id = ?2 AND is_mine = 1 AND text = ?3 AND server_id IS NULL", 
                                                rusqlite::params![msg_id, chat_id, decrypted_text]
                                            );
                                        } else {
                                            // Если чужое — сохраняем с указанием отправителя
                                            let _ = conn.execute(
                                                "INSERT OR IGNORE INTO messages (server_id, chat_id, text, is_mine, status, sender, reply_to_id) VALUES (?1, ?2, ?3, 0, 1, ?4, ?5)", 
                                                rusqlite::params![msg_id, chat_id, decrypted_text, sender, reply_to_id]
                                            );

                                            // 1. Читаем глобальную настройку
                                            let global_mode: i32 = conn.query_row("SELECT notification_mode FROM my_profile WHERE id = 1", [], |r| r.get(0)).unwrap_or(0);

                                            // 2. Читаем локальную настройку (Для групп ищем по chat_target, для личных по sender)
                                            let target_for_notif = if is_group { chat_target.to_string() } else { sender.to_string() };
                                            let local_mode: i32 = conn.query_row("SELECT notification_mode FROM contacts WHERE username = ?1", rusqlite::params![target_for_notif], |r| r.get(0)).unwrap_or(0);

                                            // 3. Выбираем самый строгий режим (если хотя бы один == 2 (Выкл), то всё выключено)
                                            let effective_mode = if global_mode == 2 || local_mode == 2 {
                                                2
                                            } else if global_mode == 1 || local_mode == 1 {
                                                1 // Без звука
                                            } else {
                                                0 // Со звуком
                                            };

                                            // 1. Читаем глобальную настройку
                                            let global_mode: i32 = conn.query_row("SELECT notification_mode FROM my_profile WHERE id = 1", [], |r| r.get(0)).unwrap_or(0);

                                            // 2. Читаем локальную настройку (Для групп ищем по chat_target, для личных по sender)
                                            let target_for_notif = if is_group { chat_target.to_string() } else { sender.to_string() };
                                            let local_mode: i32 = conn.query_row("SELECT notification_mode FROM contacts WHERE username = ?1", rusqlite::params![target_for_notif], |r| r.get(0)).unwrap_or(0);

                                            // 3. Выбираем самый строгий режим (если хотя бы один == 2 (Выкл), то всё выключено)
                                            let effective_mode = if global_mode == 2 || local_mode == 2 {
                                                2
                                            } else if global_mode == 1 || local_mode == 1 {
                                                1 // Без звука
                                            } else {
                                                0 // Со звуком
                                            };

                                            // 4. Вызываем саму функцию
                                            show_system_notification(sender, &decrypted_text, is_group, &chat_target, effective_mode);
                                        }
                                    }
                                    all_ack_ids.push(msg_id);
                                    need_ui_update = true;
                                }
                            } // <-- Конец if let Ok(priv_key)
                        } // <-- Конец if let Ok(conn)

                        // Проверяем переменные ВНУТРИ блока if let Ok(messages)
                        if !all_ack_ids.is_empty() {
                            let _ = client.post("https://193.164.155.130/messages/ack").header("Authorization", format!("Bearer {}", current_token)).json(&serde_json::json!({ "message_ids": all_ack_ids })).send();
                        }

                        if need_ui_update {
                            let ui_weak = ui_handle_ws.clone();
                            let db_ui_update = db_ws.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_weak.upgrade() {
                                    if let Ok(conn) = db_ui_update.lock() {
                                        refresh_contacts_list(&conn, &ui_ui);
                                        let current_chat = ui_ui.get_active_chat_id();
                                        if current_chat != 0 {
                                            let only_files = ui_ui.get_is_showing_files();
                                            let search_q = ui_ui.get_chat_search_query().to_string();
                                            let messages = load_chat_messages_from_db(&conn, current_chat, &search_q, only_files);
                                            let messages_model = std::rc::Rc::new(slint::VecModel::<MessageData>::default());
                                            for msg in messages { messages_model.push(msg); }
                                            ui_ui.set_current_messages(messages_model.into());
                                        }
                                    }
                                }
                            });
                        }
                    } // <-- Конец if let Ok(messages)
                } // <-- Конец if let tungstenite::Message::Text(text)
            }
        }
    });

    // ====================================================================
    // 2. ФОНОВЫЙ ПОЛЛИНГ ДЛЯ КАНАЛОВ И ГРУПП
    // ====================================================================
    let ui_handle_channels = ui.as_weak();
    let active_token_ch = active_token.clone();
    let db_ch = db_conn.clone();
    let active_username_ch = active_username.clone();

    std::thread::spawn(move || {
        let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(10));
            let my_username = active_username_ch.lock().unwrap().clone();
            let current_token = active_token_ch.lock().unwrap().clone();
            if current_token.is_empty() { continue; }

            let mut targets = Vec::new();
            if let Ok(conn) = db_ch.lock() {
                // ИСПРАВЛЕНИЕ: Добавляем поиск по '#' (Группы)
                if let Ok(mut stmt) = conn.prepare("SELECT username FROM contacts WHERE (username LIKE '!%' AND is_admin = 0) OR username LIKE '#%'") {
                    if let Ok(channels) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                        for c in channels.flatten() { targets.push(c); }
                    }
                }
            }

            for target in targets {
                let mut last_id = 0;
                if let Ok(conn) = db_ch.lock() {
                    if let Ok(chat_id) = conn.query_row("SELECT id FROM contacts WHERE username = ?1", rusqlite::params![&target], |row| row.get::<_, i32>(0)) {
                        last_id = conn.query_row("SELECT IFNULL(MAX(server_id), 0) FROM messages WHERE chat_id = ?1", rusqlite::params![chat_id], |row| row.get::<_, i32>(0)).unwrap_or(0);
                    }
                }

                let encoded_target = target.replace("!", "%21").replace("#", "%23");
                let url = format!("https://193.164.155.130/messages/{}?last_id={}", encoded_target, last_id);
                
                if let Ok(res) = client.get(&url).header("Authorization", format!("Bearer {}", current_token)).send() {
                    if let Ok(messages) = res.json::<Vec<serde_json::Value>>() {
                        if messages.is_empty() { continue; }
                        
                        let mut need_ui_update = false;
                        if let Ok(conn) = db_ch.lock() {
                            let chat_id: i32 = conn.query_row("SELECT id FROM contacts WHERE username = ?1", rusqlite::params![&target], |row| row.get(0)).unwrap_or(0);
                            
                            for msg in messages {
                                let msg_id = msg["id"].as_i64().unwrap_or(0) as i32;
                                let sender = msg["sender"].as_str().unwrap_or("Система");
                                let reply_to_id = msg.get("reply_to_id").and_then(|v| v.as_i64()).map(|v| v as i32);
                                let encrypted_base64 = msg["text"].as_str().unwrap_or("");
                                
                                let mut decrypted_text = String::new();
                                
                                // Если это группа - расшифровываем AES
                                if target.starts_with('#') && encrypted_base64.starts_with("GRP_MSG:") {
                                    let payload = BASE64.decode(&encrypted_base64[8..]).unwrap_or_default();
                                    let aes_key_b64: String = conn.query_row("SELECT aes_key FROM contacts WHERE username = ?1", rusqlite::params![&target], |row| row.get(0)).unwrap_or_default();
                                    if payload.len() > 12 && !aes_key_b64.is_empty() {
                                        if let Ok(key_bytes) = BASE64.decode(aes_key_b64) {
                                            let aes_key = Key::<Aes256Gcm>::from_slice(&key_bytes);
                                            let nonce = Nonce::from_slice(&payload[0..12]);
                                            let cipher = Aes256Gcm::new(aes_key);
                                            let dec = String::from_utf8(cipher.decrypt(nonce, &payload[12..]).unwrap_or_default()).unwrap_or_else(|_| "Ошибка AES".into());
                                            decrypted_text = dec;
                                        }
                                    }
                                } else {
                                    // Обычная логика каналов
                                    decrypted_text = String::from_utf8(BASE64.decode(encrypted_base64).unwrap_or_default()).unwrap_or_else(|_| "Ошибка".into());
                                }

                                if decrypted_text.starts_with("CLOUD_IMG:") {
                                    decrypted_text = decrypted_text.replacen("CLOUD_IMG:", "UNLOADED_IMG:", 1);
                                } else if decrypted_text.starts_with("CLOUD_FILE:") {
                                    decrypted_text = decrypted_text.replacen("CLOUD_FILE:", "UNLOADED_FILE:", 1);
                                }

                                if !decrypted_text.is_empty() {
                                    if sender == my_username {
                                        // Это наше сообщение, просто подтверждаем доставку
                                        let _ = conn.execute(
                                            "UPDATE messages SET server_id = ?1, status = 2 WHERE chat_id = ?2 AND is_mine = 1 AND text = ?3 AND server_id IS NULL", 
                                            rusqlite::params![msg_id, chat_id, decrypted_text]
                                        );
                                    } else {
                                        let _ = conn.execute(
                                            "INSERT OR IGNORE INTO messages (server_id, chat_id, text, is_mine, status, sender, reply_to_id) VALUES (?1, ?2, ?3, 0, 1, ?4, ?5)", 
                                            rusqlite::params![msg_id, chat_id, decrypted_text, sender, reply_to_id]
                                        );
                                        
                                        // 1. Читаем глобальную настройку
                                        let global_mode: i32 = conn.query_row("SELECT notification_mode FROM my_profile WHERE id = 1", [], |r| r.get(0)).unwrap_or(0);

                                        let local_mode: i32 = conn.query_row("SELECT notification_mode FROM contacts WHERE username = ?1", rusqlite::params![&target], |r| r.get(0)).unwrap_or(0);
                                        let effective_mode = if global_mode == 2 || local_mode == 2 { 2 } else if global_mode == 1 || local_mode == 1 { 1 } else { 0 };
                                        show_system_notification(sender, &decrypted_text, target.starts_with('#'), &target, effective_mode);
                                        
                                        need_ui_update = true;
                                    }
                                }
                            }
                        }

                        if need_ui_update {
                            let ui_weak = ui_handle_channels.clone();
                            let db_ui_update = db_ch.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_weak.upgrade() {
                                    if let Ok(conn) = db_ui_update.lock() {
                                        refresh_contacts_list(&conn, &ui_ui);
                                        let current_chat = ui_ui.get_active_chat_id();
                                        if current_chat != 0 {
                                            let only_files = ui_ui.get_is_showing_files();
                                            let search_q = ui_ui.get_chat_search_query().to_string();
                                            let messages = load_chat_messages_from_db(&conn, current_chat, &search_q, only_files);
                                            let messages_model = std::rc::Rc::new(slint::VecModel::<MessageData>::default());
                                            for msg in messages { messages_model.push(msg); }
                                            ui_ui.set_current_messages(messages_model.into());
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            }
        }
    });

    // ====================================================================
    // 3. ФОНОВЫЙ ПОЛЛИНГ ЛИЧНЫХ СООБЩЕНИЙ (Подстраховка WS и офлайн)
    // ====================================================================
    let ui_handle_personal = ui.as_weak();
    let active_token_personal = active_token.clone();
    let active_username_personal = active_username.clone();
    let db_personal = db_conn.clone();

    std::thread::spawn(move || {
        let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(4));
            
            let current_token = active_token_personal.lock().unwrap().clone();
            let current_user = active_username_personal.lock().unwrap().clone();
            
            if current_token.is_empty() || current_user.is_empty() { continue; }

            // Ищем последний ID, чтобы не грузить старые сообщения
            let mut last_id = 0;
            if let Ok(conn) = db_personal.lock() {
                last_id = conn.query_row(
                    "SELECT IFNULL(MAX(server_id), 0) FROM messages WHERE is_mine = 0 AND chat_id IN (SELECT id FROM contacts WHERE username NOT LIKE '!%')", 
                    [], 
                    |row| row.get::<_, i32>(0)
                ).unwrap_or(0);
            }

            let encoded_target = current_user.replace("@", "%40");
            let url = format!("https://193.164.155.130/messages/{}?last_id={}", encoded_target, last_id);
            
            if let Ok(res) = client.get(&url).header("Authorization", format!("Bearer {}", current_token)).send() {
                if let Ok(messages) = res.json::<Vec<serde_json::Value>>() {
                    if messages.is_empty() { continue; }
                    
                    let mut need_ui_update = false;
                    let mut all_ack_ids = Vec::new();

                    if let Ok(conn) = db_personal.lock() {
                        let priv_key_str: String = conn.query_row("SELECT private_key FROM my_keys WHERE id = 1", [], |row| row.get(0)).unwrap_or_default();
                        
                        if let Ok(priv_key) = rsa::RsaPrivateKey::from_pkcs8_pem(&priv_key_str) {
                            for msg in messages {
                                let msg_id = msg["id"].as_i64().unwrap_or(0) as i32;
                                let sender = msg["sender"].as_str().unwrap_or("");
                                let reply_to_id = msg.get("reply_to_id").and_then(|v| v.as_i64()).map(|v| v as i32);
                                let encrypted_base64 = msg["text"].as_str().unwrap_or("");
                                
                                let contact_username = if sender.starts_with('@') { sender.to_string() } else { format!("@{}", sender) };

                                // Проверяем или создаем контакт
                                let chat_id: i32 = match conn.query_row("SELECT id FROM contacts WHERE username = ?1", rusqlite::params![&contact_username], |row| row.get(0)) {
                                    Ok(id) => id,
                                    Err(_) => {
                                        let _ = conn.execute("INSERT INTO contacts (username) VALUES (?1)", rusqlite::params![&contact_username]);
                                        conn.last_insert_rowid() as i32
                                    }
                                };

                                let padding = rsa::Oaep::new::<sha2::Sha256>();
                                
                                // Логика дешифровки (такая же, как в WS)
                                let decrypted_text = if encrypted_base64.starts_with("CLOUD_IMG:") {
                                    let parts: Vec<&str> = encrypted_base64.split("|CAPTION|").collect();
                                    let sys_cmd = parts[0];
                                    let caption = if parts.len() > 1 { format!("|CAPTION|{}", parts[1]) } else { "".to_string() };
                                    let cmd_parts: Vec<&str> = sys_cmd.split(':').collect();
                                    if cmd_parts.len() >= 3 {
                                        let enc_key_nonce = BASE64.decode(cmd_parts[1]).unwrap_or_default();
                                        let blur = if cmd_parts.len() > 3 { cmd_parts[3] } else { "" };
                                        if let Ok(key_nonce) = priv_key.decrypt(rsa::Oaep::new::<sha2::Sha256>(), &enc_key_nonce) {
                                            format!("UNLOADED_IMG:{}:{}:{}{}", BASE64.encode(key_nonce), cmd_parts[2], blur, caption)
                                        } else { "Ошибка дешифровки картинки".into() }
                                    } else { "Поврежденная ссылка".into() }
                                } else if encrypted_base64.starts_with("CLOUD_FILE:") {
                                    // Аналогично для файлов...
                                    let parts: Vec<&str> = encrypted_base64.split("|CAPTION|").collect();
                                    let sys_cmd = parts[0];
                                    let caption = if parts.len() > 1 { format!("|CAPTION|{}", parts[1]) } else { "".to_string() };
                                    let f_parts: Vec<&str> = sys_cmd.split("|FILENAME|").collect();
                                    let cmd_core = f_parts[0];
                                    let fname = if f_parts.len() > 1 { format!("|FILENAME|{}", f_parts[1]) } else { "".to_string() };
                                    let cmd_parts: Vec<&str> = cmd_core.splitn(4, ':').collect();
                                    let raw_key_nonce_b64 = cmd_parts[1]; 
                                    let file_id = cmd_parts[2];
                                    let blur = if cmd_parts.len() > 3 { cmd_parts[3] } else { "" };

                                    if cmd_parts.len() >= 3 {
                                        let enc_key_nonce = BASE64.decode(cmd_parts[1]).unwrap_or_default();
                                        if let Ok(key_nonce) = priv_key.decrypt(rsa::Oaep::new::<sha2::Sha256>(), &enc_key_nonce) {
                                            format!("UNLOADED_FILE:{}:{}{}{}", BASE64.encode(key_nonce), cmd_parts[2], fname, caption)
                                        } else { "Ошибка дешифровки файла".into() }
                                    } else { "Поврежденная ссылка на файл".into() }
                                } else {
                                    if let Ok(enc_bytes) = BASE64.decode(encrypted_base64) {
                                        if let Ok(dec_bytes) = priv_key.decrypt(padding, &enc_bytes) {
                                            let mut dec_str = String::from_utf8(dec_bytes).unwrap_or_else(|_| "Ошибка кодировки".into());
                                            // Нормализуем инвайт для фоновых сообщений 
                                            if dec_str.starts_with("SYS:GRP_INVITE|") {
                                                dec_str = dec_str.replace("SYS:GRP_INVITE|", "INVITE:");
                                            }
                                            dec_str
                                        } else { "Ошибка дешифровки".into() }
                                    } else { "Ошибка Base64".into() }
                                };

                                // ПЕРЕХВАТ СТИКЕРОВ: Скачиваем в фоне до того, как UI успеет обновиться!
                                if decrypted_text.starts_with("STICKER:") {
                                    let parts: Vec<&str> = decrypted_text.split(':').collect();
                                    if parts.len() >= 3 {
                                        let file_id = parts[2].to_string();
                                        let current_token_thread = current_token.clone(); // или tok, в зависимости от потока
                                        
                                        // Запускаем независимый микро-поток загрузки
                                        std::thread::spawn(move || {
                                            let dl_dir = std::env::current_dir().unwrap().join("stickers");
                                            let _ = std::fs::create_dir_all(&dl_dir);
                                            let file_path = dl_dir.join(format!("{}.webp", file_id));
                                            
                                            if !file_path.exists() {
                                                let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                                                let dl_url = format!("https://193.164.155.130/download_file/{}", file_id);
                                                if let Ok(mut res) = client.get(&dl_url).header("Authorization", format!("Bearer {}", current_token_thread)).send() {
                                                    let mut bytes = Vec::new();
                                                    if res.read_to_end(&mut bytes).is_ok() { let _ = std::fs::write(file_path, bytes); }
                                                }
                                            }
                                        });
                                    }
                                }

                                if decrypted_text == "SYS:READ_ALL" {
                                    let _ = conn.execute("UPDATE messages SET status = 2 WHERE chat_id = ?1 AND is_mine = 1", rusqlite::params![chat_id]);
                                } else {
                                    // ИСПРАВЛЕНИЕ: Добавили sender в запрос
                                    let _ = conn.execute(
                                        "INSERT OR IGNORE INTO messages (server_id, chat_id, text, is_mine, status, sender, reply_to_id) VALUES (?1, ?2, ?3, 0, 1, ?4, ?5)", 
                                        rusqlite::params![msg_id, chat_id, decrypted_text, sender, reply_to_id]
                                    );                                 
                                    // 1. Читаем глобальную настройку
                                    let global_mode: i32 = conn.query_row("SELECT notification_mode FROM my_profile WHERE id = 1", [], |r| r.get(0)).unwrap_or(0);

                                    // 2. Читаем локальную настройку (Для групп ищем по chat_target, для личных по sender)
                                    let local_mode: i32 = conn.query_row("SELECT notification_mode FROM contacts WHERE username = ?1", rusqlite::params![&contact_username], |r| r.get(0)).unwrap_or(0);
                                    let effective_mode = if global_mode == 2 || local_mode == 2 { 2 } else if global_mode == 1 || local_mode == 1 { 1 } else { 0 };
                                    show_system_notification(sender, &decrypted_text, false, &contact_username, effective_mode);
                                }
                                
                                all_ack_ids.push(msg_id);
                                need_ui_update = true;
                            }
                        }
                    }

                    // Очищаем полученные сообщения с сервера
                    if !all_ack_ids.is_empty() {
                        let _ = client.post("https://193.164.155.130/messages/ack")
                            .header("Authorization", format!("Bearer {}", current_token))
                            .json(&serde_json::json!({ "message_ids": all_ack_ids }))
                            .send();
                    }

                    // Обновляем UI
                    if need_ui_update {
                        let ui_weak = ui_handle_personal.clone();
                        let db_ui_update = db_personal.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui_ui) = ui_weak.upgrade() {
                                if let Ok(conn) = db_ui_update.lock() {
                                    refresh_contacts_list(&conn, &ui_ui);
                                    let current_chat = ui_ui.get_active_chat_id();
                                    if current_chat != 0 {
                                        let search_q = ui_ui.get_chat_search_query().to_string();
                                        let messages = load_chat_messages_from_db(&conn, current_chat, &search_q, ui_ui.get_is_showing_files());

                                        let mut pinned_list = Vec::new();
                                        for msg in &messages { 
                                            if msg.is_pinned { pinned_list.push(msg.clone()); } 
                                        }
                                        ui_ui.set_pinned_messages(slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(pinned_list))));

                                        let messages_model = std::rc::Rc::new(slint::VecModel::<MessageData>::default());
                                        for msg in messages { messages_model.push(msg); }
                                        ui_ui.set_current_messages(messages_model.into());
                                    }
                                }
                            }
                        });
                    }
                }
            }
        }
    });

    // --- ОБРАБОТЧИКИ ЗАКРЫТИЯ ОКОН ---
    let ui_handle_close_chat = ui.as_weak();
    ui.on_close_chat(move || {
        if let Some(ui) = ui_handle_close_chat.upgrade() {
            ui.set_chat_open(false);
            ui.set_active_chat_id(0);
        }
    });

    let ui_handle_close_prof = ui.as_weak();
    ui.on_close_profile(move || {
        if let Some(ui) = ui_handle_close_prof.upgrade() {
            ui.set_profile_open(false);
        }
    });

    // --- ЛОГИКА ВЫХОДА ИЗ АККАУНТА ---
    let ui_handle_logout = ui_handle.clone();
    let db_logout = db_conn.clone();
    let user_logout = active_username.clone();
    let token_logout = active_token.clone();
    
    ui.on_logout(move || {
        let ui = ui_handle_logout.unwrap();

        // 1. Очищаем секреты в бэкенде
        if let Ok(mut u) = user_logout.lock() { *u = String::new(); }
        if let Ok(mut t) = token_logout.lock() { *t = String::new(); }

        // Уничтожаем файл сессии
        let _ = std::fs::remove_file("session.vault");

        // --- ЗАКРЫТИЕ УЯЗВИМОСТИ: ПОЛНАЯ ОЧИСТКА ПАМЯТИ ИНТЕРФЕЙСА ---
        // Очищаем список контактов
        let empty_contacts = std::rc::Rc::new(slint::VecModel::<ContactData>::default());
        ui.set_contacts(slint::ModelRc::from(empty_contacts));
        
        // Очищаем текущие сообщения
        let empty_messages = std::rc::Rc::new(slint::VecModel::<MessageData>::default());
        ui.set_current_messages(slint::ModelRc::from(empty_messages));
        
        // Сбрасываем все активные состояния
        ui.set_active_chat_username("".into());
        ui.set_active_chat_id(0);
        ui.set_chat_open(false);
        
        // Сбрасываем аватарку
        ui.set_my_avatar(slint::Image::default());
        // -------------------------------------------------------------

        // 3. Возвращаем экран логина
        ui.set_my_username("".into());
        ui.set_is_login_screen(true);
        println!("[Logout] Сессия стерта, оперативная память UI очищена, vault удален.");
    });

    // --- ЛОГИКА ИЗМЕНЕНИЯ СВОЕЙ ИЛИ ГРУППОВОЙ АВАТАРКИ ---
    let ui_handle_avatar = ui.as_weak();
    let db_avatar = db_conn.clone();
    let token_avatar = active_token.clone();
    
    ui.on_change_avatar(move || {
        #[cfg(not(target_os = "android"))]
        {
        let ui = ui_handle_avatar.unwrap();
        let tok = token_avatar.lock().unwrap().clone();
        
        let is_group = ui.get_is_group_profile();
        let active_chat = ui.get_active_chat_username().to_string();
        
        // 1. Открываем окно Windows для выбора файла
        if let Some(path) = rfd::FileDialog::new().add_filter("Images", &["png", "jpg", "jpeg"]).pick_file() {
            // 2. Загружаем и сжимаем картинку
            if let Ok(img) = image::open(&path) {
                let resized = img.resize_exact(150, 150, image::imageops::FilterType::Lanczos3);
                let mut bytes: Vec<u8> = Vec::new();
                let mut cursor = std::io::Cursor::new(&mut bytes);
                resized.write_to(&mut cursor, image::ImageFormat::Png).unwrap();
                let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                
                // 3. Сохраняем себе в локальную БД и показываем на экране
                if let Ok(conn) = db_avatar.lock() {
                    if is_group {
                        let _ = conn.execute("UPDATE contacts SET avatar = ?1 WHERE username = ?2", rusqlite::params![&b64, active_chat]);
                        ui.set_active_chat_avatar(decode_image(&b64));
                    } else {
                        let _ = conn.execute("UPDATE my_profile SET avatar = ?1 WHERE id = 1", rusqlite::params![&b64]);
                        ui.set_my_avatar(decode_image(&b64));
                    }
                }
                
                let ui_toast = ui_handle_avatar.clone();
                // 4. Фоновая отправка новой аватарки на сервер
                std::thread::spawn(move || {
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    
                    let url = if is_group {
                        format!("https://193.164.155.130/groups/{}/upload_avatar", active_chat.replace("#", "%23"))
                    } else {
                        "https://193.164.155.130/upload_avatar".to_string()
                    };
                    
                    let res = client.post(&url)
                        .header("Authorization", format!("Bearer {}", tok))
                        .json(&serde_json::json!({ "avatar_base64": b64 }))
                        .send();
                    
                    if let Ok(r) = res {
                        if r.status().is_success() {
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_toast.upgrade() { ui_ui.invoke_trigger_toast("Фото обновлено!".into()); }
                            });
                        }
                    }
                });
            }
        }
    }
    });

    let db_theme = db_conn.clone();
    ui.on_save_theme(move |t_id, f_id| {
        if let Ok(conn) = db_theme.lock() {
            let _ = conn.execute(
                "UPDATE my_profile SET theme_id = ?1, font_id = ?2 WHERE id = 1",
                rusqlite::params![t_id, f_id]
            );
        }
    });

    // --- ЛОГИКА ПОИСКА ПОЛЬЗОВАТЕЛЕЙ И КАНАЛОВ ---
    let ui_handle_search = ui.as_weak();
    let token_search = active_token.clone();

    ui.on_start_search(move |search_text, is_channel_mode| {
        let text = search_text.trim().to_string();
        let tok = token_search.lock().unwrap().clone();
        let ui_handle_thread = ui_handle_search.clone();

        // 1. Если пусто - очищаем результаты
        if text.is_empty() {
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_handle_thread.upgrade() {
                    let empty_model = std::rc::Rc::new(slint::VecModel::<SearchResultData>::default());
                    ui_ui.set_search_results(slint::ModelRc::from(empty_model));
                }
            });
            return;
        }

        // 2. РАЗДЕЛЯЕМ ЛОГИКУ: КАНАЛЫ ИЛИ ПОЛЬЗОВАТЕЛИ
        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder()
                .danger_accept_invalid_certs(true)
                .build()
                .unwrap();

            let url = if is_channel_mode {
                // Заменяем пробелы на %20, чтобы HTTP-запрос не падал
                format!("https://193.164.155.130/search/channels/{}", text.replace(" ", "%20"))
            } else {
                format!("https://193.164.155.130/search/users/{}", text.replace(" ", "%20"))
            };

            match client.get(&url).header("Authorization", format!("Bearer {}", tok)).send() {
                Ok(res) if res.status().is_success() => {
                    if let Ok(results) = res.json::<Vec<serde_json::Value>>() {
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui_ui) = ui_handle_thread.upgrade() {
                                let search_model = std::rc::Rc::new(slint::VecModel::default());
                                for item in results {
                                    let name = item["username"].as_str().unwrap_or("").to_string();
                                    let avatar_b64 = item["avatar"].as_str().unwrap_or("").to_string();
                                    search_model.push(SearchResultData {
                                        id: 0,
                                        // --- ОЧИЩАЕМ ИМЯ В ПОИСКЕ ---
                                        username: name.replace("@", "").replace("!", "").into(),
                                        avatar: decode_image(&avatar_b64),
                                    });
                                }
                                ui_ui.set_search_results(slint::ModelRc::from(search_model));
                            }
                        });
                    }
                },
                _ => {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui_ui) = ui_handle_thread.upgrade() {
                            let empty_model = std::rc::Rc::new(slint::VecModel::<SearchResultData>::default());
                            ui_ui.set_search_results(slint::ModelRc::from(empty_model));
                        }
                    });
                }
            }
        });
    });

    // --- ПРОВЕРКА СЕССИИ ПЕРЕД ЗАПУСКОМ ---
    println!("--- Поиск файла сессии ---");
    if let Ok(encoded_vault) = std::fs::read_to_string("session.vault") {
        if let Ok(decoded_bytes) = BASE64.decode(encoded_vault) {
            if let Ok(decoded_str) = String::from_utf8(decoded_bytes) {
                if let Some((saved_login, saved_password)) = decoded_str.split_once(':') {
                    println!("[Auto-Login] Данные успешно расшифрованы! Входим...");
                    ui.invoke_login_me(saved_login.into(), saved_password.into());
                }
            }
        }
    }

    // --- ЛОГИКА ПРИКРЕПЛЕНИЯ ФАЙЛА ---
    let pending_fname = pending_file_name.clone();
    let pending_fpath = pending_file_path.clone();
    let ui_thread_file = ui.as_weak();

    ui.on_attach_file(move || {
        #[cfg(not(target_os = "android"))]
        {
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            // МЫ БОЛЬШЕ НЕ ЧИТАЕМ ФАЙЛ ЦЕЛИКОМ В ПАМЯТЬ!
            let fname = path.file_name().unwrap_or_default().to_string_lossy().to_string();
            let fpath = path.to_string_lossy().to_string();

            *pending_fname.lock().unwrap() = fname.clone();
            *pending_fpath.lock().unwrap() = fpath.clone();

            let ui_weak = ui_thread_file.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_weak.upgrade() {
                    ui_ui.set_has_file_attachment(true);
                    ui_ui.set_pending_file_name(fname.into());
                }
            });
        }
    }
    });

    let pf_clear = pending_file_bytes.clone();
    let pfn_clear = pending_file_name.clone();
    let pfp_clear = pending_file_path.clone();
    let ui_thread_file_clear = ui.as_weak();
    
    ui.on_clear_file_attachment(move || {
        *pf_clear.lock().unwrap() = Vec::new();
        *pfn_clear.lock().unwrap() = String::new();
        *pfp_clear.lock().unwrap() = String::new();
        if let Some(ui_ui) = ui_thread_file_clear.upgrade() {
            ui_ui.set_has_file_attachment(false);
            ui_ui.set_pending_file_name("".into());
        }
    });

    ui.on_open_local_file(move |path| {
        let p = path.to_string();
        #[cfg(target_os = "windows")]
        let _ = std::process::Command::new("explorer").arg(format!("/select,\"{}\"", p)).spawn();
        #[cfg(not(target_os = "windows"))]
        let _ = std::process::Command::new("xdg-open").arg(p).spawn();
    });

    // --- ИСПРАВЛЕННЫЙ БЛОК ПРИКРЕПЛЕНИЯ ИЗОБРАЖЕНИЯ (BLURHASH + ФИКС ПАНИКИ) ---
    let pending_img_attach = pending_image_bytes.clone(); // <-- ИСПРАВЛЕНИЕ: Берем правильную общую переменную
    let pending_blurhash_attach = pending_blurhash.clone();
    let ui_thread_attach = ui_handle.clone();

    ui.on_attach_image(move || {
        #[cfg(not(target_os = "android"))]
        {
        if let Some(path) = rfd::FileDialog::new().add_filter("Изображения", &["png", "jpg", "jpeg", "gif"]).pick_file() {
            if let Ok(raw_bytes) = std::fs::read(&path) {
                *pending_img_attach.lock().unwrap() = raw_bytes.clone();
                
                // 1. Декодируем изображение из памяти
                match image::load_from_memory(&raw_bytes) {
                    Ok(img) => {
                        *pending_img_attach.lock().unwrap() = raw_bytes.clone();
                        
                        let small_img = img.thumbnail(100, 100); 
                        let (width, height) = small_img.dimensions();
                        
                        // ИСПРАВЛЕНО: Строго to_rgba8(), так как BlurHash ждет 4 байта на пиксель!
                        let rgba_image = small_img.to_rgba8(); 
                        let pixel_bytes = rgba_image.into_raw();
                        
                        if let Ok(hash) = blurhash::encode(4, 3, width, height, &pixel_bytes) {
                             println!("[BLUR] Сгенерирован BlurHash для отправки: {}", hash);
                             *pending_blurhash_attach.lock().unwrap() = hash.clone();
                        } else {
                             println!("[BLUR] ОШИБКА ГЕНЕРАЦИИ!");
                        }

                        let b64_original = BASE64.encode(&raw_bytes);
                        let ui_weak = ui_thread_attach.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui_ui) = ui_weak.upgrade() {
                                ui_ui.set_has_attachment(true);
                                ui_ui.set_pending_attachment(decode_image(&b64_original)); 
                            }
                        });
                    },
                    Err(e) => eprintln!("[BLUR] Ошибка загрузки изображения из памяти: {}", e),
                }
            }
        }
    }
    });

    let pending_img_clear = pending_image_bytes.clone();
    let ui_thread_clear = ui.as_weak();
    ui.on_clear_attachment(move || {
        *pending_img_clear.lock().unwrap() = Vec::new();
        if let Some(ui_ui) = ui_thread_clear.upgrade() {
            ui_ui.set_has_attachment(false);
            ui_ui.set_pending_attachment(slint::Image::default());
        }
    });

    // --- ПОДГОТОВКА ПЕРЕМЕННЫХ ДЛЯ ЗАГРУЗКИ ---
    // Используем правильные имена из начала твоего main()
    let ui_handle_for_img = ui_handle.clone();
    let db_for_img = db_conn.clone();
    let token_for_img = active_token.clone();

    ui.on_download_image(move |msg_id, raw_data| {
        let tok = token_for_img.lock().unwrap().clone();
        let ui_handle_thread = ui_handle_for_img.clone();
        let db_thread = db_for_img.clone();
        let raw_data_str = raw_data.to_string(); 

        // ---> ДОБАВЛЯЕМ ПЕРЕХВАТ GIF В НАЧАЛО <---
        if raw_data_str.starts_with("UNLOADED_GIF:") {
            let raw_info = raw_data_str["UNLOADED_GIF:".len()..].to_string();
            if let Ok(conn) = db_thread.lock() {
                let _: Result<usize, _> = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![format!("LOADING_GIF:0.0 / 0.0 МБ|{}", raw_info), msg_id]);
            }
            if let Some(ui_ui) = ui_handle_thread.upgrade() { ui_ui.invoke_open_chat(ui_ui.get_active_chat_id()); }

            std::thread::spawn(move || {
                let parts: Vec<&str> = raw_info.splitn(3, ':').collect();
                if parts.len() >= 2 {
                    let file_id = parts[0];
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    let dl_url = format!("https://193.164.155.130/download_file/{}", file_id);
                    
                    if let Ok(mut res) = client.get(&dl_url).header("Authorization", format!("Bearer {}", tok)).send() {
                        if res.status().is_success() {
                            let total_size = res.content_length().unwrap_or(0);
                            let mut gif_bytes = Vec::new();
                            let mut downloaded = 0;
                            let mut last_reported_percent = 0;
                            let mut last_reported_mb = -1.0; // <-- Новое
                            let mut buffer = [0u8; 16384];
                            
                            loop {
                                match res.read(&mut buffer) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        gif_bytes.extend_from_slice(&buffer[..n]);
                                        downloaded += n as u64;
                                        
                                        let curr_mb = downloaded as f64 / 1_048_576.0;
                                        let total_mb = total_size as f64 / 1_048_576.0;
                                        
                                        let should_update = if total_size > 0 {
                                            let percent = (downloaded * 100) / total_size;
                                            percent >= last_reported_percent + 5
                                        } else {
                                            curr_mb >= last_reported_mb + 0.1 // Обновляем каждые 100 КБ
                                        };

                                        if should_update {
                                            if total_size > 0 { last_reported_percent = (downloaded * 100) / total_size; }
                                            last_reported_mb = curr_mb;
                                            
                                            let prog = if total_size > 0 {
                                                format!("{:.1} / {:.1} МБ", curr_mb, total_mb)
                                            } else {
                                                format!("{:.1} МБ загружено...", curr_mb)
                                            };
                                            
                                            if let Ok(conn) = db_thread.lock() {
                                                let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![format!("LOADING_GIF:{}|{}", prog, raw_info), msg_id]);
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }

                            let mut decoded_frames = Vec::new();
                            let mut options = gif::DecodeOptions::new();
                            options.set_color_output(gif::ColorOutput::RGBA);
                            if let Ok(mut decoder) = options.read_info(&gif_bytes[..]) {
                                let gw = decoder.width() as u32;
                                let gh = decoder.height() as u32;
                                let mut screen = vec![0u8; (gw * gh * 4) as usize]; // Глобальный холст
                                
                                while let Ok(Some(frame)) = decoder.read_next_frame() {
                                    let fw = frame.width as u32;
                                    let fh = frame.height as u32;
                                    let fl = frame.left as u32;
                                    let ft = frame.top as u32;
                                    
                                    let mut frame_idx = 0;
                                    // Отрисовываем кадр на холсте
                                    for y in 0..fh {
                                        for x in 0..fw {
                                            let screen_x = fl + x;
                                            let screen_y = ft + y;
                                            if screen_x < gw && screen_y < gh && frame_idx + 3 < frame.buffer.len() {
                                                let screen_idx = ((screen_y * gw + screen_x) * 4) as usize;
                                                let a = frame.buffer[frame_idx + 3];
                                                if a > 0 { // Пропускаем прозрачные пиксели
                                                    screen[screen_idx] = frame.buffer[frame_idx];
                                                    screen[screen_idx + 1] = frame.buffer[frame_idx + 1];
                                                    screen[screen_idx + 2] = frame.buffer[frame_idx + 2];
                                                    screen[screen_idx + 3] = a;
                                                }
                                            }
                                            frame_idx += 4;
                                        }
                                    }
                                    
                                    // Копируем готовый холст в Slint
                                    let mut buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(gw, gh);
                                    buffer.make_mut_bytes().copy_from_slice(&screen);
                                    decoded_frames.push(buffer);
                                }
                            }
                            
                            if !decoded_frames.is_empty() {
                                GIF_FRAMES.lock().unwrap().insert(msg_id, decoded_frames);
                                GIF_ANIMATION_STATE.lock().unwrap().insert(msg_id, 0);
                                if let Ok(conn) = db_thread.lock() {
                                    let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![format!("GIF_PARSED:{}", raw_info), msg_id]);
                                }
                            } else {
                                // ОШИБКА ДЕКОДИРОВАНИЯ ИЛИ СКАЧИВАНИЯ (СЕТЬ УПАЛА ИЛИ ФАЙЛ БИТЫЙ)
                                if let Ok(conn) = db_thread.lock() {
                                    let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![format!("UNLOADED_GIF:{}", raw_info), msg_id]);
                                }
                                println!("[GIF] Ошибка скачивания или декодирования GIF!");
                            }
                        } // <-- это закрытие if res.status().is_success()
                    }
                }
                let _ = slint::invoke_from_event_loop(move || { if let Some(ui_ui) = ui_handle_thread.upgrade() { ui_ui.invoke_open_chat(ui_ui.get_active_chat_id()); } });
            });
            return;
        }

        let mut caption = String::new();
        if let Ok(conn) = db_thread.lock() {
            // Явно указываем тип row: &rusqlite::Row, чтобы убрать ошибку E0282
            if let Ok(old_text) = conn.query_row("SELECT text FROM messages WHERE id = ?1", rusqlite::params![msg_id], |row: &rusqlite::Row| row.get::<_, String>(0)) {
                let parts: Vec<&str> = old_text.split("|CAPTION|").collect();
                if parts.len() > 1 { caption = parts[1].to_string(); }
            }

            let loading_text = if caption.is_empty() { 
                format!("LOADING_IMG:{}|PROGRESS|0.0 / 0.0 МБ", raw_data_str) 
            } else { 
                format!("LOADING_IMG:{}|PROGRESS|0.0 / 0.0 МБ|CAPTION|{}", raw_data_str, caption) 
            };
            // Явно указываем результат execute, чтобы Rust не путался
            let _: Result<usize, _> = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![loading_text, msg_id]);
        }

        if let Some(ui_ui) = ui_handle_thread.upgrade() {
            ui_ui.invoke_open_chat(ui_ui.get_active_chat_id());
        }

        std::thread::spawn(move || {
            let parts: Vec<&str> = raw_data_str.splitn(3, ':').collect();
            if parts.len() >= 2 {
                let key_nonce = BASE64.decode(parts[0]).unwrap_or_default();
                let file_id = parts[1];

                if key_nonce.len() == 44 {
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    let dl_url = format!("https://193.164.155.130/download_file/{}", file_id);
                    
                    if let Ok(mut res) = client.get(&dl_url).header("Authorization", format!("Bearer {}", tok)).send() {
                        if res.status().is_success() {
                            let total_size = res.content_length().unwrap_or(0);
                            let mut downloaded: u64 = 0;
                            let mut last_reported_percent: u64 = 0;
                            let mut enc_bytes = Vec::new();
                            let mut buffer = [0u8; 16384]; 
                            let mut is_success = true;

                            loop {
                                let bytes_read = match res.read(&mut buffer) {
                                    Ok(0) => break, 
                                    Ok(n) => n,
                                    Err(_) => { is_success = false; break; }
                                };
                                enc_bytes.extend_from_slice(&buffer[..bytes_read]);
                                downloaded += bytes_read as u64;

                                if total_size > 0 {
                                    let percent = (downloaded * 100) / total_size;
                                    if percent >= last_reported_percent + 5 {
                                        last_reported_percent = percent;
                                        let curr_mb = downloaded as f64 / 1_048_576.0;
                                        let total_mb = total_size as f64 / 1_048_576.0;
                                        let progress_str = format!("{:.1} / {:.1} МБ", curr_mb, total_mb);

                                        if let Ok(conn) = db_thread.lock() {
                                            let text = if caption.is_empty() { 
                                                format!("LOADING_IMG:{}|PROGRESS|{}", raw_data_str, progress_str) 
                                            } else { 
                                                format!("LOADING_IMG:{}|PROGRESS|{}|CAPTION|{}", raw_data_str, progress_str, caption) 
                                            };
                                            let _: Result<usize, _> = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![text, msg_id]);
                                        }
                                        let ui_weak = ui_handle_thread.clone();
                                        let _ = slint::invoke_from_event_loop(move || { if let Some(ui_ui) = ui_weak.upgrade() { ui_ui.invoke_open_chat(ui_ui.get_active_chat_id()); } });
                                    }
                                }
                            }

                            // --- РАСШИФРОВКА ПОСЛЕ СКАЧИВАНИЯ ---
                            if is_success {
                                // 1. Создаем ключ для AES-256 (32 байта)
                                let aes_key = Key::<Aes256Gcm>::from_slice(&key_nonce[0..32]);
                                
                                // 2. Инициализируем шифр
                                let cipher = Aes256Gcm::new(aes_key);
                                
                                // 3. Создаем Nonce (12 байт). Убираем <Aes256Gcm>, чтобы не было ошибки ArrayLength
                                let nonce = Nonce::from_slice(&key_nonce[32..44]);
                                
                                // 4. Расшифровываем данные
                                if let Ok(dec_bytes) = cipher.decrypt(nonce, enc_bytes.as_ref()) {
                                    // ... дальнейшая логика сохранения ...
                                }
                            }
                        }
                    }
                }
                let ui_weak = ui_handle_thread.clone();
                let _ = slint::invoke_from_event_loop(move || { if let Some(ui_ui) = ui_weak.upgrade() { ui_ui.invoke_open_chat(ui_ui.get_active_chat_id()); } });
            }
        });
    });


    // --- ЛОГИКА СОХРАНЕНИЯ КАРТИНКИ НА ДИСК ---
    let db_save_disk = db_conn.clone();
    let ui_handle_save = ui.as_weak(); // <-- Создаем слабую ссылку
    
    ui.on_save_image_to_disk(move |msg_id| {
        #[cfg(not(target_os = "android"))]
        {
        // Открываем нативное диалоговое окно для сохранения файла
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Images", &["png", "jpg", "jpeg"])
            .set_file_name("saved_image.png")
            .save_file() 
        {
            if let Ok(conn) = db_save_disk.lock() {
                // Достаем оригинальный Base64 картинки из нашей БД
                // Достаем оригинальный Base64 картинки из нашей БД
                if let Ok(text_raw) = conn.query_row(
                    "SELECT text FROM messages WHERE id = ?1",
                    rusqlite::params![msg_id],
                    |row| row.get::<_, String>(0)
                ) {
                    // 1. Отделяем подпись от самой картинки!
                    let parts: Vec<&str> = text_raw.split("|CAPTION|").collect();
                    let main_payload = parts[0];

                    if main_payload.starts_with("IMG_BASE64:") {
                        let b64 = &main_payload["IMG_BASE64:".len()..];
                        
                        // 2. Декодируем и сохраняем, добавив вывод ошибки на всякий случай
                        match BASE64.decode(b64) {
                            Ok(decoded_bytes) => {
                                if let Err(e) = std::fs::write(&path, decoded_bytes) {
                                    println!("[КЛИЕНТ] Ошибка записи файла на диск: {}", e);
                                } else {
                                    if let Some(ui_ui) = ui_handle_save.upgrade() {
                                        ui_ui.invoke_trigger_toast("Картинка успешно сохранена!".into());
                                    }
                                }
                            }
                            Err(e) => println!("[КЛИЕНТ] Ошибка декодирования Base64 при сохранении: {}", e),
                        }
                    }
                }
            }
        }
    }
    });

    let ui_handle_search_chat = ui.as_weak();
    let db_search_chat = db_conn.clone();
    
    ui.on_search_in_chat(move |query| {
        let ui = ui_handle_search_chat.unwrap();
        let chat_id = ui.get_active_chat_id();
        if chat_id == 0 { return; }
        
        if let Ok(conn) = db_search_chat.lock() {
            let messages = load_chat_messages_from_db(&conn, chat_id, &query.to_string(), ui.get_is_showing_files());
            
            let mut target_y = -1.0;
            let mut current_y = 20.0; // Начальный отступ сверху (padding: 20px)
            
            let messages_model = std::rc::Rc::new(slint::VecModel::<MessageData>::default());
            for msg in messages { 
                // Если нашли совпадение и еще не записали координаты
                if msg.is_search_match && target_y < 0.0 && !query.trim().is_empty() {
                    target_y = current_y;
                }
                
                // Приблизительно высчитываем высоту текущего сообщения для скролла
                let mut h = 60.0;
                if msg.is_image { h = 260.0; }
                else if msg.is_unloaded_image || msg.is_loading_image { h = 130.0; }
                else if msg.is_file || msg.is_unloaded_file || msg.is_loading_file { h = 70.0; }
                else { h = 50.0 + (msg.text.chars().count() as f32 / 40.0) * 20.0; }
                
                current_y += h + 10.0; // прибавляем высоту сообщения и отступ (spacing: 10px)
                
                messages_model.push(msg); 
            }
            ui.set_current_messages(messages_model.into());
            
            // Если нашли куда скроллить, двигаем чат!
            if target_y >= 0.0 {
                let mut final_y = target_y - 50.0; // Чуть отступаем вверх, чтобы сообщение было по центру экрана
                if final_y < 0.0 { final_y = 0.0; }
                ui.invoke_scroll_to_y(final_y);
            }
        }
    });

    let ui_handle_files_view = ui.as_weak();
    let db_files_view = db_conn.clone();
    ui.on_toggle_files_view(move || {
        let ui = ui_handle_files_view.unwrap();
        let chat_id = ui.get_active_chat_id();
        if chat_id == 0 { return; }
        
        let new_state = !ui.get_is_showing_files();
        ui.set_is_showing_files(new_state);
        ui.set_is_chat_search_open(false);
        ui.set_chat_search_query("".into());
        
        if let Ok(conn) = db_files_view.lock() {
            let messages = load_chat_messages_from_db(&conn, chat_id, "", new_state);
            let messages_model = std::rc::Rc::new(slint::VecModel::<MessageData>::default());
            for msg in messages { messages_model.push(msg); }
            ui.set_current_messages(messages_model.into());
        }
    });

    // Создаем НОВЫЕ клоны для ВТОРОГО обработчика (файлы)
    let ui_handle_for_file = ui_handle.clone();
    let db_for_file = db_conn.clone();
    let token_for_file = active_token.clone();

    ui.on_download_and_save_file(move |msg_id, raw_data, file_name| {
        #[cfg(not(target_os = "android"))]
        {
        let raw_data_str = raw_data.to_string();
        
        // --- БЛОК ДЛЯ GIF ---
        if raw_data_str.starts_with("UNLOADED_GIF:") {
            let raw_info = raw_data_str["UNLOADED_GIF:".len()..].to_string();
            let tok = token_for_file.lock().unwrap().clone();
            let db_thread = db_for_file.clone();
            let ui_weak = ui_handle_for_file.clone();

            std::thread::spawn(move || {
                let parts: Vec<&str> = raw_info.splitn(3, ':').collect();
                if parts.len() >= 2 {
                    let file_id = parts[0];
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    let dl_url = format!("https://193.164.155.130/download_file/{}", file_id);
                    if let Ok(mut res) = client.get(&dl_url).header("Authorization", format!("Bearer {}", tok)).send() {
                        if res.status().is_success() {
                            let mut gif_bytes = Vec::new();
                            if res.read_to_end(&mut gif_bytes).is_ok() {
                                let mut decoded_frames = Vec::new();
                                let mut options = gif::DecodeOptions::new();
                                options.set_color_output(gif::ColorOutput::RGBA);
                                if let Ok(mut decoder) = options.read_info(&gif_bytes[..]) {
                                    let gw = decoder.width() as u32;
                                    let gh = decoder.height() as u32;
                                    let mut screen = vec![0u8; (gw * gh * 4) as usize]; // Глобальный холст
                                    
                                    while let Ok(Some(frame)) = decoder.read_next_frame() {
                                        let fw = frame.width as u32;
                                        let fh = frame.height as u32;
                                        let fl = frame.left as u32;
                                        let ft = frame.top as u32;
                                        
                                        let mut frame_idx = 0;
                                        // Отрисовываем кадр на холсте
                                        for y in 0..fh {
                                            for x in 0..fw {
                                                let screen_x = fl + x;
                                                let screen_y = ft + y;
                                                if screen_x < gw && screen_y < gh && frame_idx + 3 < frame.buffer.len() {
                                                    let screen_idx = ((screen_y * gw + screen_x) * 4) as usize;
                                                    let a = frame.buffer[frame_idx + 3];
                                                    if a > 0 { // Пропускаем прозрачные пиксели
                                                        screen[screen_idx] = frame.buffer[frame_idx];
                                                        screen[screen_idx + 1] = frame.buffer[frame_idx + 1];
                                                        screen[screen_idx + 2] = frame.buffer[frame_idx + 2];
                                                        screen[screen_idx + 3] = a;
                                                    }
                                                }
                                                frame_idx += 4;
                                            }
                                        }
                                        
                                        // Копируем готовый холст в Slint
                                        let mut buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(gw, gh);
                                        buffer.make_mut_bytes().copy_from_slice(&screen);
                                        decoded_frames.push(buffer);
                                    }
                                }
                                if !decoded_frames.is_empty() {
                                    GIF_FRAMES.lock().unwrap().insert(msg_id, decoded_frames);
                                    GIF_ANIMATION_STATE.lock().unwrap().insert(msg_id, 0);
                                    if let Ok(conn) = db_thread.lock() {
                                        let final_text = format!("GIF_PARSED:{}", raw_info);
                                        let _: Result<usize, _> = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![final_text, msg_id]);
                                    }
                                }
                            }
                        }
                    }
                }
                let _ = slint::invoke_from_event_loop(move || { if let Some(ui_ui) = ui_weak.upgrade() { ui_ui.invoke_open_chat(ui_ui.get_active_chat_id()); } });
            });
            return;
        }

        let tok = token_for_file.lock().unwrap().clone();
        let chat_id_dl = ui_handle_for_file.unwrap().get_active_chat_id();
        let ui_handle_thread = ui_handle_for_file.clone();
        let db_thread = db_for_file.clone();
        let raw_data_str = raw_data.to_string();
        let fname_str = file_name.to_string();
        let chat_un = ui_handle_for_file.unwrap().get_active_chat_username().to_string();
        let is_channel = chat_un.starts_with('!');
        let is_group = chat_un.starts_with('#');

        if let Some(path) = rfd::FileDialog::new().set_file_name(&fname_str).save_file() {
            let mut caption = String::new();
            if let Ok(conn) = db_thread.lock() {
                if let Ok(old_text) = conn.query_row("SELECT text FROM messages WHERE id = ?1", rusqlite::params![msg_id], |row| row.get::<_, String>(0)) {
                    let parts: Vec<&str> = old_text.split("|CAPTION|").collect();
                    if parts.len() > 1 { caption = parts[1].to_string(); }
                }

                let loading_text = if caption.is_empty() { format!("LOADING_FILE:downloading|FILENAME|{}", fname_str) } else { format!("LOADING_FILE:downloading|FILENAME|{}|CAPTION|{}", fname_str, caption) };
                let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![loading_text, msg_id]);
            }

            if let Some(ui_ui) = ui_handle_thread.upgrade() {
                let current_chat = ui_ui.get_active_chat_id(); ui_ui.invoke_open_chat(current_chat);
            }

            std::thread::spawn(move || {
                let parts: Vec<&str> = raw_data_str.splitn(3, ':').collect();
                
                if parts.len() >= 2 {
                    // ИСПРАВЛЕНИЕ: Берем parts[0], и не расшифровываем RSA!
                    let key_nonce = BASE64.decode(parts[0]).unwrap_or_default(); 
                    let file_id = parts[1];

                    if key_nonce.len() == 44 {
                        let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                            let dl_url = format!("https://193.164.155.130/download_file/{}", file_id);
                            
                            if let Ok(mut res) = client.get(&dl_url).header("Authorization", format!("Bearer {}", tok)).send() {
                                if res.status().is_success() {
                                    let total_size = res.content_length().unwrap_or(0);
                                    let mut downloaded: u64 = 0;
                                    let mut last_reported_percent: u64 = 0;
                                    let mut last_reported_mb: f64 = -1.0;

                                    if let Ok(mut final_file) = std::fs::File::create(&path) {
                                        let aes_key = Key::<Aes256Gcm>::from_slice(&key_nonce[0..32]);
                                        let cipher = Aes256Gcm::new(aes_key);
                                        let base_nonce = &key_nonce[32..44];
                                        
                                        let mut size_buf = [0u8; 4];
                                        let mut is_success = true;

                                        loop {
                                            if res.read_exact(&mut size_buf).is_err() { break; } 
                                            let chunk_size = u32::from_be_bytes(size_buf) as usize;
                                            downloaded += 4; 

                                            let mut enc_chunk = vec![0u8; chunk_size];
                                            if res.read_exact(&mut enc_chunk).is_err() { is_success = false; break; }
                                            
                                            if let Ok(decrypted_chunk) = cipher.decrypt(Nonce::from_slice(base_nonce), enc_chunk.as_ref()) {
                                                final_file.write_all(&decrypted_chunk).unwrap();
                                            }
                                            
                                            downloaded += chunk_size as u64;

                                            let curr_mb = downloaded as f64 / 1_048_576.0;
                                            let total_mb = total_size as f64 / 1_048_576.0;
                                            
                                            let should_update = if total_size > 0 {
                                                let percent = (downloaded * 100) / total_size;
                                                percent >= last_reported_percent + 5
                                            } else {
                                                curr_mb >= last_reported_mb + 0.1
                                            };

                                            if should_update {
                                                if total_size > 0 { last_reported_percent = (downloaded * 100) / total_size; }
                                                last_reported_mb = curr_mb;

                                                let progress_str = if total_size > 0 {
                                                    format!("{:.1} / {:.1} МБ", curr_mb, total_mb)
                                                } else {
                                                    format!("{:.1} МБ загружено...", curr_mb)
                                                };

                                                let text = if caption.is_empty() { 
                                                    format!("LOADING_FILE:{}|FILENAME|{}", progress_str, fname_str) 
                                                } else { 
                                                    format!("LOADING_FILE:{}|FILENAME|{}|CAPTION|{}", progress_str, fname_str, caption) 
                                                };
                                                
                                                if let Ok(conn) = db_thread.lock() { let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![text, msg_id]); }
                                                let ui_weak = ui_handle_thread.clone();
                                                let cid = chat_id_dl;
                                                let _ = slint::invoke_from_event_loop(move || { if let Some(ui_ui) = ui_weak.upgrade() { ui_ui.invoke_open_chat(cid); } });
                                            }
                                        }
                                        if is_success {
                                            let saved_path = path.to_string_lossy().to_string();
                                            let final_text = if caption.is_empty() { format!("FILE_SAVED:{}|FILENAME|{}", saved_path, fname_str) } else { format!("FILE_SAVED:{}|FILENAME|{}|CAPTION|{}", saved_path, fname_str, caption) };
                                            if let Ok(conn) = db_thread.lock() { let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![final_text, msg_id]); }
                                        } else {
                                            if let Ok(conn) = db_thread.lock() {
                                                let fallback = if caption.is_empty() { format!("UNLOADED_FILE:{}:{}", BASE64.encode(&key_nonce), file_id) } else { format!("UNLOADED_FILE:{}:{}|CAPTION|{}", BASE64.encode(&key_nonce), file_id, caption) };
                                                let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![fallback, msg_id]);
                                            }
                                        }
                                        let _ = slint::invoke_from_event_loop(move || { if let Some(ui_ui) = ui_handle_thread.upgrade() { ui_ui.invoke_open_chat(ui_ui.get_active_chat_id()); } });
                                    }
                                } else {
                                    if let Ok(conn) = db_thread.lock() {
                                        let fallback = if caption.is_empty() { format!("UNLOADED_FILE:{}:{}", BASE64.encode(&key_nonce), file_id) } else { format!("UNLOADED_FILE:{}:{}|CAPTION|{}", BASE64.encode(&key_nonce), file_id, caption) };
                                        let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![fallback, msg_id]);
                                    }
                                    let _ = slint::invoke_from_event_loop(move || { if let Some(ui_ui) = ui_handle_thread.upgrade() { ui_ui.invoke_open_chat(ui_ui.get_active_chat_id()); } });
                                }
                            }
                    }
                }
            });
            }
        }
        });

// --- ЛОГИКА ПРОВЕРКИ MITM ---
    let ui_handle_mitm = ui.as_weak();
    let token_mitm = active_token.clone();
    let username_mitm = active_username.clone(); // <-- ДОБАВЛЕНО: берем свой логин
    
    ui.on_check_mitm(move || {
        let ui = ui_handle_mitm.unwrap();
        let current_chat = ui.get_active_chat_username().to_string();
        let my_username = username_mitm.lock().unwrap().clone(); // <-- Достаем из Mutex
        let tok = token_mitm.lock().unwrap().clone();
        
        ui.set_mitm_fingerprint("".into());

        if current_chat.starts_with('!') {
            ui.set_mitm_fingerprint("CHANNEL".into());
            return;
        }

        let ui_thread = ui_handle_mitm.clone();
        
        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            
            // 1. Запрашиваем публичный ключ СОБЕСЕДНИКА
            let encoded_contact = current_chat.replace("@", "%40");
            let contact_url = format!("https://193.164.155.130/users/profile/{}", encoded_contact);
            let contact_req = client.get(&contact_url).header("Authorization", format!("Bearer {}", tok)).send();

            // 2. Запрашиваем СВОЙ публичный ключ
            let encoded_me = my_username.replace("@", "%40");
            let my_url = format!("https://193.164.155.130/users/profile/{}", encoded_me);
            let my_req = client.get(&my_url).header("Authorization", format!("Bearer {}", tok)).send();

            // Проверяем, что оба запроса прошли успешно
            if let (Ok(contact_res), Ok(my_res)) = (contact_req, my_req) {
                if contact_res.status().is_success() && my_res.status().is_success() {
                    let contact_profile = contact_res.json::<serde_json::Value>().unwrap_or_default();
                    let my_profile = my_res.json::<serde_json::Value>().unwrap_or_default();
                    
                    let contact_key = contact_profile.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
                    let my_key = my_profile.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
                    
                    if !contact_key.is_empty() && !my_key.is_empty() && contact_key != "TEST_KEY" {
                        
                        // 3. СОРТИРУЕМ И СКЛЕИВАЕМ КЛЮЧИ
                        // Это гарантирует, что строка "Ключ_А + Ключ_Б" будет одинаковой 
                        // и у тебя, и у собеседника, независимо от того, кто открыл окно.
                        let mut keys = vec![contact_key, my_key];
                        keys.sort(); 
                        let combined_keys = keys.join("");

                        // 4. ХЕШИРУЕМ СКЛЕЕННУЮ СТРОКУ
                        let mut hasher = sha2::Sha256::new();
                        sha2::Digest::update(&mut hasher, combined_keys.as_bytes());
                        let hash_bytes = hasher.finalize();
                        
                        let mut formatted_fingerprint = String::new();
                        for (i, byte) in hash_bytes.iter().take(16).enumerate() { 
                            if i > 0 && i % 2 == 0 {
                                formatted_fingerprint.push(' ');
                            }
                            formatted_fingerprint.push_str(&format!("{:02X}", byte));
                        }
                            
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui_ui) = ui_thread.upgrade() { 
                                ui_ui.set_mitm_fingerprint(formatted_fingerprint.into()); 
                            }
                        });
                        return; // Успешно завершаем
                    }
                }
            }
            
            // Если что-то пошло не так (один из запросов упал или ключей нет)
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_thread.upgrade() { ui_ui.set_mitm_fingerprint("ERROR".into()); }
            });
        });
    });

let ui_handle_group = ui.as_weak();
let token_group = active_token.clone();
let db_group = db_conn.clone();
let user_group = active_username.clone();

// ЯВНО указываем типы slint::SharedString
ui.on_create_group_submitted(move |group_name: slint::SharedString, members_raw: slint::SharedString| {
    // Сначала переводим Slint-строки в обычные Rust-строки (&str)
    let g_name = group_name.as_str().trim();
    let m_raw = members_raw.as_str();

    let mut members: Vec<String> = m_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let my_un = user_group.lock().unwrap().clone();
    if !members.contains(&my_un) {
        members.push(my_un);
    }

    if members.is_empty() || g_name.is_empty() { return; }

    // Здесь нужен .to_string(), так как g_name это &str
    let group_name_string = g_name.to_string(); 

    let tok = token_group.lock().unwrap().clone();
    let db_thread = db_group.clone();
    let ui_thread = ui_handle_group.clone();
    let user_group_for_thread = user_group.clone();

    std::thread::spawn(move || {
        let group_id = format!("#{}", uuid::Uuid::new_v4());
        
        let mut key_bytes = [0u8; 32];
        rand::thread_rng().fill(&mut key_bytes);
        let aes_key_b64 = BASE64.encode(&key_bytes);

        let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
        let create_req = serde_json::json!({
            "group_id": group_id,
            "name": group_name_string, // Используем скопированную строку
            "members": members.clone()
        });

        match client.post("https://193.164.155.130/groups/create").header("Authorization", format!("Bearer {}", tok)).json(&create_req).send() {
            Ok(res) if res.status().is_success() => {
                // 1. Сохраняем группу локально (УКАЗЫВАЕМ СЕБЯ АДМИНОМ: is_admin = 1)
                if let Ok(conn) = db_thread.lock() {
                    let _ = conn.execute(
                        "INSERT INTO contacts (username, local_name, aes_key, is_admin) VALUES (?1, ?2, ?3, 1)",
                        rusqlite::params![group_id, group_name_string, aes_key_b64]
                    );
                }

                let my_un_for_invite = user_group_for_thread.lock().unwrap().clone();
                // 2. Рассылаем инвайты
                for member in members {
                    if member == my_un_for_invite { continue; }
                    let encoded_member = member.replace("@", "%40");
                    let profile_url = format!("https://193.164.155.130/users/profile/{}", encoded_member);
                    
                    if let Ok(res) = client.get(&profile_url).header("Authorization", format!("Bearer {}", tok)).send() {
                        if let Ok(profile) = res.json::<serde_json::Value>() {
                            let pub_key_str = profile.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
                            if let Ok(receiver_pub_key) = rsa::RsaPublicKey::from_public_key_pem(pub_key_str) {
                                let invite_payload = format!("SYS:GRP_INVITE|{}|{}|{}", group_id, group_name_string, aes_key_b64);
                                let padding = rsa::Oaep::new::<sha2::Sha256>();
                                if let Ok(encrypted_data) = receiver_pub_key.encrypt(&mut rand::rngs::OsRng, padding, invite_payload.as_bytes()) {
                                    let final_text = BASE64.encode(encrypted_data);
                                    let req_body = serde_json::json!({ "receiver": member, "text": final_text });
                                    let _ = client.post("https://193.164.155.130/send").header("Authorization", format!("Bearer {}", tok)).json(&req_body).send();
                                }
                            }
                        }
                    }
                }

                // 3. Обновляем UI и показываем зеленую плашку!
                let db_ui_update = db_thread.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui_ui) = ui_thread.upgrade() {
                        if let Ok(conn) = db_ui_update.lock() {
                            refresh_contacts_list(&conn, &ui_ui);
                        }
                        ui_ui.invoke_trigger_toast("Группа успешно создана!".into());
                    }
                });
            }
            Ok(res) => {
                // ЕСЛИ СЕРВЕР ОТКАЗАЛ (например, 404 или 500)
                let status = res.status().to_string();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui_ui) = ui_thread.upgrade() {
                        ui_ui.invoke_trigger_toast(format!("Ошибка сервера: {}", status).into());
                    }
                });
            }
            Err(_) => {
                // ЕСЛИ НЕТ ИНТЕРНЕТА
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui_ui) = ui_thread.upgrade() {
                        ui_ui.invoke_trigger_toast("Ошибка сети!".into());
                    }
                });
            }
        }
    });
});

let ui_handle_toggle = ui.as_weak();
    let db_toggle = db_conn.clone(); // Подключаем БД
    
    ui.on_toggle_group_member(move |username: slint::SharedString| {
        if let Some(ui_temp) = ui_handle_toggle.upgrade() {
            let current_members = ui_temp.get_new_group_members_input().to_string();
            let raw_un = username.to_string();
            
            // 1. Проверяем в Базе Данных, не является ли этот чат публичным каналом
            let mut is_channel = false;
            if let Ok(conn) = db_toggle.lock() {
                let db_name: String = conn.query_row(
                    "SELECT username FROM contacts WHERE username = ?1 OR username = ?2",
                    rusqlite::params![format!("@{}", raw_un), format!("!{}", raw_un)],
                    |row| row.get(0)
                ).unwrap_or_default();
                
                if db_name.starts_with('!') {
                    is_channel = true;
                }
            }

            // 2. Блокируем добавление каналов в E2EE группу
            if is_channel {
                ui_temp.invoke_trigger_toast("Каналы нельзя добавлять в группу!".into());
                return;
            }

            // 3. Добавляем символ @ для сервера
            let un = format!("@{}", raw_un); 
            
            let mut members_list: Vec<String> = current_members
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            // Если пользователь уже в списке - удаляем его, если нет - добавляем
            if members_list.contains(&un) {
                members_list.retain(|x| x != &un);
            } else {
                members_list.push(un);
            }

            let new_string = members_list.join(", ");
            ui_temp.set_new_group_members_input(new_string.into());
        }
    });

    let db_invite = db_conn.clone();
    let ui_handle_invite = ui.as_weak();
    let token_invite = active_token.clone(); // <-- Добавили токен для сети
    
    ui.on_accept_invite(move |msg_id, raw_data| {
        let data_str = raw_data.to_string();
        if data_str.starts_with("INVITE:") {
            let payload = &data_str["INVITE:".len()..];
            let parts: Vec<&str> = payload.split('|').collect();
            
            if parts.len() >= 3 {
                let group_id = parts[0].to_string();
                let group_name = parts[1].to_string();
                let aes_key = parts[2].to_string();
                
                let tok = token_invite.lock().unwrap().clone();
                let ui_handle_invite_inner = ui_handle_invite.clone();
                let db_invite_inner = db_invite.clone();

                std::thread::spawn(move || {
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    let url = format!("https://193.164.155.130/groups/{}/accept", group_id.replace("#", "%23"));
                    
                    // СООБЩАЕМ СЕРВЕРУ, ЧТО МЫ СОГЛАСНЫ
                    if let Ok(res) = client.post(&url).header("Authorization", format!("Bearer {}", tok)).send() {
                        if res.status().is_success() {
                            // Если сервер пустил - сохраняем локально
                            if let Ok(conn) = db_invite_inner.lock() {
                                let _ = conn.execute("INSERT OR IGNORE INTO contacts (username, local_name, aes_key) VALUES (?1, ?2, ?3)", 
                                    rusqlite::params![group_id, group_name, aes_key]);
                                let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", 
                                    rusqlite::params![format!("✅ Вы вступили в группу «{}»", group_name), msg_id]);
                            }
                            
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_handle_invite_inner.upgrade() {
                                    if let Ok(conn) = db_invite_inner.lock() { refresh_contacts_list(&conn, &ui_ui); }
                                    ui_ui.invoke_open_chat(ui_ui.get_active_chat_id());
                                    ui_ui.invoke_trigger_toast("Вы вступили в группу!".into());
                                }
                            });
                        }
                    }
                });
            }
        }
    });

    // --- ОТКЛОНЕНИЕ ПРИГЛАШЕНИЯ ---
    let db_decline = db_conn.clone();
    let ui_handle_decline = ui.as_weak();
    let token_decline = active_token.clone(); // <-- Добавили токен для сети
    
    // ИСПРАВЛЕНИЕ: Теперь принимаем raw_data, чтобы достать ID группы
    ui.on_decline_invite(move |msg_id, raw_data| {
        let data_str = raw_data.to_string();
        if data_str.starts_with("INVITE:") {
            let payload = &data_str["INVITE:".len()..];
            let parts: Vec<&str> = payload.split('|').collect();
            
            if parts.len() >= 3 {
                let group_id = parts[0].to_string();
                let tok = token_decline.lock().unwrap().clone();
                let db_decline_inner = db_decline.clone();
                let ui_handle_inner = ui_handle_decline.clone();

                std::thread::spawn(move || {
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    let url = format!("https://193.164.155.130/groups/{}/decline", group_id.replace("#", "%23"));
                    
                    // СООБЩАЕМ СЕРВЕРУ, ЧТО МЫ ОТКАЗЫВАЕМСЯ
                    if let Ok(res) = client.post(&url).header("Authorization", format!("Bearer {}", tok)).send() {
                        if res.status().is_success() {
                            if let Ok(conn) = db_decline_inner.lock() {
                                let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", 
                                    rusqlite::params!["❌ Вы отклонили приглашение", msg_id]);
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_handle_inner.upgrade() {
                                    ui_ui.invoke_open_chat(ui_ui.get_active_chat_id());
                                }
                            });
                        }
                    }
                });
            }
        }
    });

    // --- АДМИН ПАНЕЛЬ ---
    let ui_admin = ui.as_weak();
    let token_admin = active_token.clone();
    
    ui.on_promote_member(move |un| {
        let ui_temp = ui_admin.unwrap();
        let group_id = ui_temp.get_active_chat_username().to_string();
        let tok = token_admin.lock().unwrap().clone();
        let ui_toast = ui_admin.clone();
        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            let url = format!("https://193.164.155.130/groups/{}/admin_action", group_id.replace("#", "%23"));
            let payload = serde_json::json!({ "target_username": un.to_string(), "action": "promote" });
            
            if let Ok(res) = client.post(&url).header("Authorization", format!("Bearer {}", tok)).json(&payload).send() {
                if res.status().is_success() {
                    let _ = slint::invoke_from_event_loop(move || { 
                        if let Some(u) = ui_toast.upgrade() { 
                            u.invoke_trigger_toast("Права администратора выданы".into()); 
                            u.invoke_open_profile(u.get_profile_id()); // <--- ИСПРАВЛЕНИЕ: Перенесли внутрь
                        } 
                    });
                }
            }
        });
    });

    let ui_admin2 = ui.as_weak();
    let token_admin2 = active_token.clone();
    
    ui.on_kick_member(move |un| {
        let ui_temp = ui_admin2.unwrap();
        let group_id = ui_temp.get_active_chat_username().to_string();
        let tok = token_admin2.lock().unwrap().clone();
        let ui_toast = ui_admin2.clone();
        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            let url = format!("https://193.164.155.130/groups/{}/admin_action", group_id.replace("#", "%23"));
            let payload = serde_json::json!({ "target_username": un.to_string(), "action": "kick" });
            
            if let Ok(res) = client.post(&url).header("Authorization", format!("Bearer {}", tok)).json(&payload).send() {
                if res.status().is_success() {
                    let _ = slint::invoke_from_event_loop(move || { 
                        if let Some(u) = ui_toast.upgrade() { 
                            u.invoke_trigger_toast("Пользователь исключен".into()); 
                            u.invoke_open_profile(u.get_profile_id()); // <--- ИСПРАВЛЕНИЕ: Перенесли внутрь
                        } 
                    });
                }
            }
        });
    });
    
    let ui_admin3 = ui.as_weak();
    let token_admin3 = active_token.clone();
    
    ui.on_mute_member(move |un| {
        let ui_temp = ui_admin3.unwrap();
        let group_id = ui_temp.get_active_chat_username().to_string();
        let tok = token_admin3.lock().unwrap().clone();
        let ui_toast = ui_admin3.clone();
        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            let url = format!("https://193.164.155.130/groups/{}/admin_action", group_id.replace("#", "%23"));
            // Мут по умолчанию на 60 минут
            let payload = serde_json::json!({ "target_username": un.to_string(), "action": "mute", "duration_mins": 60 });
            
            if let Ok(res) = client.post(&url).header("Authorization", format!("Bearer {}", tok)).json(&payload).send() {
                if res.status().is_success() {
                    let _ = slint::invoke_from_event_loop(move || { 
                        if let Some(u) = ui_toast.upgrade() { 
                            u.invoke_trigger_toast("Пользователь заглушен на час".into()); 
                            u.invoke_open_profile(u.get_profile_id()); // <--- ИСПРАВЛЕНИЕ: Перенесли внутрь
                        } 
                    });
                }
            }
        });
    });

    let db_invite_exist = db_conn.clone();
    let token_invite_exist = active_token.clone();
    let ui_invite_exist = ui.as_weak();

    ui.on_invite_to_existing_group(move |members_raw: slint::SharedString| {
        let ui_temp = ui_invite_exist.unwrap();
        let group_id = ui_temp.get_active_chat_username().to_string();
        let group_name = ui_temp.get_active_chat_display_name().to_string();
        let m_raw = members_raw.as_str();

        let members: Vec<String> = m_raw.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        if members.is_empty() || group_id.is_empty() { return; }

        let mut aes_key_b64 = String::new();
        if let Ok(conn) = db_invite_exist.lock() {
            aes_key_b64 = conn.query_row("SELECT aes_key FROM contacts WHERE username = ?1", rusqlite::params![group_id], |row| row.get(0)).unwrap_or_default();
        }
        if aes_key_b64.is_empty() { return; }

        let tok = token_invite_exist.lock().unwrap().clone();
        let ui_thread = ui_invite_exist.clone();
        let db_thread = db_invite_exist.clone(); // <--- ДОБАВЛЕНО ДЛЯ ЛОКАЛЬНОЙ БД

        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            let url = format!("https://193.164.155.130/groups/{}/add_members", group_id.replace("#", "%23"));
            let payload = serde_json::json!({ "members": members.clone() });

            if let Ok(res) = client.post(&url).header("Authorization", format!("Bearer {}", tok)).json(&payload).send() {
                if res.status().is_success() {
                    for member in &members { // <--- Берем по ссылке
                        // В этой функции нам не нужно пропускать себя, поэтому строчку с my_un_for_invite мы убрали
                        let encoded_member = member.replace("@", "%40");
                        let profile_url = format!("https://193.164.155.130/users/profile/{}", encoded_member);
                        
                        if let Ok(p_res) = client.get(&profile_url).header("Authorization", format!("Bearer {}", tok)).send() {
                            if let Ok(profile) = p_res.json::<serde_json::Value>() {
                                let pub_key_str = profile.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
                                if let Ok(receiver_pub_key) = rsa::RsaPublicKey::from_public_key_pem(pub_key_str) {
                                    // ИСПРАВЛЕНИЕ: Используем group_name
                                    let invite_payload = format!("SYS:GRP_INVITE|{}|{}|{}", group_id, group_name, aes_key_b64);
                                    let padding = rsa::Oaep::new::<sha2::Sha256>();
                                    if let Ok(encrypted_data) = receiver_pub_key.encrypt(&mut rand::rngs::OsRng, padding, invite_payload.as_bytes()) {
                                        let final_text = base64::engine::general_purpose::STANDARD.encode(encrypted_data);
                                        let req_body = serde_json::json!({ "receiver": member, "text": final_text });
                                        let _ = client.post("https://193.164.155.130/send").header("Authorization", format!("Bearer {}", tok)).json(&req_body).send();
                                    }
                                }
                            }
                        }

                        // СОХРАНЯЕМ ИНВАЙТ ЛОКАЛЬНО ДЛЯ ОТПРАВИТЕЛЯ
                        if let Ok(conn) = db_thread.lock() {
                            let contact_un = if member.starts_with('@') { member.clone() } else { format!("@{}", member) };
                            
                            // Ищем или создаем чат с этим пользователем
                            let chat_id: i32 = match conn.query_row("SELECT id FROM contacts WHERE username = ?1", rusqlite::params![&contact_un], |row| row.get(0)) {
                                Ok(id) => id,
                                Err(_) => {
                                    let _ = conn.execute("INSERT INTO contacts (username) VALUES (?1)", rusqlite::params![&contact_un]);
                                    conn.last_insert_rowid() as i32
                                }
                            };
                            
                            // ИСПРАВЛЕНИЕ: Используем group_name
                            let local_text = format!("INVITE:{}|{}|{}", group_id, group_name, aes_key_b64);
                            
                            let _ = conn.execute(
                                "INSERT INTO messages (chat_id, text, is_mine, status) VALUES (?1, ?2, 1, 2)", 
                                rusqlite::params![chat_id, local_text]
                            );
                        }
                    }

                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui_ui) = ui_thread.upgrade() {
                            ui_ui.invoke_trigger_toast("Приглашения успешно отправлены!".into());
                            // Обновляем список контактов слева, чтобы чат поднялся наверх
                            if let Ok(conn) = db_thread.lock() { refresh_contacts_list(&conn, &ui_ui); }
                            ui_ui.invoke_open_profile(ui_ui.get_profile_id());
                        }
                    });
                } else {
                    let status = res.status().to_string();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui_ui) = ui_thread.upgrade() { ui_ui.invoke_trigger_toast(format!("Ошибка сервера: {}", status).into()); }
                    });
                }
            }
        });
    });

    // --- ОБРАБОТЧИК КНОПКИ "+" (ДОБАВЛЕНИЕ УЧАСТНИКА) ---
    let ui_add_trigger = ui.as_weak();
    ui.on_trigger_add_member_to_group(move || {
        if let Some(ui_temp) = ui_add_trigger.upgrade() {
            ui_temp.set_new_group_members_input("".into());
            ui_temp.set_current_add_mode(3); // Режим 3: Пригласить в группу
            ui_temp.set_add_contact_open(true); // Открываем модальное окно
        }
    });

    // --- РАЗЖАЛОВАТЬ АДМИНА ---
    let ui_admin4 = ui.as_weak();
    let token_admin4 = active_token.clone();
    
    ui.on_demote_member(move |un| {
        let ui_temp = ui_admin4.unwrap();
        let group_id = ui_temp.get_active_chat_username().to_string();
        let tok = token_admin4.lock().unwrap().clone();
        let ui_toast = ui_admin4.clone();
        
        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            let url = format!("https://193.164.155.130/groups/{}/admin_action", group_id.replace("#", "%23"));
            let payload = serde_json::json!({ "target_username": un.to_string(), "action": "demote" });
            
            if let Ok(res) = client.post(&url).header("Authorization", format!("Bearer {}", tok)).json(&payload).send() {
                if res.status().is_success() {
                    let _ = slint::invoke_from_event_loop(move || { 
                        if let Some(u) = ui_toast.upgrade() { 
                            u.invoke_trigger_toast("Пользователь разжалован".into()); 
                            u.invoke_open_profile(u.get_profile_id()); // Автоматически обновляем список!
                        } 
                    });
                }
            }
        });
    });

    // --- СОХРАНЕНИЕ НАСТРОЕК УВЕДОМЛЕНИЙ ---
    let db_notif = db_conn.clone();
    ui.on_save_notification_mode(move |mode| {
        println!("[НАСТРОЙКИ] Попытка сохранить режим: {}", mode);
        if let Ok(conn) = db_notif.lock() {
            // Гарантируем, что профиль существует, чтобы UPDATE не падал в пустоту
            let _ = conn.execute("INSERT OR IGNORE INTO my_profile (id, username) VALUES (1, 'default')", []);
            
            match conn.execute("UPDATE my_profile SET notification_mode = ?1 WHERE id = 1", rusqlite::params![mode]) {
                Ok(rows) => println!("[БД] Настройки успешно обновлены (строк: {})", rows),
                Err(e) => println!("[ОШИБКА БД] Сбой сохранения режима: {}", e),
            }
        }
    });

    // --- ПЕРЕКЛЮЧЕНИЕ УВЕДОМЛЕНИЙ ДЛЯ КОНКРЕТНОГО ЧАТА ---
    let db_toggle_notif = db_conn.clone();
    let ui_toggle_notif = ui.as_weak();
    
    ui.on_toggle_chat_notification_mode(move |chat_id| {
        if chat_id == 0 { return; } // Если ID = 0, значит чат не выбран
        
        if let Ok(conn) = db_toggle_notif.lock() {
            // Ищем строго по ID чата, что на 100% исключает ошибки с @ или !
            let current_mode: i32 = conn.query_row(
                "SELECT notification_mode FROM contacts WHERE id = ?1", 
                rusqlite::params![chat_id], 
                |r| r.get(0)
            ).unwrap_or(0);
            
            // Переключаем по кругу: 0 -> 1 -> 2 -> 0
            let new_mode = (current_mode + 1) % 3;
            
            // Сохраняем новые настройки в базу данных
            let _ = conn.execute(
                "UPDATE contacts SET notification_mode = ?1 WHERE id = ?2", 
                rusqlite::params![new_mode, chat_id]
            );
            
            // Обновляем интерфейс
            if let Some(ui_ui) = ui_toggle_notif.upgrade() {
                // Если мы кликнули на чат, который сейчас открыт справа — обновляем иконку и там тоже
                if ui_ui.get_active_chat_id() == chat_id {
                    ui_ui.set_active_chat_notification_mode(new_mode);
                }
                // Перерисовываем левый список
                refresh_contacts_list(&conn, &ui_ui); 
            }
        }
    });

    // --- ПРЯМАЯ УСТАНОВКА РЕЖИМА ИЗ МОДАЛЬНОГО ОКНА ---
    let db_set_notif = db_conn.clone();
    let ui_set_notif = ui.as_weak();
    
    ui.on_set_chat_notification_mode(move |chat_id, mode| {
        if chat_id == 0 { return; } // Если чат не выбран, ничего не делаем
        
        if let Ok(conn) = db_set_notif.lock() {
            let _ = conn.execute(
                "UPDATE contacts SET notification_mode = ?1 WHERE id = ?2", 
                rusqlite::params![mode, chat_id]
            );
            
            // Сразу перерисовываем список контактов, чтобы иконка слева мгновенно обновилась
            if let Some(ui_ui) = ui_set_notif.upgrade() {
                refresh_contacts_list(&conn, &ui_ui); 
            }
        }
    });

    let token_gif = active_token.clone(); 
    let ui_handle_gif = ui_handle.clone();
    
    ui.on_load_gif_pack(move || {

        if let Some(ui_temp) = ui_handle_gif.upgrade() {
            if ui_temp.get_available_gifs().row_count() > 0 {
                return; // Гифки уже загружены, просто показываем панель!
            }
        }

        let tok = token_gif.lock().unwrap().clone();
        let ui_weak = ui_handle_gif.clone();

        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            let url = "https://193.164.155.130/gifs";

            if let Ok(res) = client.get(url).header("Authorization", format!("Bearer {}", tok)).send() {
                if res.status().is_success() {
                    if let Ok(json_list) = res.json::<Vec<serde_json::Value>>() {
                        let mut transfer_list = Vec::new();
                        for item in json_list {
                            let id = item["id"].as_str().unwrap_or("").to_string();
                            let name = item["name"].as_str().unwrap_or("").to_string();
                            transfer_list.push((id, name));
                        }

                        // 1. Создаем начальный список с пустыми квадратами
                        let ui_weak_init = ui_weak.clone();
                        let t_list_clone = transfer_list.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui_ui) = ui_weak_init.upgrade() {
                                let model = std::rc::Rc::new(slint::VecModel::default());
                                for (id, name) in t_list_clone {
                                    model.push(GifItemData { id: id.into(), name: name.into(), thumbnail: slint::Image::default() });
                                }
                                ui_ui.set_available_gifs(slint::ModelRc::from(model));
                                ui_ui.set_gifs_loaded(true);
                            }
                        });

                        // 2. Фоновый поток поочередно скачивает и вставляет миниатюры
                        let tok_dl = tok.clone();
                        std::thread::spawn(move || {
                            for (idx, (id, _name)) in transfer_list.into_iter().enumerate() {
                                let dl_url = format!("https://193.164.155.130/download_file/{}", id);
                                if let Ok(mut dl_res) = client.get(&dl_url).header("Authorization", format!("Bearer {}", tok_dl)).send() {
                                    let mut gif_bytes = Vec::new();
                                    if dl_res.read_to_end(&mut gif_bytes).is_ok() {
                                        let mut opts = gif::DecodeOptions::new();
                                        opts.set_color_output(gif::ColorOutput::RGBA);
                                        if let Ok(mut decoder) = opts.read_info(&gif_bytes[..]) {
                                            let gw = decoder.width() as u32;
                                            let gh = decoder.height() as u32;
                                            let mut screen = vec![0u8; (gw * gh * 4) as usize];
                                            
                                            // Достаем только первый кадр
                                            if let Ok(Some(frame)) = decoder.read_next_frame() {
                                                let fw = frame.width as u32;
                                                let fh = frame.height as u32;
                                                let fl = frame.left as u32;
                                                let ft = frame.top as u32;
                                                
                                                let mut frame_idx = 0;
                                                for y in 0..fh {
                                                    for x in 0..fw {
                                                        let screen_x = fl + x;
                                                        let screen_y = ft + y;
                                                        if screen_x < gw && screen_y < gh && frame_idx + 3 < frame.buffer.len() {
                                                            let screen_idx = ((screen_y * gw + screen_x) * 4) as usize;
                                                            let a = frame.buffer[frame_idx + 3];
                                                            if a > 0 {
                                                                screen[screen_idx] = frame.buffer[frame_idx];
                                                                screen[screen_idx + 1] = frame.buffer[frame_idx + 1];
                                                                screen[screen_idx + 2] = frame.buffer[frame_idx + 2];
                                                                screen[screen_idx + 3] = a;
                                                            }
                                                        }
                                                        frame_idx += 4;
                                                    }
                                                }
                                                
                                                let mut buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(gw, gh);
                                                buffer.make_mut_bytes().copy_from_slice(&screen);
                                                
                                                // ---> ГЕНЕРИРУЕМ BLURHASH ДЛЯ ГИФКИ <--
                                                if let Some(rgba_image) = image::RgbaImage::from_raw(gw, gh, screen.clone()) {
                                                    let small_img = image::DynamicImage::ImageRgba8(rgba_image).thumbnail(50, 50);
                                                    let (w, h) = small_img.dimensions();
                                                    if let Ok(hash) = blurhash::encode(4, 3, w, h, small_img.to_rgba8().as_raw()) {
                                                        GIF_BLURHASHES.lock().unwrap().insert(id.clone(), hash);
                                                    }
                                                }

                                                // УБРАЛИ СОЗДАНИЕ ИЗОБРАЖЕНИЯ ЗДЕСЬ. Буфер можно безопасно передавать.

                                                let ui_weak_update = ui_weak.clone();
                                                let _ = slint::invoke_from_event_loop(move || {
                                                    if let Some(ui_ui) = ui_weak_update.upgrade() {
                                                        let model_rc = ui_ui.get_available_gifs();
                                                        if let Some(model) = model_rc.as_any().downcast_ref::<slint::VecModel<GifItemData>>() {
                                                            if let Some(mut data) = model.row_data(idx) {
                                                                // СОЗДАЕМ ИЗОБРАЖЕНИЕ НАПРЯМУЮ В UI-ПОТОКЕ ИЗ БУФЕРА
                                                                data.thumbnail = slint::Image::from_rgba8(buffer); 
                                                                model.set_row_data(idx, data);
                                                            }
                                                        }
                                                    }
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });
    });

    // ==========================================
    // ЛОГИКА ЭМОДЗИ
    // ==========================================
    let ui_handle_emoji = ui_handle.clone();
    let db_emoji = db_conn.clone();
    
    ui.on_load_emojis(move || {
        let ui_temp = ui_handle_emoji.unwrap();
        let categories_model = std::rc::Rc::new(slint::VecModel::default());

        // 1. ЧИТАЕМ ИСТОРИЮ НЕДАВНИХ
        let mut recent_emojis = Vec::new();
        if let Ok(conn) = db_emoji.lock() {
            if let Ok(mut stmt) = conn.prepare("SELECT emoji FROM recent_emojis ORDER BY last_used DESC LIMIT 32") {
                if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                    for r in rows.flatten() { recent_emojis.push(r); }
                }
            }
        }

        if !recent_emojis.is_empty() {
            let mut recent_rows = Vec::new();
            for chunk in recent_emojis.chunks(8) {
                let row_strings: Vec<slint::SharedString> = chunk.iter().map(|e| e.as_str().into()).collect();
                recent_rows.push(slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(row_strings))));
            }
            categories_model.push(EmojiCategoryData {
                name: "🕒 Недавние".into(),
                icon: "🕒".into(),
                rows: slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(recent_rows))),
            });
        }

        // 2. ДОБАВЛЯЕМ ОСТАЛЬНЫЕ ЭМОДЗИ
        for group in emojis::Group::iter() {
            let (cat_name, cat_icon) = match group {
                emojis::Group::SmileysAndEmotion => ("Смайлы и эмоции", "😀"),
                emojis::Group::PeopleAndBody     => ("Люди и тело", "👋"),
                emojis::Group::AnimalsAndNature  => ("Животные и природа", "🐶"),
                emojis::Group::FoodAndDrink      => ("Еда и напитки", "🍔"),
                emojis::Group::TravelAndPlaces   => ("Путешествия", "✈️"),
                emojis::Group::Activities        => ("Активности", "⚽"),
                emojis::Group::Objects           => ("Предметы", "💡"),
                emojis::Group::Symbols           => ("Символы", "💖"),
                emojis::Group::Flags             => ("Флаги", "🏁"),
            };

            let mut rows_model = Vec::new();
            let emojis_in_group: Vec<_> = group.emojis().collect();

            for chunk in emojis_in_group.chunks(8) {
                let row_strings: Vec<slint::SharedString> = chunk.iter().map(|e| e.as_str().into()).collect();
                rows_model.push(slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(row_strings))));
            }

            categories_model.push(EmojiCategoryData {
                name: cat_name.into(),
                icon: cat_icon.into(),
                rows: slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(rows_model))),
            });
        }

        ui_temp.set_categorized_emojis(slint::ModelRc::from(categories_model));
    });

    let db_click_emj = db_conn.clone();
    ui.on_emoji_clicked(move |emoji| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        if let Ok(conn) = db_click_emj.lock() {
            let _ = conn.execute(
                "INSERT INTO recent_emojis (emoji, last_used) VALUES (?1, ?2) ON CONFLICT(emoji) DO UPDATE SET last_used = ?2", 
                rusqlite::params![emoji.as_str(), now]
            );
        }
    });

    // ==========================================
    // ЛОГИКА СТИКЕРПАКОВ (С ДОБАВЛЕНИЕМ ЧУЖИХ)
    // ==========================================
    let token_packs = active_token.clone(); 
    let ui_handle_packs = ui_handle.clone();
    let db_packs = db_conn.clone();
    
    ui.on_load_sticker_packs(move || {
        let tok = token_packs.lock().unwrap().clone();
        let ui_weak = ui_handle_packs.clone();
        let db_thread = db_packs.clone();

        std::thread::spawn(move || {
            let mut saved_packs = Vec::new();
            
            // 1. Читаем МОИ сохраненные паки из БД
            if let Ok(conn) = db_thread.lock() {
                if let Ok(mut stmt) = conn.prepare("SELECT pack_id, name FROM my_sticker_packs") {
                    if let Ok(rows) = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))) {
                        for r in rows.flatten() { saved_packs.push(r); }
                    }
                }
            }

            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_weak.upgrade() {
                    let categories_model = std::rc::Rc::new(slint::VecModel::default());

                    // 2. ВКЛАДКА "НЕДАВНИЕ" СТИКЕРЫ
                    let mut recent_stickers = Vec::new();
                    if let Ok(conn) = db_thread.lock() {
                        if let Ok(mut stmt) = conn.prepare("SELECT file_id, pack_id FROM recent_stickers ORDER BY last_used DESC LIMIT 16") {
                            if let Ok(rows) = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))) {
                                for r in rows.flatten() {
                                    let mut img_obj = slint::Image::default();
                                    let dl_dir = std::env::current_dir().unwrap().join("stickers");
                                    let file_path = dl_dir.join(format!("{}.webp", r.0));

                                    if let Ok(bytes) = std::fs::read(&file_path) {
                                        if let Ok(img) = image::load_from_memory(&bytes) {
                                            let rgba = img.into_rgba8();
                                            let mut buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(rgba.width(), rgba.height());
                                            buffer.make_mut_bytes().copy_from_slice(rgba.as_raw());
                                            img_obj = slint::Image::from_rgba8(buffer);
                                        }
                                    }
                                    recent_stickers.push(StickerData { file_id: r.0.into(), pack_id: r.1.into(), img: img_obj });
                                }
                            }
                        }
                    }

                    if !recent_stickers.is_empty() {
                        let mut rows_model = Vec::new();
                        for chunk in recent_stickers.chunks(4) {
                            rows_model.push(slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(chunk.to_vec()))));
                        }
                        categories_model.push(StickerPackData {
                            pack_id: "recent".into(),
                            name: "🕒 Недавние".into(),
                            icon: recent_stickers[0].img.clone(), 
                            rows: slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(rows_model))),
                        });
                    }

                    // 3. ДОБАВЛЯЕМ ТОЛЬКО СОХРАНЕННЫЕ ПАКИ
                    for (p_id, p_name) in saved_packs {
                        categories_model.push(StickerPackData {
                            pack_id: p_id.into(),
                            name: p_name.into(),
                            icon: slint::Image::default(), 
                            rows: slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::default())), 
                        });
                    }

                    ui_ui.set_categorized_stickers(slint::ModelRc::from(categories_model));
                    ui_ui.set_is_current_pack_saved(true);
                    
                    if ui_ui.get_categorized_stickers().row_count() > 0 {
                        let first_pack_id = ui_ui.get_categorized_stickers().row_data(0).unwrap().pack_id;
                        ui_ui.invoke_load_pack_stickers(first_pack_id);
                    }
                }
            });
        });
    });

    let token_stickers = active_token.clone(); 
    let ui_handle_stickers = ui_handle.clone();
    
    ui.on_load_pack_stickers(move |pack_id| {
        if pack_id == "recent" { return; } 
        let tok = token_stickers.lock().unwrap().clone();
        let ui_weak = ui_handle_stickers.clone();
        let pack_id_str = pack_id.to_string();

        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            let url = format!("https://193.164.155.130/stickers/{}", pack_id_str);
            
            if let Ok(res) = client.get(&url).header("Authorization", format!("Bearer {}", tok)).send() {
                if let Ok(json_list) = res.json::<Vec<serde_json::Value>>() {
                    let mut raw_stickers_data: Vec<(String, String, std::vec::Vec<u8>, u32, u32)> = Vec::new();
                    
                    for item in json_list {
                        let file_id = item["id"].as_str().unwrap_or("").to_string();
                        let mut rgba_bytes = Vec::new();
                        let mut w = 0; let mut h = 0;
                        
                        let dl_dir = std::env::current_dir().unwrap().join("stickers");
                        let _ = std::fs::create_dir_all(&dl_dir);
                        let file_path = dl_dir.join(format!("{}.webp", file_id));

                        if !file_path.exists() {
                            let dl_url = format!("https://193.164.155.130/download_file/{}", file_id);
                            if let Ok(mut dl_res) = client.get(&dl_url).header("Authorization", format!("Bearer {}", tok)).send() {
                                let mut bytes = Vec::new();
                                if dl_res.read_to_end(&mut bytes).is_ok() { let _ = std::fs::write(&file_path, &bytes); }
                            }
                        }

                        if let Ok(bytes) = std::fs::read(&file_path) {
                            if let Ok(img) = image::load_from_memory(&bytes) {
                                let rgba = img.into_rgba8();
                                w = rgba.width(); h = rgba.height();
                                rgba_bytes = rgba.into_raw(); 
                            }
                        }
                        raw_stickers_data.push((file_id, pack_id_str.clone(), rgba_bytes, w, h));
                    }

                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui_ui) = ui_weak.upgrade() {
                            let mut all_stickers = Vec::new();
                            for (file_id, pack_id, rgba_bytes, w, h) in raw_stickers_data {
                                let mut img_obj = slint::Image::default();
                                if w > 0 && h > 0 {
                                    let mut buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(w, h);
                                    buffer.make_mut_bytes().copy_from_slice(&rgba_bytes);
                                    img_obj = slint::Image::from_rgba8(buffer);
                                }
                                all_stickers.push(StickerData { file_id: file_id.into(), pack_id: pack_id.into(), img: img_obj });
                            }

                            let cat_model_rc = ui_ui.get_categorized_stickers();
                            if let Some(cat_model) = cat_model_rc.as_any().downcast_ref::<slint::VecModel<StickerPackData>>() {
                                for i in 0..cat_model.row_count() {
                                    if let Some(mut pack_data) = cat_model.row_data(i) {
                                        if pack_data.pack_id == pack_id_str {
                                            let mut rows_model = Vec::new();
                                            for chunk in all_stickers.chunks(4) {
                                                rows_model.push(slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(chunk.to_vec()))));
                                            }
                                            pack_data.rows = slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(rows_model)));
                                            if !all_stickers.is_empty() { pack_data.icon = all_stickers[0].img.clone(); }
                                            cat_model.set_row_data(i, pack_data);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
            }
        });
    });

    // --- ПРЕДПРОСМОТР ПАКА ПРИ КЛИКЕ ИЗ ЧАТА ---
    let ui_handle_preview_pack = ui_handle.clone();
    let db_preview_pack = db_conn.clone();
    
    ui.on_preview_sticker_pack(move |pack_id| {
        let ui_ui = ui_handle_preview_pack.unwrap();
        ui_ui.set_media_panel_open(true);
        
        if pack_id == "emojis" {
            ui_ui.set_media_panel_tab(1);
            ui_ui.invoke_load_emojis();
        } else {
            ui_ui.set_media_panel_tab(2);
            
            // Проверяем, добавлен ли этот пак к нам в БД
            let mut is_saved = false;
            if let Ok(conn) = db_preview_pack.lock() {
                let count: i32 = conn.query_row("SELECT COUNT(*) FROM my_sticker_packs WHERE pack_id = ?1", rusqlite::params![pack_id.as_str()], |r| r.get(0)).unwrap_or(0);
                is_saved = count > 0;
            }
            ui_ui.set_is_current_pack_saved(is_saved);

            let cat_model_rc = ui_ui.get_categorized_stickers();
            let mut target_idx = -1;
            
            if let Some(cat_model) = cat_model_rc.as_any().downcast_ref::<slint::VecModel<StickerPackData>>() {
                for i in 0..cat_model.row_count() {
                    if cat_model.row_data(i).unwrap().pack_id == pack_id {
                        target_idx = i as i32;
                        break;
                    }
                }
                
                // Если мы кликнули по чужому паку, которого нет в UI - создаем временную вкладку!
                if target_idx == -1 {
                    cat_model.push(StickerPackData {
                        pack_id: pack_id.clone().into(),
                        name: "Предпросмотр".into(),
                        icon: slint::Image::default(),
                        rows: slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::<slint::ModelRc<StickerData>>::default())),
                    });
                    target_idx = cat_model.row_count() as i32 - 1;
                }
            }
            
            ui_ui.set_active_sticker_pack(target_idx);
            ui_ui.invoke_load_pack_stickers(pack_id);
        }
    });

    // --- КНОПКА ДОБАВЛЕНИЯ ПАКА В ИСТОРИЮ ---
    let db_save_pack = db_conn.clone();
    let ui_handle_save_pack = ui_handle.clone();
    
    ui.on_save_current_pack(move || {
        let ui_ui = ui_handle_save_pack.unwrap();
        let idx = ui_ui.get_active_sticker_pack() as usize;
        let cat_model_rc = ui_ui.get_categorized_stickers();
        
        if let Some(cat_model) = cat_model_rc.as_any().downcast_ref::<slint::VecModel<StickerPackData>>() {
            if let Some(mut pack_data) = cat_model.row_data(idx) {
                let pack_id = pack_data.pack_id.to_string();
                let name = pack_data.name.to_string();
                
                if let Ok(conn) = db_save_pack.lock() {
                    let _ = conn.execute("INSERT OR REPLACE INTO my_sticker_packs (pack_id, name) VALUES (?1, ?2)", rusqlite::params![pack_id, name]);
                }
                
                // Переименовываем из "Предпросмотр" в нормальное имя (если сервер отдаст, или просто "Добавлен")
                pack_data.name = "Сохраненный пак".into();
                cat_model.set_row_data(idx, pack_data);
                
                ui_ui.set_is_current_pack_saved(true);
                ui_ui.invoke_trigger_toast("Стикерпак успешно добавлен!".into());
            }
        }
    });

    let token_create_pack = active_token.clone();
    let ui_handle_create_pack = ui_handle.clone();
    let db_create_pack = db_conn.clone();

    ui.on_create_sticker_pack(move |pack_name| {
        let name_str = pack_name.to_string();
        if name_str.trim().is_empty() { return; }

        let tok = token_create_pack.lock().unwrap().clone();
        let ui_weak = ui_handle_create_pack.clone();
        let db_thread = db_create_pack.clone();

        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            let res = client.post("https://193.164.155.130/stickers/pack")
                .header("Authorization", format!("Bearer {}", tok))
                .json(&serde_json::json!({ "name": name_str }))
                .send();

            if let Ok(r) = res {
                if r.status().is_success() {
                    if let Ok(json) = r.json::<serde_json::Value>() {
                        let pack_id = json["pack_id"].as_str().unwrap_or("").to_string();
                        // АВТОМАТИЧЕСКИ СОХРАНЯЕМ СВОЙ ПАК!
                        if let Ok(conn) = db_thread.lock() {
                            let _ = conn.execute("INSERT INTO my_sticker_packs (pack_id, name) VALUES (?1, ?2)", rusqlite::params![pack_id, name_str]);
                        }
                    }

                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui_ui) = ui_weak.upgrade() {
                            ui_ui.invoke_load_sticker_packs(); // Перезагружаем UI
                            ui_ui.invoke_trigger_toast("Стикерпак создан!".into());
                        }
                    });
                }
            }
        });
    });

    let token_upload_sticker = active_token.clone();
    let ui_handle_upload_sticker = ui_handle.clone();

    ui.on_upload_sticker_to_pack(move |pack_id| {
        #[cfg(not(target_os = "android"))]
        {
        let pack_id_str = pack_id.to_string();
        let tok = token_upload_sticker.lock().unwrap().clone();
        let ui_weak = ui_handle_upload_sticker.clone();

        std::thread::spawn(move || {
            if let Some(path) = rfd::FileDialog::new().add_filter("Изображения", &["png", "webp", "jpg"]).pick_file() {
                let file_name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
                
                if let Ok(bytes) = std::fs::read(&path) {
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    let encoded_name = urlencoding::encode(&file_name).to_string();
                    
                    let res = client.post(format!("https://193.164.155.130/stickers/upload/{}", pack_id_str))
                        .header("Authorization", format!("Bearer {}", tok))
                        .header("X-File-Name", encoded_name)
                        .body(bytes)
                        .send();

                    if let Ok(r) = res {
                        if r.status().is_success() {
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_weak.upgrade() {
                                    ui_ui.invoke_load_pack_stickers(pack_id_str.into());
                                    ui_ui.invoke_trigger_toast("Стикер добавлен!".into());
                                }
                            });
                        } else if r.status() == reqwest::StatusCode::OK {
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_weak.upgrade() { ui_ui.invoke_trigger_toast("Такой стикер уже есть!".into()); }
                            });
                        }
                    }
                }
            }
        });
    }
    });

    let ui_handle_send_sticker = ui_handle.clone();
    let token_send_sticker = active_token.clone(); 
    let db_send_sticker = db_conn.clone(); // <--- ДОБАВЛЕНО ДЛЯ ИСТОРИИ

    ui.on_send_sticker(move |pack_id, file_id| {
        let raw_payload = format!("STICKER:{}:{}", pack_id, file_id);
        let fid = file_id.to_string();
        let tok = token_send_sticker.lock().unwrap().clone();
        let ui_weak_inner = ui_handle_send_sticker.clone(); 
        
        // СОХРАНЯЕМ В ИСТОРИЮ НЕДАВНИХ
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        if let Ok(conn) = db_send_sticker.lock() {
            let _ = conn.execute("INSERT INTO recent_stickers (file_id, pack_id, last_used) VALUES (?1, ?2, ?3) ON CONFLICT(file_id) DO UPDATE SET last_used = ?3", rusqlite::params![fid, pack_id.as_str(), now]);
        }

        std::thread::spawn(move || {
            let dl_dir = std::env::current_dir().unwrap().join("stickers");
            let _ = std::fs::create_dir_all(&dl_dir);
            let file_path = dl_dir.join(format!("{}.webp", fid));
            
            if !file_path.exists() {
                let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                let dl_url = format!("https://193.164.155.130/download_file/{}", fid);
                if let Ok(mut res) = client.get(&dl_url).header("Authorization", format!("Bearer {}", tok)).send() {
                    let mut bytes = Vec::new();
                    if res.read_to_end(&mut bytes).is_ok() { let _ = std::fs::write(file_path, bytes); }
                }
            }
            
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_weak_inner.upgrade() { 
                    ui_ui.invoke_send_message(raw_payload.into());
                }
            });
        });
    });
    

    let token_for_upload = active_token.clone();
    let ui_handle_upload = ui_handle.clone();

    ui.on_upload_custom_gif(move || {
        #[cfg(not(target_os = "android"))]
        {
        let tok = token_for_upload.lock().unwrap().clone();
        let ui_weak = ui_handle_upload.clone();

        // Открываем диалог выбора файла (rfd блокирует поток, поэтому делаем тут)
        if let Some(path) = rfd::FileDialog::new().add_filter("GIF Анимация", &["gif"]).pick_file() {
            let file_name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
            
            if let Ok(bytes) = std::fs::read(&path) {
                // Если файл прочитан, запускаем фоновый поток для отправки
                std::thread::spawn(move || {
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    let encoded_name = urlencoding::encode(&file_name).to_string();
                    
                    let res = client.post("https://193.164.155.130/upload_gif") // Твой IP сервера
                        .header("Authorization", format!("Bearer {}", tok))
                        .header("X-File-Name", encoded_name)
                        .body(bytes)
                        .send();

                    if let Ok(r) = res {
                        if r.status().is_success() {
                            println!("[GIF] Новая гифка успешно загружена!");
                            // Заставляем интерфейс стереть старый список и загрузить новый
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui_ui) = ui_weak.upgrade() {
                                    // Очищаем текущие гифки
                                    ui_ui.set_available_gifs(slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::default())));
                                    // Запускаем скачивание обновленного пака
                                    ui_ui.invoke_load_gif_pack();
                                }
                            });
                        } else {
                            println!("[GIF] Ошибка сервера при загрузке: {}", r.text().unwrap_or_default());
                        }
                    }
                });
            }
        }
    }
    });

    let my_un_gif = active_username.clone(); // В твоем коде это active_username
    let token_gif_send = active_token.clone();
    let ui_handle_send_gif = ui_handle.clone(); // Клон для этого блока

    ui.on_send_gif(move |gif_id, gif_name| {
        let ui_temp = ui_handle_send_gif.unwrap();
        println!("[GIF] Отправка GIF: {}", gif_name);
        
        // Достаем готовый BlurHash из памяти
        let b_hash = GIF_BLURHASHES.lock().unwrap().get(gif_id.as_str()).cloned().unwrap_or_default();
        // Пакуем всё вместе: ID, Мыло, Имя
        let raw_payload = format!("UNLOADED_GIF:{}:{}|FILENAME|{}", gif_id, b_hash, gif_name);

        let ui_weak_inner = ui_handle_send_gif.clone(); 
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui_ui) = ui_weak_inner.upgrade() { 
                // Отправляем НАПРЯМУЮ в сеть, чтобы собеседник тоже это увидел!
                ui_ui.invoke_send_message(raw_payload.into());
            }
        });
    });

    // --- ГЛОБАЛЬНЫЙ ТАЙМЕР АНИМАЦИИ (ПЛЕЕР GIF) ---
    let ui_timer_handle = ui_handle.clone();
    let anim_timer = slint::Timer::default();
    
    anim_timer.start(slint::TimerMode::Repeated, std::time::Duration::from_millis(100), move || {
        let ui_weak = ui_timer_handle.clone();
        
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui_ui) = ui_weak.upgrade() {
                let model_rc = ui_ui.get_current_messages();
                if model_rc.row_count() == 0 { return; }
                
                let frames_lock = GIF_FRAMES.lock().unwrap();
                let mut state_lock = GIF_ANIMATION_STATE.lock().unwrap();
                
                if let Some(model) = model_rc.as_any().downcast_ref::<VecModel<MessageData>>() {
                    for i in 0..model.row_count() {
                        if let Some(mut msg_data) = model.row_data(i) {
                            let id = msg_data.id;
                            if frames_lock.contains_key(&id) && state_lock.contains_key(&id) {
                                let frames = frames_lock.get(&id).unwrap();
                                let mut current_idx = *state_lock.get(&id).unwrap();
                                
                                current_idx = (current_idx + 1) % frames.len();
                                *state_lock.get_mut(&id).unwrap() = current_idx;
                                
                                // 1. Создаем картинку
                                let new_img = slint::Image::from_rgba8(frames[current_idx].clone());
                                
                                // 2. СНАЧАЛА меняем данные внутри структуры
                                msg_data.image_content = new_img.clone();
                                
                                // 3. ЗАТЕМ сохраняем структуру в модель (здесь msg_data "уходит")
                                model.set_row_data(i, msg_data);
                                
                                // 4. Обновляем полноэкранную картинку, если она открыта
                                // (Здесь мы используем new_img, а не msg_data, поэтому всё безопасно)
                                if ui_ui.get_is_fullscreen_image_open() && ui_ui.get_fullscreen_image_id() == id {
                                    ui_ui.set_fullscreen_image(new_img);
                                }
                            }
                        }
                    }
                }
            }
        });
    });

    // --- 1. ОТПРАВКА ВИДЕО ---
    let ui_handle_vid = ui_handle.clone();
    let token_vid = active_token.clone();
    
    ui.on_attach_video(move || {
        #[cfg(not(target_os = "android"))]
        {
        let tok = token_vid.lock().unwrap().clone();
        let ui_weak = ui_handle_vid.clone();

        if let Some(path) = rfd::FileDialog::new().add_filter("Видео", &["mp4", "avi", "mov", "mkv"]).pick_file() {
            // ПРОВЕРКА НА 150 МБ!
            if let Ok(metadata) = std::fs::metadata(&path) {
                if metadata.len() > 150 * 1024 * 1024 {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui_ui) = ui_weak.upgrade() {
                            ui_ui.invoke_trigger_toast("Видео слишком большое! Максимум 150 МБ.".into());
                        }
                    });
                    return;
                }
            }

            let file_name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
            
            if let Ok(bytes) = std::fs::read(&path) {
                let ui_weak_thread = ui_weak.clone();
                std::thread::spawn(move || {
                    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                    let encoded_name = urlencoding::encode(&file_name).to_string();
                    
                    // Загружаем видео через стандартный файловый роут сервера
                    let res = client.post("https://193.164.155.130/upload_file")
                        .header("Authorization", format!("Bearer {}", tok))
                        .header("X-File-Name", encoded_name)
                        .body(bytes)
                        .send();

                    if let Ok(r) = res {
                        if r.status().is_success() {
                            if let Ok(json) = r.json::<serde_json::Value>() {
                                if let Some(file_id) = json["file_id"].as_str() {
                                    // Пакуем в наш специальный тег для видео
                                    let raw_payload = format!("UNLOADED_VIDEO:{}|FILENAME|{}", file_id, file_name);
                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(ui_ui) = ui_weak_thread.upgrade() {
                                            ui_ui.invoke_send_message(raw_payload.into());
                                        }
                                    });
                                }
                            }
                        }
                    }
                });
            }
        }
    }
    });

    // --- 2. СКАЧИВАНИЕ ВИДЕО ---
    let token_dl_vid = active_token.clone();
    let ui_handle_dl_vid = ui_handle.clone();
    let db_dl_vid = db_conn.clone();

    ui.on_download_video(move |msg_id, raw_data, file_name| {
        let tok = token_dl_vid.lock().unwrap().clone();
        let ui_weak = ui_handle_dl_vid.clone();
        let db_thread = db_dl_vid.clone();
        
        let raw_str = raw_data.to_string();
        let fname = file_name.to_string();

        if let Ok(conn) = db_thread.lock() {
            let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![format!("LOADING_VIDEO:0.0 / 0.0 МБ|{}", raw_str), msg_id]);
        }
        if let Some(ui_ui) = ui_weak.upgrade() { ui_ui.invoke_open_chat(ui_ui.get_active_chat_id()); }

        std::thread::spawn(move || {
            let file_id = raw_str.split('|').next().unwrap_or(&raw_str);
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            let dl_url = format!("https://193.164.155.130/download_file/{}", file_id);
            
            if let Ok(mut res) = client.get(&dl_url).header("Authorization", format!("Bearer {}", tok)).send() {
                if res.status().is_success() {
                    let total_size = res.content_length().unwrap_or(0);
                    let mut vid_bytes = Vec::new();
                    let mut downloaded = 0;
                    let mut last_reported = -1.0;
                    let mut buffer = [0u8; 16384];
                    
                    loop {
                        match res.read(&mut buffer) {
                            Ok(0) => break,
                            Ok(n) => {
                                vid_bytes.extend_from_slice(&buffer[..n]);
                                downloaded += n as u64;
                                let curr_mb = downloaded as f64 / 1_048_576.0;
                                
                                if curr_mb >= last_reported + 0.5 { // Обновляем каждые 500 КБ для видео
                                    last_reported = curr_mb;
                                    let prog = if total_size > 0 {
                                        format!("{:.1} / {:.1} МБ", curr_mb, total_size as f64 / 1_048_576.0)
                                    } else {
                                        format!("{:.1} МБ...", curr_mb)
                                    };
                                    if let Ok(conn) = db_thread.lock() {
                                        let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![format!("LOADING_VIDEO:{}|{}", prog, raw_str), msg_id]);
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }

                    // Сохраняем видео на диск
                    let dl_dir = std::env::current_dir().unwrap().join("downloads");
                    let _ = std::fs::create_dir_all(&dl_dir);
                    let file_path = dl_dir.join(&fname);
                    
                    if std::fs::write(&file_path, vid_bytes).is_ok() {
                        let path_str = file_path.to_string_lossy().to_string();
                        if let Ok(conn) = db_thread.lock() {
                            let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![format!("VIDEO_DOWNLOADED:{}", path_str), msg_id]);
                        }
                    }
                }
            }
            let _ = slint::invoke_from_event_loop(move || { if let Some(ui_ui) = ui_weak.upgrade() { ui_ui.invoke_open_chat(ui_ui.get_active_chat_id()); } });
        });
    });

    // --- 3. ВСТРОЕННЫЙ ВИДЕОПЛЕЕР (GStreamer) ---
    let ui_handle_play = ui_handle.clone();
    
    ui.on_play_video(move |msg_id, path| {
        #[cfg(not(target_os = "android"))]
        {
        let ui_weak = ui_handle_play.clone();
        let filepath = path.to_string();
        let value = ui_handle_play.clone();

        std::thread::spawn(move || {
            let uri = glib::filename_to_uri(&filepath, None).expect("Ошибка создания URI");
            let pipeline = gstreamer::ElementFactory::make("playbin").property("uri", uri).build().unwrap();

            let appsink = gstreamer_app::AppSink::builder()
                .caps(&gstreamer_video::VideoCapsBuilder::new().format(gstreamer_video::VideoFormat::Rgba).build())
                .build();

            pipeline.set_property("video-sink", &appsink);
            ACTIVE_VIDEOS.lock().unwrap().insert(msg_id, pipeline.clone());

            // Клонируем пайплайн специально для коллбэка, чтобы считывать время
            let pipeline_for_sink = pipeline.clone();

            appsink.set_callbacks(
                gstreamer_app::AppSinkCallbacks::builder()
                    .new_sample(move |sink| {
                        let sample = sink.pull_sample().map_err(|_| gstreamer::FlowError::Eos)?;
                        let buffer = sample.buffer().ok_or_else(|| gstreamer::FlowError::Error)?;
                        let caps = sample.caps().ok_or_else(|| gstreamer::FlowError::Error)?;
                        let info = gstreamer_video::VideoInfo::from_caps(caps).map_err(|_| gstreamer::FlowError::Error)?;

                        let map = buffer.map_readable().map_err(|_| gstreamer::FlowError::Error)?;
                        let mut pixel_buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(info.width() as u32, info.height() as u32);
                        pixel_buffer.make_mut_bytes().copy_from_slice(map.as_slice());

                        // --- ВЫЧИСЛЕНИЕ ВРЕМЕНИ ВИДЕО ---
                        let mut progress = 0.0;
                        let mut time_str = String::new();
                        
                        if let (Some(pos), Some(dur)) = (
                            pipeline_for_sink.query_position::<gstreamer::ClockTime>(),
                            pipeline_for_sink.query_duration::<gstreamer::ClockTime>()
                        ) {
                            let pos_s = pos.seconds();
                            let dur_s = dur.seconds();
                            progress = pos_s as f32 / dur_s.max(1) as f32;
                            time_str = format!("{:02}:{:02} / {:02}:{:02}", pos_s / 60, pos_s % 60, dur_s / 60, dur_s % 60);
                        }

                        let ui_update = ui_weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui_ui) = ui_update.upgrade() {
                                let new_img = slint::Image::from_rgba8(pixel_buffer);

                                // ОБНОВЛЯЕМ ПОЛНОЦЕННЫЙ ПЛЕЕР (С КАДРОМ, ТАЙМЕРОМ И ПОЛЗУНКОМ)
                                if ui_ui.get_is_fullscreen_image_open() && ui_ui.get_fullscreen_image_id() == msg_id {
                                    ui_ui.set_fullscreen_image(new_img.clone());
                                    if !time_str.is_empty() {
                                        ui_ui.set_fullscreen_video_time(time_str.into());
                                        ui_ui.set_fullscreen_video_progress(progress);
                                    }
                                }

                                // ОБНОВЛЯЕМ МАЛЕНЬКИЙ ПЛЕЕР В ЧАТЕ
                                let model_rc = ui_ui.get_current_messages();
                                if let Some(model) = model_rc.as_any().downcast_ref::<slint::VecModel<MessageData>>() {
                                    for i in 0..model.row_count() {
                                        if let Some(mut msg_data) = model.row_data(i) {
                                            if msg_data.id == msg_id {
                                                msg_data.image_content = new_img.clone(); 
                                                msg_data.is_playing_video = true;
                                                model.set_row_data(i, msg_data);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        });
                        Ok(gstreamer::FlowSuccess::Ok)
                    }).build(),
            );

            let _ = pipeline.set_state(gstreamer::State::Playing);

            let bus = pipeline.bus().unwrap();
            for msg in bus.iter_timed(gstreamer::ClockTime::NONE) {
                use gstreamer::MessageView;
                match msg.view() {
                    MessageView::Eos(..) | MessageView::Error(..) => break,
                    _ => (),
                }
            }

            // ВИДЕО ЗАКОНЧИЛОСЬ
            let _ = pipeline.set_state(gstreamer::State::Null);
            ACTIVE_VIDEOS.lock().unwrap().remove(&msg_id); // Удаляем из памяти
            
            let ui_weak_end = value.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_weak_end.upgrade() {
                    let model_rc = ui_ui.get_current_messages();
                    if let Some(model) = model_rc.as_any().downcast_ref::<slint::VecModel<MessageData>>() {
                        for i in 0..model.row_count() {
                            if let Some(mut msg_data) = model.row_data(i) {
                                if msg_data.id == msg_id {
                                    msg_data.is_playing_video = false;
                                    msg_data.is_paused_video = false;
                                    model.set_row_data(i, msg_data);
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        });
    }
    });

    // --- ПАУЗА / ПЛЕЙ (ИСПРАВЛЕННАЯ БЕЗ ЗАВИСАНИЯ) ---
    let ui_handle_pause = ui_handle.clone();
    ui.on_toggle_pause_video(move |msg_id| {
        #[cfg(not(target_os = "android"))]
        {
        if let Some(pipeline) = ACTIVE_VIDEOS.lock().unwrap().get(&msg_id) {
            let state = pipeline.current_state(); // МГНОВЕННОЕ ЧТЕНИЕ СОСТОЯНИЯ БЕЗ ОЖИДАНИЯ
            let mut is_paused = false;
            
            if state == gstreamer::State::Playing {
                let _ = pipeline.set_state(gstreamer::State::Paused);
                is_paused = true;
            } else if state == gstreamer::State::Paused || state == gstreamer::State::Ready {
                let _ = pipeline.set_state(gstreamer::State::Playing);
                is_paused = false;
            }
            
            let ui_weak = ui_handle_pause.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_weak.upgrade() {
                    // Обновляем кнопку в фуллскрине
                    if ui_ui.get_is_fullscreen_image_open() && ui_ui.get_fullscreen_image_id() == msg_id {
                        ui_ui.set_is_fullscreen_video_paused(is_paused);
                    }
                    
                    // Обновляем кнопку в чате
                    let model_rc = ui_ui.get_current_messages();
                    if let Some(model) = model_rc.as_any().downcast_ref::<slint::VecModel<MessageData>>() {
                        for i in 0..model.row_count() {
                            if let Some(mut msg_data) = model.row_data(i) {
                                if msg_data.id == msg_id {
                                    msg_data.is_paused_video = is_paused;
                                    model.set_row_data(i, msg_data);
                                    break;
                                }
                            }
                        }
                    }
                }
            });
        }
    }
    });

    // --- ОТКРЫТИЕ НА ВЕСЬ ЭКРАН (ИНИЦИАЛИЗАЦИЯ ПЛЕЕРА) ---
    let ui_handle_fs = ui_handle.clone();
    ui.on_open_fullscreen_video(move |msg_id| {
        let ui_ui = ui_handle_fs.unwrap();
        ui_ui.set_fullscreen_image_id(msg_id);
        
        // Сбрасываем ползунки в 0 перед показом
        ui_ui.set_fullscreen_video_progress(0.0);
        ui_ui.set_fullscreen_video_time("00:00 / 00:00".into());


        #[cfg(not(target_os = "android"))]
        {
        // Подхватываем статус паузы
        if let Some(pipeline) = ACTIVE_VIDEOS.lock().unwrap().get(&msg_id) {
            ui_ui.set_is_fullscreen_video_paused(pipeline.current_state() != gstreamer::State::Playing);
        }
    }
        let model_rc = ui_ui.get_current_messages();
        if let Some(model) = model_rc.as_any().downcast_ref::<slint::VecModel<MessageData>>() {
            
            // ---> ИСПРАВЛЕНИЕ: ВЕРНУЛИ ЦИКЛ НА МЕСТО <---
            for i in 0..model.row_count() {
                if let Some(msg_data) = model.row_data(i) {
                    if msg_data.id == msg_id {
                        
                        // --- НОВАЯ ЛОГИКА ТЕЛЕГРАМА ДЛЯ СТИКЕРОВ ---
                        if msg_data.raw_data.as_str().starts_with("STICKER:") {
                            let parts: Vec<&str> = msg_data.raw_data.as_str().split(':').collect();
                            if parts.len() >= 3 {
                                let pack_id = parts[1];
                                // Открываем панель стикеров
                                ui_ui.invoke_preview_sticker_pack(pack_id.into());
                                // return прервет выполнение, и черный экран (фуллскрин) не откроется!
                                return; 
                            }
                        }

                        // --- СТАРАЯ ЛОГИКА ДЛЯ ФОТОГРАФИЙ И ВИДЕО ---
                        ui_ui.set_fullscreen_image(msg_data.image_content.clone());
                        break;
                    }
                }
            } // <-- ЗАКРЫЛИ ЦИКЛ
        }
        ui_ui.set_is_fullscreen_image_open(true);
    });

    // --- ЛОГИКА ПЕРЕМОТКИ (СКАЧОК ПО ВРЕМЕНИ) ---
    let ui_handle_seek = ui_handle.clone();
    ui.on_seek_fullscreen_video(move |percent| {
        #[cfg(not(target_os = "android"))]
        {
        let ui_ui = ui_handle_seek.unwrap();
        let msg_id = ui_ui.get_fullscreen_image_id();
        
        if let Some(pipeline) = ACTIVE_VIDEOS.lock().unwrap().get(&msg_id) {
            if let Some(duration) = pipeline.query_duration::<gstreamer::ClockTime>() {
                // Считаем на какую наносекунду мы прыгаем
                let target_ns = (duration.nseconds() as f64 * percent as f64) as u64;
                let target_time = gstreamer::ClockTime::from_nseconds(target_ns);
                
                // FLUSH очищает старые кадры, KEY_UNIT прыгает к ближайшему ключевому кадру (быстрее и без артефактов)
                let _ = pipeline.seek_simple(gstreamer::SeekFlags::FLUSH | gstreamer::SeekFlags::KEY_UNIT, target_time);
            }
        }
    }
    });

    // ==========================================
    // КОНТЕКСТНОЕ МЕНЮ СООБЩЕНИЙ
    // ==========================================
    
    let ui_handle_del = ui_handle.clone();
    let db_del = db_conn.clone();
    let value = active_token.clone();

    ui.on_action_delete_msg(move |msg_id| {
        let tok = value.lock().unwrap().clone();
        let mut server_msg_id = 0;
        
        // 1. Узнаем серверный ID и удаляем локально
        if let Ok(conn) = db_del.lock() {
            server_msg_id = conn.query_row("SELECT IFNULL(server_id, 0) FROM messages WHERE id = ?1", rusqlite::params![msg_id], |row| row.get(0)).unwrap_or(0);
            let _ = conn.execute("DELETE FROM messages WHERE id = ?1", rusqlite::params![msg_id]);
        }
        
        // 2. Мгновенно обновляем наш интерфейс
        let ui_weak = ui_handle_del.clone();
        let db_thread = db_del.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui_ui) = ui_weak.upgrade() {
                let current_chat = ui_ui.get_active_chat_id();
                if let Ok(conn) = db_thread.lock() {
                    let search_q = ui_ui.get_chat_search_query().to_string();
                    let messages = load_chat_messages_from_db(&conn, current_chat, &search_q, ui_ui.get_is_showing_files());

                    let mut pinned_list = Vec::new();
                        for msg in &messages { 
                            if msg.is_pinned { pinned_list.push(msg.clone()); } 
                        }
                        ui_ui.set_pinned_messages(slint::ModelRc::from(std::rc::Rc::new(slint::VecModel::from(pinned_list))));

                    let messages_model = std::rc::Rc::new(slint::VecModel::<MessageData>::default());
                    for msg in messages { messages_model.push(msg); }
                    ui_ui.set_current_messages(messages_model.into());
                    refresh_contacts_list(&conn, &ui_ui);
                }
            }
        });

        // 3. Отправляем приказ серверу (чтобы удалилось у собеседника)
        if server_msg_id != 0 {
            std::thread::spawn(move || {
                let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
                let _ = client.post("https://193.164.155.130/messages/delete")
                    .header("Authorization", format!("Bearer {}", tok))
                    .json(&serde_json::json!({ "message_id": server_msg_id }))
                    .send();
            });
        }
    });

    let ui_handle_edit = ui.as_weak();
    let db_edit = db_conn.clone();
    
    ui.on_action_edit_msg(move |msg_id| {
        let ui = ui_handle_edit.unwrap();
        if let Ok(conn) = db_edit.lock() {
            // Достаем оригинальный текст для поля ввода
            if let Ok(text_raw) = conn.query_row("SELECT text FROM messages WHERE id = ?1", rusqlite::params![msg_id], |row| row.get::<_, String>(0)) {
                // Если сообщение с картинкой, вырезаем системный код
                let parts: Vec<&str> = text_raw.split("|CAPTION|").collect();
                let clean_text = if parts.len() > 1 { parts[1].to_string() } else { parts[0].to_string() };
                
                ui.set_current_input(clean_text.into());
                ui.set_editing_msg_id(msg_id);
            }
        }
    });

    // ==============================================================
    // ФУНКЦИЯ РЕДАКТИРОВАНИЯ СООБЩЕНИЙ
    // ==============================================================
    let ui_handle_send_edit = ui.as_weak();
    let db_send_edit = db_conn.clone();
    let token_send_edit = active_token.clone();
    
    ui.on_send_edit_message(move |new_text| {
        let ui = ui_handle_send_edit.unwrap();
        let msg_id = ui.get_editing_msg_id();
        let display_text = new_text.trim().to_string();
        let receiver_username = ui.get_active_chat_username().to_string();
        let tok = token_send_edit.lock().unwrap().clone();
        
        if msg_id == -1 || display_text.is_empty() { return; }
        
        let server_msg_id: i32;
        if let Ok(conn) = db_send_edit.lock() {
            server_msg_id = conn.query_row("SELECT IFNULL(server_id, 0) FROM messages WHERE id = ?1", rusqlite::params![msg_id], |row| row.get(0)).unwrap_or(0);
            
            // 1. Мгновенно обновляем локальную БД
            let _ = conn.execute("UPDATE messages SET text = ?1, is_edited = 1 WHERE id = ?2", rusqlite::params![display_text, msg_id]);
        } else { return; }

        ui.invoke_open_chat(ui.get_active_chat_id()); // Перерисовываем чат сразу
        ui.set_editing_msg_id(-1); // Сбрасываем интерфейс
        
        if server_msg_id == 0 { return; } // Если сервер не знает про это сообщение, дальше не идем

        let db_thread = db_send_edit.clone();

        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            let mut final_text = String::new();
            
            if receiver_username.starts_with('#') {
                // ДЛЯ ГРУПП КЛЮЧ ЕСТЬ В БД (aes_key)
                if let Ok(conn) = db_thread.lock() {
                    let aes_key_b64: String = conn.query_row("SELECT aes_key FROM contacts WHERE username = ?1", rusqlite::params![receiver_username], |row| row.get(0)).unwrap_or_default();
                    if !aes_key_b64.is_empty() {
                        if let Ok(key_bytes) = BASE64.decode(aes_key_b64) {
                            let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
                            let mut nonce_bytes = [0u8; 12];
                            rand::thread_rng().fill(&mut nonce_bytes);
                            if let Ok(encrypted_data) = cipher.encrypt(Nonce::from_slice(&nonce_bytes), display_text.as_bytes()) {
                                let mut payload = nonce_bytes.to_vec();
                                payload.extend(encrypted_data);
                                final_text = format!("GRP_MSG:{}", BASE64.encode(payload));
                            }
                        }
                    }
                }
            } else if receiver_username.starts_with('!') {
                // ДЛЯ КАНАЛОВ ПРОСТО BASE64
                final_text = BASE64.encode(display_text.as_bytes());
            } else {
                // ИСПРАВЛЕНИЕ ДЛЯ ЛИЧНЫХ ЧАТОВ: Запрашиваем публичный ключ с сервера!
                let encoded_receiver = receiver_username.replace("@", "%40");
                let url = format!("https://193.164.155.130/users/profile/{}", encoded_receiver);
                
                if let Ok(res) = client.get(&url).header("Authorization", format!("Bearer {}", tok)).send() {
                    if let Ok(profile) = res.json::<serde_json::Value>() {
                        if let Some(pub_key) = profile.get("public_key").and_then(|v| v.as_str()) {
                            if !pub_key.is_empty() && pub_key != "TEST_KEY" {
                                if let Ok(receiver_pub_key) = rsa::RsaPublicKey::from_public_key_pem(pub_key) {
                                    if let Ok(encrypted_data) = receiver_pub_key.encrypt(&mut rand::rngs::OsRng, rsa::Oaep::new::<sha2::Sha256>(), display_text.as_bytes()) {
                                        final_text = BASE64.encode(encrypted_data);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            
            // 3. Отправляем готовый текст на сервер
            if !final_text.is_empty() {
                let _ = client.post("https://193.164.155.130/messages/edit")
                    .header("Authorization", format!("Bearer {}", tok))
                    .json(&serde_json::json!({ "message_id": server_msg_id, "new_text": final_text }))
                    .send();
            } else {
                println!("ОШИБКА: Не удалось зашифровать текст для редактирования!");
            }
        });
    });

    let ui_handle_reply = ui.as_weak();
ui.on_action_reply_msg(move |local_id, sender, text| {
    let ui = ui_handle_reply.unwrap();
    ui.set_replying_to_local_id(local_id);
    ui.set_replying_to_sender(sender);
    
    // Чистим текст для превью с помощью функции из main.rs
    ui.set_replying_to_text(format_preview_message(text.as_str()).into());
    ui.set_editing_msg_id(-1); // Выключаем режим редактирования, если он был
});

let ui_handle_scroll_reply = ui.as_weak();
let db_scroll_reply = db_conn.clone();
ui.on_scroll_to_message_by_local_id(move |target_id| {
    let ui = ui_handle_scroll_reply.unwrap();
    let chat_id = ui.get_active_chat_id();
    if chat_id == 0 || target_id == 0 { return; }

    // 1. ВКЛЮЧАЕМ ПОДСВЕТКУ В SLINT!
    ui.set_highlighted_msg_id(target_id);

    // 2. Ставим таймер: через 1500 мс (1.5 сек) выключаем подсветку
    let ui_timer = ui_handle_scroll_reply.clone();
    slint::Timer::single_shot(std::time::Duration::from_millis(1500), move || {
        if let Some(ui) = ui_timer.upgrade() {
            ui.set_highlighted_msg_id(-1);
        }
    });
    
    // 3. Находим координаты и скроллим
    if let Ok(conn) = db_scroll_reply.lock() {
        let messages = load_chat_messages_from_db(&conn, chat_id, "", ui.get_is_showing_files());
        let mut target_y = -1.0;
        let mut current_y = 20.0;
        
        for msg in messages { 
            if msg.id == target_id && target_y < 0.0 { target_y = current_y; }
            let mut h = 60.0;
            if msg.is_image { h = 260.0; }
            else if msg.is_unloaded_image || msg.is_loading_image { h = 130.0; }
            else if msg.is_file || msg.is_unloaded_file || msg.is_loading_file { h = 70.0; }
            else { h = 50.0 + (msg.text.chars().count() as f32 / 40.0) * 20.0; }
            current_y += h + 10.0;
        }
        
        if target_y >= 0.0 {
            let mut final_y = target_y - 50.0; // Слегка отступаем наверх, чтобы было лучше видно
            if final_y < 0.0 { final_y = 0.0; }
            ui.invoke_scroll_to_y(final_y);
        }
    }
});

let ui_toggle_fw = ui.as_weak();
    ui.on_toggle_forward_contact(move |username| {
        let ui = ui_toggle_fw.unwrap();
        let mut current_list = ui.get_forward_selected_usernames().to_string();
        let un = username.to_string();
        
        let mut list: Vec<String> = current_list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        
        if list.contains(&un) {
            list.retain(|x| x != &un); // Убираем галочку
        } else {
            list.push(un); // Ставим галочку
        }
        
        ui.set_forward_selected_usernames(list.join(", ").into());
    });

    let ui_confirm_fw = ui.as_weak();
    let db_confirm_fw = db_conn.clone();
    let token_confirm_fw = active_token.clone();

    ui.on_confirm_forward(move || {
        let ui = ui_confirm_fw.unwrap();
        let targets_str = ui.get_forward_selected_usernames().to_string();
        let fw_sender = ui.get_forwarding_sender().to_string();
        let fw_raw = ui.get_forwarding_raw_text().to_string();
        
        // 1. ДОСТАЕМ ЮЗЕРНЕЙМ ЗДЕСЬ (ДО ПОТОКА!)
        let fw_username = ui.get_forwarding_sender_username().to_string();

        if targets_str.is_empty() || fw_sender.is_empty() || fw_raw.is_empty() {
            ui.set_forward_modal_open(false);
            return;
        }

        let targets: Vec<String> = targets_str.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        
        let tok = token_confirm_fw.lock().unwrap().clone();
        let db_thread = db_confirm_fw.clone();
        let ui_thread = ui_confirm_fw.clone();
        
        // Закрываем окно и показываем Toast
        ui.set_forward_modal_open(false);
        ui.set_forwarding_raw_text("".into());
        ui.set_forwarding_sender("".into());
        ui.set_forwarding_sender_username("".into());
        ui.set_forward_selected_usernames("".into());
        ui.invoke_trigger_toast("Отправка сообщений...".into());

        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
            // 2. ТУТ ПРОСТО ИСПОЛЬЗУЕМ УЖЕ ГОТОВУЮ ПЕРЕМЕННУЮ fw_username
            let base_text = format!("[FWD]{}|{}[/FWD]{}", fw_username, fw_sender, fw_raw);

            for target in targets {
                let mut chat_id = 0;
                let mut temp_msg_id = 0;
                let mut aes_key_b64 = String::new();
                let mut real_target = String::new(); // <--- Храним НАСТОЯЩИЙ логин с @, ! или #

                // 1. Оптимистичная вставка в локальную БД
                if let Ok(conn) = db_thread.lock() {
                    // ИСПРАВЛЕНИЕ: Ищем чат, отрезая @ и ! прямо в SQL-запросе, так как Slint присылает нам "чистое" имя
                    chat_id = conn.query_row(
                        "SELECT id FROM contacts WHERE REPLACE(REPLACE(CASE WHEN local_name IS NOT NULL AND local_name != '' THEN local_name ELSE username END, '@', ''), '!', '') = ?1", 
                        rusqlite::params![&target], 
                        |row| row.get(0)
                    ).unwrap_or(0);

                    if chat_id > 0 {
                        // ДОСТАЕМ РЕАЛЬНЫЙ ЛОГИН ДЛЯ СЕТИ И ШИФРОВАНИЯ!
                        real_target = conn.query_row(
                            "SELECT username FROM contacts WHERE id = ?1", 
                            rusqlite::params![chat_id], 
                            |row| row.get(0)
                        ).unwrap_or_default();

                        aes_key_b64 = conn.query_row(
                            "SELECT aes_key FROM contacts WHERE id = ?1", 
                            rusqlite::params![chat_id], 
                            |row| row.get(0)
                        ).unwrap_or_default();

                        let _ = conn.execute(
                            "INSERT INTO messages (chat_id, text, is_mine, status) VALUES (?1, ?2, 1, 1)", 
                            rusqlite::params![chat_id, &base_text]
                        );
                        temp_msg_id = conn.last_insert_rowid() as i32;
                    }
                }

                if chat_id == 0 || real_target.is_empty() { continue; } // Если не нашли, пропускаем

                // МГНОВЕННО обновляем интерфейс, если мы сейчас находимся в этом чате!
                let ui_thread_inner = ui_thread.clone();
                let current_target_chat_id = chat_id;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui_ui) = ui_thread_inner.upgrade() {
                        if ui_ui.get_active_chat_id() == current_target_chat_id {
                            ui_ui.invoke_open_chat(current_target_chat_id);
                            ui_ui.invoke_scroll_to_y(999999.0);
                        }
                    }
                });

                // 2. Шифрование (ИСПОЛЬЗУЕМ НАСТОЯЩИЙ ЛОГИН)
                let mut final_text = String::new();
                
                if real_target.starts_with('#') { // Группа
                    if !aes_key_b64.is_empty() {
                        if let Ok(key_bytes) = BASE64.decode(&aes_key_b64) {
                            let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
                            let mut nonce_bytes = [0u8; 12];
                            rand::thread_rng().fill(&mut nonce_bytes);
                            if let Ok(encrypted_data) = cipher.encrypt(Nonce::from_slice(&nonce_bytes), base_text.as_bytes()) {
                                let mut payload = nonce_bytes.to_vec();
                                payload.extend(encrypted_data);
                                final_text = format!("GRP_MSG:{}", BASE64.encode(payload));
                            }
                        }
                    }
                } else if real_target.starts_with('!') { // Канал
                    final_text = BASE64.encode(base_text.as_bytes());
                } else { // Личные сообщения
                    let encoded_receiver = real_target.replace("@", "%40");
                    let profile_url = format!("https://193.164.155.130/users/profile/{}", encoded_receiver);
                    if let Ok(res) = client.get(&profile_url).header("Authorization", format!("Bearer {}", tok)).send() {
                        if let Ok(profile) = res.json::<serde_json::Value>() {
                            if let Some(pub_key_str) = profile.get("public_key").and_then(|v| v.as_str()) {
                                if !pub_key_str.is_empty() && pub_key_str != "TEST_KEY" {
                                    if let Ok(receiver_pub_key) = rsa::RsaPublicKey::from_public_key_pem(pub_key_str) {
                                        if let Ok(encrypted_data) = receiver_pub_key.encrypt(&mut rand::rngs::OsRng, rsa::Oaep::new::<sha2::Sha256>(), base_text.as_bytes()) {
                                            final_text = BASE64.encode(encrypted_data);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // 3. Отправка на сервер
                if !final_text.is_empty() {
                    let req_body = serde_json::json!({ "receiver": real_target, "text": final_text });
                    if let Ok(post_res) = client.post("https://193.164.155.130/send").header("Authorization", format!("Bearer {}", tok)).json(&req_body).send() {
                        if post_res.status().is_success() {
                            if let Ok(json) = post_res.json::<serde_json::Value>() {
                                if let Some(srv_id) = json["message_id"].as_i64() {
                                    if let Ok(conn) = db_thread.lock() {
                                        let _ = conn.execute("UPDATE messages SET server_id = ?1, status = 2 WHERE id = ?2", rusqlite::params![srv_id as i32, temp_msg_id]);
                                    }
                                }
                            }
                        } else {
                            if let Ok(conn) = db_thread.lock() {
                                let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![format!("{} ⚠️", base_text), temp_msg_id]);
                            }
                        }
                    }
                } else {
                    if let Ok(conn) = db_thread.lock() {
                        let _ = conn.execute("UPDATE messages SET text = ?1 WHERE id = ?2", rusqlite::params![format!("{} ⚠️ Ошибка шифрования", base_text), temp_msg_id]);
                    }
                }
                
                std::thread::sleep(std::time::Duration::from_millis(200));
            }

            // 4. Финальное обновление интерфейса
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui_ui) = ui_thread.upgrade() {
                    ui_ui.invoke_trigger_toast("Сообщения успешно пересланы!".into());
                    let current_chat = ui_ui.get_active_chat_id();
                    if current_chat != 0 {
                        ui_ui.invoke_open_chat(current_chat); 
                    }
                }
            });
        });
    });

    let ui_check_fw = ui.as_weak();
    ui.on_is_forward_selected(move |username| {
        if let Some(ui) = ui_check_fw.upgrade() {
            let current_list = ui.get_forward_selected_usernames().to_string();
            let un = username.to_string();
            
            // Разбиваем строку на массив и ищем точное совпадение
            let list: Vec<&str> = current_list.split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
                
            return list.contains(&un.as_str());
        }
        false
    });

    let ui_open_chat = ui.as_weak();
    let db_open_chat = db_conn.clone();
    ui.on_open_chat_by_username(move |target_username| {
        let ui = ui_open_chat.unwrap();
        let target_un = target_username.to_string();
        
        // Если это группа (начинается на #) или пустая строка — игнорируем клик
        if target_un.is_empty() || target_un.starts_with('#') { return; } 
        
        let mut chat_id = 0;
        if let Ok(conn) = db_open_chat.lock() {
            chat_id = conn.query_row(
                "SELECT id FROM contacts WHERE username = ?1", 
                rusqlite::params![&target_un], 
                |row| row.get(0)
            ).unwrap_or(0);
            
            // МАГИЯ: Если мы еще никогда не переписывались с этим каналом/человеком,
            // мы мгновенно создаем его у себя в контактах!
            if chat_id == 0 {
                let _ = conn.execute(
                    "INSERT INTO contacts (username, local_name, avatar, aes_key) VALUES (?1, '', '', '')",
                    rusqlite::params![&target_un]
                );
                chat_id = conn.last_insert_rowid() as i32;
            }
        }
        
        // Переключаем интерфейс на этот чат
        if chat_id > 0 {
            ui.invoke_open_chat(chat_id);
        }
    });

    let ui_pin = ui.as_weak();
    let db_pin = db_conn.clone();
    ui.on_action_toggle_pin_msg(move |local_id, to_pin| {
        let ui = ui_pin.unwrap();
        let mut srv_id = 0;
        
        // 1. Обновляем статус в базе данных
        if let Ok(conn) = db_pin.lock() {
            let pin_val = if to_pin { 1 } else { 0 };
            let _ = conn.execute("UPDATE messages SET is_pinned = ?1 WHERE id = ?2", rusqlite::params![pin_val, local_id]);
            srv_id = conn.query_row("SELECT IFNULL(server_id, 0) FROM messages WHERE id = ?1", rusqlite::params![local_id], |row| row.get(0)).unwrap_or(0);
        }
        
        // 2. ИСПРАВЛЕНИЕ: Перезагружаем текущий открытый чат
        // Это обновит и само сообщение, и верхнюю панель закрепов!
        let current_chat_id = ui.get_active_chat_id();
        if current_chat_id != 0 {
            ui.invoke_open_chat(current_chat_id);
        }
        
        // 3. Остальной ваш код (отправка системного события на сервер)
        if srv_id > 0 {
            let sys_msg = if to_pin { format!("SYS:PIN|{}", srv_id) } else { format!("SYS:UNPIN|{}", srv_id) };
            ui.invoke_send_message(sys_msg.into()); // Отправляем как обычное сообщение!
        }
        ui.invoke_open_chat(ui.get_active_chat_id()); // Перерисовываем чат, чтобы плашка обновилась
    });

    ui.run()
}
