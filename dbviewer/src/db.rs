//! Read-only access to `servers.db`.
//!
//! Qt's `ListView` only ever asks for the visible rows, so the loader keeps
//! just the columns needed to draw a line and formats it on demand. The
//! detail pane is a separate single-row lookup when the user selects a row.
//! That keeps opening a 100k+ row database cheap and memory flat.

use chrono::TimeZone;
use rusqlite::{Connection, OpenFlags};
use std::fmt::Write as _;
use std::time::Instant;

use crate::search;

pub struct Row {
    pub ip: String,
    pub motd: String,
    pub players: i64,
    pub max_players: i64,
    pub version: String,
    pub cracked: String,
    pub whitelist: String,
    pub names_now: String,
    pub names_ever: String,
    pub first_seen: f64,
    pub last_seen: f64,
    pub times_seen: i64,
    pub online: i64,
}

pub struct Note {
    pub id: String,
    pub created_at: f64,
    pub text: String,
}

pub struct Loaded {
    pub rows: Vec<Row>,
    pub total: i64,
    pub ms: u128,
}

// Column widths, in monospace characters, of the fixed-width row string.
const IP_W: usize = 21;
const MOTD_W: usize = 52;
const PLAYERS_W: usize = 9;
const VERSION_W: usize = 22;
const CRACKED_W: usize = 3;

fn open_read_only(path: &str) -> Result<Connection, String> {
    if !std::path::Path::new(path).is_file() {
        return Err(format!("no such database: {path}"));
    }
    let con = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("cannot open {path}: {e}"))?;
    con.busy_timeout(std::time::Duration::from_millis(3000))
        .map_err(|e| e.to_string())?;
    Ok(con)
}

fn has_column(con: &Connection, name: &str) -> bool {
    table_has_column(con, "servers", name)
}

fn table_has_column(con: &Connection, table: &str, name: &str) -> bool {
    let Ok(mut stmt) = con.prepare(&format!("PRAGMA table_info({table})")) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return false;
    };
    let mut found = false;
    for col in rows.flatten() {
        if col.eq_ignore_ascii_case(name) {
            found = true;
            break;
        }
    }
    found
}

fn cracked_expr(con: &Connection) -> String {
    if has_column(con, "cracked") {
        "CASE WHEN cracked IS NULL OR cracked = '' THEN '' \
         WHEN typeof(cracked) = 'integer' THEN \
             (CASE WHEN cracked != 0 THEN 'Yes' ELSE 'No' END) \
         WHEN lower(CAST(cracked AS TEXT)) LIKE 'yes%' THEN 'Yes' \
         ELSE 'No' END"
            .to_string()
    } else {
        "''".to_string()
    }
}

fn col_or(con: &Connection, name: &str, fallback: &str) -> String {
    if has_column(con, name) {
        format!("COALESCE({name}, {fallback})")
    } else {
        fallback.to_string()
    }
}

/// Controls/bidi characters hidden from display. U+200C/U+200D are kept so
/// emoji ZWJ sequences and scripts using ZWNJ/ZWJ render normally.
fn is_hidden(ch: char) -> bool {
    matches!(ch,
        '\u{061c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// Remove terminal/UI control and bidi characters from server-controlled
/// database text. Newlines/tabs become spaces for single-line cells.
fn clean_display(value: &str) -> String {
    value
        .chars()
        .filter(|&ch| {
            matches!(ch, '\n' | '\r' | '\t') || (!ch.is_control() && !is_hidden(ch))
        })
        .map(|ch| match ch {
            '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .collect()
}

/// Like [`clean_display`], but keeps newlines for the multi-line detail pane.
/// Tabs are expanded because Qt's plain-text edit renders them inconsistently.
fn clean_multiline(value: &str) -> String {
    value
        .chars()
        .filter(|&ch| {
            matches!(ch, '\n' | '\t') || (!ch.is_control() && !is_hidden(ch))
        })
        .flat_map(|ch| match ch {
            '\t' => "    ".chars().collect::<Vec<_>>(),
            other => vec![other],
        })
        .collect()
}

/// Copy `value` into `out`, clipped/padded to `width` characters.
fn push_field(out: &mut String, value: &str, width: usize) {
    let clean = clean_display(value);
    let clipped = clean.chars().count() > width;
    // Leave room for an ellipsis so a cut field is visibly cut.
    let limit = if clipped { width.saturating_sub(1) } else { width };
    let mut used = 0;
    for ch in clean.chars().take(limit) {
        out.push(ch);
        used += 1;
    }
    if clipped {
        out.push('…');
        used += 1;
    }
    for _ in used..width {
        out.push(' ');
    }
}

fn push_timestamp(out: &mut String, epoch: f64) {
    if epoch <= 0.0 {
        out.push('-');
        return;
    }
    match chrono::Local.timestamp_opt(epoch as i64, 0) {
        chrono::LocalResult::Single(dt) => {
            let _ = write!(out, "{}", dt.format("%Y-%m-%d %I:%M %p"));
        }
        _ => out.push('-'),
    }
}

/// Collapse a database string to a single table cell line.
pub fn one_line(value: &str) -> String {
    clean_display(value)
}

/// The fixed-width line used by `--selftest`; the GUI draws real columns.
pub fn display_line(row: &Row) -> String {
    let mut out = String::with_capacity(140);
    push_field(&mut out, &row.ip, IP_W);
    out.push(' ');
    push_field(&mut out, &row.motd, MOTD_W);
    out.push(' ');
    let players = format!("{}/{}", row.players, row.max_players);
    push_field(&mut out, &players, PLAYERS_W);
    out.push(' ');
    push_field(&mut out, &row.version, VERSION_W);
    out.push(' ');
    push_field(&mut out, &row.cracked, CRACKED_W);
    out.push(' ');
    push_timestamp(&mut out, row.last_seen);
    out
}

pub fn names_of(raw: &str) -> String {
    // Stored as a JSON array; fall back to the raw text if it isn't.
    match serde_json::from_str::<Vec<serde_json::Value>>(raw) {
        Ok(items) => {
            let names: Vec<String> = items
                .into_iter()
                .filter_map(|value| value.as_str().map(clean_display))
                .filter(|name| !name.trim().is_empty())
                .collect();
            if names.is_empty() {
                "-".to_string()
            } else {
                names.join(", ")
            }
        }
        Err(_) => {
            let text = clean_display(raw.trim());
            if text.is_empty() || text == "[]" {
                "-".to_string()
            } else {
                text.to_string()
            }
        }
    }
}

pub fn timestamp_text(epoch: f64) -> String {
    let mut out = String::new();
    push_timestamp(&mut out, epoch);
    out
}

/// Load every row matching `query` in the same order the Python GUI uses
/// (`last_seen DESC`). Sorting is done in memory with Python-compatible keys.
pub fn load(path: &str, query: &str, include_offline: bool) -> Result<Loaded, String> {
    if path.trim().is_empty() {
        return Err("no database selected".into());
    }
    let started = Instant::now();
    let con = open_read_only(path)?;

    let total: i64 = con
        .query_row("SELECT COUNT(*) FROM servers", [], |r| r.get(0))
        .unwrap_or(0);

    let (mut where_sql, params) = search::compile(query)?;
    if !include_offline {
        let online = col_or(&con, "online", "1");
        let filter = format!("({online} != 0)");
        where_sql = if where_sql.trim().is_empty() {
            format!("WHERE {filter}")
        } else {
            format!("{where_sql} AND {filter}")
        };
    }
    let select = format!(
        "SELECT ip_port, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM servers {} \
         ORDER BY last_seen DESC",
        col_or(&con, "motd", "''"),
        col_or(&con, "players_online", "0"),
        col_or(&con, "max_players", "0"),
        col_or(&con, "version", "''"),
        cracked_expr(&con),
        col_or(&con, "whitelist", "''"),
        col_or(&con, "players_now", "'[]'"),
        col_or(&con, "players_ever", "'[]'"),
        col_or(&con, "first_seen", "0"),
        col_or(&con, "last_seen", "0"),
        col_or(&con, "times_seen", "0"),
        col_or(&con, "online", "1"),
        where_sql,
    );

    let mut stmt = con.prepare(&select).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut rows = stmt
        .query(rusqlite::params_from_iter(params.iter()))
        .map_err(|e| e.to_string())?;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let ip: String = row.get(0).map_err(|e| e.to_string())?;
        out.push(Row {
            ip,
            motd: row.get(1).unwrap_or_default(),
            players: row.get(2).unwrap_or(0),
            max_players: row.get(3).unwrap_or(0),
            version: row.get(4).unwrap_or_default(),
            cracked: row.get(5).unwrap_or_default(),
            whitelist: row.get(6).unwrap_or_default(),
            names_now: row.get(7).unwrap_or_default(),
            names_ever: row.get(8).unwrap_or_default(),
            first_seen: row.get(9).unwrap_or(0.0),
            last_seen: row.get(10).unwrap_or(0.0),
            times_seen: row.get(11).unwrap_or(0),
            online: row.get(12).unwrap_or(1),
        });
    }

    Ok(Loaded {
        rows: out,
        total,
        ms: started.elapsed().as_millis(),
    })
}

/// Notes live in a separate, token-protected `notes.db` next to `servers.db`.
fn notes_path(servers_path: &str) -> std::path::PathBuf {
    std::path::Path::new(servers_path).with_file_name("notes.db")
}

fn notes_for(servers_path: &str, ip: &str) -> Vec<Note> {
    let path = notes_path(servers_path);
    let Some(path) = path.to_str() else {
        return Vec::new();
    };
    let Ok(con) = open_read_only(path) else {
        return Vec::new();
    };
    let Ok(mut stmt) = con.prepare(
        "SELECT id, created_at, text FROM notes \
         WHERE ip_port=? AND text IS NOT NULL ORDER BY created_at ASC, id ASC",
    ) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([ip], |r| {
        Ok(Note {
            id: r.get::<_, String>(0)?,
            created_at: r.get::<_, f64>(1).unwrap_or(0.0),
            text: r.get::<_, String>(2)?,
        })
    }) else {
        return Vec::new();
    };
    rows.flatten().collect()
}

fn ensure_notes_schema(con: &Connection) -> Result<(), String> {
    con.execute_batch(
        "CREATE TABLE IF NOT EXISTS notes (\
           id TEXT PRIMARY KEY, ip_port TEXT NOT NULL, text TEXT, \
           created_at REAL DEFAULT 0, updated_at REAL DEFAULT 0, \
           needs_sync INTEGER DEFAULT 1);\
         CREATE INDEX IF NOT EXISTS idx_notes_ip ON notes(ip_port);\
         CREATE INDEX IF NOT EXISTS idx_notes_created ON notes(created_at ASC);",
    )
    .map_err(|e| e.to_string())?;
    let mut stmt = con
        .prepare("PRAGMA table_info(notes)")
        .map_err(|e| e.to_string())?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?
        .flatten()
        .collect();
    if !cols.iter().any(|c| c == "needs_sync") {
        con.execute(
            "ALTER TABLE notes ADD COLUMN needs_sync INTEGER DEFAULT 1",
            [],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Format a UUID-shaped id from the clock + a process-local counter.
fn new_note_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut bytes = nanos.to_le_bytes();
    let extra = count.to_le_bytes();
    for (i, byte) in extra.iter().enumerate() {
        bytes[i] ^= byte;
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn restrict_note_permissions(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// JSON array of active notes for QML: [{id, created, text}, ...].
pub fn notes_json(servers_path: &str, ip: &str) -> String {
    let notes: Vec<serde_json::Value> = notes_for(servers_path, ip)
        .into_iter()
        .map(|note| {
            serde_json::json!({
                "id": note.id,
                "created": timestamp_text(note.created_at),
                "text": note.text,
            })
        })
        .collect();
    serde_json::to_string(&notes).unwrap_or_else(|_| "[]".to_string())
}

/// Add a write-once note and queue it for the next sync.
pub fn add_note(servers_path: &str, ip: &str, text: &str) -> Result<String, String> {
    let body: String = text.trim().chars().take(4000).collect();
    if body.is_empty() {
        return Err("note is empty".to_string());
    }
    let path = notes_path(servers_path);
    let con = Connection::open(&path).map_err(|e| format!("cannot open notes DB: {e}"))?;
    con.busy_timeout(std::time::Duration::from_millis(3000))
        .map_err(|e| e.to_string())?;
    let _ = con.execute_batch("PRAGMA secure_delete=ON;");
    ensure_notes_schema(&con)?;
    let note_id = new_note_id();
    let now = unix_now();
    con.execute(
        "INSERT INTO notes (id, ip_port, text, created_at, updated_at, needs_sync) \
         VALUES (?, ?, ?, ?, ?, 1)",
        rusqlite::params![note_id, ip, body, now, now],
    )
    .map_err(|e| e.to_string())?;
    drop(con);
    restrict_note_permissions(&path);
    Ok(note_id)
}

/// Delete (tombstone) a note and queue the tombstone for the next sync.
pub fn delete_note(servers_path: &str, note_id: &str) -> Result<bool, String> {
    let path = notes_path(servers_path);
    let con = Connection::open(&path).map_err(|e| format!("cannot open notes DB: {e}"))?;
    con.busy_timeout(std::time::Duration::from_millis(3000))
        .map_err(|e| e.to_string())?;
    let _ = con.execute_batch("PRAGMA secure_delete=ON;");
    ensure_notes_schema(&con)?;
    let changed = con
        .execute(
            "UPDATE notes SET text=NULL, updated_at=?, needs_sync=1 \
             WHERE id=? AND text IS NOT NULL",
            rusqlite::params![unix_now(), note_id],
        )
        .map_err(|e| e.to_string())?;
    if changed > 0 {
        let _ = con.execute("VACUUM", []);
    }
    drop(con);
    restrict_note_permissions(&path);
    Ok(changed > 0)
}

/// Max points/events sent to the charts; storage keeps every sighting.
const HISTORY_POINT_LIMIT: i64 = 5000;
const PLAYER_EVENT_LIMIT: i64 = 20000;

pub fn history_json(servers_path: &str, ip: &str) -> String {
    let mut points: Vec<serde_json::Value> = Vec::new();
    let mut players: Vec<serde_json::Value> = Vec::new();
    if let Ok(con) = open_read_only(servers_path) {
        let history_server_id =
            table_has_column(&con, "server_history", "server_id");
        let point_sql = if history_server_id {
            "SELECT seen_at, players_online, max_players FROM (\
               SELECT h.seen_at, h.players_online, h.max_players \
               FROM server_history h \
               JOIN server_ids i ON i.server_id=h.server_id \
               WHERE i.ip_port=? ORDER BY h.seen_at DESC LIMIT ?\
             ) ORDER BY seen_at ASC"
        } else {
            "SELECT seen_at, players_online, max_players FROM (\
               SELECT seen_at, players_online, max_players FROM server_history \
               WHERE ip_port=? ORDER BY seen_at DESC LIMIT ?\
             ) ORDER BY seen_at ASC"
        };
        if let Ok(mut stmt) = con.prepare(point_sql) {
            if let Ok(rows) = stmt.query_map(
                rusqlite::params![ip, HISTORY_POINT_LIMIT],
                |r| {
                    Ok(serde_json::json!({
                        "t": r.get::<_, f64>(0).unwrap_or(0.0),
                        "p": r.get::<_, Option<i64>>(1).unwrap_or(None),
                        "m": r.get::<_, Option<i64>>(2).unwrap_or(None),
                    }))
                },
            ) {
                points = rows.flatten().collect();
            }
        }
        if points.is_empty() {
            // Older databases have no history tables yet.  They still know
            // first/last seen, so show those two sightings instead of
            // claiming the server was never seen.  Counts are unknown.
            if let Ok((first_seen, last_seen)) = con.query_row(
                "SELECT first_seen, last_seen FROM servers WHERE ip_port=? \
                 LIMIT 1",
                [ip],
                |r| {
                    Ok((r.get::<_, f64>(0).unwrap_or(0.0),
                        r.get::<_, f64>(1).unwrap_or(0.0)))
                },
            ) {
                if first_seen > 0.0 {
                    points.push(serde_json::json!({
                        "t": first_seen, "p": null, "m": null,
                    }));
                }
                if last_seen > first_seen {
                    points.push(serde_json::json!({
                        "t": last_seen, "p": null, "m": null,
                    }));
                }
            }
        }
        if let Ok(mut stmt) = con.prepare(if history_server_id {
            "SELECT h.seen_at, h.players FROM server_history h \
             JOIN server_ids i ON i.server_id=h.server_id \
             WHERE i.ip_port=? AND h.players IS NOT NULL \
             ORDER BY h.seen_at DESC LIMIT ?"
        } else {
            "SELECT seen_at, players FROM server_history \
             WHERE ip_port=? AND players IS NOT NULL \
             ORDER BY seen_at DESC LIMIT ?"
        }) {
            if let Ok(rows) = stmt.query_map(
                rusqlite::params![ip, PLAYER_EVENT_LIMIT],
                |r| Ok((r.get::<_, f64>(0).unwrap_or(0.0),
                        r.get::<_, String>(1).unwrap_or_default())),
            ) {
                let mut grouped: std::collections::BTreeMap<String, Vec<f64>> =
                    std::collections::BTreeMap::new();
                let mut total = 0i64;
                'rows: for (seen_at, blob) in rows.flatten() {
                    for name in blob.split('\u{1f}') {
                        if name.is_empty() {
                            continue;
                        }
                        if total >= PLAYER_EVENT_LIMIT {
                            break 'rows;
                        }
                        grouped.entry(name.to_string())
                            .or_default().push(seen_at);
                        total += 1;
                    }
                }
                players = grouped
                    .into_iter()
                    .map(|(name, mut times)| {
                        times.sort_by(|a, b| a.total_cmp(b));
                        serde_json::json!({"name": name, "times": times})
                    })
                    .collect();
            }
        } else if let Ok(mut stmt) = con.prepare(
            "SELECT player_name, seen_at FROM (\
               SELECT player_name, seen_at FROM player_history \
               WHERE ip_port=? ORDER BY seen_at DESC LIMIT ?\
             ) ORDER BY player_name ASC, seen_at ASC",
        ) {
            // Read-only viewer opened against a format-3 database.
            if let Ok(rows) = stmt.query_map(
                rusqlite::params![ip, PLAYER_EVENT_LIMIT],
                |r| Ok((r.get::<_, String>(0).unwrap_or_default(),
                        r.get::<_, f64>(1).unwrap_or(0.0))),
            ) {
                let mut grouped: std::collections::BTreeMap<String, Vec<f64>> =
                    std::collections::BTreeMap::new();
                for (name, seen_at) in rows.flatten() {
                    grouped.entry(name).or_default().push(seen_at);
                }
                players = grouped
                    .into_iter()
                    .map(|(name, mut times)| {
                        times.sort_by(|a, b| a.total_cmp(b));
                        serde_json::json!({"name": name, "times": times})
                    })
                    .collect();
            }
        }
    }
    serde_json::json!({"points": points, "players": players}).to_string()
}

/// Full record text for one selected row (a single primary-key lookup).
pub fn detail(path: &str, row: &Row) -> Result<String, String> {
    let con = open_read_only(path)?;
    let select = format!(
        "SELECT {}, {}, {}, {}, {}, {} FROM servers WHERE ip_port = ? LIMIT 1",
        col_or(&con, "whitelist", "''"),
        col_or(&con, "first_seen", "0"),
        col_or(&con, "times_seen", "0"),
        col_or(&con, "protocol", "0"),
        col_or(&con, "players_now", "'[]'"),
        col_or(&con, "players_ever", "'[]'"),
    );
    let mut stmt = con.prepare(&select).map_err(|e| e.to_string())?;
    let mut rows = stmt.query([&row.ip]).map_err(|e| e.to_string())?;
    let Some(found) = rows.next().map_err(|e| e.to_string())? else {
        return Ok(format!("{}\n\nrow no longer in the database (synced?)", row.ip));
    };

    let whitelist: String = found.get(0).unwrap_or_default();
    let first_seen: f64 = found.get(1).unwrap_or(0.0);
    let times_seen: i64 = found.get(2).unwrap_or(0);
    let protocol: i64 = found.get(3).unwrap_or(0);
    let names_now: String = found.get(4).unwrap_or_default();
    let names_ever: String = found.get(5).unwrap_or_default();

    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "{}\n", clean_multiline(&row.ip));
    let motd = clean_multiline(&row.motd);
    let version = clean_multiline(&row.version);
    let whitelist = clean_multiline(&whitelist);
    let _ = writeln!(
        out,
        "MOTD:        {}",
        if motd.is_empty() { "-" } else { &motd }
    );
    let _ = writeln!(
        out,
        "Players:     {}/{} (seen {} time(s))",
        row.players, row.max_players, times_seen
    );
    let _ = writeln!(
        out,
        "Version:     {} (protocol {})",
        if version.is_empty() { "-" } else { &version },
        protocol
    );
    let cracked = clean_multiline(&row.cracked);
    let _ = writeln!(
        out,
        "Cracked:     {}",
        if cracked.is_empty() { "-" } else { &cracked }
    );
    let _ = writeln!(
        out,
        "Whitelist:   {}",
        if whitelist.is_empty() { "-" } else { &whitelist }
    );
    let _ = writeln!(
        out,
        "Status:      {}",
        if row.online != 0 { "Online" } else { "Offline" }
    );
    let _ = writeln!(out, "First seen:  {}", timestamp_text(first_seen));
    let _ = writeln!(out, "Last seen:   {}", timestamp_text(row.last_seen));
    let _ = writeln!(out);
    let _ = writeln!(out, "Online now:  {}", names_of(&names_now));
    let _ = writeln!(out, "Ever seen:   {}", names_of(&names_ever));
    let notes = notes_for(path, &row.ip);
    let _ = writeln!(out);
    if notes.is_empty() {
        let _ = writeln!(out, "Notes:       (none)");
    } else {
        let _ = writeln!(out, "Notes:");
        for note in notes {
            let cleaned = clean_multiline(&note.text);
            let mut lines = cleaned.lines();
            if let Some(first) = lines.next() {
                let _ = writeln!(
                    out,
                    "  [{}] {}",
                    timestamp_text(note.created_at),
                    first
                );
            }
            for line in lines {
                let _ = writeln!(out, "              {}", line);
            }
        }
    }
    Ok(out)
}

/// Whether the path looks like a scanner database.
pub fn looks_like_db(path: &str) -> bool {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .and_then(|con| {
            con.query_row("SELECT COUNT(*) FROM servers", [], |r| r.get::<_, i64>(0))
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_text_strips_controls_and_bidi() {
        let cleaned = one_line("a\x1b[31m\nb\u{202e}c\u{200b}d\x00e");
        assert_eq!(cleaned, "a[31m bcde");
    }

    #[test]
    fn detail_text_keeps_newlines_but_strips_controls() {
        let text = clean_multiline("line1\nline2\u{202e}\x1b[31m");
        assert_eq!(text, "line1\nline2[31m");
    }

    #[test]
    fn emoji_zwj_sequences_are_kept() {
        let emoji = "👨\u{200d}👩\u{200d}👧";
        assert_eq!(one_line(emoji), emoji);
    }

    #[test]
    fn names_are_cleaned() {
        let names = names_of(r#"["alice", "b\u0000ob", "\u001b[31mcarol"]"#);
        assert_eq!(names, "alice, bob, [31mcarol");
    }

    #[test]
    fn offline_rows_are_hidden_by_default() {
        let dir = std::env::temp_dir().join(format!(
            "dbviewer-online-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("servers.db");
        let con = Connection::open(&path).unwrap();
        con.execute(
            "CREATE TABLE servers (ip_port TEXT, online INTEGER, last_seen REAL)",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO servers VALUES ('1.2.3.4:25565', 1, 200.0),              ('1.2.3.5:25565', 0, 100.0)",
            [],
        )
        .unwrap();
        drop(con);
        let path = path.to_str().unwrap();

        let online = load(path, "", false).unwrap();
        assert_eq!(online.total, 2);
        assert_eq!(online.rows.len(), 1);
        assert_eq!(online.rows[0].ip, "1.2.3.4:25565");

        let all = load(path, "", true).unwrap();
        assert_eq!(all.rows.len(), 2);
        assert_eq!(all.rows.iter().filter(|row| row.online == 0).count(), 1);
    }

    #[test]
    fn history_is_grouped_by_player() {
        let dir = std::env::temp_dir().join(format!(
            "dbviewer-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("servers.db");
        let con = Connection::open(&path).unwrap();
        con.execute(
            "CREATE TABLE server_history (ip_port TEXT, seen_at REAL, \
             players_online INTEGER, max_players INTEGER, players TEXT)",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO server_history VALUES \
             ('1.2.3.4:25565', 100.0, 2, 20, 'alice')",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO server_history VALUES \
             ('1.2.3.4:25565', 200.0, NULL, NULL, 'alice\u{1f}bob')",
            [],
        )
        .unwrap();
        drop(con);

        let json: serde_json::Value =
            serde_json::from_str(&history_json(path.to_str().unwrap(), "1.2.3.4:25565"))
                .unwrap();
        assert_eq!(json["points"].as_array().unwrap().len(), 2);
        assert_eq!(json["points"][1]["p"], serde_json::Value::Null);
        assert_eq!(json["players"].as_array().unwrap().len(), 2);
        assert_eq!(json["players"][0]["name"], "alice");
        assert_eq!(json["players"][0]["times"].as_array().unwrap().len(), 2);
        assert_eq!(json["players"][1]["name"], "bob");

        // Databases without history tables fall back to first/last seen.
        let legacy = dir.join("legacy.db");
        let con = Connection::open(&legacy).unwrap();
        con.execute(
            "CREATE TABLE servers (ip_port TEXT, first_seen REAL, last_seen REAL)",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO servers VALUES ('1.2.3.4:25565', 100.0, 200.0)",
            [],
        )
        .unwrap();
        drop(con);
        let json: serde_json::Value =
            serde_json::from_str(&history_json(legacy.to_str().unwrap(), "1.2.3.4:25565"))
                .unwrap();
        assert_eq!(json["points"].as_array().unwrap().len(), 2);
        assert_eq!(json["points"][0]["t"], 100.0);
        assert_eq!(json["points"][0]["p"], serde_json::Value::Null);

        // A database without the tables and without the server stays empty.
        let empty = dir.join("empty.db");
        Connection::open(&empty)
            .unwrap()
            .execute("CREATE TABLE servers (ip_port TEXT)", [])
            .unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&history_json(empty.to_str().unwrap(), "1.2.3.4:25565"))
                .unwrap();
        assert_eq!(json["points"].as_array().unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_supports_server_id_schema() {
        let dir = std::env::temp_dir().join(format!(
            "dbviewer-history-v8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("servers.db");
        let con = Connection::open(&path).unwrap();
        con.execute(
            "CREATE TABLE server_ids (server_id INTEGER PRIMARY KEY, \
             ip_port TEXT NOT NULL UNIQUE)",
            [],
        )
        .unwrap();
        con.execute(
            "CREATE TABLE server_history (server_id INTEGER NOT NULL, \
             seen_at INTEGER NOT NULL, players_online INTEGER, \
             max_players INTEGER, players TEXT, \
             PRIMARY KEY (server_id, seen_at))",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO server_ids VALUES (1, '1.2.3.4:25565')",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO server_history VALUES \
             (1, 100, 2, 20, 'alice'), (1, 200, 3, 21, 'bob')",
            [],
        )
        .unwrap();
        drop(con);

        let json: serde_json::Value =
            serde_json::from_str(&history_json(path.to_str().unwrap(), "1.2.3.4:25565"))
                .unwrap();
        assert_eq!(json["points"].as_array().unwrap().len(), 2);
        assert_eq!(json["points"][0]["p"], 2);
        assert_eq!(json["points"][1]["p"], 3);
        assert_eq!(json["players"].as_array().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn notes_are_read_from_sibling_db() {
        let dir = std::env::temp_dir().join(format!(
            "dbviewer-notes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let notes_path = dir.join("notes.db");
        let con = Connection::open(&notes_path).unwrap();
        con.execute(
            "CREATE TABLE notes (id TEXT PRIMARY KEY, ip_port TEXT, text TEXT, \
             created_at REAL, updated_at REAL)",
            [],
        )
        .unwrap();
        con.execute(
            "INSERT INTO notes VALUES ('a', '1.2.3.4:25565', 'hello', 123.0, 123.0)",
            [],
        )
        .unwrap();
        drop(con);
        let servers_path = dir.join("servers.db");
        let got = notes_for(servers_path.to_str().unwrap(), "1.2.3.4:25565");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].text, "hello");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn notes_can_be_added_and_deleted() {
        let dir = std::env::temp_dir().join(format!(
            "dbviewer-notes-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let servers_path = dir.join("servers.db");
        let path = servers_path.to_str().unwrap();

        let note_id = add_note(path, "1.2.3.4:25565", "  hello rust  ").unwrap();
        assert_eq!(note_id.len(), 36);
        assert!(note_id.contains('-'));
        let json = notes_json(path, "1.2.3.4:25565");
        assert!(json.contains("hello rust"));

        let con = Connection::open(dir.join("notes.db")).unwrap();
        let (text, needs): (String, i64) = con
            .query_row(
                "SELECT text, needs_sync FROM notes WHERE id=?",
                [&note_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(text, "hello rust");
        assert_eq!(needs, 1);
        drop(con);

        assert!(delete_note(path, &note_id).unwrap());
        assert!(!delete_note(path, &note_id).unwrap());
        assert!(notes_for(path, "1.2.3.4:25565").is_empty());
        let con = Connection::open(dir.join("notes.db")).unwrap();
        let (text, needs): (Option<String>, i64) = con
            .query_row(
                "SELECT text, needs_sync FROM notes WHERE id=?",
                [&note_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(text.is_none());
        assert_eq!(needs, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
