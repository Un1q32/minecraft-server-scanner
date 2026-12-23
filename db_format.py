"""Shared on-disk format helpers for the scanner and shared DB server.

Format 1 stored ``cracked`` as a display string ("Yes", "No",
"Yes (cached)", ...).  Format 2 stores it as a SQLite integer state
(1 = yes, 0 = no, NULL = unset/unknown) and also drops redundant/empty
payloads (host duplicated by ip_port, empty player lists as NULL).

Format 3 removes the dedicated ``first_seen`` and ``last_seen`` columns.
The source of truth is ``server_history`` (one row per sighting); the
read-only view ``servers`` adds back ``first_seen``/``last_seen`` as
MIN/MAX over that history so existing queries keep working.  The base table
is named ``server_state`` because SQLite cannot have a table and a view with
the same name.

Format 4 stores the sampled player roster as one compact blob on each
``server_history`` row instead of a ``player_history`` row per player per
sighting.  Rosters are often nearly identical and the server sample is
partial, so per-player rows dominated the database and duplicated the same
names over and over.  Names are separated by ``\\x1f`` (a control character
that filtered player names cannot contain).

The current format also keeps ``server_first_seen``, a small side table
with one durable discovery time per server.  Older activity rows are thinned
by age, so ``server_history`` alone cannot preserve the real first-seen
date; the ``servers`` view prefers the side-table value and falls back to
the oldest surviving sighting for rows created before the table existed.
If a server was marked offline and later returns with a different MOTD, its
stored first-seen date is replaced with that return time.
``server_online_history`` stores the shared server's hourly online/total
server counts for the web viewer graph.  ``server_version_history`` stores
the shared server's hourly online counts grouped by normalized Minecraft
version label for the web viewer's version history graph.

Format 9 removes the per-row ``synced`` flag from ``server_history``.
Pending uploads live in the small ``server_history_unsynced`` side table
instead, so history rows do not carry a one-byte flag for every sighting.

Format 10 stores ``server_history`` ``WITHOUT ROWID``.  The table itself is
clustered by ``(server_id, seen_at)``, so the duplicate primary-key index is
gone and per-server history queries read sequential pages.  Incremental sync
no longer uses a rowid cursor: a small ``history_changes`` log records the
latest change sequence for recently inserted/updated sightings.  The log is
pruned to a bounded window (six hours by default); a client whose cursor is
older than the retained window must download a fresh snapshot instead.
``history_epoch`` in ``db_meta`` invalidates old rowid cursors after the
upgrade or a database rebuild.  Formats 8 and 9 are upgraded in place once,
then vacuumed; older formats are rejected.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import time
import unicodedata

CURRENT_FORMAT = 10
BASE_FORMAT = 1
STATE_TABLE = "server_state"
SERVER_VIEW = "servers"
SERVER_IDS_TABLE = "server_ids"
FIRST_SEEN_TABLE = "server_first_seen"
ONLINE_HISTORY_TABLE = "server_online_history"
VERSION_HISTORY_TABLE = "server_version_history"
HISTORY_UNSYNCED_TABLE = "server_history_unsynced"
HISTORY_CHANGES_TABLE = "history_changes"
DB_META_KEY_SEQ = "history_change_seq"
DB_META_KEY_FLOOR = "history_change_floor"
DB_META_KEY_EPOCH = "history_epoch"
# Recent changes are enough for normal incremental sync.  Clients offline for
# longer than this must take a fresh snapshot.
HISTORY_CHANGE_RETENTION_SECONDS = 6 * 3600

SERVER_IDS_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS server_ids ("
    " server_id INTEGER PRIMARY KEY,"
    " ip_port TEXT NOT NULL UNIQUE"
    ")"
)

# Durable discovery time.  server_history cannot hold this forever because
# old activity rows are thinned and averaged; this small side table keeps one
# row per server and survives even when an old scanner replaces server_state.
SERVER_FIRST_SEEN_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS server_first_seen ("
    " server_id INTEGER PRIMARY KEY,"
    " first_seen INTEGER NOT NULL"
    ")"
)

# Hourly shared-DB online counts.  A row is stored per hour bucket, so a
# restart within the same hour refreshes that bucket instead of duplicating
# it.  The web viewer graphs these samples.
SERVER_ONLINE_HISTORY_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS server_online_history ("
    " sampled_at INTEGER PRIMARY KEY,"
    " online INTEGER NOT NULL,"
    " total INTEGER NOT NULL"
    ")"
)

# Hourly version distribution: one row per normalized version group per hour.
# Stored on the shared DB server so the web viewer can graph version shares
# over time without retaining every raw version string per sample.
SERVER_VERSION_HISTORY_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS server_version_history ("
    " sampled_at INTEGER NOT NULL,"
    " version TEXT NOT NULL,"
    " servers INTEGER NOT NULL,"
    " PRIMARY KEY (sampled_at, version)"
    ") WITHOUT ROWID"
)

SERVER_VIEW_SQL = (
    "CREATE VIEW servers AS SELECT s.*,"
    " COALESCE("
    "  (SELECT f.first_seen FROM server_ids i"
    "   JOIN server_first_seen f ON f.server_id=i.server_id"
    "   WHERE i.ip_port=s.ip_port),"
    "  (SELECT MIN(seen_at) FROM server_history h"
    "   JOIN server_ids i ON i.server_id=h.server_id"
    "   WHERE i.ip_port=s.ip_port)) AS first_seen,"
    " (SELECT MAX(seen_at) FROM server_history h"
    "  JOIN server_ids i ON i.server_id=h.server_id"
    "  WHERE i.ip_port=s.ip_port) AS last_seen"
    " FROM server_state s"
)

SERVER_STATE_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS server_state ("
    " ip_port TEXT PRIMARY KEY,"
    " host TEXT DEFAULT '',"
    " port INTEGER DEFAULT 25565,"
    " motd TEXT DEFAULT '',"
    " players_online INTEGER DEFAULT 0,"
    " max_players INTEGER DEFAULT 0,"
    " version TEXT DEFAULT '',"
    " protocol INTEGER,"
    " cracked INTEGER DEFAULT NULL,"
    " whitelist TEXT DEFAULT '',"
    " times_seen INTEGER DEFAULT 1,"
    " last_source TEXT DEFAULT '',"
    " needs_sync INTEGER DEFAULT 1,"
    " players_now TEXT,"
    " players_ever TEXT,"
    " online INTEGER DEFAULT 1"
    ")"
)

HISTORY_TABLES = (
    "CREATE TABLE IF NOT EXISTS \"server_history\" ("
    " server_id INTEGER NOT NULL,"
    " seen_at INTEGER NOT NULL,"
    " players_online INTEGER,"
    " max_players INTEGER,"
    " players TEXT,"
    " PRIMARY KEY (server_id, seen_at)"
    ") WITHOUT ROWID",
)

HISTORY_CHANGES_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS history_changes ("
    " seq INTEGER PRIMARY KEY,"
    " server_id INTEGER NOT NULL,"
    " seen_at INTEGER NOT NULL,"
    " changed_at INTEGER NOT NULL,"
    " UNIQUE (server_id, seen_at)"
    ")"
)

# Only pending local sightings live here.  On a shared server this table is
# normally empty; on a scanner it holds the rows waiting for the next upload.
HISTORY_UNSYNCED_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS server_history_unsynced ("
    " server_id INTEGER NOT NULL,"
    " seen_at INTEGER NOT NULL,"
    " PRIMARY KEY (server_id, seen_at)"
    ") WITHOUT ROWID"
)

HISTORY_INDEXES = (
    # The User Log only needs sightings that actually sampled players.
    "CREATE INDEX IF NOT EXISTS idx_server_history_players_time"
    " ON server_history(seen_at DESC) WHERE players IS NOT NULL",
)

PLAYER_BLOB_SEP = "\x1f"
PLAYER_BLOB_MAX = 500


def init_history_schema(con: sqlite3.Connection):
    """Create the current per-sighting tables and indexes."""
    con.execute(SERVER_IDS_SCHEMA)
    con.execute(SERVER_FIRST_SEEN_SCHEMA)
    con.execute(SERVER_ONLINE_HISTORY_SCHEMA)
    con.execute(SERVER_VERSION_HISTORY_SCHEMA)
    con.execute(HISTORY_UNSYNCED_SCHEMA)
    con.execute("CREATE TABLE IF NOT EXISTS db_meta ("
                " key TEXT PRIMARY KEY, value TEXT)")
    for statement in HISTORY_TABLES:
        con.execute(statement)
    if object_type(con, STATE_TABLE) == "table":
        con.execute("CREATE INDEX IF NOT EXISTS idx_server_state_version"
                    " ON server_state(version)")
    con.execute(HISTORY_CHANGES_SCHEMA)
    con.execute("DROP INDEX IF EXISTS idx_history_changes_changed_at")
    for statement in HISTORY_INDEXES:
        con.execute(statement)


def history_epoch(con: sqlite3.Connection) -> str:
    """Random token that invalidates cursors after a rebuild/upgrade."""
    row = con.execute(
        "SELECT value FROM db_meta WHERE key=?", (DB_META_KEY_EPOCH,)).fetchone()
    return str(row[0]) if row and row[0] is not None else ""


def ensure_history_epoch(con: sqlite3.Connection, value: str = "") -> str:
    """Return the stored epoch, creating it on databases upgraded in place."""
    current = history_epoch(con)
    if current:
        return current
    epoch = str(value or "").strip() or secrets.token_hex(8)
    con.execute(
        "INSERT OR REPLACE INTO db_meta (key, value) VALUES (?, ?)",
        (DB_META_KEY_EPOCH, epoch))
    return epoch


def history_change_seq(con: sqlite3.Connection) -> int:
    """Current (last allocated) change-log sequence number."""
    try:
        row = con.execute(
            "SELECT value FROM db_meta WHERE key=?",
            (DB_META_KEY_SEQ,)).fetchone()
        return max(0, int(row[0])) if row and row[0] is not None else 0
    except Exception:
        return 0


def _allocate_history_seqs(con: sqlite3.Connection, count: int) -> tuple[int, int]:
    """Reserve ``count`` contiguous change sequences, returning (first, last)."""
    if count <= 0:
        return 0, 0
    row = con.execute(
        "INSERT INTO db_meta (key, value) VALUES (?, ?)"
        " ON CONFLICT(key) DO UPDATE SET"
        " value=CAST(db_meta.value AS INTEGER) + ?"
        " RETURNING CAST(value AS INTEGER)",
        (DB_META_KEY_SEQ, str(count), count)).fetchone()
    last = int(row[0]) if row else count
    return last - count + 1, last


def record_history_changes(con: sqlite3.Connection, keys, changed_at=None):
    """Log that history rows were inserted or updated.

    Only the latest change per ``(server_id, seen_at)`` is kept; replacing an
    existing entry gives it a fresh sequence so other clients see the update.
    """
    keys = list(dict.fromkeys(
        (int(server_id), int(seen_at))
        for server_id, seen_at in keys
        if server_id is not None and seen_at is not None))
    if not keys:
        return
    first, _last = _allocate_history_seqs(con, len(keys))
    stamp = int(time.time() if changed_at is None else changed_at)
    con.executemany(
        "INSERT OR REPLACE INTO history_changes"
        " (seq, server_id, seen_at, changed_at) VALUES (?, ?, ?, ?)",
        ((first + i, server_id, seen_at, stamp)
         for i, (server_id, seen_at) in enumerate(keys)))


def clean_history_changes(con: sqlite3.Connection):
    """Drop change-log entries whose history row no longer exists."""
    con.execute(
        "DELETE FROM history_changes"
        " WHERE NOT EXISTS (SELECT 1 FROM server_history h"
        "  WHERE h.server_id=history_changes.server_id"
        "    AND h.seen_at=history_changes.seen_at)")


def prune_history_changes(con: sqlite3.Connection,
                          max_age_seconds=HISTORY_CHANGE_RETENTION_SECONDS,
                          now=None) -> int:
    """Drop change-log entries older than the incremental catch-up window."""
    cutoff = int((time.time() if now is None else float(now))
                 - max_age_seconds)
    row = con.execute(
        "SELECT MAX(seq) FROM history_changes WHERE changed_at < ?",
        (cutoff,)).fetchone()
    deleted_max = int(row[0]) if row and row[0] is not None else 0
    cur = con.execute(
        "DELETE FROM history_changes WHERE changed_at < ?", (cutoff,))
    removed = max(0, int(cur.rowcount or 0))
    clean_history_changes(con)
    if deleted_max:
        # A client at this sequence has seen every change that is now gone;
        # an older cursor must start from a fresh snapshot.
        floor = max(history_change_floor(con), deleted_max)
        con.execute(
            "INSERT OR REPLACE INTO db_meta (key, value) VALUES (?, ?)",
            (DB_META_KEY_FLOOR, str(floor)))
    return removed


def history_change_floor(con: sqlite3.Connection) -> int:
    """Lowest cursor a client may resume from without missing a change."""
    try:
        row = con.execute(
            "SELECT value FROM db_meta WHERE key=?",
            (DB_META_KEY_FLOOR,)).fetchone()
        return max(0, int(row[0])) if row and row[0] is not None else 0
    except Exception:
        return 0


def vacuum_if_bloated(con: sqlite3.Connection):
    """VACUUM once when cleanup frees a significant part of the DB."""
    try:
        con.commit()
        page_count = int(con.execute("PRAGMA page_count").fetchone()[0] or 0)
        free = int(con.execute("PRAGMA freelist_count").fetchone()[0] or 0)
        if page_count and free > max(64, page_count // 10):
            con.execute("VACUUM")
    except Exception:
        pass


def object_type(con: sqlite3.Connection, name: str):
    """'table', 'view', or None for one schema object."""
    row = con.execute(
        "SELECT type FROM sqlite_master WHERE name=?", (name,)).fetchone()
    return str(row[0]) if row else None


def base_table(con: sqlite3.Connection) -> str:
    """Name of the writable servers table (v3 uses ``server_state``)."""
    if object_type(con, STATE_TABLE) == "table":
        return STATE_TABLE
    return "servers"


def ensure_view(con: sqlite3.Connection, recreate: bool = False):
    """Create the derived ``servers`` view, optionally replacing it."""
    if object_type(con, STATE_TABLE) != "table":
        return
    existing = object_type(con, SERVER_VIEW)
    if existing == "view":
        if not recreate:
            return
        con.execute("DROP VIEW servers")
    elif existing not in (None, "view"):
        raise RuntimeError(
            f"servers is not a view; this database is not format {CURRENT_FORMAT}")
    con.execute(SERVER_VIEW_SQL)




def _column_names(con: sqlite3.Connection, table: str):
    return [str(row[1]) for row in con.execute(f"PRAGMA table_info({table})")]


def _to_float(value) -> float:
    try:
        return float(value or 0)
    except Exception:
        return 0.0


def _to_int(value, default=0) -> int:
    try:
        return int(value)
    except Exception:
        return default


ANONYMOUS_PLAYER_NAMES = {"anonymous player", "anonymousplayer"}


def is_anonymous_player_name(value) -> bool:
    """Synthetic placeholder some servers use instead of a real player."""
    return str(value or "").strip().lower() in ANONYMOUS_PLAYER_NAMES


def is_spoofed_player_name(value) -> bool:
    """True for color codes/emoji/control symbols used in fake ad names."""
    text = str(value or "")
    for ch in text:
        if ch == "\u00a7":
            return True
        cp = ord(ch)
        if cp >= 0x1F000:
            return True
        if 0x2600 <= cp <= 0x27BF or 0x2B00 <= cp <= 0x2BFF:
            return True
        if cp in (0x200D, 0x20E3, 0xFE0F):
            return True
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "So"):
            return True
    return False


def _name_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        raw = value
    else:
        text = str(value).strip()
        if not text or text == "[]":
            return []
        try:
            parsed = json.loads(text)
        except Exception:
            return []
        if not isinstance(parsed, list):
            return []
        raw = parsed
    out = []
    seen = set()
    for item in raw:
        name = str(item or "").strip()
        if name and not is_spoofed_player_name(name) and name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _blob_names(value) -> list[str]:
    """Decode a player roster blob (or legacy JSON/list) into names."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        raw = value
    else:
        text = str(value)
        if not text:
            return []
        if text.lstrip().startswith("["):
            try:
                parsed = json.loads(text)
            except Exception:
                return []
            raw = parsed if isinstance(parsed, list) else []
        else:
            raw = text.split(PLAYER_BLOB_SEP)
    out = []
    seen = set()
    for item in raw:
        name = str(item or "").strip()
        if (name and not is_spoofed_player_name(name)
                and not is_anonymous_player_name(name)
                and name not in seen):
            seen.add(name)
            out.append(name)
    return out


def encode_player_blob(names) -> str | None:
    """One compact roster -> stored blob (None when empty)."""
    values = _blob_names(names)
    if not values:
        return None
    values = sorted(values, key=str.lower)[:PLAYER_BLOB_MAX]
    return PLAYER_BLOB_SEP.join(values)


def decode_player_blob(value) -> list[str]:
    """Stored blob (or legacy JSON/list) -> sorted activity names."""
    values = _blob_names(value)
    return sorted(values, key=str.lower)


def merge_player_blobs(old, new) -> str | None:
    """Union two rosters, keeping established (old) names first."""
    merged = _blob_names(old)
    seen = set(merged)
    for name in _blob_names(new):
        if name not in seen:
            seen.add(name)
            merged.append(name)
    return encode_player_blob(merged)


def ensure_server_id(con: sqlite3.Connection, ip_port) -> int | None:
    """Return the stable integer id for an ip:port, creating it if needed."""
    ip_port = str(ip_port or "").strip()
    if not ip_port:
        return None
    row = con.execute(
        "SELECT server_id FROM server_ids WHERE ip_port=?",
        (ip_port,)).fetchone()
    if row is not None:
        try:
            return int(row[0])
        except Exception:
            return None
    try:
        con.execute(
            "INSERT OR IGNORE INTO server_ids(ip_port) VALUES(?)",
            (ip_port,))
    except Exception:
        pass
    row = con.execute(
        "SELECT server_id FROM server_ids WHERE ip_port=?",
        (ip_port,)).fetchone()
    try:
        return int(row[0]) if row is not None else None
    except Exception:
        return None


def first_seen_for(con: sqlite3.Connection, ip_port) -> int:
    """Durable first-seen time, falling back to the oldest surviving row."""
    ip_port = str(ip_port or "").strip()
    if not ip_port:
        return 0
    row = con.execute(
        "SELECT f.first_seen FROM server_first_seen f"
        " JOIN server_ids i ON i.server_id=f.server_id"
        " WHERE i.ip_port=? LIMIT 1", (ip_port,)).fetchone()
    if row is not None and row[0]:
        return int(_to_float(row[0]))
    row = con.execute(
        "SELECT MIN(h.seen_at) FROM server_history h"
        " JOIN server_ids i ON i.server_id=h.server_id"
        " WHERE i.ip_port=?", (ip_port,)).fetchone()
    return int(_to_float(row[0])) if row is not None and row[0] else 0


def set_first_seen(con: sqlite3.Connection, ip_port, first_seen,
                   replace=True) -> bool:
    """Store a server's first-seen time (optionally only when missing)."""
    stamp = int(_to_float(first_seen))
    if not ip_port or stamp <= 0:
        return False
    server_id = ensure_server_id(con, ip_port)
    if server_id is None:
        return False
    verb = "INSERT OR REPLACE" if replace else "INSERT OR IGNORE"
    con.execute(
        f"{verb} INTO server_first_seen(server_id, first_seen)"
        " VALUES (?, ?)", (server_id, stamp))
    return True


def ensure_first_seen(con: sqlite3.Connection, ip_port, fallback=0) -> bool:
    """Freeze the earliest known discovery time without moving it backwards."""
    server_id = ensure_server_id(con, ip_port)
    if server_id is None:
        return False
    stamp = int(_to_float(fallback))
    con.execute(
        "INSERT OR IGNORE INTO server_first_seen(server_id, first_seen)"
        " SELECT ?, COALESCE("
        "  (SELECT MIN(h.seen_at) FROM server_history h"
        "   WHERE h.server_id=? AND h.seen_at > 0),"
        "  ?)",
        (server_id, server_id, stamp))
    return True


def mark_history_unsynced(con, server_id, seen_at):
    """Queue one history key for upload to the shared DB."""
    con.execute(
        "INSERT OR IGNORE INTO server_history_unsynced(server_id, seen_at)"
        " VALUES (?, ?)", (server_id, seen_at))


def clean_unsynced_history(con):
    """Drop queue entries whose history row no longer exists."""
    con.execute(
        "DELETE FROM server_history_unsynced"
        " WHERE NOT EXISTS (SELECT 1 FROM server_history h"
        "  WHERE h.server_id=server_history_unsynced.server_id"
        "    AND h.seen_at=server_history_unsynced.seen_at)")


def _insert_history(con, ip_port, seen_at, players_online, max_players,
                    names=(), synced=0, merge=False, log_changes=False):
    try:
        seen_at = int(float(seen_at))
    except (TypeError, ValueError):
        return None
    if not ip_port or seen_at <= 0:
        return None
    server_id = ensure_server_id(con, ip_port)
    if server_id is None:
        return None
    players = encode_player_blob(names)
    if merge and players is not None:
        row = con.execute(
            "SELECT players FROM server_history"
            " WHERE server_id=? AND seen_at=?", (server_id, seen_at)).fetchone()
        if row is not None:
            players = merge_player_blobs(row[0], players)
            con.execute(
                "UPDATE server_history SET players=?"
                " WHERE server_id=? AND seen_at=?",
                (players, server_id, seen_at))
            if players:
                mark_history_unsynced(con, server_id, seen_at)
            if log_changes:
                record_history_changes(con, [(server_id, seen_at)])
            return server_id, seen_at
    cur = con.execute(
        "INSERT OR IGNORE INTO server_history"
        " (server_id, seen_at, players_online, max_players, players)"
        " VALUES (?, ?, ?, ?, ?)",
        (server_id, seen_at, players_online, max_players, players))
    changed = bool(cur.rowcount)
    if synced == 0 and changed:
        mark_history_unsynced(con, server_id, seen_at)
    if log_changes and changed:
        record_history_changes(con, [(server_id, seen_at)])
    return (server_id, seen_at) if changed else None


# Activity history thinning.  Sighting rows power the charts; players_ever
# lives in server_state and is never touched here.  Older history is thinned
# to progressively coarser spacing but is never deleted by age.
HISTORY_RETENTION_SECONDS = 4 * 86400  # legacy name; age deletion removed
ACTIVITY_GAP_SECONDS = 5 * 60
# Backwards-compatible names: all sightings share the same base resolution
# when they are recent; age-based tiers below thin older rows further.
ACTIVITY_PLAYER_GAP_SECONDS = ACTIVITY_GAP_SECONDS
ACTIVITY_EMPTY_GAP_SECONDS = ACTIVITY_GAP_SECONDS
# (minimum age in seconds, minimum retained spacing in seconds)
ACTIVITY_THINNING_TIERS = (
    (7 * 86400, 3 * 3600),
    (4 * 86400, 3600),
    (2 * 86400, 30 * 60),
    (3 * 3600, 15 * 60),
)
# Long runs of empty/offline status pings (0 players and no roster) are
# condensed to their first and last sightings.  Shorter zero stretches keep
# the normal 5/15/30-minute activity resolution.
ZERO_RUN_CONDENSE_SECONDS = 6 * 3600


def activity_thinning_gap(age_seconds, base_gap_seconds=ACTIVITY_GAP_SECONDS):
    """Return the minimum spacing for activity data of the given age."""
    age = float(age_seconds or 0)
    for minimum_age, gap in ACTIVITY_THINNING_TIERS:
        if age > minimum_age:
            return float(gap)
    return float(base_gap_seconds)


def prune_history(con: sqlite3.Connection, max_age_seconds=None,
                  now=None) -> int:
    """Retained for compatibility: old sightings are no longer deleted.

    Activity history is thinned by :func:`prune_activity` according to age
    instead.  This still removes placeholder servers and deduplicates ports.
    """
    try:
        remove_placeholder_servers(con)
    except Exception:
        pass
    try:
        deduplicate_ports(con, mark_dirty=False, log_changes=True)
    except Exception:
        pass
    return 0


PLACEHOLDER_MOTD = "server not found for the given address"
PLACEHOLDER_PAY = "pay for the server on"
PLACEHOLDER_DOMAIN = "use the server domain to connect"
PLACEHOLDER_MOTD_MARKERS = (
    PLACEHOLDER_MOTD, "antybot", PLACEHOLDER_PAY, PLACEHOLDER_DOMAIN)


def is_placeholder_server(motd, version=None, max_players=None):
    """True for hosting-provider placeholder pages that are not servers.

    Some hosts answer unknown hostnames with a fake status response instead
    of failing the connection.  Their MOTDs are distinctive and everything
    else is placeholder data, so they must never be stored as discoveries.
    """
    text = str(motd or "").strip().lower()
    if PLACEHOLDER_MOTD in text:
        if "craftserve.com" in text or "craftserve" in text:
            return True
        try:
            maximum = int(max_players or 0)
        except Exception:
            maximum = 0
        ver = str(version or "").strip().lower()
        return maximum <= 1 and ver in ("???", "?", "")
    if "antybot" in text and ("csrv.gg" in text or "verify yourself" in text):
        return True
    if PLACEHOLDER_PAY in text and "craftserve.com" in text:
        return True
    if "unknown server" in text and PLACEHOLDER_DOMAIN in text:
        return True
    return False


def remove_placeholder_servers(con: sqlite3.Connection) -> int:
    """Delete placeholder rows and their history/server-id bookkeeping."""
    try:
        where = " OR ".join(
            "lower(COALESCE(motd, '')) LIKE ?"
            for _marker in PLACEHOLDER_MOTD_MARKERS)
        rows = con.execute(
            "SELECT ip_port, motd, version, max_players FROM server_state"
            " WHERE " + where,
            tuple(f"%{marker}%" for marker in PLACEHOLDER_MOTD_MARKERS),
        ).fetchall()
    except Exception:
        return 0
    removed = 0
    for ip_port, motd, version, maximum in rows:
        if not is_placeholder_server(motd, version, maximum):
            continue
        sid = None
        try:
            row = con.execute(
                "SELECT server_id FROM server_ids WHERE ip_port=?",
                (ip_port,)).fetchone()
            sid = row[0] if row else None
        except Exception:
            sid = None
        if sid is not None:
            for table in ("server_history", "server_history_unsynced",
                          "server_first_seen"):
                try:
                    con.execute(
                        f"DELETE FROM {table} WHERE server_id=?", (sid,))
                except Exception:
                    pass
            try:
                con.execute(
                    "DELETE FROM server_ids WHERE server_id=?", (sid,))
            except Exception:
                pass
        try:
            con.execute(
                "DELETE FROM server_state WHERE ip_port=?", (ip_port,))
        except Exception:
            pass
        try:
            con.execute(
                "DELETE FROM server_rescan WHERE ip_port=?", (ip_port,))
        except Exception:
            pass
        removed += 1
    if removed:
        try:
            clean_unsynced_history(con)
        except Exception:
            pass
        try:
            clean_history_changes(con)
        except Exception:
            pass
    return removed


def prune_activity(con: sqlite3.Connection, max_age_seconds=None,
                   player_gap_seconds=ACTIVITY_GAP_SECONDS,
                   empty_gap_seconds=None, now=None) -> dict:
    """Thin activity history by age and average player counts per period.

    Recent sightings use ``player_gap_seconds`` (5 minutes).  Older data is
    thinned to 15 minutes after 3 hours, 30 minutes after 2 days, 1 hour
    after 4 days, and 3 hours after a week.  Nothing is deleted by age.
    Measurements collapsed into a retained point are averaged into that
    point's ``players_online`` value.  Long zero-player/no-roster runs
    (spanning at least ``ZERO_RUN_CONDENSE_SECONDS``) are condensed to their
    first and last sightings.  The first and newest sighting of each server
    are kept.  ``max_age_seconds`` and ``empty_gap_seconds`` are accepted for
    compatibility with older callers and ignored.
    """
    now = time.time() if now is None else float(now)
    removed_old = 0
    try:
        prune_history(con)
    except Exception:
        pass

    con.execute("DROP TABLE IF EXISTS temp.history_prune_ids")
    con.execute(
        "CREATE TEMP TABLE history_prune_ids ("
        " server_id INTEGER NOT NULL, seen_at INTEGER NOT NULL,"
        " PRIMARY KEY (server_id, seen_at)) WITHOUT ROWID")
    rows = con.execute(
        "SELECT server_id, seen_at, players_online FROM server_history"
        " ORDER BY server_id ASC, seen_at ASC")
    pending = []
    current_server = None
    last_kept = 0.0
    anchor_seen = None
    anchor_players = None
    last_was_deleted = False
    batch = []
    update_batch = []
    thinned_total = 0

    def flush_batch():
        nonlocal batch, thinned_total
        if batch:
            con.executemany(
                "INSERT OR IGNORE INTO history_prune_ids(server_id, seen_at)"
                " VALUES (?, ?)",
                batch)
            thinned_total += len(batch)
            batch = []

    def flush_updates():
        nonlocal update_batch
        if update_batch:
            con.executemany(
                "UPDATE server_history SET players_online=?"
                " WHERE server_id=? AND seen_at=?",
                update_batch)
            update_batch = []

    def finalize_anchor():
        nonlocal pending, anchor_seen, anchor_players, last_was_deleted
        if current_server is None:
            return
        if pending:
            measured = [value for _seen, value in pending
                        if value is not None]
            if measured:
                samples = ([anchor_players]
                           if anchor_players is not None else []) + measured
                average = (sum(samples) + len(samples) // 2) // len(samples)
                if anchor_players != average:
                    update_batch.append((average, current_server, anchor_seen))
            batch.extend((current_server, seen) for seen, _value in pending)
            pending = []
        last_was_deleted = False

    base_gap = float(player_gap_seconds)
    for server_id, seen_at, players_online in rows:
        if server_id != current_server:
            if current_server is not None:
                if last_was_deleted and pending:
                    pending.pop()
                finalize_anchor()
                flush_batch()
                flush_updates()
            current_server = server_id
            last_kept = float(seen_at or 0)
            anchor_seen = seen_at
            anchor_players = players_online
            pending = []
            last_was_deleted = False
            continue
        seen = float(seen_at or 0)
        gap = seen - last_kept
        threshold = activity_thinning_gap(now - seen, base_gap)
        if gap >= threshold:
            finalize_anchor()
            last_kept = seen
            anchor_seen = seen_at
            anchor_players = players_online
        else:
            pending.append((seen_at, players_online))
            last_was_deleted = True

    if current_server is not None:
        if last_was_deleted and pending:
            pending.pop()
        finalize_anchor()
    flush_batch()
    flush_updates()
    rows.close()

    con.execute(
        "DELETE FROM server_history WHERE EXISTS ("
        " SELECT 1 FROM history_prune_ids p"
        " WHERE p.server_id=server_history.server_id"
        "   AND p.seen_at=server_history.seen_at)")
    age_thinned = int(con.execute(
        "SELECT COUNT(*) FROM temp.history_prune_ids").fetchone()[0] or 0)
    con.execute("DELETE FROM temp.history_prune_ids")

    # Second pass: collapse long all-zero/no-roster runs to their endpoints.
    zero_batch = []
    zero_thinned = 0

    def flush_zero_batch():
        nonlocal zero_batch, zero_thinned
        if zero_batch:
            con.executemany(
                "INSERT OR IGNORE INTO history_prune_ids(server_id, seen_at)"
                " VALUES (?, ?)", zero_batch)
            zero_thinned += len(zero_batch)
            zero_batch = []

    def flush_zero_run(server_id, run):
        if (server_id is not None and len(run) >= 3
                and (run[-1] - run[0]) >= ZERO_RUN_CONDENSE_SECONDS):
            zero_batch.extend((server_id, seen) for seen in run[1:-1])
            if len(zero_batch) >= 1000:
                flush_zero_batch()

    zero_rows = con.execute(
        "SELECT server_id, seen_at, players_online, players"
        " FROM server_history ORDER BY server_id ASC, seen_at ASC")
    zero_server = None
    zero_run = []
    for server_id, seen_at, players_online, players in zero_rows:
        is_zero = ((players_online is None or int(players_online or 0) == 0)
                   and not players)
        if server_id != zero_server:
            flush_zero_run(zero_server, zero_run)
            zero_server = server_id
            zero_run = [seen_at] if is_zero else []
        elif is_zero:
            zero_run.append(seen_at)
        else:
            flush_zero_run(server_id, zero_run)
            zero_run = []
    flush_zero_run(zero_server, zero_run)
    flush_zero_batch()
    zero_rows.close()
    con.execute(
        "DELETE FROM server_history WHERE EXISTS ("
        " SELECT 1 FROM history_prune_ids p"
        " WHERE p.server_id=server_history.server_id"
        "   AND p.seen_at=server_history.seen_at)")
    con.execute("DROP TABLE IF EXISTS temp.history_prune_ids")
    thinned_total = age_thinned + zero_thinned
    if thinned_total:
        clean_unsynced_history(con)
        clean_history_changes(con)
    prune_history_changes(con)
    return {"removed_old": removed_old, "thinned": thinned_total}


def name_list(value) -> list[str]:
    """Decode a players_now/players_ever JSON value into names."""
    return _name_list(value)


DEDUPE_MIN_PORTS = 5
DEDUPE_PLAYER_CAP = 500


def _dedupe_chunks(values, size=500):
    values = list(values)
    for start in range(0, len(values), size):
        yield values[start:start + size]


def dedupe_signature(motd, version, protocol):
    """Identity used to recognise the same server on another port.

    Shared by the batch dedupe pass and the scanner's per-result check.
    """
    try:
        protocol = int(protocol)
    except Exception:
        protocol = -1
    return (str(motd or "").strip().lower(),
            str(version or "").strip().lower(), protocol)


def _dedupe_port(ip_port):
    try:
        return int(str(ip_port).rsplit(":", 1)[1])
    except Exception:
        return 0


def _dedupe_host(ip_port):
    return str(ip_port).rsplit(":", 1)[0]


def _dedupe_whitelist_rank(value):
    text = str(value or "").strip().lower()
    if text.startswith("not whitelisted"):
        return 3
    if text.startswith("whitelisted"):
        return 2
    if text.startswith("unknown"):
        return 1
    return 0


def _dedupe_names(value, out):
    for name in _name_list(value):
        out.add(name)


def deduplicate_ports(con, min_ports=DEDUPE_MIN_PORTS, mark_dirty=True,
                      log_changes=False):
    """Merge a host that answers identically on many ports into one row.

    This is the same rule the Minecraft viewer applies: same host + same
    MOTD/version/protocol, with at least ``min_ports`` rows.  The
    representative prefers port 25565, then the most-seen port.  Duplicate
    history is removed (after preserving the group's first/last endpoints on
    the representative) so VACUUM can reclaim the file space.  New scanner
    results are already checked against this signature before insertion;
    this pass also clears rows written by older nodes or before that check.

    The caller owns the transaction and must commit/rollback.  Returns a dict
    with groups/removed/inserted counts.
    """
    table = base_table(con)
    columns = {str(row[1]) for row in con.execute(f"PRAGMA table_info({table})")}
    required = {"ip_port", "motd", "version", "protocol", "players_online",
                "max_players", "times_seen", "players_now", "players_ever"}
    if not required.issubset(columns):
        return {"groups": 0, "removed_state": 0, "removed_history": 0,
                "inserted_history": 0}
    has_needs_sync = "needs_sync" in columns
    has_seq = "seq" in columns

    # Cheap precheck: the full pass materializes every state row in Python.
    # On a clean DB there are no same-host/signature groups at all, so avoid
    # that scan (important on Raspberry Pi-class hardware).
    try:
        candidates = con.execute(
            f"SELECT COUNT(*) FROM ("
            f" SELECT 1 FROM {table}"
            f" GROUP BY substr(ip_port, 1, instr(ip_port, ':') - 1),"
            f" lower(trim(COALESCE(motd, ''))),"
            f" lower(trim(COALESCE(version, ''))),"
            f" COALESCE(CAST(protocol AS INTEGER), -1)"
            f" HAVING COUNT(*) >= ?)", (int(min_ports),)).fetchone()[0]
    except Exception:
        candidates = None
    if candidates == 0:
        return {"groups": 0, "removed_state": 0, "removed_history": 0,
                "inserted_history": 0}

    old_factory = con.row_factory
    con.row_factory = sqlite3.Row
    try:
        groups = {}
        for row in con.execute(f"SELECT * FROM {table}"):
            key = (_dedupe_host(row["ip_port"]),
                   dedupe_signature(row["motd"], row["version"], row["protocol"]))
            groups.setdefault(key, []).append(row)
        work = [group for group in groups.values() if len(group) >= min_ports]
        if not work:
            return {"groups": 0, "removed_state": 0, "removed_history": 0,
                    "inserted_history": 0}

        history = {}
        stored_first = {}
        all_ips = [row["ip_port"] for group in work for row in group]
        for chunk in _dedupe_chunks(all_ips):
            marks = ",".join("?" * len(chunk))
            for ip, first, last in con.execute(
                    f"SELECT i.ip_port, MIN(h.seen_at), MAX(h.seen_at)"
                    f" FROM server_history h"
                    f" JOIN server_ids i ON i.server_id=h.server_id"
                    f" WHERE i.ip_port IN ({marks})"
                    f" GROUP BY i.ip_port", chunk):
                history[ip] = (float(first or 0), float(last or 0))
            for ip, first in con.execute(
                    f"SELECT i.ip_port, f.first_seen"
                    f" FROM server_first_seen f"
                    f" JOIN server_ids i ON i.server_id=f.server_id"
                    f" WHERE i.ip_port IN ({marks})", chunk):
                stored_first[ip] = float(first or 0)

        removed_state = removed_history = inserted_history = 0
        synced = 0 if (has_needs_sync and mark_dirty) else 1
        for group in work:
            representative = group[0]
            best_port = _dedupe_port(representative["ip_port"]) == 25565
            for row in group[1:]:
                canonical = _dedupe_port(row["ip_port"]) == 25565
                if canonical != best_port:
                    if canonical:
                        representative = row
                        best_port = True
                    continue
                if int(row["times_seen"] or 0) > int(representative["times_seen"] or 0):
                    representative = row
                elif (int(row["times_seen"] or 0) == int(representative["times_seen"] or 0)
                      and int(row["players_online"] or 0) > int(representative["players_online"] or 0)):
                    representative = row

            ever_names = set()
            now_names = []
            online = maximum = times_seen = 0
            cracked = None
            whitelist = ""
            source = ""
            for row in group:
                _dedupe_names(row["players_ever"], ever_names)
                _dedupe_names(row["players_now"], ever_names)
                names_now = _name_list(row["players_now"])
                if names_now and not now_names:
                    now_names = names_now
                online = max(online, int(row["players_online"] or 0))
                maximum = max(maximum, int(row["max_players"] or 0))
                times_seen = max(times_seen, int(row["times_seen"] or 0))
                if cracked is None and row["cracked"] is not None:
                    cracked = row["cracked"]
                if _dedupe_whitelist_rank(row["whitelist"]) > _dedupe_whitelist_rank(whitelist):
                    whitelist = row["whitelist"] or ""
                if source_is_cracked_verdict(row["last_source"]):
                    source = row["last_source"] or ""
            if not source:
                source = representative["last_source"] or ""
            if not now_names:
                now_names = _name_list(representative["players_now"])
            if not whitelist:
                whitelist = representative["whitelist"] or ""
            if cracked is None:
                cracked = representative["cracked"]

            stored = min((stored_first[ip] for ip in
                          (row["ip_port"] for row in group)
                          if ip in stored_first and stored_first[ip] > 0),
                         default=0.0)
            history_first = min((history[ip][0] for ip in
                                 (row["ip_port"] for row in group)
                                 if ip in history and history[ip][0] > 0),
                                default=0.0)
            first = stored or history_first
            last = max((history[ip][1] for ip in
                        (row["ip_port"] for row in group)
                        if ip in history), default=0.0)
            if first > 0 and last >= first:
                insert_range(con, representative["ip_port"], first, last,
                             online, maximum, now_names,
                             sorted(ever_names, key=str.lower)[:DEDUPE_PLAYER_CAP],
                             synced=synced, log_changes=log_changes)
                set_first_seen(con, representative["ip_port"], first,
                               replace=True)
                inserted_history += 2 if abs(last - first) >= 1e-9 else 1

            duplicate_ips = [row["ip_port"] for row in group
                             if row["ip_port"] != representative["ip_port"]]
            for chunk in _dedupe_chunks(duplicate_ips):
                marks = ",".join("?" * len(chunk))
                cur = con.execute(
                    f"DELETE FROM server_history WHERE server_id IN"
                    f" (SELECT server_id FROM server_ids"
                    f"  WHERE ip_port IN ({marks}))", chunk)
                removed_history += max(0, cur.rowcount)
                con.execute(
                    f"DELETE FROM server_history_unsynced WHERE server_id IN"
                    f" (SELECT server_id FROM server_ids"
                    f"  WHERE ip_port IN ({marks}))", chunk)
                con.execute(
                    f"DELETE FROM server_first_seen WHERE server_id IN"
                    f" (SELECT server_id FROM server_ids"
                    f"  WHERE ip_port IN ({marks}))", chunk)

            ever_json = json.dumps(sorted(ever_names, key=str.lower)[:DEDUPE_PLAYER_CAP],
                                   ensure_ascii=False) if ever_names else None
            now_json = json.dumps(now_names[:DEDUPE_PLAYER_CAP],
                                  ensure_ascii=False) if now_names else None
            assignments = [
                "motd=?", "players_online=?", "max_players=?", "version=?",
                "protocol=?", "cracked=?", "whitelist=?", "times_seen=?",
                "last_source=?", "players_now=?", "players_ever=?",
            ]
            values = [representative["motd"], online, maximum,
                      representative["version"], representative["protocol"],
                      cracked, whitelist, times_seen, source, now_json, ever_json]
            if has_needs_sync:
                assignments.append("needs_sync=1" if mark_dirty else "needs_sync=0")
            if has_seq:
                assignments.append(
                    f"seq=(SELECT COALESCE(MAX(seq), 0) + 1 FROM {table})")
            con.execute(
                f"UPDATE {table} SET {', '.join(assignments)} WHERE ip_port=?",
                (*values, representative["ip_port"]))

            for chunk in _dedupe_chunks(duplicate_ips):
                marks = ",".join("?" * len(chunk))
                cur = con.execute(
                    f"DELETE FROM {table} WHERE ip_port IN ({marks})", chunk)
                removed_state += max(0, cur.rowcount)

        if removed_history:
            clean_history_changes(con)
        return {"groups": len(work), "removed_state": removed_state,
                "removed_history": removed_history,
                "inserted_history": inserted_history}
    finally:
        con.row_factory = old_factory


def insert_history(con, ip_port, seen_at, players_online=None,
                   max_players=None, names=(), synced=0, merge=False,
                   log_changes=False):
    """Insert one sighting (and its player samples) with duplicate safety."""
    _insert_history(con, ip_port, seen_at, players_online, max_players, names,
                    synced, merge=merge, log_changes=log_changes)


def insert_range(con, ip_port, first_seen, last_seen, players_online,
                 max_players, now_names=(), ever_names=(), synced=0,
                 log_changes=False):
    """Insert the two endpoints of an aggregated first/last-seen record.

    Used by sync: the current roster/count belongs to the last sighting,
    while the ever-seen names are attached to the first sighting so they are
    not lost.  When both endpoints are the same, there is one sighting with
    both player lists.
    """
    first_seen = int(_to_float(first_seen))
    last_seen = int(_to_float(last_seen))
    if first_seen <= 0 and last_seen <= 0:
        return
    if first_seen <= 0:
        first_seen = last_seen
    if last_seen <= 0:
        last_seen = first_seen
    if first_seen == last_seen:
        _insert_history(con, ip_port, first_seen, players_online,
                        max_players, list(ever_names) + list(now_names),
                        synced, log_changes=log_changes)
    else:
        _insert_history(con, ip_port, first_seen, None, None, ever_names,
                        synced, log_changes=log_changes)
        _insert_history(con, ip_port, last_seen, players_online,
                        max_players, now_names, synced, log_changes=log_changes)
    ensure_first_seen(con, ip_port, first_seen)




def detect_format(con: sqlite3.Connection) -> int:
    """Return the database's declared format version."""
    try:
        return int(con.execute("PRAGMA user_version").fetchone()[0] or 0)
    except Exception:
        return 0


def normalize_row(row: dict) -> dict:
    """Normalize one current-format wire/server row for local storage."""
    out = dict(row)
    out["cracked"] = cracked_state(row.get("cracked"))
    out["host"] = None
    for name in ("players_now", "players_ever"):
        if out.get(name) in (None, "", "[]"):
            out[name] = None
    return out


def cracked_state(value):
    """Any format-1 label or format-2 value -> 0, 1, or None (unset)."""
    if value is None:
        return None
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (int, float)):
        return 1 if value else 0
    text = str(value).strip().lower()
    if not text or text in ("unknown", "unset", "?", "null", "none"):
        return None
    if text in ("1", "true", "yes", "yes (cached)", "yes (heuristic)"):
        return 1
    if text.startswith("yes"):
        return 1
    if text in ("0", "false", "no"):
        return 0
    return None


def cracked_bool(value) -> int:
    """Any format-1 label or format-2 value -> 0/1 (None -> 0)."""
    return cracked_state(value) or 0




def source_is_cracked_verdict(source) -> bool:
    """True when last_source marks an authoritative cracked/online verdict.

    ``cracked`` rows are written by the explicit cracked checker (or the
    whitelist probe).  Plain scan sources are heuristic and must never
    overwrite an existing verdict.
    """
    return str(source or "").strip().lower() == "cracked"




























def _json_name_list(names):
    return json.dumps(names, ensure_ascii=False) if names else None


def clean_spoofed_player_data(con: sqlite3.Connection):
    """Drop ad/spoof names from activity and scrub stored player lists.

    "Anonymous Player" is kept in the players_now/players_ever lists but is
    not a real player, so it is removed from the roster history.
    """
    try:
        con.execute(
            "CREATE TABLE IF NOT EXISTS db_meta ("
            " key TEXT PRIMARY KEY, value TEXT)"
        )
        row = con.execute(
            "SELECT value FROM db_meta WHERE key='player_name_filter'"
        ).fetchone()
        if row and str(row[0]) == "3":
            return
        if object_type(con, "server_history") == "table":
            cur = con.execute(
                "SELECT server_id, seen_at, players FROM server_history"
                " WHERE players IS NOT NULL")
            updates = []
            changed_keys = []
            while True:
                rows = cur.fetchmany(1000)
                if not rows:
                    break
                for server_id, seen_at, blob in rows:
                    cleaned = encode_player_blob(_blob_names(blob))
                    if cleaned != blob:
                        updates.append((cleaned, server_id, seen_at))
                        changed_keys.append((server_id, seen_at))
                if len(updates) >= 1000:
                    con.executemany(
                        "UPDATE server_history SET players=?"
                        " WHERE server_id=? AND seen_at=?", updates)
                    updates.clear()
            if updates:
                con.executemany(
                    "UPDATE server_history SET players=?"
                    " WHERE server_id=? AND seen_at=?", updates)
            if changed_keys and object_type(con, HISTORY_CHANGES_TABLE) == "table":
                record_history_changes(con, changed_keys)
        if object_type(con, STATE_TABLE) == "table":
            cur = con.execute(
                "SELECT ip_port, players_now, players_ever FROM server_state")
            updates = []
            while True:
                rows = cur.fetchmany(1000)
                if not rows:
                    break
                for ip_port, now, ever in rows:
                    new_now = _json_name_list(_name_list(now))
                    new_ever = _json_name_list(_name_list(ever))
                    if new_now != now or new_ever != ever:
                        updates.append((new_now, new_ever, ip_port))
                if len(updates) >= 1000:
                    con.executemany(
                        "UPDATE server_state SET players_now=?,"
                        " players_ever=? WHERE ip_port=?", updates)
                    updates.clear()
            if updates:
                con.executemany(
                    "UPDATE server_state SET players_now=?,"
                    " players_ever=? WHERE ip_port=?", updates)
        con.execute(
            "INSERT OR REPLACE INTO db_meta (key, value)"
            " VALUES ('player_name_filter', '3')")
        con.commit()
    except Exception:
        pass


UNVERIFIED_CRACKED_CLEANUP_KEY = "unverified_cracked_cleanup_v1"


def clear_unverified_cracked_once(con: sqlite3.Connection) -> int:
    """Clear heuristic (non-authoritative) cracked verdicts once per database.

    Status-sample heuristics used to write cracked=1 with last_source='scan'.
    Those were never authoritative and produced false positives.  Explicit
    cracked-checker rows (last_source='cracked') are left alone.
    """
    try:
        con.execute(
            "CREATE TABLE IF NOT EXISTS db_meta ("
            " key TEXT PRIMARY KEY, value TEXT)")
        if con.execute("SELECT 1 FROM db_meta WHERE key=? LIMIT 1",
                       (UNVERIFIED_CRACKED_CLEANUP_KEY,)).fetchone():
            return 0
        columns = {str(row[1]) for row in
                   con.execute("PRAGMA table_info(server_state)")}
        if "cracked" not in columns or "last_source" not in columns:
            return 0
        updates = ["cracked=NULL", "last_source='cracked'"]
        if "needs_sync" in columns:
            updates.append("needs_sync=1")
        if "seq" in columns:
            updates.append(
                "seq=(SELECT COALESCE(MAX(seq), 0) + 1 FROM server_state)")
        cur = con.execute(
            "UPDATE server_state SET " + ", ".join(updates)
            + " WHERE cracked=1 AND (last_source IS NULL"
            + " OR lower(trim(last_source)) != 'cracked')")
        con.execute(
            "INSERT OR REPLACE INTO db_meta (key, value) VALUES (?, '1')",
            (UNVERIFIED_CRACKED_CLEANUP_KEY,))
        con.commit()
        return max(0, int(cur.rowcount or 0))
    except Exception:
        try:
            con.rollback()
        except Exception:
            pass
        return 0


class UnsupportedFormatError(RuntimeError):
    """The database was created by a scanner that predates CURRENT_FORMAT."""


def _has_schema_objects(con: sqlite3.Connection) -> bool:
    return con.execute(
        "SELECT 1 FROM sqlite_master"
        " WHERE type IN ('table', 'view') LIMIT 1").fetchone() is not None


def _init_current(con: sqlite3.Connection):
    con.execute(SERVER_STATE_SCHEMA)
    init_history_schema(con)
    ensure_history_epoch(con)
    ensure_view(con, recreate=True)
    con.execute(f"PRAGMA user_version={CURRENT_FORMAT}")
    con.commit()


def _migrate_to_10(con: sqlite3.Connection):
    """Rebuild history WITHOUT ROWID and start a fresh change-log epoch."""
    if object_type(con, "server_history") != "table":
        raise UnsupportedFormatError(
            "database has no server_history table; recreate it")
    columns = set(_column_names(con, "server_history"))
    con.execute("DROP INDEX IF EXISTS idx_server_history_unsynced")
    con.execute(HISTORY_UNSYNCED_SCHEMA)
    if "synced" in columns:
        con.execute(
            "INSERT OR IGNORE INTO server_history_unsynced(server_id, seen_at)"
            " SELECT server_id, seen_at FROM server_history WHERE synced=0")
    if object_type(con, SERVER_VIEW) == "view":
        con.execute("DROP VIEW servers")
    con.execute("DROP INDEX IF EXISTS idx_server_history_players_time")
    con.execute("DROP TABLE IF EXISTS server_history_new")
    con.execute(
        "CREATE TABLE server_history_new ("
        " server_id INTEGER NOT NULL,"
        " seen_at INTEGER NOT NULL,"
        " players_online INTEGER,"
        " max_players INTEGER,"
        " players TEXT,"
        " PRIMARY KEY (server_id, seen_at)"
        ") WITHOUT ROWID")
    con.execute(
        "INSERT INTO server_history_new"
        " (server_id, seen_at, players_online, max_players, players)"
        " SELECT server_id, seen_at, players_online, max_players, players"
        " FROM server_history")
    con.execute("DROP TABLE server_history")
    con.execute("ALTER TABLE server_history_new RENAME TO server_history")
    con.execute("DROP TABLE IF EXISTS history_changes")
    init_history_schema(con)
    # A cursor from the old rowid space is meaningless after the rebuild.
    con.execute(
        "DELETE FROM db_meta WHERE key IN (?, ?)",
        (DB_META_KEY_SEQ, DB_META_KEY_FLOOR))
    con.execute(
        "INSERT OR REPLACE INTO db_meta (key, value) VALUES (?, ?)",
        (DB_META_KEY_EPOCH, secrets.token_hex(8)))
    ensure_view(con, recreate=True)
    con.execute(f"PRAGMA user_version={CURRENT_FORMAT}")
    con.commit()
    # Rebuilding the table frees pages but does not shrink the file; compact
    # once so the format upgrade actually reclaims the old primary-key index.
    try:
        con.execute("VACUUM")
    except Exception:
        pass


def ensure_format(con: sqlite3.Connection) -> int:
    """Require the current schema; empty databases and formats 8/9 are upgraded."""
    version = detect_format(con)
    if version == 0:
        if _has_schema_objects(con):
            raise UnsupportedFormatError(
                "unsupported database format 0; recreate the database or "
                "download a current snapshot")
        _init_current(con)
        version = CURRENT_FORMAT
    elif version in (8, 9):
        _migrate_to_10(con)
        version = CURRENT_FORMAT
    if version != CURRENT_FORMAT:
        raise UnsupportedFormatError(
            f"database format {version} is unsupported; "
            f"format {CURRENT_FORMAT} is required")
    if object_type(con, STATE_TABLE) != "table":
        raise UnsupportedFormatError(
            "database has no server_state table; recreate it")
    history_cols = ({} if object_type(con, "server_history") != "table"
                    else set(_column_names(con, "server_history")))
    if "server_id" not in history_cols:
        raise UnsupportedFormatError(
            f"database history is not format {CURRENT_FORMAT}; recreate it")
    init_history_schema(con)
    ensure_history_epoch(con)
    ensure_view(con, recreate=True)
    con.execute(f"PRAGMA user_version={CURRENT_FORMAT}")
    con.commit()
    clean_spoofed_player_data(con)
    clear_unverified_cracked_once(con)
    return CURRENT_FORMAT
