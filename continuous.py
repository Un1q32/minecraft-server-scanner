"""Continuous, self-tuning scanning mode (matscan-inspired).

Runs two round categories forever:

* **normal** -- a scan strategy picked by weight:
    slash0    the whole IPv4 space on the configured ports (default 25565;
              time-boxed, random order)
    slash16a  /16 blocks around servers seen in the last 30 days
    slash16b  /16 blocks with >= 32 known IPs (busy subnets, last 365 days)
    slash24a  /24 blocks around servers seen in the last 365 days
    slash24b  ... same /24s on ports 25566-25568
    slash24c  ... same /24s on ports 25560-25564 + 25569-25570
    slash32a  known IPs (last 30 days) on all ports 1024-65535
    slash32b  known IPs (last 365 days) on all ports 1024-65535
    slash32c  IPs hosting >= 8 servers on all ports 1024-65535
* **rescan** -- servers whose last successful ping is due, by age tier
  (2h-1d, 1-7d, 7-30d, 30-365d, >365d), plus a fast tier for servers
  that have players online right now.  One rescan round runs every
  ``DEFAULT_RESCAN_EVERY`` rounds (``--rescan-every``).  Each rescan round
  also samples a bounded batch of offline servers, biased toward those
  seen most recently, so hosts that were falsely marked offline return to
  the online tiers first.  If fewer than 5,000 online exact rescans are
  due, the round also sweeps the oldest /20 blocks around known servers
  (offline included); below 100 due it considers up to 4,096 blocks, and
  with no online exact rescans due the sweep gets the whole round.  This
  keeps block coverage going even when a high-resolution node keeps
  ``last_seen`` fresh.  ``--high-res`` uses this node's own rescan attempt
  timestamps instead of the age tiers: all due online endpoints plus a
  bounded offline-recovery sample (10,000 per round) are handshaked with no
  scan-duration cut-off or direct-target cap, on a 5-minute cadence for
  servers with players and a 30-minute cadence for empty/offline servers.
  ``slash16a``/``slash16b`` normal rounds also mark their covered servers as
  rescanned.

After each normal round the strategy is scored like matscan:
``(new + 5*new_on_25565 + 0.1*revived) * 3600 / (seconds + 30)`` --
new servers per hour, with default-port finds weighted 5x because they
last longer. A new port merely repeating a server already known on that
host (same MOTD/version/protocol) does not count as a new server, so
port-spray/NAT artifacts cannot inflate a strategy's score. Scores persist
to ``strategies.json``; 90% of rounds take
the best strategy, 10% explore a random one. An empty/unknown DB makes
everything tie, which bootstraps with ``slash0``.

Every scan is time-boxed (``--scan-duration``), so ``slash0`` is a
random-order sweep of a slice of the internet, not a full 4-billion-host
sweep. The shared DB is synced on a cadence (``--sync-every``) so peers
see new finds promptly.

When shared-DB credentials exist, ``--continuous`` uses the shared work
queue: dbserver generates block, rescan, and discovery work from the shared
database, and nodes claim leased, disjoint items. ``--local-continuous``
runs the local strategy/rescan scheduler with no shared work claims.

Discovery only: status pings, no logins. masscan is strongly recommended
(the /32 strategies scan 63k ports per host); without it the module falls
back to the Python handshake pool and skips rounds that are too large.
"""

import concurrent.futures
import json
import os
import random
import re
import secrets
import socket
import sys
import threading
import time

import scanner

# --- tunables -------------------------------------------------------------
DEFAULT_SCAN_DURATION = 300     # per-round time box (matscan: 5 min)
DEFAULT_SYNC_EVERY = 300        # shared-DB sync cadence
DEFAULT_WHITELIST_INTERVAL = 0.0  # optional extra gap between whitelist probes
WHITELIST_IDLE_INTERVAL = 120.0   # poll for new blank rows when none are left
DEFAULT_RESCAN_EVERY = 2        # normal rounds between rescan rounds
HIGH_RES_PLAYER_SPACING = 300   # high-res: servers with players every 5 minutes
HIGH_RES_EMPTY_SPACING = 1800   # high-res: empty/offline servers every 30 minutes
RESCAN_BLOCK_PREFIX = 20        # fallback sweep: /20 around known servers
RESCAN_BLOCK_EVERY = 6 * 3600   # cooldown before a /20 block is eligible
RESCAN_BLOCK_LIMIT = 512        # blocks considered per normal rescan round
RESCAN_BLOCK_WIDE_LIMIT = 4096  # blocks when very few online rescans are due
RESCAN_BLOCK_INLINE_MAX = 5000  # add block work below this many online due
RESCAN_BLOCK_WIDE_BELOW = 100   # use the wide block limit below this
RESCAN_BLOCK_CHUNK = 32         # blocks per time-boxed sweep
RESCAN_PY_MAX = 100             # tiny port groups: ping directly, no masscan
RESCAN_DIRECT_MAX = 25000       # regular exact handshakes per round (memory)
DEEP_PORT_LO = 1024
DEEP_PORT_HI = 65535
REVIVED_AFTER = 7 * 86400       # unseen this long -> a find is a "revival"
DENSE_SUBNET_IPS = 32           # slash16b: only /16s with this many IPs
DENSE_IP_SERVERS = 8            # slash32c: only IPs with this many servers
OFFLINE_RESCAN_MAX = 10000      # offline hosts merged into an online rescan
OFFLINE_RESCAN_MAX_IDLE = 40000 # offline hosts when no online rescan is due
OFFLINE_REVIVAL_BATCH = 25000   # offline hosts checked per revival round
OFFLINE_REVIVAL_POLL = 60       # wait when no offline servers remain
OFFLINE_RESCAN_VERY_FRESH_SHARE = 0.25  # up to 25%, carved from the >3d pool
OFFLINE_RESCAN_FRESH_SHARE = 0.25       # quota for 3-24 hour old offline rows
OFFLINE_RESCAN_RECENT_SHARE = 0.25      # quota for 1-3 day old offline rows
OFFLINE_RESCAN_OLDER_SHARE = 0.50       # >3 day pool before the <3h carve-out
OFFLINE_RESCAN_VERY_FRESH_AGE = 3 * 3600
OFFLINE_RESCAN_FRESH_AGE = 86400
OFFLINE_RESCAN_RECENT_AGE = 3 * 86400
MISSING_VERIFY_MAX = 1000       # known online hosts checked after a sweep
STALE_VERIFY_AFTER = 3600       # online rows older than this are verified too
DEFAULT_FOUND = 1_000_000       # matscan's "never scored yet" seed
PY_MAX_PROBES = 250_000         # refuse bigger rounds on the Python backend
RANDOM_EXPLORE = 0.10
STATUS_INTERVAL = 0.3           # live status redraw (seconds)
STATUS_LOG_INTERVAL = 15.0      # redraw cadence when output is piped
SHARD_HEARTBEAT = 10.0          # auto-shard heartbeat interval (seconds)
SHARD_TIMEOUT = 20.0            # per-heartbeat HTTP timeout (seconds)
SHARD_FAIL_BACKOFF = 2.0        # first retry delay after a failed heartbeat
SHARD_FAIL_BACKOFF_MAX = 20.0   # cap for the retry backoff
SHARD_FAIL_LOG_EVERY = 300.0    # repeat the same failure at most this often
SHARD_START_TIMEOUT = 300.0     # wait this long for the first shard assignment
SHARD_RECOVER_TIMEOUT = 90.0    # wait this long for a stale heartbeat to recover
NODE_ID_FILE = "continuous_node_id"
DEFAULT_CRACKED_RECHECK_BATCH = 100  # unknown-mode probes per round
CRACKED_RECHECK_TTL = 6 * 3600       # do not retry the same unknown host sooner

STRATEGY_NAMES = (
    "slash0", "slash16a", "slash16b",
    "slash24a", "slash24b", "slash24c",
    "slash32a", "slash32b", "slash32c",
)

# Rescan tiers: only servers whose last_seen falls in
# (now - max_age, now - every) are due. require_players is matscan's
# "rescan2" idea: servers with people on them are rechecked often.
# Older-with-25565 hosts are diluted into their /20 so a rescan does not
# burst at known addresses.  The Minecraft handshake, not the SYN sweep,
# dominates rescan time, so the extra discovered hosts are nearly free.
#
# rescan-players goes first: those servers are online right now and are
# the most valuable to refresh.
RESCAN_TIERS = (
    {"name": "rescan-players", "every": 600, "max_age": 2 * 3600,
     "limit": 10_000, "sort": "oldest", "require_players": True,
     "padded": False},
    {"name": "rescan-1d", "every": 2 * 3600, "max_age": 86400,
     "limit": 250_000, "sort": "oldest", "padded": True},
    {"name": "rescan-7d", "every": 86400, "max_age": 7 * 86400,
     "limit": 250_000, "sort": "oldest", "padded": True},
    {"name": "rescan-30d", "every": 7 * 86400, "max_age": 30 * 86400,
     "limit": 250_000, "sort": "random", "padded": True},
    {"name": "rescan-365d", "every": 30 * 86400, "max_age": 365 * 86400,
     "limit": 500_000, "sort": "random", "padded": True},
    {"name": "rescan-old", "every": 365 * 86400, "max_age": 3650 * 86400,
     "limit": 500_000, "sort": "random", "padded": True},
)


# --- helpers --------------------------------------------------------------
def _port_of(ip_port):
    try:
        return int(str(ip_port).rsplit(":", 1)[1])
    except Exception:
        return 25565


def _host_of(ip_port):
    """'1.2.3.4:25565' -> '1.2.3.4' (scanner.get_ip_only keeps the port)."""
    try:
        text = str(ip_port).split(" |", 1)[0].strip()
        if text.count(":") == 1:
            return text.rsplit(":", 1)[0]
        return text
    except Exception:
        return ""


def _now():
    return time.time()


def _known_rows(slim=False):
    """Fresh rows for strategy/rescan selection. Never raises.

    Offline rows stay in the snapshot: rescan needs them as a last-resort
    fallback, and revived-sighting classification must still see them.
    ``slim`` skips large viewer-only columns for rescan rounds.
    """
    try:
        if slim:
            return scanner.query_server_db_rescan() or []
        return scanner.query_server_db(include_offline=True) or []
    except Exception as exc:
        print(f"warning: could not read local DB ({exc}); treating as empty")
        return []


def _dead_ports():
    """Ports in the deep range, as a plain list for the backends."""
    return list(range(DEEP_PORT_LO, DEEP_PORT_HI + 1))


def _group_by(rows, prefix_len):
    """{prefix_bytes: set(IPv4Address)} for rows' hosts, /8../32."""
    import ipaddress
    out = {}
    for row in rows:
        try:
            ip = ipaddress.IPv4Address(_host_of(row.get("ip_port", "")))
        except Exception:
            continue
        out.setdefault(ip.packed[:prefix_len // 8], set()).add(ip)
    return out


def _active(rows, max_age):
    cutoff = _now() - max_age
    out = []
    for row in rows:
        try:
            if float(row.get("last_seen") or 0) >= cutoff:
                out.append(row)
        except Exception:
            continue
    return out


def _prefixes_to_cidrs(groups, prefix_len):
    """{(a,b): ips} -> ['a.b.0.0/16', ...] in random order.

    Time-boxed rounds and the shared queue only take the first N entries, so
    a sorted list would always rescan the same low prefixes.
    """
    out = []
    for key in groups:
        parts = list(key) + [0] * (4 - len(key))
        out.append(".".join(str(p) for p in parts) + f"/{prefix_len}")
    random.shuffle(out)
    return out


# --- scan strategies ------------------------------------------------------
def _base_ports(ports):
    """Configured ports for the broad strategies; default is 25565."""
    return list(ports) if ports else [25565]


def strat_slash0(_rows, base_ports=None):
    """Whole IPv4 space on the configured ports (default 25565)."""
    return (["0.0.0.0/0"], _base_ports(base_ports))


def strat_slash16a(rows, base_ports=None):
    active = _active(rows, 30 * 86400)
    groups = _group_by(active, 16)
    return (_prefixes_to_cidrs(groups, 16), _base_ports(base_ports))


def strat_slash16b(rows, base_ports=None):
    active = _active(rows, 365 * 86400)
    groups = {k: v for k, v in _group_by(active, 16).items()
              if len(v) >= DENSE_SUBNET_IPS}
    return (_prefixes_to_cidrs(groups, 16), _base_ports(base_ports))


def _block_key(ip_port, prefix_len):
    import ipaddress
    try:
        ip = ipaddress.IPv4Address(_host_of(str(ip_port or "")))
    except Exception:
        return None
    return int(ip) >> (32 - prefix_len)


def _block_cidr(key, prefix_len):
    import ipaddress
    return str(ipaddress.IPv4Network((key << (32 - prefix_len), prefix_len)))


def block_rescan_plan(online_due, forced=False):
    """Whether to add a block sweep this round, and its block limit."""
    due = max(0, int(online_due or 0))
    want = bool(forced or due < RESCAN_BLOCK_INLINE_MAX)
    if forced or due < RESCAN_BLOCK_WIDE_BELOW:
        limit = RESCAN_BLOCK_WIDE_LIMIT
    else:
        limit = RESCAN_BLOCK_LIMIT
    return want, limit


def strat_slash20_rescan(rows, base_ports=None, limit=None):
    """Oldest /20 blocks around known servers, for the rescan fallback.

    A block is due once every known server in it has been covered by a
    block-level sweep at least ``RESCAN_BLOCK_EVERY`` seconds ago.  Using
    the newest timestamp avoids rescanning a block just because a new
    server appeared in it, while priority still follows the oldest server.
    Offline servers are included; after the sweep the caller marks every
    known server in the scanned blocks, responding or not.
    """
    if limit is None:
        limit = RESCAN_BLOCK_LIMIT
    cutoff = _now() - RESCAN_BLOCK_EVERY
    blocks = {}
    for row in rows:
        key = _block_key(row.get("ip_port", ""), RESCAN_BLOCK_PREFIX)
        if key is None:
            continue
        try:
            last = float(row.get("last_rescanned") or 0)
        except Exception:
            last = 0.0
        current = blocks.get(key)
        if current is None:
            blocks[key] = [last, last]
        else:
            if last < current[0]:
                current[0] = last
            if last > current[1]:
                current[1] = last
    due = [(key, oldest) for key, (oldest, newest) in blocks.items()
           if newest < cutoff]
    due.sort(key=lambda item: (item[1], item[0]))
    return ([_block_cidr(key, RESCAN_BLOCK_PREFIX)
             for key, _oldest in due[:max(0, int(limit))]],
            _base_ports(base_ports))


def strat_slash24a(rows, base_ports=None):
    active = _active(rows, 365 * 86400)
    groups = _group_by(active, 24)
    return (_prefixes_to_cidrs(groups, 24), _base_ports(base_ports))


def strat_slash24b(rows, _base_ports=None):
    active = _active(rows, 365 * 86400)
    groups = _group_by(active, 24)
    return (_prefixes_to_cidrs(groups, 24), [25566, 25567, 25568])


def strat_slash24c(rows, _base_ports=None):
    active = _active(rows, 365 * 86400)
    groups = _group_by(active, 24)
    ports = list(range(25560, 25565)) + [25569, 25570]
    return (_prefixes_to_cidrs(groups, 24), ports)


def _known_ips(rows, max_age):
    import ipaddress
    seen = set()
    for row in _active(rows, max_age):
        try:
            seen.add(ipaddress.IPv4Address(_host_of(row.get("ip_port", ""))))
        except Exception:
            continue
    ips = [str(ip) for ip in seen]
    random.shuffle(ips)
    return ips


def strat_slash32a(rows, _base_ports=None):
    return (_known_ips(rows, 30 * 86400), _dead_ports())


def strat_slash32b(rows, _base_ports=None):
    return (_known_ips(rows, 365 * 86400), _dead_ports())


def strat_slash32c(rows, _base_ports=None):
    import ipaddress
    counts = {}
    for row in _active(rows, 30 * 86400):
        try:
            ip = ipaddress.IPv4Address(_host_of(row.get("ip_port", "")))
        except Exception:
            continue
        counts[ip] = counts.get(ip, 0) + 1
    ips = [str(ip) for ip, n in counts.items()
           if n >= DENSE_IP_SERVERS]
    random.shuffle(ips)
    return (ips, _dead_ports())


STRATEGIES = {
    "slash0": strat_slash0,
    "slash16a": strat_slash16a,
    "slash16b": strat_slash16b,
    "slash24a": strat_slash24a,
    "slash24b": strat_slash24b,
    "slash24c": strat_slash24c,
    "slash32a": strat_slash32a,
    "slash32b": strat_slash32b,
    "slash32c": strat_slash32c,
}


# --- rescan tiers ---------------------------------------------------------
def _rescan_rows(rows, tier):
    """Due rows for one tier, split into (online, offline) buckets.

    Each bucket keeps the tier's ordering; the caller uses the offline
    bucket for the bounded recovery sample.
    """
    now = _now()
    every = tier["every"]
    max_age = tier["max_age"]
    online = []
    offline = []
    for row in rows:
        try:
            last = float(row.get("last_seen") or 0)
        except Exception:
            continue
        if not last:
            continue
        ago = now - last
        if ago <= every or ago > max_age:
            continue
        if tier.get("require_players"):
            try:
                if int(row.get("players_online") or 0) < 1:
                    continue
            except Exception:
                continue
        try:
            is_online = int(row.get("online", 1) or 0) != 0
        except Exception:
            is_online = True
        (online if is_online else offline).append(row)

    def order(bucket):
        bucket.sort(key=lambda r: float(r.get("last_seen") or 0))
        if tier.get("sort") == "random":
            random.shuffle(bucket)
        return bucket

    return order(online), order(offline)


def _rows_to_targets(rows, tier, pad=True):
    targets = []
    for row in rows:
        ip_port = str(row.get("ip_port", ""))
        ip = _host_of(ip_port)
        port = _port_of(ip_port)
        if pad and tier.get("padded") and port == 25565:
            try:
                a, b, c, _ = (int(x) for x in ip.split("."))
            except Exception:
                targets.append((ip, port))
                continue
            targets.append((f"{a}.{b}.{c & 0xF0}.0/20", port))
        else:
            targets.append((ip, port))
    return targets


def rescan_targets(rows, tier):
    """Due servers for one tier -> [(spec, port), ...].

    Online servers come first and offline servers only fill a leftover
    limit, so an offline host never displaces a live one.  Padded tiers
    expand port-25565 online hosts to their /20; offline targets always
    use the exact host address.
    """
    online, offline = _rescan_rows(rows, tier)
    targets = _rows_to_targets(online, tier)
    targets += _rows_to_targets(offline, tier, pad=False)
    limit = tier.get("limit")
    if limit:
        targets = targets[:int(limit)]
    return targets


def rescan_targets_split(rows, tier):
    """(online_targets, offline_targets, online_hosts) for the main loop.

    The loop merges a bounded offline sample into the online target list so
    both buckets are checked in the same sweep.  ``online_hosts`` keeps the
    exact known servers behind padded /20 targets so they can be verified
    directly if the sweep does not see them.
    """
    online, offline = _rescan_rows(rows, tier)
    online_targets = _rows_to_targets(online, tier)
    offline_targets = _rows_to_targets(offline, tier, pad=False)
    online_hosts = [str(row.get("ip_port", "")) for row in online
                    if row.get("ip_port")]
    limit = tier.get("limit")
    if limit:
        limit = int(limit)
        online_targets = online_targets[:limit]
        offline_targets = offline_targets[:limit]
        online_hosts = online_hosts[:limit]
    return online_targets, offline_targets, online_hosts


def _sample_offline(offline_targets, cap, now=None):
    """Newest-biased offline sample -> (keys, <3h, 3-24h, 1-3d, >3d).

    ``offline_targets`` is ``[(key, last_seen), ...]``.  Up to 25% of the
    quota is reserved for the last three hours, carved out of the >3-day
    pool; whatever that bucket cannot use goes back to the >3-day pool.
    The rest is 25% from 3-24 hours and 25% from 1-3 days, with any other
    unused capacity filled freshest first.  Within each bucket the choice is
    random, so no single host can monopolise the queue.
    """
    now = _now() if now is None else now
    very_fresh_cutoff = now - OFFLINE_RESCAN_VERY_FRESH_AGE
    fresh_cutoff = now - OFFLINE_RESCAN_FRESH_AGE
    recent_cutoff = now - OFFLINE_RESCAN_RECENT_AGE
    very_fresh, fresh, recent, older = [], [], [], []
    for key, last in offline_targets:
        if last >= very_fresh_cutoff:
            very_fresh.append(key)
        elif last >= fresh_cutoff:
            fresh.append(key)
        elif last >= recent_cutoff:
            recent.append(key)
        else:
            older.append(key)

    cap = max(0, int(cap))
    very_fresh_target = int(cap * OFFLINE_RESCAN_VERY_FRESH_SHARE)
    fresh_target = int(cap * OFFLINE_RESCAN_FRESH_SHARE)
    recent_target = int(cap * OFFLINE_RESCAN_RECENT_SHARE)
    older_target = int(cap * OFFLINE_RESCAN_OLDER_SHARE)

    very_fresh_n = min(len(very_fresh), very_fresh_target)
    counts = [
        very_fresh_n,
        min(len(fresh), fresh_target),
        min(len(recent), recent_target),
        min(len(older), max(0, older_target - very_fresh_n)),
    ]
    remaining = cap - sum(counts)
    # The <3h bucket is capped at its target.  Its unused share is already
    # in the >3d target; any other leftover fills freshest first.
    for i, source in enumerate((fresh, recent, older), start=1):
        if remaining <= 0:
            break
        add = min(len(source) - counts[i], remaining)
        counts[i] += add
        remaining -= add
    very_fresh_n, fresh_n, recent_n, older_n = counts

    sample = (random.sample(very_fresh, very_fresh_n)
              + random.sample(fresh, fresh_n)
              + random.sample(recent, recent_n)
              + random.sample(older, older_n))
    return sample, very_fresh_n, fresh_n, recent_n, older_n


# --- live round status ----------------------------------------------------
class LiveStatus:
    """One-line status pinned under the round output.

    On a terminal the line is rewritten in place (cursor up, clear, draw)
    so the screen doesn't scroll while a round runs. When stdout is piped
    it degrades to a plain summary line every few seconds, which keeps
    redirected logs readable. ``note()`` prints a message without losing
    the bar.
    """

    def __init__(self, stream=None, show_counts=True):
        self.stream = stream or sys.stdout
        try:
            self.tty = bool(self.stream.isatty())
        except Exception:
            self.tty = False
        self.active = False
        self.label = ""
        self.show_counts = bool(show_counts)
        self.stats = {"new": 0, "updated": 0, "revived": 0, "total": 0}
        self.started = 0.0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._drawn = False
        self._last_log = 0.0

    # -- rendering --
    def _line(self):
        s = self.stats
        elapsed = max(0.0, time.time() - self.started)
        clock = f"{int(elapsed) // 60:02d}:{int(elapsed) % 60:02d}"
        if not self.show_counts:
            # RAMDB nodes have no local DB to classify against; new/updated/
            # revived are derived by the server at sync time.
            return f"[{self.label}] {s['total']} hit(s) | {clock}"
        return (f"[{self.label}] new {s['new']} | updated {s['updated']}"
                f" | revived {s['revived']} | {s['total']} hit(s) | "
                f"{clock}")

    def _draw_locked(self):
        line = self._line()
        if self._drawn:
            self.stream.write("\x1b[1A\r\x1b[2K")
        self.stream.write(line + "\n")
        self.stream.flush()
        self._drawn = True

    def _erase_locked(self):
        if self._drawn:
            self.stream.write("\x1b[1A\r\x1b[2K")
            self.stream.flush()
            self._drawn = False

    # -- lifecycle --
    def start(self, label):
        # stop() sets this event, so reset it for the next status bar.
        self._stop.clear()
        with self._lock:
            self.label = label
            self.stats = {"new": 0, "updated": 0, "revived": 0, "total": 0}
            self.started = time.time()
            self.active = True
            self._last_log = time.time()
            if self.tty:
                self._draw_locked()
        # On a terminal the ticker keeps the elapsed clock moving even when
        # hits are sparse (hit() still redraws immediately).  When output is
        # piped it degrades to a periodic summary line.
        self._thread = threading.Thread(target=self._ticker, daemon=True)
        self._thread.start()

    def _ticker(self):
        interval = 1.0 if self.tty else STATUS_INTERVAL
        while not self._stop.wait(interval):
            with self._lock:
                if not self.active:
                    return
                if self.tty:
                    self._draw_locked()
                    continue
                now = time.time()
                if now - self._last_log >= STATUS_LOG_INTERVAL:
                    self._last_log = now
                    self.stream.write(self._line() + "\n")
                    self.stream.flush()

    def note(self, message):
        """Print a message without losing the bar."""
        with self._lock:
            if self.tty and self.active and self._drawn:
                self._erase_locked()
                self.stream.write(str(message) + "\n")
                self._draw_locked()
            else:
                self.stream.write(str(message) + "\n")
                self.stream.flush()

    def hit(self, kind):
        """kind: 'new' | 'updated' | 'revived'."""
        with self._lock:
            if not self.active:
                return
            if kind == "new":
                self.stats["new"] += 1
            elif kind == "revived":
                self.stats["revived"] += 1
            elif kind == "response":
                pass
            else:
                self.stats["updated"] += 1
            self.stats["total"] += 1
            if self.tty:
                self._draw_locked()

    def stop(self):
        with self._lock:
            self.active = False
            self._erase_locked()
        self._stop.set()
        if self._thread is not None:
            try:
                self._thread.join(timeout=1.0)
            except Exception:
                pass
            self._thread = None


# --- strategy picker (persisted scores) -----------------------------------
class StrategyPicker:
    def __init__(self, path, enabled=None):
        self.path = path
        self.enabled = [n for n in (enabled or STRATEGY_NAMES)
                        if n in STRATEGIES]
        if not self.enabled:
            self.enabled = list(STRATEGY_NAMES)
        self.scores = {}
        self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for name, score in data.items():
                    if name in STRATEGIES:
                        try:
                            self.scores[name] = int(score)
                        except Exception:
                            continue
        except Exception:
            pass
        for name in self.enabled:
            self.scores.setdefault(name, DEFAULT_FOUND)

    def _save(self):
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({k: self.scores[k] for k in sorted(self.scores)},
                          f, indent=2)
            os.replace(tmp, self.path)
        except Exception as exc:
            print(f"warning: could not write {self.path}: {exc}")

    def pick(self):
        untried = all(self.scores.get(n, DEFAULT_FOUND) in (0, DEFAULT_FOUND)
                      for n in self.enabled)
        # Bootstrap: everything ties, and slash0 finds the first servers.
        if untried and "slash0" in self.enabled:
            return "slash0"
        if random.random() < RANDOM_EXPLORE:
            return random.choice(self.enabled)
        # Best score wins, but break ties randomly: several machines with
        # the same history would otherwise pick the same strategy forever.
        best = max(self.scores.get(n, 0) for n in self.enabled)
        top = [n for n in self.enabled if self.scores.get(n, 0) == best]
        return random.choice(top)

    def update(self, name, score):
        self.scores[name] = int(score)
        self._save()


# --- running a round ------------------------------------------------------
def _carve(ranges):
    """Apply exclude.conf (and its bogon handling) to explicit specs."""
    out = []
    for spec in ranges or []:
        try:
            out.extend(scanner.subtract_excludes_from_spec(spec))
        except Exception:
            out.append(spec)
    return list(dict.fromkeys(s for s in out if s))


def _estimate_probes(ranges, ports):
    try:
        hosts = sum(scanner._masscan_count_hosts(r, cap=None)
                    for r in ranges)
    except Exception:
        hosts = 0
    return hosts * max(1, len(ports))


def _sudo_retryable():
    try:
        return scanner.sudo_noninteractive_ok()
    except Exception:
        return False


def run_round(ranges, ports, *, rate, wait, scan_duration, stop_event,
              backend="auto", on_hit=None, allow_sudo=True, log=None,
              shard=None, seed=None, offline_counts=None,
              failed_targets=None, persist=True):
    """Run one time-boxed sweep. Returns (result dicts, ran).

    ``ran`` is false when the backend skipped the sweep (for example the
    Python backend's probe cap) or could not start it, so callers do not
    record coverage that was not scanned.
    Uses masscan when available (explicit ranges/ports), else the Python
    handshake pool for rounds small enough to finish. ``log`` routes
    messages through the live status bar when one is active.
    """
    _log = log or print
    use_masscan = (backend in ("auto", "masscan")
                   and scanner.is_masscan_available())
    if backend == "masscan" and not use_masscan:
        raise FileNotFoundError("masscan binary not found")
    if use_masscan:
        # masscan gets --excludefile and skips excluded hosts itself; carving
        # tens of thousands of rescan specs in Python was a major startup
        # delay on slow nodes.  The per-hit emit filter is a second guard.
        if not ranges:
            return [], False
        est = 0
    else:
        ranges = _carve(ranges)
        if not ranges:
            return [], False
        est = _estimate_probes(ranges, ports)
        if est > PY_MAX_PROBES:
            _log(f"  skipping: ~{est:,} probes is too much for the Python "
                 f"backend (install masscan or use --backend masscan)")
            return [], False

    results = []
    lock = threading.Lock()

    def emit(result):
        if not result or result.get("duplicate"):
            return
        with lock:
            results.append(result)
        if on_hit:
            try:
                on_hit(result)
            except Exception:
                pass

    if use_masscan:
        pool = scanner.ThreadPoolExecutor(max_workers=scanner.STATUS_WORKERS)
        sweep_deadline = time.monotonic() + max(1, scan_duration)
        futures = set()
        futures_lock = threading.Lock()
        failures = []
        failures_lock = threading.Lock()

        def handshake(ip_port):
            if scanner.shutdown_requested():
                return
            try:
                result = scanner.ping_server(ip_port, persist=persist)
            except Exception:
                result = None
            if result is None and not scanner.shutdown_requested():
                # Confirm a failed open-port handshake before marking the
                # server offline; transient load causes false negatives.
                time.sleep(0.5)
                if scanner.shutdown_requested():
                    return
                try:
                    result = scanner.ping_server(
                        ip_port, timeout=scanner.STATUS_TIMEOUT * 2,
                        persist=persist)
                except Exception:
                    result = None
            if result:
                emit(result)
                return
            with failures_lock:
                failures.append(ip_port)

        def on_open(ip_port):
            if (scanner.shutdown_requested() or stop_event.is_set()
                    or time.monotonic() > sweep_deadline):
                # Do not let a burst of late masscan hits grow a handshake
                # queue that outlives the round's time box.
                return
            future = pool.submit(handshake, ip_port)
            with futures_lock:
                futures.add(future)

        def sweep(use_sudo):
            scanner.run_masscan_streaming(
                ranges, ports, rate=rate, wait=wait, on_open=on_open,
                timeout=scan_duration, use_sudo=use_sudo,
                stop_event=stop_event, shard=shard, seed=seed)

        try:
            try:
                sweep(False)
            except PermissionError:
                if allow_sudo and _sudo_retryable():
                    _log("  masscan needs root; retrying with passwordless "
                         "sudo...")
                    sweep(True)
                else:
                    raise
        except scanner.ScanStopped:
            pass
        except TimeoutError:
            # Time box hit with nothing found: normal for slash0.
            pass
        finally:
            # Drain handshakes only until the round deadline.  A slash24a
            # sweep can produce a hit backlog many times larger than the
            # worker pool, and waiting for all of it is what made those
            # rounds last 20 minutes.  Work already running is allowed to
            # finish (bounded by the ping socket timeout); queued work is
            # cancelled instead of extending the round.
            stopped = scanner.shutdown_requested() or stop_event.is_set()
            remaining = 0 if stopped else sweep_deadline - time.monotonic()
            if remaining > 0:
                with futures_lock:
                    snapshot = list(futures)
                try:
                    concurrent.futures.wait(snapshot, timeout=remaining)
                except Exception:
                    pass
            with futures_lock:
                snapshot = list(futures)
            for future in snapshot:
                try:
                    future.cancel()
                except Exception:
                    pass
            try:
                pool.shutdown(wait=True, cancel_futures=True)
            except Exception:
                pass
            # Open ports whose status handshake timed out/refused are still
            # real scan attempts; keep their online flag accurate in one
            # batched write instead of one statement per failure.
            if failures:
                if failed_targets is not None:
                    failed_targets.extend(failures)
                elif persist:
                    try:
                        marked = scanner.record_server_failures(failures)
                        if marked and offline_counts is not None:
                            offline_counts.append(marked)
                    except Exception:
                        pass
        return results, True

    # Python backend: expand and handshake.
    host_cap = max(1, est // max(1, len(ports)) + 1)
    try:
        targets = scanner.expand_scan_targets(
            " ".join(ranges), ports,
            max_hosts=min(host_cap, PY_MAX_PROBES))
    except Exception as exc:
        _log(f"  target expansion failed: {exc}")
        return [], False
    if not targets:
        return [], False
    if shard:
        try:
            index, total = int(shard[0]) - 1, int(shard[1])
            if 0 <= index < total:
                targets = targets[index::total]
        except Exception:
            pass
    if not targets:
        return [], False

    def on_result(result, _line):
        emit(result)

    deadline = time.monotonic() + max(1, scan_duration)

    class _RoundDeadline:
        """Stop the Python pool at the round's time box too.

        masscan rounds are killed after scan_duration, but the Python
        backend used to run until every target finished, so a large rescan
        could keep the whole loop busy for many minutes.
        """

        def is_set(self):
            return (stop_event.is_set()
                    or scanner.shutdown_requested()
                    or time.monotonic() >= deadline)

    try:
        scanner.scan_servers_gui(targets, on_result=on_result,
                                 stop_event=_RoundDeadline(),
                                 record_results=persist,
                                 record_failures=persist,
                                 user_log=persist,
                                 offline_counts=offline_counts,
                                 failed_targets=failed_targets)
    except scanner.ScanStopped:
        pass
    return results, True


def _protocol(value):
    try:
        return int(value)
    except Exception:
        return -1


def _row_signature(row):
    """Identity used to recognise the same server on another port."""
    return (_host_of(row.get("ip_port", "")),
            str(row.get("motd") or "").strip().lower(),
            str(row.get("version") or "").strip().lower(),
            _protocol(row.get("protocol")))


def _result_signature(result):
    return (_host_of(result.get("ip", "")),
            str(result.get("motd") or "").strip().lower(),
            str(result.get("version") or "").strip().lower(),
            _protocol(result.get("protocol")))


def _signature_index(rows):
    """(known signatures, latest last_seen per signature)."""
    known = set()
    latest = {}
    for row in rows:
        sig = _row_signature(row)
        known.add(sig)
        try:
            last = float(row.get("last_seen") or 0)
        except Exception:
            last = 0.0
        if last > latest.get(sig, 0.0):
            latest[sig] = last
    return known, latest


def _classify_one(before, result, now=None, known_signatures=None,
                  seen_signatures=None, signature_last_seen=None,
                  offline_before=None):
    """Classify one result: 'new' | 'updated' | 'revived' | None.

    'revived' is an updated server that had been unseen for a week.  A new
    port repeating a known host/signature is never counted as new, and a
    known port is not counted as revived while another port on the same host
    with the same signature was seen recently.
    """
    try:
        ip_port = result.get("ip", "")
    except Exception:
        return None
    if not ip_port:
        return None
    if result.get("duplicate"):
        return None
    now = now or _now()
    seen = before.get(ip_port)
    if seen is not None:
        if offline_before and ip_port in offline_before:
            return "revived"
        if seen > 0 and now - seen > REVIVED_AFTER:
            if signature_last_seen is not None:
                sig = _result_signature(result)
                if signature_last_seen.get(sig, 0) > now - REVIVED_AFTER:
                    return None
            return "revived"
        return "updated"

    if known_signatures is not None:
        sig = _result_signature(result)
        if sig in known_signatures:
            return None
        if seen_signatures is not None:
            if sig in seen_signatures:
                return None
            seen_signatures.add(sig)
    return "new"


def _classify(before, results, known_signatures=None, signature_last_seen=None,
              offline_before=None):
    """(new, new_on_25565, revived) versus the pre-round snapshot.

    New counts unique host/signature pairs, so many ports of one server are
    one find.  new_on_25565 is set when any port in that group is 25565.
    """
    known = known_signatures or set()
    latest = signature_last_seen or {}
    now = _now()
    new_sigs = {}
    revived = 0
    for result in results:
        try:
            ip_port = result.get("ip", "")
        except Exception:
            continue
        if not ip_port:
            continue
        if result.get("duplicate"):
            continue
        seen = before.get(ip_port)
        if seen is not None:
            if offline_before and ip_port in offline_before:
                revived += 1
            elif seen > 0 and now - seen > REVIVED_AFTER:
                sig = _result_signature(result)
                if latest.get(sig, 0) <= now - REVIVED_AFTER:
                    revived += 1
            continue
        sig = _result_signature(result)
        if sig in known:
            continue
        canonical = _port_of(ip_port) == 25565
        if sig in new_sigs:
            if canonical:
                new_sigs[sig] = True
        else:
            new_sigs[sig] = canonical
    new = len(new_sigs)
    new_def = sum(1 for value in new_sigs.values() if value)
    return new, new_def, revived


def _sync_now(url, token):
    """One shared-DB sync; returns True on success. Never raises."""
    if not url or not token:
        return False
    try:
        # Continuous nodes publish their findings and need the server rows
        # for last_seen, but they do not need to pull the whole shared
        # per-sighting history or every note every few minutes.  The server
        # row payload already carries the first/last endpoints for rescan.
        summary = scanner.netdb_sync_once(
            url, token, history_download=False, notes_download=False,
            seen_names_download=False, online_names_download=False)
    except Exception as exc:
        print(f"  sync failed: {exc}")
        return False
    print(f"  synced: uploaded={summary.get('uploaded', 0)} "
          f"downloaded={summary.get('downloaded', 0)} "
          f"inserted={summary.get('inserted', 0)} "
          f"updated={summary.get('updated', 0)} "
          f"history_uploaded={summary.get('history_uploaded', 0)} "
          f"history_downloaded={summary.get('history_downloaded', 0)} "
          f"player_events_uploaded={summary.get('player_events_uploaded', 0)}")
    dedupe = summary.get("dedupe") or {}
    activity_removed = (dedupe.get("activity_removed_old", 0)
                        + dedupe.get("activity_thinned", 0))
    if (dedupe.get("removed_state") or dedupe.get("removed_history")
            or activity_removed):
        before = dedupe.get("before_bytes", 0) / (1024 * 1024)
        after = dedupe.get("after_bytes", 0) / (1024 * 1024)
        print(f"  maintenance: {dedupe.get('removed_state', 0)} stale port row(s), "
              f"{dedupe.get('removed_history', 0)} duplicate history row(s), "
              f"{activity_removed} activity row(s) old/thinned; "
              f"{before:.0f} MB -> {after:.0f} MB")
    try:
        scanner.prune_old_history()
    except Exception:
        pass
    return True


def run_offline_revival(*, rate, wait, scan_duration=DEFAULT_SCAN_DURATION,
                        sync_every=DEFAULT_SYNC_EVERY, backend="python",
                        stop_event=None, max_rounds=None):
    """Continuously rescan known offline servers to revive them.

    Unlike normal rescan rounds this ignores online servers entirely: it
    walks the offline set newest-sighting-first in bounded batches, so
    recently lost servers are retried before long-dead rows and a large
    stale/offline backlog cannot starve live rescans. A full pass clears
    the in-memory attempted set and starts over, so servers that stay
    offline are retried without blocking the rest of the set.
    """
    stop_event = stop_event or threading.Event()
    try:
        cfg = scanner.netdb_load_config()
        url = (cfg.get("url", "") or "").strip()
        token = (cfg.get("token", "") or "").strip()
    except Exception:
        url = token = ""
    can_sync = bool(url and token)
    try:
        capacity = int(scanner.STATUS_WORKERS * max(1, scan_duration)
                       / max(0.5, scanner.STATUS_TIMEOUT) * 0.8)
    except Exception:
        capacity = OFFLINE_REVIVAL_BATCH
    batch_size = max(1000, min(OFFLINE_REVIVAL_BATCH, capacity))
    print(f"offline revival: rate={rate}pps wait={wait}s "
          f"scan_duration={scan_duration}s backend={backend} "
          f"batch={batch_size}"
          f"{' sync' if can_sync else ''}", flush=True)
    attempted = set()
    rounds = 0
    last_sync = 0.0
    try:
        while not stop_event.is_set() and not scanner.shutdown_requested():
            try:
                rows = scanner.query_offline_servers() or []
            except Exception as exc:
                print(f"  could not load offline servers: {exc}", flush=True)
                if stop_event.wait(OFFLINE_REVIVAL_POLL):
                    break
                continue
            pending = []
            for row in rows:
                ip_port = str(row.get("ip_port") or "").strip()
                if not ip_port or ip_port in attempted:
                    continue
                pending.append(row)
            if not pending:
                if rows:
                    attempted.clear()
                    print("  offline revival: full pass complete; "
                          "starting over", flush=True)
                    continue
                print(f"  offline revival: no offline servers; waiting "
                      f"{OFFLINE_REVIVAL_POLL}s", flush=True)
                if stop_event.wait(OFFLINE_REVIVAL_POLL):
                    break
                continue
            pending.sort(
                key=lambda row: float(row.get("last_seen") or 0),
                reverse=True)
            batch = pending[:batch_size]
            by_port = {}
            for row in batch:
                ip_port = str(row.get("ip_port") or "").strip()
                if not ip_port:
                    continue
                attempted.add(ip_port)
                try:
                    ip, port = ip_port.rsplit(":", 1)
                    port = int(port)
                except Exception:
                    continue
                if ip and port:
                    by_port.setdefault(port, []).append(ip)
            if not by_port:
                continue
            rounds += 1
            status = LiveStatus(show_counts=False)
            status.start(f"offline revival round {rounds}")
            revived = 0
            deadline = time.monotonic() + max(30, scan_duration)

            def on_hit(_result, _status=status):
                _status.hit("response")

            try:
                for port, ips in sorted(
                        by_port.items(), key=lambda kv: -len(kv[1])):
                    if (stop_event.is_set()
                            or scanner.shutdown_requested()):
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 1:
                        break
                    try:
                        results, ran = run_round(
                            ips, [port], rate=rate, wait=wait,
                            scan_duration=remaining,
                            stop_event=stop_event, backend=backend,
                            on_hit=on_hit, log=status.note)
                    except Exception as exc:
                        status.note(f"  port {port} revival failed: {exc}")
                        continue
                    if ran:
                        revived += len(results)
                    else:
                        status.note(
                            f"  port {port}: scan did not run; "
                            f"{len(ips)} target(s) stay offline")
            finally:
                status.stop()
            print(f"  offline revival: {revived} responded of "
                  f"{len(batch)} checked; "
                  f"{max(0, len(rows) - revived)} still offline", flush=True)
            now = time.time()
            if (can_sync and sync_every
                    and (last_sync == 0.0
                         or now - last_sync >= sync_every)):
                _sync_now(url, token)
                last_sync = now
            if max_rounds and rounds >= max_rounds:
                break
    except KeyboardInterrupt:
        print("\noffline revival interrupted.", flush=True)
        stop_event.set()
        return 130
    print("\noffline revival stopping.", flush=True)
    return 0


def run_whitelist_loop(*, interval=DEFAULT_WHITELIST_INTERVAL,
                       sync_every=DEFAULT_SYNC_EVERY,
                       stop_event=None, max_checks=None, log=print):
    """Fill missing whitelist verdicts for online servers, slowly.

    Servers are processed back-to-back while an account is ready. If every
    account is in its 20-second Mojang cooldown, the loop waits for the
    earliest one because it cannot know whether the next server is cracked
    until it connects. A cracked server starts no timers, so the following
    server can start immediately. Online-mode contacts also share a global
    10-second limiter. Only ``online != 0`` rows with an empty whitelist
    column are selected, so offline servers are never whitelist-checked.
    Rate-limited accounts are skipped by the shared account cooldown in
    ``scanner``. ``interval`` is an optional extra gap between probes
    (default 0). The shared DB is synced every ``sync_every`` seconds.
    """
    try:
        interval = max(0.0, float(interval))
    except Exception:
        interval = DEFAULT_WHITELIST_INTERVAL
    try:
        sync_every = max(0, int(sync_every))
    except Exception:
        sync_every = DEFAULT_SYNC_EVERY
    try:
        max_checks = max(0, int(max_checks)) if max_checks else 0
    except Exception:
        max_checks = 0
    stop_event = stop_event or threading.Event()
    if not scanner._CRYPTO_AVAILABLE:
        log("error: --whitelist-loop needs the cryptography package, or "
            "pycryptodome as a fallback, for authenticated whitelist probes")
        return 2
    if not scanner.get_all_mc_accounts():
        log("error: --whitelist-loop needs at least one usable Minecraft "
            "account in mc_accounts.json")
        return 2
    url, token = "", ""
    try:
        cfg = scanner.netdb_load_config()
        url = (cfg.get("url", "") or "").strip()
        token = (cfg.get("token", "") or "").strip()
    except Exception:
        pass
    gap = (f"extra probe gap {interval:g}s" if interval > 0
           else "no extra probe gap")
    log(f"whitelist loop: {gap}; Mojang contact limits "
        f"{scanner.MOJANG_ACCOUNT_PROBE_COOLDOWN:g}s/account, "
        f"{scanner.MOJANG_GLOBAL_PROBE_COOLDOWN:g}s global; "
        f"shared-DB sync every {sync_every}s "
        f"({'enabled' if url and token else 'skipped: no netdb.json'})")
    cursor = 0
    checked = 0
    verdicts = 0
    inconclusive = 0
    last_sync = 0.0

    def _pause(empty=False):
        if not empty and interval <= 0:
            # No unconditional delay after a probe: cracked servers return
            # immediately and the next server is checked right away.
            return
        delay = interval
        if empty:
            # Avoid a full-table scan every few seconds once the backlog is
            # empty; new rows can wait a minute.
            delay = max(delay, WHITELIST_IDLE_INTERVAL)
        if sync_every:
            # Wake up in time for the next sync even when probes are spaced
            # further apart than the sync cadence.
            delay = min(delay, max(1.0, float(sync_every)))
        if delay > 0:
            stop_event.wait(delay)

    while not stop_event.is_set():
        now = time.monotonic()
        if (sync_every and (last_sync == 0.0
                            or now - last_sync >= sync_every)):
            _sync_now(url, token)
            last_sync = time.monotonic()
            if stop_event.is_set():
                break
        if not scanner.get_all_mc_accounts():
            log("  whitelist loop: no usable accounts; waiting...")
            _pause(empty=True)
            continue
        try:
            rows = scanner.query_unknown_whitelist(1, after_rowid=cursor)
        except Exception as exc:
            log(f"  whitelist loop: query failed: {exc}")
            rows = []
        if not rows:
            if cursor:
                # End of this pass: wrap to the first row instead of sleeping
                # twice. If there was nothing at all, wait for new rows.
                cursor = 0
                continue
            _pause(empty=True)
            continue
        row = rows[0]
        cursor = int(row.get("rowid") or 0)
        ip = row.get("ip_port") or ""
        if not ip:
            continue
        entry = {"ip": ip,
                 "version": row.get("version") or "",
                 "protocol": row.get("protocol")}
        result, message, account = scanner.probe_whitelist_entry_with_accounts(
            entry, stop_event=stop_event)
        if stop_event.is_set():
            break
        scanner.log_whitelist_probe(entry, result, message, account=account)
        checked += 1
        if result is None:
            inconclusive += 1
        else:
            verdicts += 1
        log(f"  {ip}: {scanner.whitelist_result_label(result, message)}",
            flush=True)
        if max_checks and checked >= max_checks:
            break
        _pause()
    log(f"whitelist loop stopped: {checked} checked, {verdicts} verdict(s), "
        f"{inconclusive} inconclusive")
    return 0


def _valid_node_id(node):
    return bool(node) and len(node) <= 128 and re.fullmatch(
        r"[A-Za-z0-9._:-]+", node) is not None


def _node_id_path(state_path):
    return os.path.join(os.path.dirname(os.path.abspath(state_path)),
                        NODE_ID_FILE)


def load_node_id(state_path, provided=None):
    """Stable per-machine id for auto-sharding; persisted with mode 0600."""
    if provided:
        node = str(provided).strip()
        if not _valid_node_id(node):
            raise ValueError(
                "node id must be 1-128 characters of A-Z, a-z, 0-9, . _ : -")
        return node

    path = _node_id_path(state_path)
    try:
        with open(path, "r", encoding="utf-8") as f:
            node = f.read().strip()
        if _valid_node_id(node):
            return node
    except Exception:
        pass

    host = re.sub(r"[^A-Za-z0-9._-]+", "-", socket.gethostname()).strip("-")
    node = f"{host[:48] or 'scanner'}-{secrets.token_hex(8)}"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        try:
            with open(path, "r", encoding="utf-8") as f:
                existing = f.read().strip()
            if _valid_node_id(existing):
                return existing
        except Exception:
            pass
        # Corrupt/empty id file: replace it with this generated id.
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(node + "\n")
            os.chmod(path, 0o600)
        except Exception:
            pass
        return node
    except Exception as exc:
        print(f"warning: could not save node id to {path}: {exc}")
        return node
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(node + "\n")
    except Exception:
        pass
    return node


class ShardManager:
    """Heartbeat the shared DB and keep this node's auto-shard current.

    The DB server assigns 1-based indices for all currently registered
    continuous nodes. The heartbeat runs in its own thread so a long scan
    round does not let this node expire. A clean stop sends a leave request,
    so other nodes can take over this slice immediately instead of waiting
    for the TTL.
    """

    def __init__(self, url, token, node_id, stop_event, *,
                 interval=SHARD_HEARTBEAT):
        self.url = url
        self.token = token
        self.node_id = node_id
        self.interval = max(2.0, float(interval))
        self.stop_event = stop_event
        self._shard = None
        self._reported_total = None
        self._reported_waiting = False
        self._last_error = None
        self._last_ok = None
        self._ttl = 30.0
        self._fail_streak = 0
        self._last_fail_log = 0.0
        self._messages = []
        self._lock = threading.Lock()
        self._local_stop = threading.Event()
        self._ready = threading.Event()
        self._thread = None

    def start(self):
        # Do the first heartbeat in the worker thread and wait only briefly.
        # A stuck DNS/socket lookup must not hang scanner startup.
        self._thread = threading.Thread(
            target=self._run, name="mcscan-shard-heartbeat", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5.0)

    def refresh(self, leave=False):
        """Send one heartbeat. Returns True when the DB server answered.

        There is no internal retry: ``_run`` schedules the next attempt with
        a backoff, which keeps trying during a network burst instead of
        sleeping a full heartbeat interval after a timeout.
        """
        try:
            data = scanner.netdb_continuous_heartbeat(
                self.url, self.token, self.node_id,
                timeout=2 if leave else SHARD_TIMEOUT, leave=leave)
        except Exception as exc:
            if not leave:
                self._record_failure(str(exc))
            return False
        if leave:
            return True
        try:
            index = int(data.get("index") or 0)
            total = int(data.get("total") or 0)
        except Exception:
            index = total = 0
        if not (1 <= index <= total):
            self._record_failure("invalid shard response from DB server")
            return False
        try:
            ttl = float(data.get("ttl") or 0)
            if ttl > 0:
                # The server's TTL decides when this node's slice is freed.
                self._ttl = max(30.0, ttl)
            heartbeat = float(data.get("heartbeat") or 0)
            if heartbeat > 0:
                self.interval = max(2.0, heartbeat)
        except Exception:
            pass
        with self._lock:
            recovered = self._fail_streak > 0
            self._fail_streak = 0
            self._last_error = None
            self._last_fail_log = 0.0
            self._last_ok = time.monotonic()
            self._shard = (index, total)
            if recovered:
                self._messages.append(
                    f"auto-shard heartbeat recovered ({index}/{total})")
        return True

    def _record_failure(self, text):
        """Queue a failure message, suppressing repeated identical errors."""
        text = str(text)
        if ("timed out" in text.lower() or "timeout" in text.lower()):
            text = "timed out; retrying with backoff"
        now = time.monotonic()
        with self._lock:
            self._fail_streak += 1
            changed = text != self._last_error
            due = now - self._last_fail_log >= SHARD_FAIL_LOG_EVERY
            if changed or due:
                self._messages.append(f"auto-shard heartbeat failed: {text}")
                self._last_fail_log = now
            self._last_error = text

    def _run(self):
        delay = 0.0
        fail_delay = SHARD_FAIL_BACKOFF
        first = True
        while not self._local_stop.is_set():
            if self._local_stop.wait(delay):
                break
            if self.stop_event.is_set():
                break
            ok = self.refresh()
            if first:
                self._ready.set()
                first = False
            if ok:
                delay = self.interval
                fail_delay = SHARD_FAIL_BACKOFF
            else:
                delay = fail_delay
                fail_delay = min(fail_delay * 2, SHARD_FAIL_BACKOFF_MAX)

    def shard(self):
        with self._lock:
            return self._shard

    def healthy(self):
        """True while the last successful heartbeat is safely inside TTL."""
        now = time.monotonic()
        with self._lock:
            if self._shard is None or self._last_ok is None:
                return False
            ttl = max(30.0, self._ttl)
            return (now - self._last_ok) <= ttl * 0.75

    def wait_healthy(self, timeout, stop_event=None):
        """Wait up to ``timeout`` seconds for a fresh shard assignment."""
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            if stop_event is not None and stop_event.is_set():
                return False
            if self.healthy():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.25, remaining))

    def drain_messages(self):
        """Round-start output: errors plus one line if the peer count changed.

        Heartbeats may see a peer expire and re-register within a long round.
        Only the final total is reported, and only when it differs from the
        last reported total, so transient membership flaps do not produce a
        misleading 0-peer line after every round. Printing at the start of
        the next round makes the first peer count visible immediately when a
        node starts instead of after its first (possibly long) scan.
        """
        with self._lock:
            messages = list(self._messages)
            self._messages = []
            if self._shard is None:
                if not self._reported_waiting:
                    self._reported_waiting = True
                    messages.append(
                        "auto-shard: waiting for a shard assignment")
            else:
                self._reported_waiting = False
                index, total = self._shard
                if self._reported_total != total:
                    self._reported_total = total
                    messages.append(
                        f"auto-shard: {index}/{total} "
                        f"({max(0, total - 1)} peer(s))")
            return messages

    def stop(self):
        # Never let a stuck network call hold up shutdown. Stop the heartbeat
        # thread, then send the leave request from a short-lived daemon thread
        # (best effort; the server's TTL is the fallback).
        self._local_stop.set()
        if self._thread:
            self._thread.join(timeout=1.0)
            if self._thread.is_alive():
                # Stuck in DNS/socket: let the server TTL expire this node
                # rather than blocking exit or racing a late heartbeat.
                return
        threading.Thread(
            target=self.refresh, kwargs={"leave": True}, daemon=True
        ).start()


def recheck_unknown_cracked(batch=DEFAULT_CRACKED_RECHECK_BATCH,
                            attempted=None, stop_event=None, log=print):
    """Probe a bounded batch of online servers with an unknown cracked state.

    Only definitive verdicts are persisted (``recheck_cracked_ips`` leaves
    inconclusive timeouts/kicks untouched).  ``attempted`` maps ip:port to a
    monotonic timestamp so a host that keeps timing out is not probed every
    round.  Returns the probe result tuples.
    """
    try:
        batch = int(batch)
    except Exception:
        batch = 0
    if batch <= 0:
        return []
    if attempted is None:
        attempted = {}
    now = time.monotonic()
    if attempted:
        for ip, stamp in list(attempted.items()):
            if now - stamp > CRACKED_RECHECK_TTL:
                attempted.pop(ip, None)
    # Sample randomly so a small per-round budget eventually covers the
    # whole unknown backlog instead of re-probing the same newest rows.
    try:
        candidates = scanner.query_unknown_cracked(
            limit=max(batch * 4, batch), randomize=True)
    except Exception as exc:
        log(f"  cracked recheck: query failed: {exc}")
        return []
    picked = []
    for row in candidates:
        ip = row.get("ip_port") or ""
        if not ip or ip in attempted:
            continue
        picked.append(row)
        if len(picked) >= batch:
            break
    if not picked:
        return []
    log(f"  cracked recheck: probing {len(picked)} unknown server(s)...")

    def progress(_done, _total, ip, _result, _message):
        attempted[ip] = time.monotonic()

    try:
        results = scanner.recheck_cracked_ips(
            picked, progress_cb=progress, stop_event=stop_event)
    except Exception as exc:
        log(f"  cracked recheck failed: {exc}")
        return []
    for ip, _result, _message in results:
        attempted[ip] = time.monotonic()
    cracked = sum(1 for _ip, result, _message in results if result is True)
    online = sum(1 for _ip, result, _message in results if result is False)
    unknown = len(results) - cracked - online
    log(f"  cracked recheck: {cracked} cracked, {online} online-mode, "
        f"{unknown} inconclusive")
    return results


WORK_POLL_SECONDS = 5.0
WORK_CLAIM_LIMIT = 256
WORK_RANGE_BATCH = 4096
WORK_CRACKED_EVERY = 60.0
WORK_PROBE_BUDGET_SHARE = 0.75


def _work_queue_sync(url, token):
    if not url or not token:
        return
    try:
        summary = scanner.netdb_sync_once(
            url, token, history_download=False, notes_download=False,
            seen_names_download=False, online_names_download=False)
    except Exception as exc:
        print(f"  sync failed: {exc}")
        return
    print(f"  synced: uploaded={summary.get('uploaded', 0)} "
          f"downloaded={summary.get('downloaded', 0)} "
          f"history_uploaded={summary.get('history_uploaded', 0)}")


def run_shared_queue(*, rate, wait, scan_duration=DEFAULT_SCAN_DURATION,
                     sync_every=None,
                     state_path="strategies.json", backend="auto",
                     stop_event=None, max_rounds=None, node_id=None,
                     cracked_recheck=True,
                     cracked_recheck_batch=DEFAULT_CRACKED_RECHECK_BATCH,
                     ramdb=False):
    """Continuous mode using dbserver-generated shared work items."""
    if sync_every is None:
        sync_every = 0 if ramdb else DEFAULT_SYNC_EVERY
    try:
        sync_every = max(0, int(sync_every))
    except Exception:
        sync_every = 0 if ramdb else DEFAULT_SYNC_EVERY
    try:
        cfg = scanner.netdb_load_config()
        url = (cfg.get("url", "") or "").strip()
        token = (cfg.get("token", "") or "").strip()
    except Exception:
        url = token = ""
    if not url or not token:
        print("error: shared work queue needs a netdb URL and token; "
              "use --local-continuous for standalone mode", flush=True)
        return 2
    try:
        if ramdb and not node_id:
            host = re.sub(r"[^A-Za-z0-9._-]+", "-",
                          socket.gethostname()).strip("-")[:32] or "scanner"
            node = f"ram-{host}-{secrets.token_hex(6)}"
        else:
            node = load_node_id(state_path, node_id)
    except Exception as exc:
        print(f"error: {exc}")
        return 2
    stop_event = stop_event or threading.Event()
    state = {"backend": backend}
    has_masscan = scanner.is_masscan_available()
    try:
        claim_probes = int(float(rate) * float(scan_duration)
                           * WORK_PROBE_BUDGET_SHARE)
    except Exception:
        claim_probes = 1000000
    if state["backend"] == "python" or not has_masscan:
        claim_probes = min(claim_probes, 180000)
    claim_probes = max(10000, min(claim_probes, 20000000))
    cracked_attempted = {}
    rounds = 0
    last_sync = 0.0
    last_cracked = 0.0
    empty_waits = 0
    last_wait_log = 0.0
    print(f"shared work queue: node={node} scan_duration={scan_duration}s "
          f"rate={rate}pps wait={wait}s backend={backend}"
          f"{' ramdb' if ramdb else ''}", flush=True)
    ram_findings = {}
    ram_failures = set()

    def sync_due(now):
        # --ramdb defaults to syncing after every batch/queue poll instead of
        # waiting for the regular shared-DB sync cadence.
        if ramdb and sync_every <= 0:
            return True
        return bool(sync_every and (last_sync == 0.0
                                    or now - last_sync >= sync_every))

    def store_ram(results, strategy, kind, elapsed):
        if not ramdb or not results:
            return
        now = time.time()
        for result in results:
            if not isinstance(result, dict):
                continue
            ip_port = str(result.get("ip") or "").strip()
            if not ip_port:
                continue
            ram_failures.discard(ip_port)
            names = scanner._sample_names(result.get("players_sample"))
            row = {
                "ip_port": ip_port,
                "motd": result.get("motd", ""),
                "players_online": result.get("players", 0),
                "max_players": result.get("max_players", 0),
                "version": result.get("version", ""),
                "protocol": result.get("protocol"),
                "players_now": names,
                "players_ever": names,
                "online": 1,
                "first_seen": now,
                "last_seen": now,
                "times_seen": 1,
                "last_source": "scan",
                "cracked": result.get("cracked"),
                "whitelist": "",
                "strategy": strategy,
                "kind": kind,
                "elapsed": elapsed,
            }
            existing = ram_findings.get(ip_port)
            if existing is None:
                ram_findings[ip_port] = row
                continue
            existing["last_seen"] = now
            existing["times_seen"] = int(existing.get("times_seen") or 1) + 1
            existing["players_online"] = row["players_online"]
            existing["max_players"] = row["max_players"]
            existing["motd"] = row["motd"]
            existing["version"] = row["version"]
            existing["protocol"] = row["protocol"]
            ever = set(existing.get("players_ever") or [])
            ever.update(names)
            existing["players_ever"] = sorted(ever, key=str.lower)[:500]
            existing["players_now"] = names
            if kind == "discovery" and not existing.get("strategy"):
                existing["strategy"] = strategy
                existing["kind"] = kind
            try:
                existing["elapsed"] = max(
                    float(existing.get("elapsed") or 0), float(elapsed))
            except Exception:
                pass

    def upload_ram():
        if not ramdb:
            return
        items = list(ram_findings.items())
        pending_failures = [ip for ip in ram_failures if ip not in ram_findings]
        if not items and not pending_failures:
            return
        total = {"uploaded": 0, "new": 0, "new_def": 0,
                 "updated": 0, "revived": 0, "failed": 0}
        finding_chunks = [items[start:start + 10000]
                          for start in range(0, len(items), 10000)]
        failure_chunks = [pending_failures[start:start + 10000]
                          for start in range(0, len(pending_failures), 10000)]
        for index in range(max(len(finding_chunks), len(failure_chunks))):
            chunk_items = (finding_chunks[index]
                           if index < len(finding_chunks) else [])
            chunk = dict(chunk_items)
            failures = (failure_chunks[index]
                        if index < len(failure_chunks) else [])
            if not chunk and not failures:
                continue
            try:
                resp = scanner.netdb_ram_upload(
                    url, token, node, list(chunk.values()),
                    failures=failures)
            except Exception as exc:
                print(f"  ram upload failed: {exc}; keeping findings", flush=True)
                break
            if not isinstance(resp, dict) or not resp.get("ok"):
                print("  ram upload rejected; keeping findings", flush=True)
                break
            for key in chunk:
                ram_findings.pop(key, None)
            for ip in failures:
                ram_failures.discard(ip)
            for key in total:
                total[key] += int(resp.get(key) or 0)
        if total["uploaded"] or total["failed"]:
            offline = (f", {total['failed']} offline"
                       if total["failed"] else "")
            print(f"  ram upload: {total['uploaded']} finding(s): "
                  f"{total['new']} new ({total['new_def']} on 25565), "
                  f"{total['updated']} updated, "
                  f"{total['revived']} revived{offline}", flush=True)

    def maybe_cracked():
        nonlocal last_cracked
        if not cracked_recheck or stop_event.is_set():
            return
        now = time.time()
        if now - last_cracked < WORK_CRACKED_EVERY:
            return
        last_cracked = now
        try:
            recheck_unknown_cracked(
                cracked_recheck_batch,
                attempted=cracked_attempted,
                stop_event=stop_event, log=print)
        except Exception as exc:
            print(f"  cracked recheck failed: {exc}")

    try:
        while not stop_event.is_set():
            try:
                resp = scanner.netdb_work_claim(
                    url, token, node, limit=WORK_CLAIM_LIMIT,
                    max_probes=claim_probes)
            except Exception as exc:
                print(f"  work claim failed: {exc}; retrying", flush=True)
                if stop_event.wait(WORK_POLL_SECONDS):
                    break
                continue
            items = (resp.get("items") or []) if isinstance(resp, dict) else []
            queue = (resp.get("queue") or {}) if isinstance(resp, dict) else {}
            if not items:
                now = time.time()
                empty_waits += 1
                if empty_waits == 1 or now - last_wait_log >= 60.0:
                    queued = queue.get("kinds") or {}
                    kind_note = ", ".join(f"{k}={v}" for k, v in sorted(queued.items()))
                    print(f"  no work queued: pending={queue.get('pending', 0)} "
                          f"unleased={queue.get('unleased', 0)} "
                          f"({kind_note or 'empty'}); waiting "
                          f"{WORK_POLL_SECONDS:g}s", flush=True)
                    last_wait_log = now
                if sync_due(now):
                    if ramdb:
                        upload_ram()
                    else:
                        _work_queue_sync(url, token)
                    last_sync = time.time()
                if cracked_recheck and not ramdb and not stop_event.is_set():
                    maybe_cracked()
                if max_rounds and rounds >= max_rounds:
                    break
                if stop_event.wait(WORK_POLL_SECONDS):
                    break
                continue
            empty_waits = 0
            by_kind = {}
            for item in items:
                kind = str(item.get("kind") or "")
                by_kind[kind] = by_kind.get(kind, 0) + 1
            kind_note = ", ".join(f"{count} {kind}"
                                  for kind, count in sorted(by_kind.items()))
            queued = queue.get("kinds") or {}
            backlog = ", ".join(f"{k}={v}" for k, v in sorted(queued.items()))
            claimed_probes = sum(int(item.get("probes") or 0)
                                 for item in items if isinstance(item, dict))
            print(f"  claimed {len(items)} item(s), ~{claimed_probes:,} probe(s): "
                  f"{kind_note}; queue pending={queue.get('pending', 0)} "
                  f"unleased={queue.get('unleased', 0)}"
                  f"{' (' + backlog + ')' if backlog else ''}", flush=True)
            print(f"  claim budget: ~{claim_probes:,} probes "
                  f"({scan_duration}s at {rate}pps)", flush=True)
            status = LiveStatus(show_counts=not ramdb)
            status.start(f"shared queue batch ({len(items)} item(s))")
            batch_counts = {"new": 0, "new_def": 0,
                            "updated": 0, "revived": 0}
            verify_failed = []

            # Snapshot before this batch so each response can be classified in
            # real time as new, updated, or revived.  RAMDB mode has no local
            # database and lets the server derive those counts on upload.
            before = {}
            offline_before = set()
            before_signatures = set()
            signature_last_seen = {}
            if not ramdb:
                try:
                    snapshot = _known_rows(slim=True)
                    for row in snapshot:
                        ip_port = str(row.get("ip_port") or "")
                        if not ip_port:
                            continue
                        try:
                            before[ip_port] = float(row.get("last_seen") or 0)
                        except Exception:
                            before[ip_port] = 0.0
                        try:
                            if int(row.get("online", 1) or 0) == 0:
                                offline_before.add(ip_port)
                        except Exception:
                            pass
                    before_signatures, signature_last_seen = _signature_index(
                        snapshot)
                except Exception as exc:
                    print(f"  could not load pre-scan snapshot: {exc}",
                          flush=True)

            def make_on_hit():
                counts = {"new": 0, "new_def": 0,
                          "updated": 0, "revived": 0}
                lock = threading.Lock()
                if ramdb:
                    def on_hit(result):
                        with lock:
                            status.hit("response")
                    return on_hit, counts, lock
                seen = set(before_signatures)

                def on_hit(result):
                    with lock:
                        kind = _classify_one(
                            before, result,
                            known_signatures=before_signatures,
                            seen_signatures=seen,
                            signature_last_seen=signature_last_seen,
                            offline_before=offline_before)
                        if kind is None:
                            return
                        counts[kind] += 1
                        if kind == "new" and _port_of(
                                result.get("ip", "")) == 25565:
                            counts["new_def"] += 1
                        status.hit(kind)

                return on_hit, counts, lock

            rescan = {}
            ranges = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                kind = str(item.get("kind") or "")
                specs = [str(s) for s in (item.get("specs") or [])]
                ports = [int(p) for p in (item.get("ports") or [])]
                if not specs or not ports:
                    continue
                if kind == "rescan" and len(ports) == 1:
                    rescan.setdefault(ports[0], []).append((item, specs[0]))
                else:
                    ranges.append(item)
            # Exact rescan items are cheap: group them by port and scan one
            # masscan/Python batch, then complete the whole group.
            for port, entries in rescan.items():
                specs = [spec for _item, spec in entries]
                ids = [int(item["id"]) for item, _spec in entries]
                status.note(f"  rescan batch: {len(specs)} target(s) on port "
                            f"{port} (ids {ids[:8]}"
                            f"{'...' if len(ids) > 8 else ''})")
                on_hit, counts, _lock = make_on_hit()
                started = time.perf_counter()
                failed = []
                try:
                    _results, ran = run_round(
                        specs, [port], rate=rate, wait=wait,
                        scan_duration=min(scan_duration, 60),
                        stop_event=stop_event, backend=state["backend"],
                        on_hit=on_hit, log=status.note,
                        failed_targets=failed,
                        persist=not ramdb)
                except Exception as exc:
                    status.note(f"  rescan batch failed: {exc}")
                    ran = False
                    _results = []
                elapsed = time.perf_counter() - started
                if failed:
                    verify_failed.extend(failed)
                store_ram(_results, "", "rescan", elapsed)
                for key in batch_counts:
                    batch_counts[key] += counts[key]
                if ran and not stop_event.is_set():
                    try:
                        scanner.netdb_work_complete(url, token, node, ids)
                        status.note(
                            f"  rescan batch port {port}: "
                            f"{len(_results)} response(s), {elapsed:.1f}s, "
                            f"completed {len(ids)} item(s)")
                    except Exception as exc:
                        status.note(f"  work complete failed: {exc}")
                else:
                    try:
                        scanner.netdb_work_release(url, token, node, ids)
                    except Exception:
                        pass
                    status.note(f"  rescan batch port {port}: scan did not "
                                f"run, released {len(ids)} item(s)")
            # Batch all claimed range items with the same ports into one sweep.
            range_groups = {}
            leftover = []
            for item in ranges:
                item_id = int(item.get("id") or 0)
                specs = [str(s) for s in (item.get("specs") or [])]
                ports = tuple(int(p) for p in (item.get("ports") or []))
                if not item_id or not specs or not ports:
                    continue
                kind = str(item.get("kind") or "")
                strategy = str(item.get("strategy") or "-")
                group_key = (ports, kind, strategy)
                if (len(range_groups) >= WORK_RANGE_BATCH
                        and group_key not in range_groups):
                    leftover.append(item_id)
                    continue
                range_groups.setdefault(group_key, []).append(item)
            if leftover:
                try:
                    scanner.netdb_work_release(url, token, node, leftover)
                    status.note(f"  released {len(leftover)} extra range "
                                f"item(s)")
                except Exception:
                    pass
            for group_key, group in range_groups.items():
                ports_key, group_kind, group_strategy = group_key
                specs = []
                ids = []
                kinds = {}
                strategies = set()
                priorities = []
                for item in group:
                    specs.extend(str(s) for s in (item.get("specs") or []))
                    ids.append(int(item["id"]))
                    kind = str(item.get("kind") or "")
                    kinds[kind] = kinds.get(kind, 0) + 1
                    strategy = str(item.get("strategy") or "-")
                    strategies.add(strategy)
                    try:
                        priorities.append(int(item.get("priority") or 0))
                    except Exception:
                        pass
                if not ids or not specs:
                    continue
                kind_note = ", ".join(f"{count} {kind}"
                                      for kind, count in sorted(kinds.items()))
                strategy_note = ",".join(sorted(strategies))
                status.note(
                    f"  range batch: {len(ids)} item(s) "
                    f"({kind_note}) strategy={strategy_note} "
                    f"priority={min(priorities) if priorities else '-'}: "
                    f"{len(specs)} target(s) "
                    f"{specs[:6]}{'...' if len(specs) > 6 else ''} on "
                    f"{scanner._format_port_spec(ports_key)} port(s)")
                on_hit, counts, _lock = make_on_hit()
                started = time.perf_counter()
                failed = []
                try:
                    results, ran = run_round(
                        specs, list(ports_key), rate=rate, wait=wait,
                        scan_duration=scan_duration,
                        stop_event=stop_event, backend=state["backend"],
                        on_hit=on_hit, log=status.note,
                        failed_targets=failed if not ramdb else None,
                        persist=not ramdb)
                except Exception as exc:
                    status.note(f"  range batch failed: {exc}")
                    results, ran = [], False
                elapsed = time.perf_counter() - started
                if failed:
                    verify_failed.extend(failed)
                store_ram(results, group_strategy, group_kind, elapsed)
                for key in batch_counts:
                    batch_counts[key] += counts[key]
                if ran and not stop_event.is_set():
                    try:
                        score_reports = []
                        if (not ramdb and group_kind == "discovery"
                                and group_strategy not in ("", "-")):
                            score_reports.append({
                                "strategy": group_strategy,
                                "new": counts["new"],
                                "new_def": counts["new_def"],
                                "revived": counts["revived"],
                                "elapsed": elapsed,
                            })
                        scanner.netdb_work_complete(url, token, node, ids,
                                                    scores=score_reports)
                        status.note(
                            f"  range batch: {len(results)} response(s), "
                            f"{elapsed:.1f}s, completed {len(ids)} item(s)")
                    except Exception as exc:
                        status.note(f"  work complete failed: {exc}")
                else:
                    try:
                        scanner.netdb_work_release(url, token, node, ids)
                        status.note(
                            f"  range batch: {elapsed:.1f}s, scan did not "
                            f"run, released {len(ids)} item(s)")
                    except Exception:
                        pass
            verify_targets = []
            seen_verify = set()
            for ip in verify_failed:
                ip = str(ip or "").strip()
                if not ip or ip in seen_verify:
                    continue
                seen_verify.add(ip)
                if not ramdb:
                    if ip not in before or ip in offline_before:
                        continue
                verify_targets.append(ip)
            verify_targets = verify_targets[:MISSING_VERIFY_MAX]
            if verify_targets and not stop_event.is_set():
                verify_budget = max(30.0, min(float(scan_duration), 120.0))
                verify_deadline = time.monotonic() + verify_budget

                class _VerifyDeadline:
                    def is_set(self):
                        return (stop_event.is_set()
                                or time.monotonic() >= verify_deadline)

                status.note(f"  rechecking {len(verify_targets)} failed "
                            f"target(s) directly...")
                recheck_failed = []
                recheck_on_hit, recheck_counts, _recheck_lock = make_on_hit()
                try:
                    recheck_results, _ = scanner.scan_servers_gui(
                        verify_targets,
                        on_result=(lambda r, _line:
                                   recheck_on_hit(r) if r else None),
                        stop_event=_VerifyDeadline(),
                        record_results=not ramdb,
                        record_failures=False,
                        workers=max(1, scanner.STATUS_WORKERS // 4),
                        timeout=scanner.STATUS_TIMEOUT * 2,
                        failed_targets=recheck_failed)
                except Exception as exc:
                    status.note(f"  recheck failed: {exc}")
                    recheck_results = []
                for key in batch_counts:
                    batch_counts[key] += recheck_counts[key]
                if ramdb:
                    if recheck_failed:
                        ram_failures.update(recheck_failed)
                    if recheck_results:
                        store_ram(recheck_results, "", "rescan", 0.0)
                elif recheck_failed:
                    try:
                        marked = scanner.record_server_failures(recheck_failed)
                        if marked:
                            status.note(
                                f"  marked {marked} target(s) offline "
                                f"after direct recheck")
                    except Exception as exc:
                        status.note(f"  could not mark recheck failures: {exc}")
                status.note(f"  recheck: {len(recheck_results)} responded, "
                            f"{len(recheck_failed)} still failed")
            status.stop()
            if ramdb:
                print(f"  ramdb: {len(ram_findings)} finding(s) buffered",
                      flush=True)
            else:
                print(f"  batch finds: {batch_counts['new']} new "
                      f"({batch_counts['new_def']} on 25565), "
                      f"{batch_counts['updated']} updated, "
                      f"{batch_counts['revived']} revived", flush=True)
            rounds += 1
            now = time.time()
            if sync_due(now):
                if ramdb:
                    upload_ram()
                else:
                    _work_queue_sync(url, token)
                last_sync = now
            if not ramdb:
                maybe_cracked()
            if max_rounds and rounds >= max_rounds:
                break
    except KeyboardInterrupt:
        print("\ninterrupted.")
        stop_event.set()
        return 130
    print("\nshared work queue stopping; final sync...")
    if ramdb:
        upload_ram()
    else:
        _work_queue_sync(url, token)
    return 0


def run_continuous(*, rate, wait, scan_duration=DEFAULT_SCAN_DURATION,
                   sync_every=DEFAULT_SYNC_EVERY, state_path="strategies.json",
                   backend="auto", strategies=None, do_rescan=True,
                   rescan_every=None, high_res=False,
                   force_block_rescan=False,
                   stop_event=None, max_rounds=None,
                   base_ports=None, node_id=None,
                   cracked_recheck=True,
                   cracked_recheck_batch=DEFAULT_CRACKED_RECHECK_BATCH):
    """The forever loop. Returns a process exit code."""
    base_ports = _base_ports(base_ports)
    if rescan_every is None:
        rescan_every = 1 if high_res else DEFAULT_RESCAN_EVERY
    try:
        rescan_every = max(1, int(rescan_every))
    except Exception:
        rescan_every = 1 if high_res else DEFAULT_RESCAN_EVERY
    if backend == "minescan":
        print("error: continuous mode supports --backend auto, masscan or "
              "python (minescan is for one-off --scan).")
        return 1
    stop_event = stop_event or threading.Event()
    url, token = "", ""
    try:
        cfg = scanner.netdb_load_config()
        url = (cfg.get("url", "") or "").strip()
        token = (cfg.get("token", "") or "").strip()
    except Exception:
        pass

    shard_state = {"value": None}
    shard_manager = None

    picker = StrategyPicker(state_path, strategies)
    shard_note = ""
    ports_note = ("" if base_ports == [25565]
                  else f" ports={scanner._format_port_spec(base_ports)}")
    rescan_note = (f"every {rescan_every} round(s)" if do_rescan else "off")
    if high_res and do_rescan:
        rescan_note += (" high-res (full DB: 5m players / 30m empty, "
                        "all due online + 10k offline/round)")
    duration_note = ("full-pass" if high_res and do_rescan
                     else f"{scan_duration}s")
    print(f"continuous mode: strategies={','.join(picker.enabled)} "
          f"rescan={rescan_note} scan_duration={duration_note} "
          f"rate={rate}pps wait={wait}s backend={backend}"
          f"{ports_note}{shard_note}")
    print(f"cracked recheck: "
          + (f"{max(0, int(cracked_recheck_batch))} unknown server(s)/round"
             if cracked_recheck else "off"))
    print(f"shared-DB sync every {sync_every}s "
          f"({'enabled' if url and token else 'skipped: no netdb.json'})")
    if shard_manager:
        shard_manager.start()
        if not shard_manager.healthy():
            deadline = time.monotonic() + SHARD_START_TIMEOUT
            while not shard_manager.healthy():
                if stop_event.is_set():
                    shard_manager.stop()
                    return 130
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    print("error: auto-shard is enabled but the shared DB did "
                          "not assign a shard; refusing to scan unsharded. "
                          "Check the URL/token/network, or use --no-auto-shard "
                          "or --shard I/N for a fixed slice.", flush=True)
                    shard_manager.stop()
                    return 2
                print("  waiting for the shared DB to assign a shard...",
                      flush=True)
                shard_manager.wait_healthy(min(30.0, remaining), stop_event)
        shard_state["value"] = shard_manager.shard()

    rounds = 0
    last_sync = 0.0
    # Auto degrades to Python after a privilege/binary failure so a daemon
    # never dies just because it isn't running as root.
    state = {"backend": backend}
    cracked_attempted = {}

    def do_round(ranges, ports, duration=None, on_hit=None, log=None,
                 backend=None, offline_counts=None, failed_targets=None):
        """run_round with daemon-grade error handling.

        Returns (results, fatal, ran). A fatal error (masscan explicitly
        requested but missing/unprivileged) stops continuous mode;
        everything else is logged and the loop keeps going. In auto mode a
        masscan failure retries the round with the Python backend.  A
        per-round ``backend`` override is used for tiny rescan groups,
        where one masscan process costs more than the handshakes.  ``ran``
        is false when the backend skipped or could not start the sweep, so
        callers do not record coverage they did not scan.
        """
        _log = log or print
        if shard_manager:
            shard_state["value"] = shard_manager.shard()
        for attempt in range(2):
            current = backend or state["backend"]
            try:
                results, ran = run_round(
                    ranges, ports, rate=rate, wait=wait,
                    scan_duration=duration or scan_duration,
                    stop_event=stop_event, backend=current,
                    on_hit=on_hit, log=_log, shard=shard_state["value"],
                    offline_counts=offline_counts,
                    failed_targets=failed_targets)
                return results, False, ran
            except (PermissionError, FileNotFoundError) as exc:
                if current == "masscan":
                    _log(f"  error: masscan unavailable: {exc}")
                    _log("  run as root (or with passwordless sudo), "
                         "or use --backend python")
                    return [], True, False
                if attempt == 0:
                    _log(f"  masscan unavailable ({exc}); "
                         "using the Python backend from here on")
                    state["backend"] = "python"
                    continue
                _log(f"  round failed: {exc}")
                return [], False, False
            except Exception as exc:
                _log(f"  round failed: {exc}")
                return [], False, False
        return [], False, False

    try:
        while not stop_event.is_set():
            if shard_manager and not shard_manager.healthy():
                for message in shard_manager.drain_messages():
                    print(f"  {message}", flush=True)
                print("  auto-shard heartbeat is stale; waiting for the DB "
                      "server...", flush=True)
                if not shard_manager.wait_healthy(SHARD_RECOVER_TIMEOUT,
                                                  stop_event):
                    if stop_event.is_set():
                        break
                    print("  no current shard assignment; skipping this round",
                          flush=True)
                    # Back off so a long outage does not spin the loop.
                    for _ in range(int(SHARD_HEARTBEAT * 10)):
                        if stop_event.is_set():
                            break
                        time.sleep(0.1)
                    continue
            if shard_manager:
                shard_state["value"] = shard_manager.shard()
            rounds += 1
            body = ("rescan" if do_rescan
                    and rounds % rescan_every == 0 else "normal")
            print(f"\n=== round {rounds} ({body}) {time.strftime('%H:%M:%S')} ===")
            if shard_manager:
                for message in shard_manager.drain_messages():
                    print(f"  {message}", flush=True)
            prep_started = time.time()
            if body == "rescan":
                print("  loading rescan candidates...", flush=True)
            before_rows = _known_rows(slim=(body == "rescan"))
            if body == "rescan":
                print(f"  loaded {len(before_rows)} server(s) in "
                      f"{time.time() - prep_started:.1f}s", flush=True)
            before = {}
            offline_before = set()
            for row in before_rows:
                ip_port = row.get("ip_port", "")
                try:
                    before[ip_port] = float(row.get("last_seen") or 0)
                except Exception:
                    continue
                try:
                    if int(row.get("online", 1) or 0) == 0:
                        offline_before.add(ip_port)
                except Exception:
                    pass
            before_signatures, signature_last_seen = _signature_index(before_rows)
            seen_signatures = set(before_signatures)
            started = time.time()
            results = []
            name = None
            status = LiveStatus()
            counts = {"new": 0, "updated": 0, "revived": 0, "total": 0}
            count_lock = threading.Lock()
            offline_counts = []
            failed_targets = []
            expected_online = set()
            direct_targets = []
            offline_sample_ips = set()
            stale_cutoff = _now() - STALE_VERIFY_AFTER
            for row in before_rows:
                try:
                    ip = str(row.get("ip_port") or "")
                    if (not ip or ip in expected_online
                            or int(row.get("online", 1) or 0) == 0):
                        continue
                    last = float(row.get("last_seen") or 0)
                    if last and last < stale_cutoff:
                        expected_online.add(ip)
                except Exception:
                    pass

            def on_hit(result, _before=before, _seen=seen_signatures):
                with count_lock:
                    kind = _classify_one(
                        _before, result,
                        known_signatures=before_signatures,
                        seen_signatures=_seen,
                        signature_last_seen=signature_last_seen,
                        offline_before=offline_before)
                    if kind is None:
                        return
                    counts[kind] += 1
                    counts["total"] += 1
                status.hit(kind)

            def run_block_fallback(ranges, ports, deadline):
                """Sweep /20 chunks and record coverage for each tried chunk."""
                if not ranges:
                    return False
                status.start(f"round {rounds} block rescan")
                scanned_ranges = []
                fatal = False
                try:
                    for start in range(0, len(ranges), RESCAN_BLOCK_CHUNK):
                        if stop_event.is_set():
                            break
                        remaining = deadline - time.monotonic()
                        if remaining <= 1:
                            break
                        chunk = ranges[start:start + RESCAN_BLOCK_CHUNK]
                        batch, fatal, ran = do_round(
                            chunk, ports,
                            duration=min(60, remaining),
                            on_hit=on_hit, log=status.note,
                            offline_counts=offline_counts,
                            failed_targets=failed_targets)
                        results.extend(batch)
                        if fatal:
                            break
                        if ran and not stop_event.is_set():
                            scanned_ranges.extend(chunk)
                finally:
                    status.stop()
                if scanned_ranges:
                    try:
                        marked = scanner.mark_rescanned_ranges(scanned_ranges)
                        if marked:
                            print(f"  marked {marked} server(s) rescanned in "
                                  f"{len(scanned_ranges)} /20 block(s)")
                    except Exception as exc:
                        print(f"  could not record /20 block rescan: {exc}")
                return fatal

            if body == "normal":
                name = picker.pick()
                label = f"round {rounds} {name}"
                print(f"strategy: {name}")
                try:
                    ranges, ports = STRATEGIES[name](before_rows, base_ports)
                except Exception as exc:
                    print(f"  strategy failed: {exc}")
                    ranges, ports = [], []
                if ranges:
                    carved_n = len(_carve(ranges))
                    dropped = len(ranges) - carved_n
                    note = (f", {dropped} removed by exclude.conf"
                            if dropped else "")
                    print(f"  {carved_n} target spec(s){note}, "
                          f"{len(ports)} port(s)")
                status.start(label)
                try:
                    results, fatal, ran = do_round(
                        ranges, ports, on_hit=on_hit,
                        log=status.note,
                        offline_counts=offline_counts,
                        failed_targets=failed_targets)
                finally:
                    status.stop()
                if fatal:
                    _sync_now(url, token)
                    return 1
                if (ran and not stop_event.is_set()
                        and name in ("slash16a", "slash16b")):
                    try:
                        marked = scanner.mark_rescanned_ranges(ranges)
                        if marked:
                            print(f"  marked {marked} server(s) rescanned "
                                  f"in {name} ranges")
                    except Exception as exc:
                        print(f"  could not record {name} rescan: {exc}")
            else:
                select_started = time.time()
                online_targets = []
                offline_targets = []
                online_due_servers = 0
                seen_online = set()
                seen_offline = set()
                if high_res:
                    # High-res cycles the whole DB, but keeps a per-server
                    # cadence: servers with players every 5 minutes, empty
                    # and offline servers every 30 minutes.  Use this
                    # scanner's own last attempt (server_rescan), not synced
                    # last_seen values, so an external scan/sync cannot make
                    # a server look fresh when this node has not tried it.
                    now = _now()
                    ordered = []
                    for row in before_rows:
                        try:
                            ip_port = str(row.get("ip_port") or "").strip()
                            if not ip_port:
                                continue
                            spec = _host_of(ip_port)
                            port = _port_of(ip_port)
                            if not spec:
                                continue
                            last_attempt = float(row.get("last_rescanned") or 0)
                            last_seen = float(row.get("last_seen") or 0)
                            is_online = int(row.get("online", 1) or 0) != 0
                            players = int(row.get("players_online") or 0)
                            if is_online and players > 0:
                                spacing = HIGH_RES_PLAYER_SPACING
                            else:
                                spacing = HIGH_RES_EMPTY_SPACING
                            if last_attempt and now - last_attempt <= spacing:
                                continue
                        except Exception:
                            continue
                        ordered.append(((spec, port), last_attempt,
                                        last_seen, is_online))
                    ordered.sort(key=lambda item: item[1])
                    for key, last_attempt, last_seen, is_online in ordered:
                        if is_online:
                            if key in seen_online:
                                continue
                            seen_online.add(key)
                            online_targets.append(key)
                        else:
                            if key in seen_offline or key in seen_online:
                                continue
                            seen_offline.add(key)
                            # The offline sampler buckets by sighting age,
                            # not by this node's last attempt timestamp.
                            offline_targets.append((key, last_seen))
                    online_due_servers = len(online_targets)
                    expected_online.update(
                        row.get("ip_port") for row in before_rows
                        if row.get("ip_port")
                        and int(row.get("online", 1) or 0) != 0)
                else:
                    for tier in RESCAN_TIERS:
                        try:
                            due_online, due_offline, due_hosts = rescan_targets_split(
                                before_rows, tier)
                        except Exception as exc:
                            print(f"  {tier['name']} failed: {exc}")
                            continue
                        online_due_servers += len(due_hosts)
                        expected_online.update(
                            host for host in due_hosts if host)
                        added_online = 0
                        for spec, port in due_online:
                            key = (spec, port)
                            if key in seen_online:
                                continue
                            seen_online.add(key)
                            online_targets.append(key)
                            added_online += 1
                        added_offline = 0
                        for spec, port in due_offline:
                            key = (spec, port)
                            if key in seen_offline or key in seen_online:
                                continue
                            seen_offline.add(key)
                            try:
                                last = float(before.get(f"{spec}:{port}") or 0)
                            except Exception:
                                last = 0.0
                            offline_targets.append((key, last))
                            added_offline += 1
                        if added_online or added_offline:
                            note = ""
                            if added_offline:
                                note = f", {added_offline} offline candidate(s)"
                            print(f"  {tier['name']}: {added_online} due{note}")
                want_blocks, block_limit = block_rescan_plan(
                    online_due_servers, forced=force_block_rescan)
                block_ranges = []
                block_ports = []
                if want_blocks:
                    block_ranges, block_ports = strat_slash20_rescan(
                        before_rows, base_ports, limit=block_limit)
                    if block_ranges and not online_targets:
                        # Block coverage is the unique work when another node
                        # keeps exact online rescans fresh.  Let it use this
                        # round instead of the optional offline sample; the
                        # sample runs again once blocks are cooling down.
                        offline_targets = []
                        print(f"  block fallback: {len(block_ranges)} /20 "
                              f"block(s) due ({online_due_servers} online "
                              f"due); deferring offline sample", flush=True)
                    elif block_ranges:
                        print(f"  block fallback in addition: "
                              f"{len(block_ranges)} /20 block(s) due "
                              f"({online_due_servers} online due)",
                              flush=True)
                print(f"  selected {len(online_targets)} online / "
                      f"{len(offline_targets)} offline target(s) in "
                      f"{time.time() - select_started:.1f}s", flush=True)
                # Offline recovery shares the normal rescan: the sample is
                # appended to the online target list, so their handshake
                # timeouts overlap instead of running as a second phase.
                # High-res runs all due online rescans plus the same
                # bounded offline-recovery sample; offline targets are never
                # all flooded into one round.  High-res has no scan-duration
                # cut-off or direct-target cap for its selected batch.
                rescan_deadline = (float("inf") if high_res
                                   else time.monotonic() + max(30, scan_duration))
                offline_sample = []
                very_fresh_quota = fresh_quota = recent_quota = older_quota = 0
                if offline_targets:
                    if high_res:
                        cap = OFFLINE_RESCAN_MAX
                    else:
                        cap = (OFFLINE_RESCAN_MAX if online_targets
                               else OFFLINE_RESCAN_MAX_IDLE)
                    (offline_sample, very_fresh_quota, fresh_quota,
                     recent_quota,
                     older_quota) = _sample_offline(offline_targets, cap)
                    offline_sample_ips = {f"{spec}:{port}"
                                          for spec, port in offline_sample}
                    if offline_sample:
                        print(f"  offline recovery: merged "
                              f"{len(offline_sample)} of "
                              f"{len(offline_targets)} candidate(s) "
                              f"({very_fresh_quota} <=3h, "
                              f"{fresh_quota} 3-24h, "
                              f"{recent_quota} 1-3d, "
                              f"{older_quota} >3d) into this rescan",
                              flush=True)
                targets = online_targets + offline_sample
                if targets and want_blocks and block_ranges:
                    block_deadline = min(
                        rescan_deadline,
                        time.monotonic() + max(30, scan_duration // 2))
                    fatal = run_block_fallback(
                        block_ranges, block_ports, block_deadline)
                    if fatal:
                        _sync_now(url, token)
                        return 1
                    block_ranges = []
                if targets:
                    # Keep per-target ports: group by port for the sweep.
                    by_port = {}
                    for spec, port in targets:
                        by_port.setdefault(port, []).append(spec)
                    status.start(f"round {rounds} rescan")
                    if len(by_port) > 1:
                        status.note(
                            f"  sweeping {len(targets)} target(s) across "
                            f"{len(by_port)} port group(s)...")
                    # This is one round, not one round per port.  Without a
                    # shared deadline a node with 40 known ports ran 40 x
                    # (scan_duration/2) = 6000s at the default settings.
                    processed_ports = 0
                    direct_groups = 0
                    sweep_groups = []
                    # Split first: exact-target groups can then run while
                    # masscan sweeps the range groups instead of waiting for
                    # every sweep and its timeouts to finish.
                    if high_res:
                        direct_targets = [f"{spec}:{port}"
                                          for spec, port in targets]
                        direct_groups = len(by_port)
                    else:
                        for port, specs in sorted(
                                by_port.items(), key=lambda kv: -len(kv[1])):
                            direct = (len(specs) <= RESCAN_PY_MAX
                                      and _estimate_probes(specs, [port])
                                      <= RESCAN_PY_MAX)
                            if direct:
                                room = RESCAN_DIRECT_MAX - len(direct_targets)
                                if room <= 0:
                                    break
                                for spec in specs[:room]:
                                    direct_targets.append(f"{spec}:{port}")
                                direct_groups += 1
                                if len(specs) > room:
                                    break
                            else:
                                sweep_groups.append((port, specs))

                    direct_thread = None
                    direct_results = []
                    direct_error = []
                    direct_stop = threading.Event()
                    direct_started = False
                    high_res_attempted = []
                    high_res_attempted_lock = threading.Lock()

                    def note_high_res_attempt(ip):
                        with high_res_attempted_lock:
                            high_res_attempted.append((ip, time.time()))
                    # Masscan handshakes already use STATUS_WORKERS.  Keep
                    # the overlapping exact-target batch smaller so a slow
                    # node does not get two full handshake pools at once.
                    # High-res runs exact targets without a masscan sweep,
                    # so it can use the full pool.
                    if high_res:
                        direct_workers = max(1, scanner.STATUS_WORKERS)
                    else:
                        direct_workers = max(1, min(
                            scanner.STATUS_WORKERS, 32,
                            max(4, scanner.STATUS_WORKERS // 4)))

                    def run_direct_targets():
                        class _DirectDeadline:
                            def is_set(self):
                                return (stop_event.is_set()
                                        or direct_stop.is_set()
                                        or time.monotonic() >= rescan_deadline)
                        try:
                            batch, _ = scanner.scan_servers_gui(
                                direct_targets,
                                on_start=(note_high_res_attempt
                                          if high_res else None),
                                on_result=(lambda r, _line:
                                           on_hit(r) if r else None),
                                stop_event=_DirectDeadline(),
                                record_failures=True,
                                workers=direct_workers,
                                offline_counts=offline_counts,
                                failed_targets=failed_targets)
                            direct_results.extend(batch)
                        except Exception as exc:
                            direct_error.append(str(exc))

                    if direct_targets and not stop_event.is_set():
                        remaining = rescan_deadline - time.monotonic()
                        if remaining > 1:
                            where = ("alongside the sweep" if sweep_groups
                                     else "in one Python batch")
                            status.note(
                                f"  checking {len(direct_targets)} exact "
                                f"target(s) {where}...")
                            direct_started = True
                            direct_thread = threading.Thread(
                                target=run_direct_targets, daemon=True)
                            direct_thread.start()

                    try:
                        # Largest groups first: port 25565 usually holds most
                        # of the servers, so it should get the shared budget
                        # before the long tail of tiny ports.
                        for port, specs in sweep_groups:
                            if stop_event.is_set():
                                break
                            remaining = rescan_deadline - time.monotonic()
                            if remaining <= 1:
                                break
                            # Use at most half the configured round for one
                            # port, but never go past the shared deadline.
                            duration = min(
                                max(30, scan_duration // 2), remaining)
                            batch, fatal, _ran = do_round(
                                specs, [port], duration=duration,
                                on_hit=on_hit, log=status.note,
                                backend=None,
                                offline_counts=offline_counts,
                                failed_targets=failed_targets)
                            results.extend(batch)
                            processed_ports += 1
                            if fatal:
                                direct_stop.set()
                                if direct_thread is not None:
                                    direct_thread.join()
                                _sync_now(url, token)
                                return 1
                    finally:
                        if direct_thread is not None:
                            direct_thread.join()
                        if direct_started:
                            processed_ports += direct_groups
                        if direct_results:
                            results.extend(direct_results)
                        if direct_error:
                            status.note(
                                f"  exact-target batch failed: {direct_error[0]}")
                        if high_res and high_res_attempted:
                            try:
                                scanner.mark_rescanned_attempts(
                                    high_res_attempted)
                            except Exception as exc:
                                status.note(
                                    f"  could not record high-res rescan "
                                    f"attempts: {exc}")
                        skipped_ports = len(by_port) - processed_ports
                        if skipped_ports > 0 and not stop_event.is_set():
                            status.note(
                                f"  rescan time budget exhausted; skipped "
                                f"{skipped_ports} port group(s)")
                        status.stop()
                else:
                    if block_ranges:
                        print(f"  no due online rescan rows; checking up to "
                              f"{len(block_ranges)} oldest /20 block(s)",
                              flush=True)
                        fatal = run_block_fallback(
                            block_ranges, block_ports, rescan_deadline)
                        if fatal:
                            _sync_now(url, token)
                            return 1
                    else:
                        print("  nothing due")

            scan_elapsed = max(0.0, time.time() - started)
            verify_targets = []
            seen_verify = set()
            seen_ips = {r.get("ip") for r in results if r}
            for ip in failed_targets:
                if (ip in before and ip not in offline_before
                        and ip not in offline_sample_ips
                        and ip not in seen_ips and ip not in seen_verify):
                    seen_verify.add(ip)
                    verify_targets.append(ip)
            for ip in expected_online:
                if (ip not in offline_sample_ips
                        and ip not in seen_ips and ip not in seen_verify):
                    seen_verify.add(ip)
                    verify_targets.append(ip)
            verify_targets = sorted(
                verify_targets, key=lambda ip: before.get(ip, 0.0))[
                    :MISSING_VERIFY_MAX]
            if verify_targets and not stop_event.is_set():
                verify_budget = max(30.0, min(float(scan_duration), 120.0))
                verify_deadline = time.monotonic() + verify_budget

                class _VerifyDeadline:
                    def is_set(self):
                        return (stop_event.is_set()
                                or time.monotonic() >= verify_deadline)

                print(f"  verifying {len(verify_targets)} failed/missing "
                      f"known target(s) at 1/4 rate...", flush=True)
                status.start(f"round {rounds} verification")
                verified = []
                verify_error = None
                offline_before_verify = sum(offline_counts)
                try:
                    verified, _ = scanner.scan_servers_gui(
                        verify_targets,
                        on_result=(lambda r, _line:
                                   on_hit(r) if r else None),
                        stop_event=_VerifyDeadline(),
                        record_failures=True,
                        workers=max(1, scanner.STATUS_WORKERS // 4),
                        timeout=scanner.STATUS_TIMEOUT * 2,
                        offline_counts=offline_counts)
                    results.extend(verified)
                except Exception as exc:
                    verify_error = exc
                finally:
                    status.stop()
                if verify_error is not None:
                    print(f"  verification failed: {verify_error}",
                          flush=True)
                else:
                    verify_offline = (sum(offline_counts)
                                      - offline_before_verify)
                    print(f"  verification: {len(verified)} responded, "
                          f"{verify_offline} marked offline", flush=True)

            elapsed = max(0.0, time.time() - started)
            new, new_def, revived = _classify(
                before, results,
                known_signatures=before_signatures,
                signature_last_seen=signature_last_seen,
                offline_before=offline_before)
            with count_lock:
                live_total = counts["total"]
                live_updated = counts["updated"]
            offline_marked = sum(offline_counts)
            print(f"  {live_total} responded, {new} new "
                  f"({new_def} on 25565), {live_updated} updated, "
                  f"{revived} revived, {offline_marked} marked offline, "
                  f"{elapsed:.0f}s")
            if name:
                score = round((new + 5 * new_def + 0.1 * revived)
                              * 3600.0 / (scan_elapsed + 30.0))
                print(f"  score for {name}: {score}")
                picker.update(name, score)

            if cracked_recheck and not stop_event.is_set():
                try:
                    recheck_unknown_cracked(
                        cracked_recheck_batch, attempted=cracked_attempted,
                        stop_event=stop_event, log=print)
                except Exception as exc:
                    print(f"  cracked recheck failed: {exc}")

            now = _now()
            if (sync_every and not stop_event.is_set()
                    and (now - last_sync >= sync_every or last_sync == 0.0)):
                _sync_now(url, token)
                last_sync = now

            if max_rounds and rounds >= max_rounds:
                break
            if stop_event.is_set():
                break
    except KeyboardInterrupt:
        print("\ninterrupted.")
        stop_event.set()
        try:
            scanner.request_shutdown()
        except Exception:
            pass
        print("skipping the final sync (run --sync when convenient); "
              "findings are already in the local DB.")
        return 130
    finally:
        if shard_manager:
            shard_manager.stop()
    if stop_event.is_set():
        # Ctrl+C / SIGTERM: a sync can take many seconds per request, so
        # don't make the user wait for it. Unsent rows stay dirty.
        print("\ncontinuous mode stopped. Skipping the final sync "
              "(run --sync when convenient); findings are already stored "
              "locally.")
        return 130
    print("\ncontinuous mode stopping; final sync...")
    _sync_now(url, token)
    return 0
