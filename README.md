# Minecraft Server Scanner

![Screenshot](https://i.imgur.com/NCpx7u0.png)

Minecraft Server Scanner is a Windows desktop application that discovers, checks, organizes, and exports Minecraft servers through a Qt (PySide6) GUI.

## Features

### Server discovery and scanning

- Searches Shodan for Minecraft servers with a Shodan API key.
- Loads local Shodan JSON and JSONL files.
- Searches JSON data with boolean expressions using AND, OR, NOT, and parentheses.
- Loads server lists from text files.
- Scans individual servers or complete result sets concurrently.
- The Stop button cancels a running Network Scan (a new scan cancels the old one); results found so far are kept.
- Shows server icons, MOTD, online players, maximum players, version, and sampled player names.
- Filters scan results by player count.
- Filters versions with an editable substring search, such as 26.3.
- Sorts result tables by IP, players, version, MOTD, whitelist status, and other displayed fields.
- Exports server results in a consistent text format.

### Network Scan

The Network Scan tab accepts individual IPv4 addresses, CIDR ranges, explicit IPv4 ranges such as 192.0.2.1-192.0.2.20, and ASNs such as AS13335 or 13335 — any mix of them, separated by commas, spaces, semicolons or newlines (spaced ranges like `192.0.2.1 - 192.0.2.20` work too). Every range is swept; the masscan backend passes them all through natively while the Python backend enumerates them within the Max hosts cap.

Anything listed in `exclude.conf` (same folder as the scanner) is carved out of every search on every backend: searching `1.0.0.0/8` while `1.5.0.0/16` is excluded sweeps the `/8` minus that `/16`, and `0.0.0.0/0` searches skip all of it. Entries may be CIDRs (short form like `165.160/16` works), `start-end` ranges, or single IPs, with `#` comments. The file is re-read whenever it changes, so edits apply without restarting; the status line shows how many entries are loaded.

ASN scanning resolves announced IPv4 prefixes through BGPView, expands the prefixes within the configured host limit, and scans the configured ports. The scan supports multiple ports and protects the application with a maximum-host limit.

#### masscan backend (fast)

The Backend selector controls port discovery:

- `Auto (masscan → minescan → Python)` (default): masscan SYN discovery
  when the binary is available (plus the Minecraft handshake only on open
  ports), otherwise the minescan (webscan) async backend when its binary is
  available — unprivileged, no sudo needed — otherwise pure Python.
  Falls back down the chain when a helper is missing or fails.
- `minescan (unprivileged async)`: requires the webscan binary and fails
  clearly when it is missing instead of falling back.
- `masscan (fast SYN + handshake)`: requires masscan and fails clearly when it is missing or unprivileged instead of falling back.
- `Python (handshake only)`: original ThreadPool handshake scan, no helpers.

The minescan backend is the companion Rust `webscan` scanner: drop the built
binary next to `scanner.py` (as `webscan`), build it with
`cargo build --release` from the webscan source (binary:
`target/release/webscan`), or point `WEBSCAN_BIN` at it. Targets (IPs, CIDRs,
ASN prefixes) stream to it natively; hits arrive with MOTD/players/version
already known, so no second handshake pool is needed. It scans at a
deliberate 500 concurrent connections with 1 retry per host (tunable via
`MINESCAN_CONCURRENCY` / `MINESCAN_RETRIES` in scanner.py) — slower than
masscan's raw-socket sweep, but reliable on home routers and shared links.

The `MS rate` box caps minescan handshakes/sec (default 200). Keep it low:
a burst of full handshakes trips target-side flood protection and the
affected servers get missed entirely (a /24 at 10k/s earned a minutes-long
block in testing). Unlike masscan's SYN rate, this counts complete TCP +
Minecraft handshakes from your IP, so the two boxes are not comparable.
where 10k-wide blasts lose hosts to connection-table overflow.

Phase 1 (masscan) passes CIDR/range/ASN prefixes directly to masscan (`-p <ports> --open --rate <pps> --wait <s> --interactive -oL -`), so large ranges do not need per-host Python expansion. `--interactive` makes masscan print and flush one `Discovered open port ...` line per hit, which the scanner reads live from masscan's stdout pipe — each open port is handed to the Minecraft handshake pool immediately and rows appear in the table as hosts are discovered and verified, not batched at the end. (masscan's `-oL` file output is libc-buffered and only lands in chunks, which is why file-tailing can't stream; the interactive stream is flushed per result. `-oL -` list lines on the same pipe act as backup, and very old masscan builds without `--interactive` fall back to parsing those.) Everything flows through pipes — no temp files — so privileged and unprivileged runs can't disagree over output files. While the sweep runs, the status bar shows live progress from masscan's own stats (`masscan: 42% @ 9.83kpps | 12 open | handshake: 40 | Minecraft: 3`). Tune packets-per-second with Rate and post-scan wait with Wait. The kill-timeout scales with the sweep size (hosts × ports ÷ rate + wait + margin — a /8 at 10kpps gets ~30min, not a fixed cutoff), and the starting status shows the estimate (`masscan: discovering open ports (live) (~28 min)...`). If the timeout still hits first, results found so far are kept and the status says the results are partial. masscan needs raw-socket privileges: run as root/Administrator (Linux: `sudo`, Windows: admin + Npcap). Without privileges the Auto backend falls back to Python automatically.

When masscan reports insufficient privileges and `sudo` is available (Linux/macOS), the scanner first tries passwordless sudo (`sudo -n true`, which also succeeds when credentials are cached) and otherwise prompts for the sudo password in a popup, then reruns discovery as `sudo -S masscan ...`. The password is fed once through a pipe, kept only in memory for that scan, and never written to disk. Canceling the prompt aborts the masscan backend (strict mode) or falls back to Python (Auto mode).

#### Cracked column

The result table has a CRACKED column. The status ping seeds a likely verdict for a newly seen server (a sampled player's UUID matching the offline-mode UUID for its name), but it never overwrites an existing verdict: an online-mode proxy can expose offline UUIDs while still requiring Mojang auth. A click on `Check Cracked` login-probes selected rows for confirmation (`Yes`, `No`, `Unknown`; previously stored verdicts are read from `servers.db`). A blank cell means unset/unknown; a transient whitelist kick such as "server starting, please reconnect" unsets it instead of guessing. A whitelist or login-plugin kick before encryption is treated as unknown rather than cracked, because online-mode proxies can reject at that stage too. A status scan never changes an existing value; only an explicit cracked probe does (`Check Cracked`, the CLI `--recheck-cracked`, the Rust viewer's **Recheck cracked**, or continuous mode's bounded auto-recheck), and all of them use the same minimal login handshake. The column is sortable. Older databases may contain heuristic cracked guesses written by status pings; on startup those non-authoritative `cracked=1` rows are reset once to unknown (explicit checker verdicts are kept), so old false positives stop showing as **Cracked**.

### Whitelist verification

- Checks whitelist access with your stored Minecraft accounts.
- Distributes whitelist probes across all accounts in rotation (no active account).
- Uses the server’s detected protocol for each whitelist login probe.
- Provides a Check Whitelist action below result tables for selected rows.
- Supports whitelist checks during normal scans.
- Scans the entire Ignore list for whitelist status.
- Records whitelist probes in whitelist_scan.log.
- Displays whitelisted, open, Velocity-proxy, unknown, authentication, timeout, and protocol-mismatch results.
- Flags servers that reject direct joins because they sit behind a Velocity proxy as **Velocity** (the `velocity:player_info` login-plugin channel or a proxy kick), separate from open and whitelisted servers.
- Runs a slow background filler (`--whitelist-loop`) that probes one online server with a blank whitelist verdict every few seconds.

### Minecraft accounts and tokens

- Imports Prism Launcher accounts.
- Imports Minecraft access tokens and Microsoft refresh tokens.
- Accepts USERNAME:TOKEN lines.
- Accepts username-prefixed MSA refresh-token lines and standalone MSA refresh-token lines.
- Accepts JWT-style Minecraft access tokens when the token contains a Minecraft profile.
- Tests selected accounts or all stored accounts.
- Resolves account names and UUIDs from valid access tokens.
- Refreshes Microsoft accounts when refresh-token data is available.
- Removes failed accounts.

### Proxy management

- Imports HTTP and authenticated SOCKS5 proxies from text or files.
- Tests all proxies or only selected proxies.
- Saves proxy state in proxies.json.
- Routes whitelist probes through working proxies when proxy mode is enabled.
- Rotates accounts and proxies during bulk whitelist scans.
- Configures worker counts for bulk scans.
- Performs an optional initial status scan through the local connection or one selected proxy.

### Server classification

- Detects likely cracked or offline-mode servers through status data and optional login probing.
- Stores cracked-server verdicts in `servers.db`; there is no separate JSON cache.
- Supports cracked-server filtering in applicable result workflows.

### Lists and logs

- Keeps a local SQLite history (`servers.db`) of every server ever seen via a
  successful status ping, with first-discovery and last-seen dates plus
  times-seen count. Every scan records automatically — no manual add step.
  Bogons (loopback, private LAN, etc.) are never stored: they scan and
  display normally, but local test servers don't belong in history (or in
  other people's databases via sync).
- Each server also keeps two player-name lists from status-ping samples:
  players online now (latest sample) and everyone ever seen (union of all
  samples, kept after logout, capped at 500 names per server). Names
  containing `§`, emoji, control characters or other symbol-only ad text are
  discarded. `Anonymous Player` stays in these lists but is not recorded in
  the activity history or the activity graphs because it is not a real
  account.
- Every sighting is stored separately in `server_history` (timestamp,
  players online, max players, and the sampled roster). The roster is one
  compact name blob per sighting rather than one row per player per scan,
  because the same names repeat across sightings and the sample is often
  partial. This is what the viewers graph. Older sightings are progressively
  thinned by age and averaged, never deleted; each server's first and newest
  sighting are kept so last-seen dates and rescan tiers keep working; the
  real discovery date lives in the durable `server_first_seen` side table and
  never expires.
  If a server is marked offline and later returns with a different MOTD, its
  discovery date is reset to that return time. The ever-seen name list
  (`players_ever`) is kept forever. Sync sends the derived first/last
  endpoints rather than every sighting, and the shared DB merges those
  endpoints into its own history; `--download-db` keeps the local history
  for servers that still exist. Databases from older formats are rejected,
  not converted.
- The Servers tab browses that history (search, rescan, copy, export, add to
  Saved/Ignore/Monitor, delete). Search also matches player names, so you
  can find every server a player has been seen on.
- The Servers tab can sync that history with a shared network DB
  (`dbserver.py`): one Sync DB button uploads your new sightings and
  downloads other clients' servers, refreshing last-seen dates both ways.
- Maintains Saved and Ignore lists with optional reasons.
- Filters ignored servers from scan workflows.
- Derives each player’s latest known server from the roster blobs in the
  DB (the old `user_log.json` is imported once and then retired).
- Copies selected IPs and exports selected result sets.

### Server Monitor

- Monitors selected servers on a recurring interval.
- Records online status, MOTD, version, player counts, and player names.
- Stores monitor state in server_monitor_log.json.

### Minecraft server-list export

- Imports a text server list into %APPDATA%\.minecraft\servers.dat.
- Creates %APPDATA%\.minecraft\servers.dat.bak before the first export when a backup does not already exist.
- Restores the backup through the Export to MC tab.

## Tabs

- Accounts: imports, tests, activates, and removes Minecraft accounts and tokens.
- Network Scan: scans IPs, ranges, CIDRs, and ASNs across selected ports.
- Proxies: manages proxies and runs bulk whitelist scans.
- Servers: browses the automatic servers.db history (first/last seen).
- JSON Search: searches local Shodan JSON or JSONL data and scans matches.
- Server Monitor: monitors saved servers and records player activity.
- Export to MC: writes text lists to Minecraft’s servers.dat.
- Saved: manages saved servers.
- Ignore: manages ignored servers and scans the complete list for whitelist status.
- Player Log: searches and exports discovered player records.
- Shodan: searches Shodan and scans search results (needs the optional shodan package).

## Shared network DB (`dbserver.py`)

Multiple scanner clients can pool their finds through one central server:

1. On a machine you can port-forward, run:

       python3 dbserver.py --port 8777

   The first run prints a random shared token (saved as `.dbserver_token`,
   mode 0600). Forward TCP 8777 to that machine.
2. In every client's Servers tab, paste the server URL
   (e.g. `http://your-host:8777`) and the token into the Shared DB row,
   then press **Sync DB**. That is the whole setup. The same token is used
   for shared work-queue claims.

Notes are stored separately from the public server list in
`<db>-notes.sqlite3` (override with `--notes-db`). They are only available
through authenticated `/api/notes/*` requests, so the web viewer does not
see them.

Each sync uploads the servers this client has seen since its last sync and
downloads everything other clients added, merging first-seen (oldest wins)
and last-seen/MOTD/players/version (newest wins) on both sides. Player lists
merge too: currently-online follows the newer sighting, ever-seen is the
union of both sides. Per-sighting history and player samples are uploaded
separately, so the shared DB and every client's graph eventually include all
sightings from every node, not just the aggregate endpoints. Large sync
uploads are gzip-compressed when the server advertises support; older
servers keep the uncompressed path. Nodes with less than 1 GB RAM
automatically use much smaller sync pages/batches so a Raspberry Pi 3/Zero
is not OOM-killed; set `MC_SYNC_LOW_MEMORY=1` to force that mode or
`MC_SYNC_LOW_MEMORY=0` to force the large pages on a Pi 4/5. For a
publish-only scanner node, `mcscan.py --sync-upload-only` skips downloading
the shared sighting history, notes, and current/seen player-name lists,
which is usually most of the sync time. Local names are still uploaded so
the server learns every name the node observed. The scanner itself only
needs `players_online`, never the names, and the server rows still carry
`first_seen`/`last_seen`; a viewer running on the same node needs a full
`--sync` to fill its history and player-name columns. A cracked verdict
only changes when a client runs an explicit cracked or whitelist login
probe; ordinary re-sights never overwrite it.

The server also records the number of servers currently marked online
(`online != 0`) and the total server count in `server_online_history` once
per hour, together with that hour's normalized Minecraft version distribution
in `server_version_history` (the largest version groups plus `Other`).
Change the interval with `--online-sample-every SECS` (0 disables); the web
viewer's **Online / hour** tab graphs the online counts and its **Versions**
tab graphs the hourly version history.

Incremental history delivery uses a small `history_changes` log. It is kept
for six hours by default; change that with
`--history-change-retention HOURS`. A client that has been offline longer
than the retained window (or whose history epoch differs after a database
rebuild) automatically downloads a fresh snapshot instead of missing rows.

Full downloads use `GET /api/db`: the server makes a consistent compact
snapshot with `VACUUM INTO` and streams the SQLite file itself, compressed
with zstd when available (Python 3.14+ `compression.zstd` or a `zstd` CLI),
otherwise gzip. That skips the row-by-row merge path entirely.
`mcscan.py --download-db` uses it when available (and falls back to normal
row sync on older servers); `--sync` uses it automatically when the local
DB is missing or empty. The snapshot response also carries the server's
history/player cursors, so the next sync only fetches new history instead of
re-downloading the whole shared backlog. JSON sync responses use the same
zstd/gzip choice.

Server notes live in a separate, token-protected notes database
(`notes.db` locally, `<db>-notes.sqlite3` on the server). Notes are
write-once and identified by UUID: adding a note creates it, deleting it
stores a permanent `text=NULL` tombstone, and a stale client cannot edit or
resurrect a stored note. A server can have any number of notes.
`mcscan.py --sync` always syncs both databases; `--download-db` downloads
both. Notes appear in the Rust viewer's detail pane and in the Python
viewer's Notes column/button; the static web viewer does not serve notes.

Security: every `/api/*` endpoint requires auth — unauthenticated reads and
writes get 401 and reveal nothing. Clients sign requests with HMAC-SHA256
(the token itself never travels on the wire; plain `Bearer` is also accepted
for curl debugging), nonces are single-use, timestamps must be within
±5 minutes, and 5 bad logins from one IP earns a 1-minute throttle (HTTP 429).
Traffic is plain HTTP by default so setup stays trivial. Enable HTTPS with
`--tls-cert fullchain.pem --tls-key privkey.pem` (clients then use an
`https://` URL), or run it behind Caddy/nginx/Tailscale.

Continuous-mode clients use the shared DB work queue: dbserver generates
block, rescan, and discovery items from the shared database, and nodes claim
leases for disjoint pieces. `--local-continuous` keeps scheduling entirely
local.

## Requirements

- Windows.
- Python 3.10 or newer.
- PySide6 for the Qt GUI (`pip install PySide6`).
- A valid Shodan API key for Shodan searches (optional; the shodan package itself is optional too — `pip install shodan` only if you use that tab).
- The cryptography package for authenticated whitelist probes. PyPy can use
  `pycryptodome` instead (`pypy3 -m pip install pycryptodome`); it provides
  the RSA and AES-CFB8 pieces the whitelist probe needs.
- Network access for Shodan, Minecraft status probes, account services, and ASN prefix lookup.
- Optional: masscan for fast Network Scan discovery (requires root/Administrator + Npcap on Windows). Without it, the scanner falls back to the Python backend.

## Running the application

Run:

    python scanner.py

The application stores its working files in the current working directory unless a path uses %APPDATA% explicitly.

## Headless CLI (`mcscan.py`)

The same scanning/DB/sync code with no Qt dependency, for headless
servers — `import scanner` falls back to inert UI stubs when PySide6 is
absent, and every CLI path below avoids them. Target syntax is identical
to the GUI's Network Scan box (IPs, CIDRs, `start-end` ranges, ASNs,
hostnames). Run it from the same working directory as the GUI so it
shares `servers.db`, `netdb.json`, `exclude.conf`, and `ignore.txt`.

The CLI can run under PyPy; install `pycryptodome` for authenticated
whitelist probes. The Qt GUI itself still requires CPython, because
PySide6 does not support PyPy. If PyPy's sqlite3 rejects a fresh database
creation, create it with CPython first.


    python mcscan.py --init-db URL TOKEN    # save shared-DB creds to netdb.json
    python mcscan.py --import-prism PATH[,PATH...]  # import Prism Launcher accounts
    python mcscan.py --sync                  # sync shared DB (auto-full-download if local DB is missing)
    python mcscan.py --sync --sync-upload-only  # publish only; skip history/notes/names download
    python mcscan.py --download-db           # replace local servers + notes DBs from the shared DB
    python mcscan.py --vacuum-db             # compact the local servers.db
    python mcscan.py --dedupe                # merge same-host duplicate ports, then compact
    python mcscan.py --prune-activity        # thin old activity data by age
    python mcscan.py --scan 1.0.0.0/8 AS13335  # scan, print hits live, then sync
    python mcscan.py --export out.csv        # dump the full local DB as CSV
    python mcscan.py --continuous            # shared work queue (needs netdb.json)
    python mcscan.py --continuous --ramdb    # shared queue, in-memory findings only
    python mcscan.py --local-continuous      # standalone self-tuning forever scan
    python mcscan.py --whitelist-loop        # slowly fill blank whitelist rows
    python mcscan.py --high-res              # full-DB rescan; 5m players / 30m empty
    python mcscan.py --revive-offline        # continuously rescan offline servers
    python mcscan.py --recheck-whitelist 1.2.3.4:25565  # probe whitelist status
    python mcscan.py --recheck-cracked 1.2.3.4:25565    # probe cracked/online mode
    python mcscan.py --rescan 1.2.3.4:25565  # re-ping, update local DB

`--import-prism` accepts one or more comma-separated `accounts.json`
paths. With no path it tries the platform defaults: on Linux both
`~/.local/share/PrismLauncher/accounts.json` and the Flatpak path
`~/.var/app/org.prismlauncher.PrismLauncher/data/PrismLauncher/accounts.json`;
Windows and macOS use their normal Prism data directory. Existing files are
imported in order; missing ones are reported and skipped. It merges into
`mc_accounts.json` and keeps existing tokens when Prism has only a refresh
token.

Useful flags: `--backend {auto,masscan,minescan,python}` (default `auto`,
masscan first like the GUI), `--ports 25565,25566`, `--rate`, `--wait`,
`--max-hosts`. Discovery only (status ping + player sample), except the
explicit login probes: `--recheck-whitelist` uses the same whitelist login
as the GUI's Check Whitelist button, and `--recheck-cracked` uses the
minimal login handshake described below. Like the GUI, masscan needs
raw-socket privileges: run as root, rely on passwordless sudo for the
automatic retry, or pick another backend. Ctrl-C stops a running scan
and keeps results found so far — it abandons queued probes rather than
waiting for them, skips the end-of-scan sync, and a second Ctrl-C forces
an immediate exit. The GUI behaves the same (closing the window also
stops in-flight scans).

`--recheck-cracked` uses the smallest handshake that yields a definitive
answer: Handshake → Login Start as the offline name `karkat` → read the
login response. No account or Mojang auth is involved. An Encryption
Request proves online mode (`No`), and Login
Success without encryption proves cracked/offline mode (`Yes`). A whitelist,
plugin, throttle, or version kick before encryption is inconclusive
(`Unknown`) and leaves the stored verdict untouched; timeouts are also
ignored. Both definitive results update the cracked column in `servers.db`.
The stored protocol is reused, so no status ping is needed.

`--download-db` asks the shared server for direct SQLite snapshots
(`GET /api/db` and `/api/notes/db`, compacted with `VACUUM INTO`) and
installs them as the local `servers.db` and `notes.db`, then updates
`netdb.json`'s `last_seq`/`last_notes_seq` watermarks. Older servers
without those endpoints fall back to paging rows by `seq`. Use it to seed a
new machine or recover a local DB that was deleted or got out of sync; a
normal `--sync` afterwards is then an incremental no-op. `--sync` itself
performs this full download automatically when the local DB is missing or
empty, then continues with the normal incremental sync of both DBs.

#### Continuous mode

    python mcscan.py --continuous            # shared work queue (needs netdb.json)
    python mcscan.py --local-continuous      # standalone local scheduler
    python mcscan.py --high-res              # full-DB rescan; 5m players / 30m empty
    python mcscan.py --revive-offline        # continuously rescan offline servers

`--continuous` now uses the shared DB work queue: dbserver generates
block, rescan, and discovery work items, and nodes claim and complete them.
`--local-continuous` is the fully standalone scheduler described below; it
works with no server at all and can still sync results if `netdb.json` exists.
`--high-res` is local-only rescan-focused mode.

`--revive-offline` is a separate local loop that only rescans known offline
servers, newest-sighting-first, in batches sized to the handshake pool (up to
25,000 per round). It uses direct status handshakes by default (`--backend
python`) so a masscan miss cannot keep a live server offline; pass `--backend
masscan` for speed. It loops until stopped, starts a new pass when every
offline server has been tried, and syncs to the shared DB when `netdb.json`
is configured.

The rest of this section describes the **local** scheduler used by
`--local-continuous` and `--high-res`.

Runs forever and picks what to scan next from what has been paying off
(matscan-inspired). Normal rounds run a discovery strategy; every
`--rescan-every` rounds (default 2) the loop takes one **rescan** round
instead.

Normal rounds choose one strategy, weighted by history:

| strategy | targets |
| --- | --- |
| `slash0` | whole IPv4 space on the configured ports (default 25565; time-boxed, masscan's random order) |
| `slash16a` | `/16`s around servers seen in the last 30 days |
| `slash16b` | `/16`s with ≥ 32 known IPs (busy subnets, last 365 days) |
| `slash24a` | `/24`s around servers seen in the last 365 days |
| `slash24b` | the same `/24`s on 25566-25568 |
| `slash24c` | the same `/24`s on 25560-25564 and 25569-25570 |
| `slash32a` | known IPs (last 30 days) on every port 1024-65535 |
| `slash32b` | known IPs (last 365 days) on every port 1024-65535 |
| `slash32c` | IPs hosting ≥ 8 servers, on every port 1024-65535 |

Prefix and IP lists for these strategies are shuffled each round, so a
time-boxed scan or a small shared queue does not keep hitting the same low
addresses.

After each normal round the strategy is scored as new servers per hour,
`(new + 5×new_on_25565 + 0.1×revived) × 3600 / (seconds + 30)` — finds on
the default port count 5× (they last longer), a server unseen for a week
that answers again counts 0.1×. New ports that merely repeat a server
already known on that host (same MOTD/version/protocol) are ignored, so a
port-spray/NAT artifact cannot inflate a strategy's score. The scanner also
checks that identity against `servers.db` before inserting a result: a new
mirror port is flagged as a duplicate, not stored as a new row (the existing
representative is refreshed instead), and excluded from the round counters
and strategy score. Already stored ports are refreshed normally, so
rescanning a legacy duplicate does not leave it looking stale. Scores persist
in `strategies.json`
(`--state-file`); 90% of rounds take the best strategy, 10% explore a
random one, and untried strategies go first so the empty case bootstraps
with `slash0`.

Rescan rounds revisit servers by age: a fast tier (every 10 minutes) for
servers that currently have players online, then last pinged 2h-1d, 1-7d,
7-30d, 30-365d, or over a year ago. `--high-res` (`--hi-res`) is a full-DB
rescan mode with its own cadence: servers with players are due every 5
minutes and empty/offline servers every 30 minutes, measured from this
node's last rescan attempt (`server_rescan`), not synced `last_seen`
values. All due online endpoints are handshaked directly each round,
alongside a bounded offline-recovery sample of up to 10,000 candidates
(never the entire offline set in one round). It ignores age tiers, the
per-round direct-target cap, and the scan-duration time box. High-res exact
rescans use direct status handshakes (the Python backend) instead of
masscan, so a missed SYN cannot be mistaken for an offline server; masscan
is still used for the optional `/20` block fallback.

Each server also has a local `last_rescanned` value in the
`server_rescan(ip_port, last_rescanned)` side table. If fewer than 5,000
online exact rescans are due, the round also runs the oldest `/20` blocks
around known servers; below 100 due servers it considers up to 4,096 blocks
instead of 512. If no online exact rescan is due—common when a
high-resolution node keeps every `last_seen` fresh—the block fallback uses
the full round instead of spending it on the optional offline-recovery
sample. Offline servers are included, and each scanned chunk marks every
known server in those blocks as rescanned, whether or not its handshake
answered. A block is eligible again once every known server in it was last
covered more than 6 hours ago; priority follows the oldest server in the
block. This prevents small databases from immediately rescanning the same
few blocks instead of running broader discovery strategies such as `slash0`.
The offline-recovery sample resumes when no blocks are due. `slash16a` and
`slash16b` normal rounds also mark every known server inside their `/16`
ranges, so broad scans and the block fallback share the same coverage
record. This keeps `/20` neighborhoods cycling even when exact server
rescans are handled entirely by another node.

Older-with-25565 hosts are diluted
into their `/20` so a rescan doesn't burst at known addresses; the
Minecraft handshake, not the SYN sweep, dominates rescan time, so the
extra hosts are nearly free. Ports with only a handful of servers are
collected into one Python handshake batch instead of starting a pool per
port, and that exact-target batch runs alongside the masscan port sweeps
so its timeouts overlap with the sweep waits. It uses a smaller worker
pool so a Pi is not running two full handshake batches at once.
masscan's port list is global, so per-IP ports cannot be combined
into one masscan run without scanning a cartesian product of extra ports.
The largest port group runs first.

Offline servers are not starved. Every rescan round samples a bounded
batch of offline candidates (10000 when online work is due, up to 40000 when
none is) and appends them to the normal online target list, at their exact
IP without `/20` padding. Their handshakes run in the same sweep, so
timeouts overlap instead of forming a second wait phase. The sample is
split across ages: up to 25% comes from the last three hours, carved out
of the >3-day pool, with any unused part of that 25% going back to the
>3-day pool. Another 25% comes from 3-24 hours old rows, 25% from 1-3 days,
and the remaining 25-50% from rows older than three days. Any other quota a
bucket cannot fill goes to the remaining buckets, freshest first. Within
each bucket the choice is random, so a recently lost host is retried soon
without permanently starving other candidates. This lets hosts that were falsely marked
offline return to the online tiers instead of waiting for a round with no
online work. Rescan rounds load only the columns they need (skipping player
roster blobs) and leave exclude carving to masscan, so target preparation
stays short on Pi-class nodes. The round prints row load, target selection,
offline sample counts, and per-port sweep timings.

After every round, continuous mode runs a verification phase. The normal
scan no longer re-pings a failure inline: a host whose first status ping
failed is queued for verification, and known online rows older than an hour
that the round did not see are queued too. Verification retries up to 1000
of the oldest candidates using one quarter of `MC_STATUS_WORKERS` and
twice `MC_STATUS_TIMEOUT`, which is slower but much less likely to produce
false offline rows. Offline-recovery candidates that fail are not queued
again; they are already offline. A server that still fails verification is
marked offline; one that answers is refreshed normally.

Every scan is time-boxed by `--scan-duration` (default 300s), so `slash0`
sweeps a random slice of the internet rather than all four billion
addresses. `--ports` (e.g. `--ports 25565,25566,25600-25610`) sets the
ports used by the broad `slash0`, `slash16a`, `slash16b` and `slash24a`
strategies; `slash24b`/`slash24c` keep their fixed nearby-port sets and
the `slash32*` strategies still sweep every port on known IPs. Rescans
always use each server's stored port. While a round runs, a status line at the bottom of the terminal
counts servers found so far in that round — `new`, `updated` and total
hits — and is rewritten in place as results arrive, with the elapsed clock
refreshed at least once a second even between hits (when output is piped it
prints a plain summary line every 15 seconds instead). The final per-round
line also reports `revived` and `marked offline`; a server that was offline
at the start of the round and answers again counts as revived. The shared
DB is synced every `--sync-every` seconds (default 300) and once more on
exit, so peers see new finds promptly. Continuous syncs publish local
findings and pull the server rows needed for last-seen/rescan tiers, but
skip downloading the shared per-sighting history, notes, and current/seen
player-name lists; those are the slow bulk data and are available with a
manual `--sync`. Local names are still uploaded.
Each rescan round has one shared `--scan-duration` budget even when the due
servers use many different ports, so a 40-port rescan cannot turn into
40 separate full-length sweeps. Normal rounds obey the same deadline:
masscan is stopped at `--scan-duration`, handshakes already running may
finish (bounded by the ping timeout), and any queued handshake backlog is
cancelled instead of extending the round.

`--strategies slash24a,slash32b` restricts the pool, `--rescan-every N`
sets the rescan cadence (default 2, alternating normal/rescan; `1`
rescans every round), `--no-rescan` skips rescan rounds entirely, and
`--rounds N` stops after N rounds (useful for testing). After every round
the loop also probes a bounded batch of online servers whose cracked state
is still unknown (`cracked IS NULL`), using the same minimal login
handshake as `--recheck-cracked`; only definitive `Yes`/`No` results are
saved and a host that stays inconclusive is not retried for six hours.
The batch is 100 servers per round and can be tuned with
`--cracked-recheck N` (`0` disables it) or turned off entirely with
`--no-cracked-recheck`. `--high-res`
(`--hi-res`) is the full-DB rescan-focused local variant: it implies
`--local-continuous`, uses `--rescan-every 1`, and selects every due online
endpoint each round on a 5-minute cadence for servers with players and a
30-minute cadence for empty servers, plus up to 10,000 offline-recovery
candidates stratified by sighting age. Attempts are recorded in
`server_rescan`, including failed/offline probes, so an empty server is not
retried sooner than 30 minutes; synced `last_seen` values do not suppress
this node's own rescan. It re-pings only the exact known IPs with direct
status handshakes and runs the selected batch without the normal per-round
time box or direct-target cap.
`--force-block-rescan` forces up to 4,096 `/20` blocks every rescan round,
even when 5,000 or more exact rescans are due; blocks still use the
six-hour coverage cooldown. The deep-port
strategies need masscan and root; without them the Python backend skips
rounds whose probe count exceeds its cap.

#### Whitelist filler loop

    python mcscan.py --whitelist-loop
    python mcscan.py --whitelist-loop --sync-every 600

Runs forever and fills in whitelist verdicts for servers that do not have
one yet. It selects only rows that are marked online (`online != 0`) and
whose whitelist column is empty, so offline servers are never probed.
Servers are processed back-to-back while an account is ready. If every
account is in its 20-second Mojang cooldown, the loop waits for the
earliest one before starting the next login, because it cannot know whether
that server is cracked until it connects. A cracked server starts no
timers, so the following server can start immediately. Online-mode Mojang
contacts are also limited to one globally every 10 seconds. The timers run
concurrently, so two accounts produce one online login every 10 seconds.
The shared DB is synced every `--sync-every` seconds (default 300), so
verdicts from other nodes are downloaded and this node's new verdicts are
published. `--whitelist-interval` adds an optional extra gap between probes
(default 0). It needs at least one usable account in `mc_accounts.json`,
plus `cryptography` (or `pycryptodome` as the fallback) for authenticated
login probes.

The account rotation and 120-second rate-limit cooldown from
`--recheck-whitelist` apply here too; a second consecutive rate limit after
the cooldown expires parks the account for 10 minutes. A rate-limited probe
leaves the row blank so it can be tried again later; rows that already have
any label (including `Unknown`) are not selected. Use `--recheck-whitelist`
to force a recheck of specific rows, and `--rounds N` to stop after N
probes for testing. This is a separate process, so it can run alongside
`--continuous` on the same database.

#### Running several machines

Use the shared work queue on every machine:

```bash
mcscan.py --continuous
```

The DB server generates work from the shared database and hands out
in-memory queue items:

- **block** items: batches of up to 32 `/20` blocks around known servers;
- **rescan** items: exact servers whose last-seen age makes them due;
- **discovery** items: ranges from the server-side scored strategy picker.

`slash0` discovery work is handed out as random chunks across the whole
IPv4 space rather than sequential ranges, so a small number of nodes still
samples the entire space instead of repeatedly scanning the first `/8`s.

A node claims a batch with a lease, scans those items, and reports them
complete. If it crashes or stops, the lease expires and the items return to
the queue. Claims are sized to roughly the node's `rate × scan_duration`
probe budget, so a fast masscan node gets several minutes of work per claim.

Queue generation follows the same coverage rules as local mode:
- `/20` blocks use the shared `block_rescan` table and the six-hour cooldown;
- completed slash16-style discovery work marks the covered `/20` blocks;
- rescan work is generated from the shared `last_seen` values, not each
  node's local database.
- `exclude.conf` is applied before enqueueing discovery ranges and exact
  rescan targets. Use `dbserver.py --exclude-file PATH` if the server's
  exclusion file is not in its working directory. A node with a different
  local exclusion file still completes excluded items without scanning them,
  so the queue does not loop on them.

Discovery strategy selection uses the same scoring rule as local
continuous mode:

```text
score = (new + 5×new_on_25565 + 0.1×revived) × 3600 / (elapsed + 30)
```

Clients report those counts when completing discovery work; `--ramdb`
clients instead upload their findings and let the server derive the same
counts from the merge. The server keeps the latest score per strategy in
`db_meta` (`work_score:*`), tries unknown strategies first, picks the best
score most of the time, and mixes in a random strategy about 10% of the time.

The ports used for server-generated discovery and block sweeps come from
`dbserver.py --work-ports` (default `25565`).

The shared queue is in memory on dbserver. Restarting dbserver drops pending
work; nodes regenerate it on their next claim. Use `--node-id ID` to keep a
stable identity per machine (the default is `continuous_node_id` next to
`--state-file`).

On low-end nodes, `--ramdb` keeps findings in memory and uploads them to the
DB server on each `--sync-every` interval instead of writing them to a local
`servers.db`. The buffer is cleared after a successful upload. The server
derives new/updated/revived counts from the upload, updates discovery
strategy scores, and no large local database is needed. Failed rescans of
known servers are uploaded too, so the server can mark them offline.
`--ramdb` applies only to `--continuous`; `--local-continuous` and
`--high-res` still need the local database for scheduling.

If the DB server is unreachable, queue-mode nodes pause instead of silently
falling back to local scheduling, which would duplicate work.

To run a standalone node with no shared scheduling, use:

```bash
mcscan.py --local-continuous
```

It uses the local strategy picker, rescan tiers, offline recovery, and `/20`
block fallback described above. It can still sync results to a shared DB if
`netdb.json` is configured; it just does not claim queue work.

`exclude.conf` applies to every round, to both halves: strategy ranges and
rescan targets are carved before any backend runs,
and masscan additionally receives them as an `--excludefile`. The round
header reports how many specs that removed, and edits to the file apply to
the next round without a restart.

## Rust DB viewer (`dbviewer`)

The Python GUI builds a widget per server, which becomes slow once the
shared DB has tens of thousands of rows. `dbviewer/` is a small Rust + Qt 6
(QML) application that only views `servers.db`: it opens the database
read-only, exposes the rows through a `QAbstractTableModel`, and lets Qt's
`TableView` ask for just the visible cells. There is no masscan sweep in
the viewer, but **Rescan** re-pings the selected rows and updates the local
DB, **Sync DB** runs `mcscan.py --sync`, **Recheck cracked** runs the
minimal login handshake for the selected rows, and **Recheck whitelist**
runs the same whitelist login probes as the GUI.

On a 113k-row database, the release build opens the whole table in about
80–110 ms; searches take 45–90 ms and sorting is in memory (a few ms to
about 45 ms).

### Build and run

Requirements: a Rust toolchain, Qt 6.5 or newer (Quick and Quick Controls 2),
CMake, and `qmake`/`qmake6` on `PATH`. CXX-Qt handles Linux, Windows and macOS; there is
no platform-specific code beyond suppressing the console window on Windows.

    cd dbviewer
    cargo build --release
    ./target/release/dbviewer [servers.db]

    dbviewer --db servers.db --query "players>=10" --sort last_seen:desc

Command-line options:

- `--db PATH` (or a bare path) — database to open; defaults to
  `servers.db` in the current directory. A directory works too.
- `--query EXPR` — initial search expression.
- `--sort COL[:asc|desc]` — initial sort (`ip_port`, `motd`, `players`,
  `version`, `cracked`, `whitelist`, `first_seen`, `last_seen`, `status`,
  `times_seen`). The direction defaults to ascending.

You can also drag a `.db` file onto the window, or use **Open DB…** (Ctrl+O).
The table follows the desktop's Qt palette (light or dark). Columns use the
native Qt table header: drag the divider between headers to resize them. The
vertical scrollbar has its own column beside the table and the horizontal one
its own strip below it, so both are easy to grab (and clicking anywhere on a
bar jumps that way). The columns match
the Python Servers tab — IP, MOTD, PLAYERS, VERSION, CRACKED, WHITELIST,
ONLINE NAMES, SEEN NAMES, FIRST SEEN, LAST SEEN, STATUS and TIMES SEEN (the
Python tab also has a NOTES count column). STATUS is **Online** when the
last attempt answered and **Offline** when it timed out or was refused.

All viewers hide offline servers by default. Tick **Show offline** in the
Python, dbviewer, or web toolbar to include them; the Fabric mod has a
**Status** filter that defaults to **Online** (choose **All** or
**Offline** to see the rest). The STATUS column is hidden while offline
rows are hidden, because every visible row is then online. Selecting a row draws its sighting
history above the detail text: a shaded player-count line scaled from
zero with a hover guide and orange marker on the closest sample, then one
row per player showing when that player was sampled online. Sightings
without a recorded player count are not chart samples and are omitted.
The initial window is the most recent 48 hours of data.
Scroll the graph to zoom, drag to pan, and double-click (or **Show all**) to
see the full range. Points are local 12-hour time; storage stays UTC epoch.
The detail pane also shows the server's
notes from the sibling `notes.db`, and the **Notes** button opens a dialog
to add or delete them. Added/deleted notes are written to `notes.db` with
`needs_sync=1`, so the next **Sync DB** uploads them. Clicking a
header sorts with the same keys and direction as the Python GUI: the first
click ascending, the next descending, with versions compared numerically
(`1.9 < 1.21.1 < 1.21.10`), IPs as octets, and timestamps by displayed
minute. Clicks stack: the last-clicked column is the primary sort and
earlier columns break ties (sorting by version and then whitelist keeps the
version order inside each whitelist group). A sync/recheck reload re-applies
the whole stack, not just the last column.

### Searching

Type in the search box; results update as you type (Enter searches
immediately, Esc clears). Terms combine with AND. A bare word searches IP,
MOTD, version, whitelist and sampled player names.

    anarchy                  anywhere in the text fields
    motd:"anarchy server"    field contains text (quotes keep spaces)
    version="26.4"           field is exactly this (case-insensitive)
    ip:1.2.3.                IP/port prefix
    version~1.21             contains
    cracked=yes              status text (matches cached/heuristic too)
    status=online|offline    result of the last scan attempt
                             (enable Show offline to see status=offline)
    whitelist=yes|no|velocity|unknown whitelist status
    players>=10  max<100     numeric compare
    seen<7d  first>30d       time windows with s/m/h/d/w suffix
    names:Notch              player seen on the server
    -motd:test               exclude a term
    times>3 players:0        multiple terms AND together

Every value is bound as a SQL parameter and every field name comes from a
whitelist, so search input cannot change the query shape.

### Sync

**Sync DB** runs `<python> mcscan.py --sync` in the database's directory
(where `netdb.json` lives). The log dialog opens automatically only if the
command is still running after 10 seconds or exits non-zero; a quick
successful sync stays quiet and its output is available from the **Log**
button. The viewer reloads the current query when the sync finishes and
re-applies the active sort, so changed rows move into their new positions.
`mcscan.py` is
looked for next to the database, one directory up, then in the working
directory; the interpreter is `python3` (`python` on Windows), or whatever
`DBVIEWER_PYTHON` names:

    DBVIEWER_PYTHON=py dbviewer          # Windows launcher, if needed

### Rescan

Select one or more rows and click **Rescan**. The viewer runs

    <python> mcscan.py --rescan IP:PORT ...

in the database's directory. This is a status ping only: no masscan sweep
and no shared-DB sync. It refreshes MOTD, version, player counts/samples and
`last_seen`, and the table reloads and re-applies the active sort when it
finishes. The job log follows the same 10-second / non-zero-exit rule as
**Sync DB**. Status pings run with 256 workers by default; set
`MC_STATUS_WORKERS` to tune that; `MC_STATUS_TIMEOUT` sets the per-connection
timeout (default 3 seconds). Targets whose first ping fails are retried once
in a verification pass at one quarter of that worker count and twice the
per-connection timeout before they are marked offline. Status pings connect
to IPv4 literals without
DNS, enable `TCP_NODELAY`, send the handshake in one write, and parse the
response from one buffered read. Results are written to SQLite in
batches and the User Log tab refresh is coalesced to at most every two
seconds, so large rescans spend their time on the network instead of one
commit per server.

### Recheck cracked

Select one or more rows and click **Recheck cracked**. The viewer runs

    <python> mcscan.py --recheck-cracked IP:PORT ...

in the database's directory and reloads the table when it finishes. This
is the minimal login handshake, not a status ping: Encryption Request marks
the row **No**, Login Success without encryption marks it **Yes**, and a
whitelist/plugin/throttle kick or timeout stays **Unknown** and leaves the
existing value alone. Definitive verdicts update the cracked column in
`servers.db`.

### Recheck whitelist

Select one or more rows and click **Recheck whitelist** (click, Ctrl-click
or Shift-click to select). The viewer runs

    <python> mcscan.py --recheck-whitelist IP:PORT ...

in the database's directory and reloads the table when it finishes. Its log
follows the same rule: the dialog appears only for a job still running after
10 seconds or one that exits non-zero, and the table reloads and re-applies
the active sort when it ends (e.g. a freshly checked whitelist row moves into
place). The same row selection feeds
**Copy IP(s)**, which puts the selected `IP:PORT` values on the clipboard,
one per line. Whitelist probes log in with the selected account's username
on a single connection. Cracked servers accept that login directly, so they
never contact Mojang; online-mode servers answer with an Encryption Request
and the Mojang join runs on the same connection. This does not depend on
the stored cracked verdict, and the handshake corrects that stored state
when it disagrees: an offline accept records cracked, while an Encryption
Request records online-mode. A UUID-less imported account resolves its
profile and reconnects once before authenticating. Mojang contacts are
paced to one per account every 20 seconds and one globally every 10 seconds;
the timers run concurrently, so two accounts give one online login every
10 seconds. If every account is still cooling, a probe waits for one before
starting because the server's mode is unknown until the handshake. A
cracked result starts no new timers, so the next check can start
immediately.
Mojang sessionserver rate limits (HTTP 403 or 429) are detected
automatically: every 403 is treated as throttling, since Mojang does not
send a distinguishing message. The probe retries the same server with
another stored account, and the rate-limited account is not used again for
120 seconds. If the next login after that wait is rate-limited again, the
account is parked for 10 minutes. If an account is rate-limited again after
a 10-minute cooldown, the probe refreshes its token and immediately retries
the login once, bypassing the normal Mojang contact timers for that retry.
If the retry is also rate-limited, the account stays on the 10-minute timer.
If every stored account is cooling down, the recheck sleeps until one is
available again instead of skipping or failing the remaining servers. A 401
is still treated as a token problem. If only one account exists, or a second
account is also rate-limited, that server keeps its previous whitelist
verdict instead of being marked unknown.

## Web DB viewer (`webui`)

A browser UI for the same `servers.db`, for when you want the table without
launching Qt. It is a static site: nginx serves `webui/static/` plus the live
`servers.db` and `servers.db-wal` directly. There is no Python process.

It is read-only: there is no Open DB picker, no whitelist recheck, and no
scan/sync action. **Refresh** reloads `servers.db` from disk, so it picks up
changes written by a scanner running elsewhere. The 11 server columns,
numeric version/IP sorting, stacked sort keys, search language, detail pane
and Copy IP(s) all match the Rust viewer's table. Selecting a row also draws
the same sighting and player-activity charts as the Rust viewer (hover a
point for its local time). The initial window is the most recent 48 hours
of data; use the mouse wheel to zoom, drag to pan, and double-click or
**Show all** to see the full range. Notes are intentionally not served here.

The **New / day** tab graphs how many servers were first seen on each US
Eastern day (DST-aware). Missing days are drawn as zero, and hovering a bar
shows its exact count. Data before 2026-12-02 is omitted because earlier
`first_seen` values contain a one-day spike that dominates the chart. Tick
**Per hour** to switch the same data to hourly bars (the most recent 14
days, zero-filled); hovering shows the Eastern hour and count. It
uses the same durable `first_seen` value as the table, so discovery counts
stay accurate even after old activity history is thinned.

The **Online / hour** tab graphs the shared server's hourly snapshots of
how many known servers were marked online and the total server count. The
y-axis starts near the lowest recorded value so small hourly changes stay
visible. Hover a point for its local time and exact numbers; use the mouse
wheel to zoom, drag to pan, and double-click or **Show all** to reset the
range. A local scanner database has no samples until it is downloaded from a
shared server that records them (for example with
`mcscan.py --download-db`).

The **Versions** tab has two sub-tabs. **Graph** shows the shared server's
hourly version distribution as a percentage line chart (up to the top 9
version labels plus `Other`, 10 series total) and may be up to an hour stale because the DB
server records one snapshot per hour; it has the same wheel zoom, drag pan,
double-click/**Show all** controls as the player-activity charts. **Pie**
shows the current live distribution among online servers. Both views strip
server-software prefixes and snapshot/pre-release suffixes so
Paper/Spigot/Purpur/Vanilla builds and snapshots of the same release share a
category. If a label has no parseable version, the stored protocol selects
the release; protocols with no known release become `Protocol N`, and
missing/invalid protocols become `Unknown`. Small groups collapse into
`Other`. Version colors are derived from the version label itself, so a
version keeps the same color across the graph, the live pie, and rank
changes. Clicking `Other` in the pie opens a second pie to the right
showing only those remaining version groups, with its own top 14 groups
plus `Other`. Clicking `Other` in that second pie replaces it with that
level's remaining groups again; clicking the main pie's `Other` resets the
drill-down. Hover any slice for its total and the top subversion breakdown
(vanilla/Paper/Spigot/snapshot percentages); click a slice to open a
scrollable panel below the charts with every subversion and its share.

The page loads the database into `webui/static/core.wasm`, a small
Emscripten/SQLite build, so filtering, sorting and formatting run in the
browser. A 120k-row database opens in roughly 100-170 ms and sorts in roughly
60-110 ms on a desktop. The table is virtualized: only the visible rows are
drawn, so scrolling stays smooth. Drag the divider on the right edge of a
header to resize a column; widths persist in the browser.

**Refresh** re-fetches the current database file and re-applies the active
query and sort. It never starts a scan or a sync.

### Compressed database snapshots

The viewer first tries `servers.db.zst` and falls back to `servers.db` plus
`servers.db-wal`. A compressed snapshot avoids serving the live WAL and
typically transfers about a third as many bytes. The toolbar shows a
download progress bar with bytes and percentage while the snapshot is
downloaded and decompressed in one streaming pass, then an indeterminate
bar while the database is opened. The bundled fzstd decoder includes the
large-frame overflow fix, so frames whose compressed size exceeds 256 MiB
no longer fail and force a second, uncompressed download.

`dbserver.py` maintains that file automatically by default: it writes
`<db>.zst` next to the database. Writes only signal a background worker; it
coalesces bursts (continuous scanners write constantly) and rewrites the
snapshot after a short quiet period. Point it at the directory the web server
serves with `--web-db-zst PATH`, or disable it with `--no-web-db-zst`:

    python3 dbserver.py ... \
        --web-db-zst /srv/www/mc-scanner/servers.db.zst \
        --web-db-zst-level 6

If the database is maintained elsewhere, use `webui/compress_db.py` instead;
it watches the DB/WAL mtimes and supports `--once` for a timer:

Port-spray hosts (one backend answering on hundreds of ports) are merged in
the shared DB automatically. New scans already suppress a mirror port when
the same host/signature is in `servers.db`, so the batch pass mainly clears
rows written before that check or by older nodes. `dbserver.py` runs the
merge every 15 minutes by default and compacts only when it removed rows;
adjust it with `--dedupe-every SECS` (0 disables it) or run a one-shot merge
and exit with `--dedupe`. Local scanner DBs can be compacted the same way
with `mcscan.py --dedupe`.

    python3 webui/compress_db.py \
        --db /path/servers.db \
        --out /path/servers.db.zst \
        --interval 120 --level 6

Both use `VACUUM INTO` for a consistent snapshot, compress it with zstd,
and atomically replace the output. The temporary `.db-snapshot-*.db` file
and its SQLite sidecars are removed after each attempt, and both entry
points delete stale ones left by a killed process at startup. Level 6 is
the default: on the current ~806 MB database it produced a 154.5 MiB
snapshot in about 0.7 s, versus 211.5 MiB at level 1. Level 10 reached
146.4 MiB in about 2.9 s, and level 19 reached 135.4 MiB in about 26 s.
Level 6 is a good balance for a continuously refreshed file; raise it only
if download size matters more than snapshot CPU. A Raspberry Pi will take
longer, and an SD card will see the snapshot writes, so raise the interval
there. Python 3.14's `compression.zstd` is used when available; otherwise
the `zstd` command-line tool is required.

`mcscan.py --download-db` also uses the cached snapshot: if the client
advertises zstd and the cached file matches the current DB/WAL state,
`/api/db` streams it directly with `Content-Encoding: zstd`. If the client
has no zstd decoder, or the snapshot is stale/missing, it falls back to the
existing on-demand `VACUUM INTO` download (gzip or plain).

The web viewer uses the bundled `fzstd.js` streaming decoder, including the
large-frame overflow fix, and writes decompressed chunks straight into the
WASM filesystem. Browser `DecompressionStream("zstd")` support is still too
limited/disabled by default to rely on.

Serve the file with the `location = /servers.db.zst` block in
`webui/nginx.conf.example`. Do not add `Content-Encoding: zstd`: the
browser fetches the compressed bytes and unpacks them itself.

The generated WASM is committed. Rebuild it after changing `webui/core.cpp`
with Emscripten installed:

    ./webui/build.sh

The build compiles the SQLite 3.54.1 amalgamation directly (downloaded into
`webui/.sqlite/`), rather than using Emscripten's port manager, so it also
works when Emscripten has a frozen cache.

### Hosting with nginx

There is no application server to run. `webui/nginx.conf.example` is a
static site that serves the files and database directly:

    sudo cp webui/nginx.conf.example /etc/nginx/sites-available/mc-webui
    sudo ln -s /etc/nginx/sites-available/mc-webui /etc/nginx/sites-enabled/
    sudo certbot --nginx -d db.example.com
    sudo nginx -t && sudo systemctl reload nginx

Adjust the `root` and the two `alias` paths in the example to point at
`webui/static`, `servers.db`, and `servers.db-wal`. The nginx worker user
must be able to read those files and traverse every parent directory. The
example sends `Cache-Control: no-cache` for the static viewer files so a
normal reload picks up updated `index.html` asset versions; the database
locations override it with `no-store`.

Use a dedicated hostname; the page fetches `/core.js`, `/fzstd.js`,
`/servers.db.zst` (preferred), `/servers.db` and `/servers.db-wal` from
the site root. There is no authentication, so if the
hostname is reachable beyond a trusted LAN add nginx Basic auth or an
`allow`/`deny` rule. WAL serving is best-effort: if the sidecar is absent or
checkpointed between fetches, the viewer handles the 404, but a concurrent
SQLite checkpoint can still make a main-file/WAL pair inconsistent.


## Database format

`servers.db` and the shared DB use format 10, marked with
`PRAGMA user_version=10`.

`server_history` stores a compact integer `server_id` plus `seen_at` as
integer epoch seconds. `server_ids` maps each `ip_port` to its id once, and
`server_first_seen` stores the durable discovery time for each `server_id`.
The `servers` view prefers that stored value, falling back to the oldest
surviving history row, so `first_seen`, `last_seen`, and `ip_port` stay
available. Each history row carries its sampled `players` blob: activity
names separated by `\x1f`, sorted, deduplicated, capped at 500.

Format 10 stores `server_history` `WITHOUT ROWID`, clustered by
`(server_id, seen_at)`. The duplicate primary-key index is gone, which cuts
the database roughly in half, and per-server history pages are sequential.
Pending uploads still live in the compact
`server_history_unsynced(server_id, seen_at)` side table. Formats 8 and 9 are
upgraded in place once on startup (rebuilding the history table and
vacuuming); older formats are rejected, and sync/download requests from older
scanners are rejected with HTTP 409, so update all nodes before syncing with
the shared server.

Incremental history sync uses a small `history_changes(seq, server_id,
seen_at, changed_at)` log instead of rowids. Only the latest insert/update
per sighting is logged. The log is pruned after six hours by default; a
client whose cursor falls behind the retained window is told to reset and
installs a fresh snapshot. `db_meta.history_epoch` changes on migration or a
database rebuild, so old rowid cursors are invalidated instead of silently
skipping rows. Read-only viewer snapshots include the current log but do not
depend on it.

`cracked` is an integer state: `0` = No, `1` = Yes, `NULL` =
unset/unknown. `host` is `NULL` because it is redundant with `ip_port`.
Empty `players_now` and `players_ever` lists are stored as `NULL`.

Both local and shared databases have one history table: `server_history`
(one row per sighting, including its roster blob). `server_ids` maps each
`ip_port` to its id once. `server_first_seen` keeps the real discovery time
permanently, independent of activity-history thinning.
`server_online_history` stores the shared server's hourly online/total server
counts for the viewer graph, and `server_version_history` stores the
normalized version distribution recorded with each hourly sample (top groups
plus `Other`) for the version history graph. Activity history is never
deleted by age; each server's first and newest sighting are kept, and the
ever-seen names stay on `server_state.players_ever`. If a server was marked
offline and comes back with a different MOTD, its `server_first_seen` value
is replaced with the return time.
`mcscan.py --prune-activity` thins activity history by age without deleting
old data: recent points keep at least 5-minute spacing, then 15-minute
spacing after 3 hours, 30-minute spacing after 2 days, 1-hour spacing after
4 days, and 3-hour spacing after a week. When measurements in a period are
collapsed, their `players_online` values are averaged into the retained
point (including for empty/offline servers, so short empty periods do not
lose resolution). Long all-zero stretches with no player roster (spanning at
least 6 hours) are condensed to their first and last sightings. The prune
then vacuums the file. It
also deletes hosting-provider placeholder rows (for example craftserve's
"Server not found", "AntyBot! Verify yourself", and "Pay for the server"
pages, and "Unknown Server / use the server domain" responses), and those
responses are rejected on ingest so they are not re-added. The shared
server applies the same policy: it accepts old history and rejects new points
that would be denser than the age-appropriate spacing, so overly detailed
history cannot be reintroduced by client syncs.
The viewer JSON
is capped at 5000 sighting points and 20000 player events; storage keeps
only the thinned history rows. Pending uploads live in the small
`server_history_unsynced` side table rather than in a per-row flag, so the
queue shrinks back to empty after a sync; a partial
`idx_server_history_players_time` index serves the User Log. Obsolete
full-history indexes are dropped at startup. The shared server vacuums
automatically when the freed space exceeds 10%; scanner nodes can run
`mcscan.py --vacuum-db` when convenient.

History is synced incrementally as well: pending local sightings are
queued in `server_history_unsynced`, and `/api/history/sync` uploads them
(including their roster blob) and pages new shared changes back using the
`history_changes` cursor stored in `netdb.json`
(`last_history_seq` plus `last_history_epoch`; `last_player_seq` remains for
old clients). The server returns `history_floor`; when the cursor is below
it, or the epoch differs, the reply carries `"reset": true` and the client
downloads a fresh snapshot. The server row sync still sends first/last
endpoints, so older clients keep working; newer clients fill in the full
per-sighting history.

Sync clients send `"format": 10` in `/api/sync` and `/api/history/sync`.
`--ramdb` uploads use `/api/ram/upload` and send the same field. A missing or
older field is rejected with HTTP 409 and a message telling
the client to update the scanner and run `mcscan.py --download-db`; old
clients can no longer push history or download rows. Old clients that
upload separate player events have them folded into the roster blob on the
matching sighting until they are upgraded.

After merging, a client applies the server's maintenance rules locally:
the same-host port-dedupe and age-based activity thinning/averaging, then
vacuums when rows were removed. The shared server deletes merged duplicate
ports and rejects over-dense history, so an upsert-only
client would otherwise keep dead rows and local high-resolution points
forever: the file grows with dead rows and free pages, rescan tiers keep
treating stale ports as overdue, and the local DB stays larger than the
server's compact snapshot. The cleanup is limited to once every six hours
and the timestamp is stored in `db_meta`, so separate `mcscan.py --sync`
invocations honor it too. `mcscan.py --dedupe` or `--prune-activity`
forces the individual steps immediately. `--sync` prints a line for each
phase (server upload, server download, history, local maintenance) with
elapsed seconds, so a slow step is visible instead of looking hung.

## Minecraft mod (`minecraft-mod`)

A Fabric client mod adds a **Server DB** button to the multiplayer screen and
browses the downloaded `servers.db` in-game. It downloads the compact
`servers.db.zst` snapshot (the same consistent `VACUUM INTO` snapshot the web
viewer uses), decompresses it locally, and validates the schema and SQLite
integrity before replacing the cached copy. Hosts without a snapshot fall
back to the plain `servers.db`. The browser footer also has **Rescan**,
**Recheck Whitelist**, and **Sync DB** buttons. The Python scanner sources
are bundled inside the mod jar and extracted to
`<game>/mcdbbrowser/scanner/` on first use; only a Python 3 interpreter is
required on the machine.

- Rescan: `mcscan.py --rescan <ip:port>` and refresh the selected row from
  the scanner-local DB (no download or sync; use **Sync DB** separately)
- Recheck Whitelist: `mcscan.py --recheck-whitelist <ip:port>` then
  `mcscan.py --sync`
- Sync DB: `mcscan.py --sync`

The filter row includes **Notes** with `Any`, `No notes`, and `Has notes`.
Choose **No notes** to hide servers already joined/annotated. Joining a server
also records its cracked verdict: if the server sends an encryption request it
is **No**, while a successful join without one is **Yes**. Whitelist and
sync commands reload the shared database; Rescan refreshes only the selected
row. Settings contains the Python command and a **Shared DB Credentials** menu for the URL
and token; those are written to the extracted scanner's `netdb.json`, so no
command-line setup is needed. For advanced setups a scanner directory can
still be set in `config/mcdbbrowser.json`, but it is not required.

Build it with:

    cd minecraft-mod
    ./gradlew build

The mod jar is written to `minecraft-mod/build/libs/`.

Every push to any branch that changes the mod or its bundled Python
sources builds the jar and publishes it as a GitHub Release tagged
`build-<12-character commit SHA>`. Commits that touch unrelated files do
not trigger a build. Pull requests build the jar without publishing; a
manual workflow run publishes the current commit the same way. Re-running
a commit replaces that release's jar.

## Text format

The standard exported server line is:

    IP:PORT | MOTD: text | Players: online/maximum | Version: version

The importer accepts this format and common IP:PORT lines.

## JSON search

JSON Search matches common Shodan fields including IP, port, data, Minecraft metadata, location, hostnames, and version values.

Example:

    java AND (version.1.21 OR version.1.20) AND (survival OR anarchy)

## Notes

- Shodan searches follow Shodan API limits and terms.
- Minecraft servers can reject status or login probes, throttle connections, require a different protocol, or return incomplete metadata.
- ASN expansion depends on the external BGPView API and the configured host limit.
- Whitelist probing rotates across all stored accounts, and can rotate proxies too when proxy mode is enabled.
