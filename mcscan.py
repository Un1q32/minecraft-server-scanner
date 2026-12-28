#!/usr/bin/env python3
"""mcscan: headless CLI for the Minecraft server scanner.

Shares all scanning/DB/sync code with the GUI (scanner.py), which imports
fine without Qt. Target syntax is identical to the GUI's Network Scan box:
IPs, CIDRs, start-end ranges, ASNs, hostnames, comma/space/newline
separated -- e.g. "1.0.0.0/8, AS13335, mc.example.com".

  mcscan.py --sync                  sync shared DB (creds from netdb.json)
  mcscan.py --download-db           replace local DB with the latest shared DB
  mcscan.py --vacuum-db             compact the local servers.db
  mcscan.py --dedupe                merge same-host duplicate ports + compact
  mcscan.py --init-db URL TOKEN     save shared-DB creds to netdb.json
  mcscan.py --import-prism [PATH[,PATH...]]
                                    import Prism Launcher accounts.json
  mcscan.py --recheck-whitelist IP:PORT ...
                                    probe whitelist status for those servers
  mcscan.py --recheck-cracked IP:PORT ...
                                    probe cracked/online mode with a minimal
                                    login handshake
  mcscan.py --op-finder IP:PORT [NAMES]
                                    log in as each cracked username and report
                                    gamemode-switcher (op) permission as JSON
                                    lines; NAMES is comma-separated and
                                    defaults to players_ever from the local DB.
                                    Stops after the first OP unless
                                    --op-finder-continue is given; commands for
                                    the first OP use --op-finder-command.
                                    Stops early if an auth plugin blocks /list
                                    on the first joined account
  mcscan.py --seen-coords IP:PORT [NAMES]
                                    log in as each seen name and print its
                                    initial coordinates as JSON lines; NAMES
                                    is optional/comma-separated and defaults
                                    to players_ever from the local DB
  mcscan.py --set-whitelist IP:PORT LABEL
                                    store a whitelist verdict observed directly
  mcscan.py --rescan IP:PORT ...    re-ping those servers, update local DB
  mcscan.py --scan 1.0.0.0/8 ...    scan, print hits live, then sync
  mcscan.py --export out.csv        dump the full local DB to CSV
  mcscan.py --prune-activity        thin old activity data by age, then
                                    VACUUM to reclaim space
  mcscan.py --continuous            shared work-queue continuous scan
  mcscan.py --continuous --ramdb    same, but keep findings in memory and
                                    upload them after each batch (no local DB writes)
  mcscan.py --local-continuous      standalone local continuous scan
  mcscan.py --whitelist-loop        slow forever whitelist filler for online
                                    DB servers with no whitelist verdict
  mcscan.py --high-res              full-DB rescan-focused continuous mode:
                                    5m players / 30m empty; all due online +
                                    up to 10k offline candidates each round
  mcscan.py --revive-offline        continuously rescan known offline servers
                                    to bring them back online

Discovery only (status ping + player sample) unless --recheck-whitelist
or --recheck-cracked is used, which run the same login probes as the GUI's
Check Whitelist / Check Cracked buttons. Needs no display; masscan still
needs raw-socket privileges (run as root, or passwordless sudo for the
automatic retry).
"""

import argparse
import csv
import json
import os
import sys
import threading
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import scanner
import db_format

DB_COLUMNS = (
    "ip_port", "host", "port", "motd", "players_online", "max_players",
    "version", "protocol", "cracked", "whitelist", "first_seen",
    "last_seen", "times_seen", "last_source", "needs_sync",
    "players_now", "players_ever", "online",
)


def _parse_ports(text):
    try:
        ports = scanner.parse_ports(text or "25565")
    except Exception:
        ports = [25565]
    return ports or [25565]


def _sync_creds():
    try:
        cfg = scanner.netdb_load_config()
    except Exception:
        return "", ""
    return (cfg.get("url", "") or "").strip(), \
        (cfg.get("token", "") or "").strip()


def cmd_init_db(url, token):
    """Write shared-DB creds to netdb.json (preserving sync progress)."""
    url = (url or "").strip().rstrip("/")
    token = (token or "").strip()
    if not url or not token:
        print("error: both URL and token are required: "
              "--init-db URL TOKEN")
        return 2
    try:
        cfg = scanner.netdb_load_config()
    except Exception:
        cfg = {}
    try:
        last_sync = float((cfg or {}).get("last_sync", 0) or 0)
    except Exception:
        last_sync = 0.0
    try:
        last_seq = int((cfg or {}).get("last_seq", 0) or 0)
    except Exception:
        last_seq = 0
    scanner.netdb_save_config(url, token, last_sync, last_seq)
    # netdb_save_config swallows IO errors, so verify the write.
    saved_url, saved_token = _sync_creds()
    if saved_url != url or saved_token != token:
        print("error: could not write netdb.json "
              "(check directory permissions).")
        return 1
    print(f"saved shared-DB URL and token to {scanner.NETDB_CONFIG_FILE}")
    return 0

def cmd_download_db(include_notes=True):
    """Download the shared DB (direct file when available) and install it."""
    url, token = _sync_creds()
    if not url or not token:
        print("error: netdb.json has no URL/token yet -- run "
              "'mcscan.py --init-db URL TOKEN' first.")
        return 2
    # Migrate/seed the local history before replacing the file so the
    # direct-download merge can carry it into the new database.
    try:
        scanner.init_server_db()
    except Exception:
        pass
    print(f"downloading shared DB at {url} ...", flush=True)

    def _size(value):
        value = max(0, int(value or 0))
        if value >= 1024 * 1024:
            return f"{value / (1024 * 1024):.1f} MB"
        if value >= 1024:
            return f"{value / 1024:.0f} KB"
        return f"{value} B"

    def progress(done, total):
        if total:
            pct = min(100, done * 100 // total)
            print(f"\r  {pct}% ({_size(done)}/{_size(total)})",
                  end="", flush=True)
        else:
            print(f"\r  {_size(done)}", end="", flush=True)

    try:
        try:
            count, max_seq, now = scanner.netdb_download_file(
                url, token, progress=progress)
            print()
        except scanner.NetdbDirectDownloadUnsupported:
            print("\nserver has no direct DB download; using row sync ...",
                  flush=True)
            rows, max_seq, now = scanner.netdb_download_all(url, token)
            count = scanner.netdb_replace_all(rows)
    except Exception as exc:
        print(f"\nerror: download failed: {exc}", flush=True)
        return 1
    scanner.netdb_save_config(url, token, now, max_seq)

    notes_count = 0
    notes_seq = None
    if not include_notes:
        print(f"download complete: {count} server(s), last_seq={max_seq}",
              flush=True)
        return 0
    try:
        print("downloading notes DB ...", flush=True)
        try:
            notes_count, notes_seq, _notes_now = scanner.netdb_notes_download_file(
                url, token, progress=progress)
            print()
        except scanner.NetdbDirectDownloadUnsupported:
            notes, notes_seq, _notes_now = scanner.notes_download_all(url, token)
            notes_count = scanner.notes_replace_all(notes)
    except scanner.NetdbEndpointUnsupported:
        print("notes sync not supported by this server; skipped.")
    except Exception as exc:
        print(f"\nwarning: notes download failed: {exc}", flush=True)
    if notes_seq is not None:
        scanner.netdb_save_config(last_notes_seq=notes_seq)
    shown_notes_seq = (notes_seq if notes_seq is not None
                       else scanner.netdb_load_config().get("last_notes_seq", 0))
    print(f"download complete: {count} server(s), {notes_count} note(s), "
          f"last_seq={max_seq}, notes_seq={shown_notes_seq}", flush=True)
    return 0


def cmd_vacuum_db():
    """Compact the local servers.db (useful after index migrations)."""
    scanner.init_server_db()
    path = os.path.abspath(scanner.SERVERS_DB_FILE)
    try:
        before = os.path.getsize(path)
    except OSError:
        before = 0
    print(f"vacuuming {path} ({before / (1024 * 1024):.1f} MB)...",
          flush=True)
    con = scanner._server_db_connect()
    try:
        con.execute("VACUUM")
    finally:
        con.close()
    try:
        after = os.path.getsize(path)
    except OSError:
        after = 0
    print(f"database compacted: {before / (1024 * 1024):.1f} MB -> "
          f"{after / (1024 * 1024):.1f} MB", flush=True)
    return 0


def cmd_dedupe():
    """Merge duplicate same-host ports and compact the local DB."""
    try:
        stats = scanner.deduplicate_local_db(vacuum=True)
    except Exception as exc:
        print(f"error: dedupe failed: {exc}", flush=True)
        return 1
    before = stats.get("before_bytes", 0)
    after = stats.get("after_bytes", 0)
    saved = max(0, before - after)
    print(
        "dedupe complete: "
        f"{stats.get('groups', 0)} groups, "
        f"{stats.get('removed_state', 0)} server rows, "
        f"{stats.get('removed_history', 0)} history rows removed; "
        f"{before / (1024 * 1024):.1f} MB -> {after / (1024 * 1024):.1f} MB "
        f"({saved / (1024 * 1024):.1f} MB saved)",
        flush=True)
    return 0


def cmd_import_prism(paths=None):
    """Import one or more Prism Launcher accounts.json files."""
    if paths is None or paths == "":
        candidates = list(scanner.PRISM_ACCOUNTS_PATHS)
    elif isinstance(paths, (list, tuple)):
        candidates = list(paths)
    else:
        candidates = str(paths).split(",")
    checked = []
    for raw in candidates:
        path = os.path.expandvars(os.path.expanduser(str(raw).strip()))
        if path and path not in checked:
            checked.append(path)
    existing = [p for p in checked if os.path.isfile(p)]
    for path in checked:
        if path not in existing:
            print(f"warning: Prism accounts file not found: {path}",
                  flush=True)
    if not existing:
        print("error: no Prism accounts.json found; pass one or more paths "
              "separated by commas", flush=True)
        return 2

    imported_all = []
    skipped_all = []
    failed = False
    for path in existing:
        try:
            imported, skipped, saved = scanner.import_prism_accounts(path)
        except Exception as exc:
            print(f"error: could not import {path}: {exc}", flush=True)
            failed = True
            continue
        imported_all.extend(imported)
        skipped_all.extend((f"{os.path.basename(path)}: {label}", reason)
                           for label, reason in skipped)
        names = ", ".join(a.get("name", "?") for a in imported[:5])
        print(f"  {path}: imported {len(imported)} account(s)"
              + (f": {names}" if names else ""), flush=True)
        if not saved:
            print(f"error: {scanner._mc_save_error('save the imported accounts')}",
                  flush=True)
            failed = True
    try:
        total = len(scanner._load_mc_accounts().get("accounts", []))
    except Exception:
        total = 0
    print(f"imported {len(imported_all)} Prism account(s) from "
          f"{len(existing)} file(s); stored total: {total}.", flush=True)
    for label, reason in skipped_all[:20]:
        print(f"  skipped {label}: {reason}", flush=True)
    if len(skipped_all) > 20:
        print(f"  ...and {len(skipped_all) - 20} more skipped", flush=True)
    return 1 if failed else 0


def cmd_sync(upload_only=False):
    """Sync the shared DB using netdb.json. Returns exit code."""
    url, token = _sync_creds()
    if not url or not token:
        print("error: netdb.json has no URL/token yet -- run "
              "'mcscan.py --init-db URL TOKEN' first.")
        return 2
    if not scanner.netdb_local_db_ready():
        print("local DB missing or empty; downloading it first ...",
              flush=True)
        rc = cmd_download_db(include_notes=False)
        if rc:
            return rc
    print(f"syncing shared DB at {url}"
          f"{' (upload-only)' if upload_only else ''} ...")
    try:
        summary = scanner.netdb_sync_once(
            url, token, verbose=True,
            history_download=not upload_only,
            notes_download=not upload_only,
            seen_names_download=not upload_only,
            online_names_download=not upload_only)
    except Exception as exc:
        print(f"sync failed: {exc}")
        return 1
    print("sync complete: "
          f"uploaded={summary.get('uploaded', 0)} "
          f"merged_on_server={summary.get('merged_on_server', 0)} "
          f"downloaded={summary.get('downloaded', 0)} "
          f"inserted={summary.get('inserted', 0)} "
          f"updated={summary.get('updated', 0)} "
          f"total_remote={summary.get('total_remote', 0)} "
          f"history_uploaded={summary.get('history_uploaded', 0)} "
          f"history_downloaded={summary.get('history_downloaded', 0)} "
          f"notes_uploaded={summary.get('notes_uploaded', 0)} "
          f"notes_downloaded={summary.get('notes_downloaded', 0)} "
          f"notes_inserted={summary.get('notes_inserted', 0)} "
          f"notes_updated={summary.get('notes_updated', 0)}")
    if summary.get("history_unsupported"):
        print("history sync not supported by this server; local history kept.")
    if summary.get("history_reset"):
        print("history cursor expired; downloaded a fresh database snapshot.")
    if summary.get("notes_unsupported"):
        print("notes sync not supported by this server; skipped.")
    if summary.get("notes_error"):
        print(f"warning: notes sync failed: {summary['notes_error']}")
    dedupe = summary.get("dedupe") or {}
    activity_removed = (dedupe.get("activity_removed_old", 0)
                        + dedupe.get("activity_thinned", 0))
    if (dedupe.get("removed_state") or dedupe.get("removed_history")
            or activity_removed):
        before = dedupe.get("before_bytes", 0) / (1024 * 1024)
        after = dedupe.get("after_bytes", 0) / (1024 * 1024)
        print(f"maintenance: {dedupe.get('removed_state', 0)} duplicate "
              f"server row(s), {dedupe.get('removed_history', 0)} duplicate "
              f"history row(s), {activity_removed} activity row(s) "
              f"old/thinned; {before:.1f} MB -> {after:.1f} MB")
    if summary.get("dedupe_error"):
        print(f"warning: local dedupe/compaction failed: {summary['dedupe_error']}")
    try:
        removed = scanner.prune_old_history()
        if removed:
            print(f"thinned {removed} activity sighting(s)")
    except Exception as exc:
        print(f"warning: could not thin activity history: {exc}")
    return 0


def cmd_prune_activity():
    """Prune and thin activity history, then compact servers.db."""
    path = os.path.abspath(scanner.SERVERS_DB_FILE)
    before = os.path.getsize(path) if os.path.isfile(path) else 0
    try:
        con = scanner._server_db_connect()
    except Exception as exc:
        print(f"error: could not open {path}: {exc}")
        return 1
    try:
        try:
            stats = db_format.prune_activity(con)
            con.commit()
            remaining = int(con.execute(
                "SELECT COUNT(*) FROM server_history").fetchone()[0] or 0)
            con.execute("VACUUM")
        except Exception as exc:
            try:
                con.rollback()
            except Exception:
                pass
            print(f"error: activity prune failed: {exc}")
            return 1
    finally:
        con.close()
    after = os.path.getsize(path) if os.path.isfile(path) else 0
    print("activity prune: "
          f"removed_old={stats.get('removed_old', 0)} "
          f"thinned={stats.get('thinned', 0)} "
          f"remaining={remaining} "
          f"size={before / 1048576:.1f}MB -> {after / 1048576:.1f}MB")
    # This is the expensive half of the automatic pass; don't make the next
    # --sync repeat it immediately.
    scanner.mark_maintenance_run()
    return 0


def cmd_set_whitelist(ip, label):
    """Store a whitelist verdict that a real client join already produced."""
    ip = scanner.strict_ip_port(ip)
    if not ip:
        print(f"error: {ip!r} is not a valid ip:port", flush=True)
        return 2
    label = (label or "").strip()
    if not label:
        print("error: whitelist label is empty", flush=True)
        return 2
    scanner.update_server_whitelist(ip, label)
    print(f"whitelist set: {ip}: {label}", flush=True)
    return 0


def cmd_set_cracked(ip, label):
    """Store a cracked verdict produced by a real client join."""
    ip = scanner.strict_ip_port(ip)
    if not ip:
        print(f"error: {ip!r} is not a valid ip:port", flush=True)
        return 2
    label = (label or "").strip().lower()
    if label not in ("yes", "no", "unknown"):
        print("error: cracked label must be yes, no, or unknown", flush=True)
        return 2
    scanner.update_server_cracked(ip, label, "real client join")
    print(f"cracked set: {ip}: {label}", flush=True)
    return 0


def cmd_recheck_cracked(ips):
    """Probe cracked/online mode with the minimal login handshake."""
    entries = []
    seen = set()
    for raw in ips or []:
        ip = scanner.strict_ip_port(raw)
        if not ip:
            print(f"skip {raw!r}: not a valid ip:port", flush=True)
            continue
        if ip in seen:
            continue
        seen.add(ip)
        entries.append(ip)
    if not entries:
        print("error: no valid servers to check", flush=True)
        return 2

    def progress(done, total, ip, result, message):
        label = "online-mode" if result is False else (
            "cracked" if result is True else "unknown")
        print(f"[{done}/{total}] {ip}: {label}"
              + (f" ({message})" if message else ""), flush=True)

    print(f"checking cracked status for {len(entries)} server(s)...",
          flush=True)
    results = scanner.recheck_cracked_ips(
        entries, progress_cb=progress, stop_event=_CLI_STOP)
    cracked = sum(1 for _ip, result, _message in results if result is True)
    online = sum(1 for _ip, result, _message in results if result is False)
    unknown = len(results) - cracked - online
    print(f"cracked recheck complete: {cracked} cracked, {online} online-mode, "
          f"{unknown} unknown", flush=True)
    return 0


def cmd_recheck_whitelist(ips):
    """Probe whitelist status for the given servers and update servers.db.

    Mirrors the GUI's "Check Whitelist": stored Minecraft accounts rotate
    for online-mode servers, offline-mode servers answer without one.
    """
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:
        pass

    entries = []
    seen = set()
    for raw in ips or []:
        ip = scanner.strict_ip_port(raw)
        if not ip:
            print(f"skip {raw!r}: not a valid ip:port", flush=True)
            continue
        if ip in seen:
            continue
        seen.add(ip)
        version = ""
        protocol = None
        try:
            con = scanner._server_db_connect()
            try:
                row = con.execute(
                    "SELECT version, protocol FROM servers WHERE ip_port=?",
                    (ip,)).fetchone()
            finally:
                con.close()
            if row:
                version = str(row[0] or "")
                protocol = row[1]
        except Exception as exc:
            print(f"warning: could not read {ip}: {exc}", flush=True)
        if protocol in (None, ""):
            protocol = scanner._stored_protocol(ip)
        entries.append({"ip": ip, "version": version, "protocol": protocol})

    if not entries:
        print("error: no valid servers to check", flush=True)
        return 2

    print(f"whitelist recheck: {len(entries)} server(s)", flush=True)
    done = threading.Event()

    def on_update(entry, result, message):
        label = scanner.whitelist_result_label(result, message)
        if not scanner.whitelist_login_rate_limited(message):
            scanner.update_server_whitelist(entry.get("ip"), label)
        print(f"  {entry.get('ip')}: {label}", flush=True)

    def progress(completed, total):
        print(f"  progress: {completed}/{total}", flush=True)
        if completed >= total:
            done.set()

    try:
        scanner.run_whitelist_verifier_async(
            entries, None, on_update, progress_cb=progress)
    except Exception as exc:
        print(f"error: whitelist recheck failed: {exc}", flush=True)
        return 1

    timeout = max(120, 60 + scanner.WHITELIST_ACCOUNT_COOLDOWN * len(entries))
    if not done.wait(timeout):
        print("error: whitelist recheck timed out", flush=True)
        return 1
    print(f"whitelist recheck complete: {len(entries)} server(s)", flush=True)
    return 0


def cmd_rescan(ips):
    """Re-ping selected servers and update the local DB (no masscan/sync).

    Mirrors the GUI's "Rescan Selected": status ping only, so it also
    refreshes MOTD/version/player counts and player samples.
    """
    targets = []
    seen = set()
    for raw in ips or []:
        ip = scanner.strict_ip_port(raw)
        if not ip:
            print(f"skip {raw!r}: not a valid ip:port", flush=True)
            continue
        if ip in seen:
            continue
        seen.add(ip)
        targets.append(ip)
    if not targets:
        print("error: no valid servers to rescan", flush=True)
        return 2

    print(f"rescanning {len(targets)} server(s)...", flush=True)

    def on_result(result, line):
        print(line, flush=True)

    def on_progress(done, total):
        if done >= total:
            print(f"  progress: {done}/{total}", flush=True)

    first_failures = []
    offline_counts = []
    try:
        results, _ = scanner.scan_servers_gui(
            targets, on_result=on_result, on_progress=on_progress,
            record_failures=True, failed_targets=first_failures)
        if first_failures:
            print(f"  verifying {len(first_failures)} failed target(s) at "
                  f"1/4 rate...", flush=True)
            verified, _ = scanner.scan_servers_gui(
                first_failures, on_result=on_result,
                record_failures=True,
                workers=max(1, scanner.STATUS_WORKERS // 4),
                timeout=scanner.STATUS_TIMEOUT * 2,
                offline_counts=offline_counts)
            results.extend(verified)
    except scanner.ScanStopped:
        print("rescan stopped.", flush=True)
        return 130
    except Exception as exc:
        print(f"error: rescan failed: {exc}", flush=True)
        return 1

    print(f"rescan complete. Responded: {len(results)}/{len(targets)}; "
          f"marked offline: {sum(offline_counts)}.", flush=True)
    try:
        scanner.prune_old_history()
    except Exception:
        pass
    return 0


def _csv_cell(value):
    """Neutralize spreadsheet formula injection from server-controlled text."""
    if value is None:
        return ""
    text = str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def cmd_export(path):
    """Dump the full local DB to CSV. Returns exit code."""
    try:
        entries = scanner.query_server_db(include_offline=True)
    except Exception as exc:
        print(f"error: could not read local DB: {exc}")
        return 1
    try:
        with open(path, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(list(DB_COLUMNS))
            for e in entries:
                row = []
                for col in DB_COLUMNS:
                    try:
                        val = e.get(col, "")
                    except Exception:
                        val = ""
                    row.append(_csv_cell(val))
                writer.writerow(row)
    except Exception as exc:
        print(f"error: could not write {path}: {exc}")
        return 1
    print(f"exported {len(entries)} server(s) to {path}")
    return 0


def _print_hit(result):
    try:
        line = scanner.format_result_line(
            result.get("ip", ""), result.get("motd", ""),
            result.get("players", 0), result.get("max_players", 0),
            result.get("version", "N/A"))
    except Exception:
        try:
            line = str(result.get("ip", ""))
        except Exception:
            line = "<unprintable hit>"
    print(line, flush=True)
    return line


def _want_sudo_retry():
    """True when a failed privileged masscan is worth one sudo attempt.

    Only passwordless/cached sudo: a CLI must never prompt for (or accept
    via argv, which leaks to ps) a sudo password. Otherwise run as root.
    """
    try:
        return scanner.sudo_noninteractive_ok()
    except Exception:
        return False


def run_python_backend(target_text, ports, stop_event, max_hosts):
    """Pure-Python handshake sweep. Returns list of result dicts."""
    try:
        targets = scanner.expand_scan_targets(target_text, ports,
                                              max_hosts=max_hosts)
    except Exception as exc:
        print(f"target error: {exc}")
        return []
    if not targets:
        print("No valid targets to scan.")
        return []

    print(f"python: handshaking {len(targets)} target(s)...")
    last_status = [0.0]

    def on_result(r, line):
        _print_hit(r)

    def on_progress(done, total):
        now = time.time()
        if done >= total or now - last_status[0] >= 5:
            last_status[0] = now
            print(f"progress: {done}/{total}", flush=True)

    try:
        results, _ = scanner.scan_servers_gui(
            targets, on_result=on_result, on_progress=on_progress,
            stop_event=stop_event)
    except scanner.ScanStopped:
        print("stopped.")
        return []
    return results or []


def run_masscan_backend(target_text, ports, rate, wait, stop_event,
                        allow_sudo_retry=True):
    """masscan SYN discovery + handshake pool. Returns list of results.

    Raises FileNotFoundError (no binary) or PermissionError (no
    raw-socket privileges and no passwordless sudo).
    """
    ranges, direct = scanner.build_masscan_inputs(target_text, ports)
    if not ranges and not direct:
        print("No valid targets to scan.")
        return []
    try:
        total_hosts = (sum(scanner._masscan_count_hosts(spec, cap=None)
                           for spec in ranges) + len(direct))
    except Exception:
        total_hosts = len(direct)

    results = []
    lock = threading.Lock()
    pool = scanner.ThreadPoolExecutor(max_workers=scanner.STATUS_WORKERS)
    probed = {"n": 0}
    last_status = [0.0]

    def status():
        now = time.time()
        if now - last_status[0] >= 5:
            last_status[0] = now
            with lock:
                print(f"masscan: open={len(results)} "
                      f"handshaked={probed['n']}/{total_hosts}", flush=True)

    def handshake(ip_port):
        if scanner.shutdown_requested():
            return
        try:
            r = scanner.ping_server(ip_port)
        except Exception:
            r = None
        with lock:
            probed["n"] += 1
        if r:
            with lock:
                results.append(r)
            _print_hit(r)
        status()

    pool_done = False

    def finish_pool(wait):
        nonlocal pool_done
        if pool_done:
            return
        pool_done = True
        try:
            if wait:
                pool.shutdown(wait=True)
            else:
                pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass

    try:
        with lock:
            for d in direct:
                pool.submit(handshake, d)
        if not ranges:
            print(f"masscan: {len(direct)} direct target(s), "
                  "handshaking (no SYN sweep)...")
            finish_pool(not scanner.shutdown_requested())
            return results

        def on_open(ip_port):
            pool.submit(handshake, ip_port)

        def on_scan_progress(pct, rate_now):
            try:
                print(f"masscan: {pct}% @ {rate_now}pps | "
                      f"open={len(results)}", flush=True)
            except Exception:
                pass

        print(f"masscan: discovering open ports on ~{total_hosts:,} "
              f"host(s) (live)...")
        try:
            scanner.run_masscan_streaming(
                ranges, ports, rate=rate, wait=wait, on_open=on_open,
                on_scan_progress=on_scan_progress, stop_event=stop_event)
        except PermissionError:
            if allow_sudo_retry and _want_sudo_retry():
                print("masscan: retrying with sudo...")
                scanner.run_masscan_streaming(
                    ranges, ports, rate=rate, wait=wait, on_open=on_open,
                    on_scan_progress=on_scan_progress,
                    use_sudo=True, sudo_password=None,
                    stop_event=stop_event)
            else:
                raise
        finish_pool(not scanner.shutdown_requested())
    except scanner.ScanStopped:
        finish_pool(False)
        print("stopped.")
    except BaseException:
        # Ctrl+C / SIGTERM: never wait for queued handshakes.
        finish_pool(False)
        raise
    return results


def run_minescan_backend(target_text, ports, stop_event):
    """minescan (webscan) async sweep. Returns list of result dicts."""
    try:
        runs, warnings = scanner.build_minescan_inputs(
            target_text, ports, scanner.MINESCAN_MAX_HOSTS)
    except Exception as exc:
        print(f"target error: {exc}")
        return []
    for w in (warnings or [])[:5]:
        print(f"minescan: {w}")
    if not runs:
        print("No valid targets to scan.")
        return []
    try:
        timeout = scanner.minescan_default_timeout(
            runs, scanner.MASSCAN_DEFAULT_RATE)
    except Exception:
        timeout = 600
    results = []
    lock = threading.Lock()
    for ri, run in enumerate(runs):
        tag = f"run {ri + 1}/{len(runs)}: " if len(runs) > 1 else ""
        print(f"minescan {tag}{len(run['targets'])} target(s) on "
              f"port(s) {scanner._format_port_spec(run['ports'])}...")

        def on_hit(hit, _lock=lock):
            try:
                scanner.record_server_result(hit, source="minescan")
            except Exception:
                pass
            try:
                scanner.USER_LOG_MANAGER.update_from_result(hit)
            except Exception:
                pass
            with _lock:
                results.append(hit)
            _print_hit(hit)

        def on_stats(stats):
            try:
                print(scanner.format_minescan_status(
                    stats, len(results),
                    sum(int(r.get("estimate", 0) or 0) for r in runs)),
                    flush=True)
            except Exception:
                pass

        try:
            scanner.run_minescan_streaming(
                run["targets"], run["ports"], rate=scanner.MASSCAN_DEFAULT_RATE,
                timeout=timeout, stop_event=stop_event,
                on_hit=on_hit, on_stats=on_stats)
        except scanner.ScanStopped:
            print("stopped.")
            break
        except Exception as exc:
            print(f"minescan {tag}failed ({exc}), continuing")
    return results


# Set by the SIGINT/SIGTERM handler; scans poll it and bail out fast.
_CLI_STOP = threading.Event()
_SIGNAL_STATE = {"count": 0}


def install_signal_handlers():
    """Ctrl+C: ask scans to stop; a second one force-quits.

    Without a handler, Ctrl+C raises KeyboardInterrupt in whatever frame
    happens to be running, and unwinding leaves queued handshakes behind
    that the interpreter's atexit hook then joins (the "hang"). A handler
    plus cooperative cancellation makes the first Ctrl+C orderly and fast.
    """
    import signal

    def handler(signum, frame):
        _SIGNAL_STATE["count"] += 1
        _CLI_STOP.set()
        try:
            scanner.request_shutdown()
        except Exception:
            pass
        if _SIGNAL_STATE["count"] >= 2:
            try:
                sys.stdout.flush()
                sys.stderr.flush()
            except Exception:
                pass
            os._exit(130)
        try:
            print("\ninterrupted: stopping after the current probes "
                  "(Ctrl+C again to force quit)...", flush=True)
        except Exception:
            pass

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, handler)
        except Exception:
            pass


def cmd_scan(args):
    """Run a backend sweep, print hits live, sync at the end."""
    target_text = "\n".join(args.targets)
    ports = _parse_ports(args.ports)
    stop_event = _CLI_STOP
    results = []
    tried = []

    def want(name):
        return args.backend in ("auto", name)

    try:
        # masscan first (Auto order mirrors the GUI): SYN discovery, then
        # handshake only on open ports.
        if want("masscan"):
            try:
                if not scanner.is_masscan_available():
                    raise FileNotFoundError("masscan binary not found")
                tried.append("masscan")
                results = run_masscan_backend(
                    target_text, ports, args.rate, args.wait, stop_event)
            except FileNotFoundError as exc:
                if args.backend == "masscan":
                    print(f"error: {exc}")
                    return 1
                print("masscan not found; trying minescan instead...")
            except PermissionError as exc:
                if args.backend == "masscan":
                    print(f"error: masscan needs privileges: {exc}")
                    print("run as root (or passwordless sudo), or use "
                          "--backend python.")
                    return 1
                print("masscan needs privileges; trying minescan instead...")
        # minescan (unprivileged async webscan).
        if not results and want("minescan"):
            try:
                tried.append("minescan")
                results = run_minescan_backend(target_text, ports,
                                               stop_event)
            except FileNotFoundError as exc:
                if args.backend == "minescan":
                    print(f"error: {exc}")
                    return 1
                print(f"minescan not available ({exc}); "
                      "falling back to Python...")
                results = []
        # pure Python handshake sweep.
        if not results and want("python"):
            tried.append("python")
            results = run_python_backend(target_text, ports, stop_event,
                                         args.max_hosts)
    except KeyboardInterrupt:
        print("\ninterrupted; stopping...")
        try:
            stop_event.set()
            scanner.request_shutdown()
        except Exception:
            pass
        return 130
    if stop_event.is_set():
        print(f"scan stopped ({'+'.join(tried) or 'nothing ran'}). "
              f"Responded: {len(results)} before the interrupt.")
        print("skipping the shared-DB sync; run --sync when convenient.")
        return 130
    print(f"scan complete ({'+'.join(tried) or 'nothing ran'}). "
          f"Responded: {len(results)}.")

    url, token = _sync_creds()
    if url and token:
        print("syncing shared DB...")
        try:
            summary = scanner.netdb_sync_once(url, token)
            print("sync complete: "
                  f"uploaded={summary.get('uploaded', 0)} "
                  f"downloaded={summary.get('downloaded', 0)} "
                  f"inserted={summary.get('inserted', 0)} "
                  f"updated={summary.get('updated', 0)} "
                  f"history_uploaded={summary.get('history_uploaded', 0)} "
                  f"history_downloaded={summary.get('history_downloaded', 0)}")
        except Exception as exc:
            print(f"sync failed (results are kept locally): {exc}")
    else:
        print("sync skipped (no URL/token in netdb.json).")
    try:
        scanner.prune_old_history()
    except Exception:
        pass
    return 0


def cmd_continuous(args):
    """Run the self-tuning forever loop. Returns exit code."""
    try:
        import continuous
    except Exception as exc:
        print(f"error: could not load continuous mode: {exc}")
        return 1
    sync_every_arg = getattr(args, "sync_every", None)
    sync_every = (continuous.DEFAULT_SYNC_EVERY
                  if sync_every_arg is None else int(sync_every_arg))
    if getattr(args, "revive_offline", False):
        backend = getattr(args, "backend", "auto")
        if backend in ("auto", "minescan"):
            backend = "python"
        return continuous.run_offline_revival(
            rate=args.rate,
            wait=args.wait,
            scan_duration=getattr(args, "scan_duration", 300),
            sync_every=sync_every,
            backend=backend,
            stop_event=_CLI_STOP,
            max_rounds=getattr(args, "rounds", None),
        )
    strategies = None
    if getattr(args, "strategies", None):
        strategies = [s.strip() for s in args.strategies.split(",")
                      if s.strip()]
    high_res = bool(getattr(args, "high_res", False))
    local_mode = bool(getattr(args, "local_continuous", False)
                      or high_res)
    rescan_every = getattr(args, "rescan_every", None)
    if high_res and rescan_every is None:
        rescan_every = 1
    cracked_batch = getattr(args, "cracked_recheck", None)
    if cracked_batch is None:
        cracked_batch = continuous.DEFAULT_CRACKED_RECHECK_BATCH
    else:
        cracked_batch = max(0, int(cracked_batch))
    cracked_recheck = (not getattr(args, "no_cracked_recheck", False)
                       and cracked_batch > 0)
    ramdb = bool(getattr(args, "ramdb", False))
    if ramdb and local_mode:
        print("error: --ramdb only applies to --continuous (shared queue "
              "mode); --local-continuous/--high-res need a local database")
        return 2
    if not local_mode:
        queue_sync = sync_every
        if ramdb and sync_every_arg is None:
            queue_sync = 0
        return continuous.run_shared_queue(
            rate=args.rate,
            wait=args.wait,
            scan_duration=getattr(args, "scan_duration", 300),
            sync_every=queue_sync,
            state_path=getattr(args, "state_file", "strategies.json"),
            backend=args.backend,
            stop_event=_CLI_STOP,
            max_rounds=getattr(args, "rounds", None),
            node_id=getattr(args, "node_id", None),
            cracked_recheck=cracked_recheck,
            cracked_recheck_batch=cracked_batch,
            ramdb=ramdb,
        )
    return continuous.run_continuous(
        rate=args.rate,
        wait=args.wait,
        scan_duration=getattr(args, "scan_duration", 300),
        sync_every=sync_every,
        state_path=getattr(args, "state_file", "strategies.json"),
        backend=args.backend,
        strategies=strategies,
        do_rescan=not getattr(args, "no_rescan", False),
        rescan_every=rescan_every,
        high_res=high_res,
        force_block_rescan=bool(getattr(args, "force_block_rescan", False)),
        cracked_recheck=cracked_recheck,
        cracked_recheck_batch=cracked_batch,
        stop_event=_CLI_STOP,
        max_rounds=getattr(args, "rounds", None),
        base_ports=_parse_ports(getattr(args, "ports", "25565")),
        node_id=getattr(args, "node_id", None),
    )


def _op_finder_db_names(ip_port):
    """Seen names for ip_port from the local scanner DB, or []."""
    import sqlite3
    path = os.path.abspath(scanner.SERVERS_DB_FILE)
    if not os.path.isfile(path):
        return []
    try:
        con = sqlite3.connect("file:" + path + "?mode=ro", uri=True)
        try:
            row = con.execute(
                "SELECT players_ever FROM server_state WHERE ip_port=?",
                (ip_port,)).fetchone()
        finally:
            con.close()
        if not row:
            return []
        return scanner._decode_player_list(row[0])
    except Exception:
        return []


def cmd_op_finder(spec, continue_after_op=False, commands=None):
    """Check which names have gamemode-switcher permission on a cracked server."""
    def emit(event):
        print(json.dumps(event, separators=(",", ":")), flush=True)

    try:
        address = str(spec[0] or "").strip()
        host, port = scanner.split_host_port(address)
        tokens = spec[1:]
        if tokens:
            names = [
                part.strip()
                for token in tokens
                for part in str(token or "").split(",")
                if part.strip()
            ]
        else:
            names = _op_finder_db_names(address)
            if not names:
                emit({"event": "done", "ok": False,
                      "error": f"No seen names in the local DB for {address}",
                      "results": {}})
                return 1
    except Exception as exc:
        emit({"event": "done", "ok": False,
              "error": f"Invalid --op-finder arguments: {exc}",
              "results": {}})
        return 2
    try:
        result = scanner.find_ops(
            host, port, names,
            on_status=lambda message: emit(
                {"event": "status", "message": message}),
            on_result=lambda name, outcome, message: emit(
                {"event": "result", "name": name, "outcome": outcome,
                 "message": message or ""}),
            stop_event=_CLI_STOP,
            stop_on_op=not continue_after_op,
            commands=commands or [],
        )
    except Exception as exc:
        result = {"ok": False, "error": str(exc), "results": {}}
    emit({"event": "done", "ok": bool(result.get("ok")),
          "error": result.get("error", ""),
          "results": result.get("results", {})})
    return 0 if result.get("ok") else 1


def cmd_seen_coords(spec):
    """Log in as each seen name and print its initial coordinates as JSON lines."""
    def emit(event):
        print(json.dumps(event, separators=(",", ":")), flush=True)

    try:
        address = str(spec[0] or "").strip()
        host, port = scanner.split_host_port(address)
        tokens = spec[1:]
        if tokens:
            names = [
                part.strip()
                for token in tokens
                for part in str(token or "").split(",")
                if part.strip()
            ]
        else:
            names = _op_finder_db_names(address)
            if not names:
                raise ValueError(
                    f"No seen names in the local DB for {address}")
    except Exception as exc:
        emit({"event": "done", "ok": False,
              "error": f"Invalid --seen-coords arguments: {exc}",
              "results": {}})
        return 2
    try:
        result = scanner.find_coords(
            host, port, names,
            on_status=lambda message: emit(
                {"event": "status", "message": message}),
            on_result=lambda name, outcome, message: emit(
                {"event": "result", "name": name, "outcome": outcome,
                 "message": message or ""}),
            stop_event=_CLI_STOP,
        )
    except Exception as exc:
        result = {"ok": False, "error": str(exc), "results": {}}
    emit({"event": "done", "ok": bool(result.get("ok")),
          "error": result.get("error", ""),
          "results": result.get("results", {})})
    return 0 if result.get("ok") else 1


def cmd_whitelist_loop(args):
    """Run the slow whitelist filler loop. Returns exit code."""
    try:
        import continuous
    except Exception as exc:
        print(f"error: could not load whitelist loop: {exc}")
        return 1
    sync_every = getattr(args, "sync_every", None)
    if sync_every is None:
        sync_every = continuous.DEFAULT_SYNC_EVERY
    return continuous.run_whitelist_loop(
        interval=getattr(args, "whitelist_interval", 5.0),
        sync_every=sync_every,
        stop_event=_CLI_STOP,
        max_checks=getattr(args, "rounds", None))


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="mcscan",
        description="Headless Minecraft server scanner (shares the "
                    "GUI's code; Qt never required).")
    parser.add_argument(
        "--init-db", nargs=2, metavar=("URL", "TOKEN"), default=None,
        help="save shared-DB URL and token to netdb.json")
    parser.add_argument(
        "--import-prism", nargs="?", const="",
        default=None, metavar="ACCOUNTS_JSON",
        help="import Prism Launcher accounts.json into mc_accounts.json; "
             "accepts one or more comma-separated paths. With no value, "
             "tries: %s" % ", ".join(scanner.PRISM_ACCOUNTS_PATHS))
    parser.add_argument(
        "--sync", action="store_true",
        help="sync the shared DB using creds in netdb.json")
    parser.add_argument(
        "--sync-upload-only", action="store_true",
        help="with --sync: publish local changes but do not download shared "
             "sighting history, notes, or current/seen player names "
             "(much faster; server rows still sync). Local viewer history/"
             "names are not refreshed")
    parser.add_argument(
        "--download-db", action="store_true",
        help="replace the local servers.db and notes.db with the full latest "
             "shared DBs and update netdb.json's seq watermarks")
    parser.add_argument(
        "--vacuum-db", action="store_true",
        help="compact the local servers.db (can take a while on SD cards; "
             "run it when not scanning/syncing)")
    parser.add_argument(
        "--dedupe", action="store_true",
        help="merge same-host duplicate ports (same MOTD/version/protocol) "
             "and compact servers.db")

    parser.add_argument(
        "--prune-activity", "--prune-history", dest="prune_activity",
        action="store_true",
        help="thin activity sightings by age (5m/15m/30m/1h/3h), "
             "then VACUUM to reclaim space; players_ever is kept")
    parser.add_argument(
        "--scan", nargs="+", metavar="TARGET", dest="targets",
        help="scan targets (same syntax as the GUI box): IPs, CIDRs, "
             "ranges (a-b), ASNs, hostnames")
    parser.add_argument(
        "--recheck-whitelist", nargs="+", metavar="IP:PORT", default=None,
        help="probe whitelist status for these servers and update the DB "
             "(same probes as the GUI's Check Whitelist; rate-limited "
             "accounts cool down for %d seconds)" % scanner.WHITELIST_ACCOUNT_COOLDOWN)
    parser.add_argument(
        "--set-whitelist", nargs=2, metavar=("IP:PORT", "LABEL"), default=None,
        help="store a whitelist verdict observed from a real client join")
    parser.add_argument(
        "--recheck-cracked", nargs="+", metavar="IP:PORT", default=None,
        help="probe cracked/online mode using the minimal login handshake "
             "as offline name 'karkat' (no Mojang auth) and update the "
             "local DB")
    parser.add_argument(
        "--set-cracked", nargs=2, metavar=("IP:PORT", "LABEL"), default=None,
        help="store a cracked verdict observed from a real client join "
             "(yes/no/unknown)")
    parser.add_argument(
        "--op-finder", nargs="+", metavar="IP:PORT [NAMES]",
        default=None,
        help="log in to a cracked server as each name and report which have "
             "gamemode-switcher permission; NAMES is optional and "
             "comma-separated (defaults to players_ever in the local DB); "
             "prints JSON lines and stops after the first OP by default, and "
             "stops immediately if an auth plugin blocks /list after the "
             "first join")
    parser.add_argument(
        "--op-finder-continue", action="store_true",
        help="with --op-finder: keep checking every name after finding an OP")
    parser.add_argument(
        "--op-finder-command", action="append", default=None, metavar="COMMAND",
        help="with --op-finder: chat command to run on the first OP account "
             "found; repeat for multiple commands")
    parser.add_argument(
        "--seen-coords", nargs="+", metavar="IP:PORT [NAMES]",
        default=None,
        help="log in as each seen name and print its initial coordinates as "
             "JSON lines; NAMES is optional and comma-separated (defaults to "
             "players_ever in the local DB)")
    parser.add_argument(
        "--rescan", nargs="+", metavar="IP:PORT", default=None,
        help="re-ping these servers and update the local DB (status ping "
             "only; no masscan and no shared-DB sync)")
    parser.add_argument(
        "--export", metavar="FILE",
        help="write the full local DB to FILE as CSV")
    parser.add_argument(
        "--continuous", action="store_true",
        help="run forever using the shared work queue from the configured "
             "DB server; requires netdb.json URL/token")
    parser.add_argument(
        "--local-continuous", action="store_true",
        help="run continuous mode entirely locally, with no shared work "
             "queue; can still sync results if netdb.json is configured")
    parser.add_argument(
        "--whitelist-loop", "--whitelist-continuous", dest="whitelist_loop",
        action="store_true",
        help="run forever, checking online DB servers whose whitelist status "
             "is still blank; cracked results start no timers, Mojang "
             "contacts are throttled per account/IP, and the loop waits for "
             "an account when all are cooling; syncs periodically")
    parser.add_argument(
        "--whitelist-interval", type=float,
        default=0.0, metavar="SECS",
        help="optional extra gap between whitelist probes in "
             "--whitelist-loop (default: 0; Mojang contacts have their own "
             "per-account and global throttles)")
    parser.add_argument(
        "--high-res", "--hi-res", dest="high_res", action="store_true",
        help="run the local continuous loop in full-DB rescan-focused "
             "mode: all due online servers plus a 10k offline-recovery sample "
             "are directly handshaked each round (5m cadence for players, "
             "30m for empty/offline; no direct-target cap or scan-duration "
             "cut-off)")
    parser.add_argument(
        "--revive-offline", action="store_true",
        help="continuously rescan known offline servers to bring them back "
             "online; uses the Python backend by default for reliable "
             "handshakes (override with --backend)")
    parser.add_argument(
        "--scan-duration", type=int, default=300, metavar="SECS",
        help="time box per scan round in --continuous/--revive-offline "
             "(default: 300)")
    parser.add_argument(
        "--sync-every", type=int, default=None, metavar="SECS",
        help="shared-DB sync cadence in --continuous, --revive-offline and "
             "--whitelist-loop (default: 300; --ramdb uploads after every "
             "batch unless set)")
    parser.add_argument(
        "--state-file", default="strategies.json", metavar="FILE",
        help="strategy score file for --continuous "
             "(default: strategies.json)")
    parser.add_argument(
        "--strategies", metavar="LIST", default=None,
        help="comma-separated strategies for --continuous: "
             "slash0,slash16a,slash16b,slash24a,slash24b,slash24c,"
             "slash32a,slash32b,slash32c")
    parser.add_argument(
        "--no-rescan", action="store_true",
        help="--continuous: skip rescan rounds entirely")
    parser.add_argument(
        "--no-cracked-recheck", action="store_true",
        help="--continuous: do not probe servers whose cracked/online state "
             "is still unknown")
    parser.add_argument(
        "--cracked-recheck", type=int, default=None, metavar="N",
        help="--continuous: max unknown cracked probes per round "
             "(default: %d; 0 disables)" % 100)
    parser.add_argument(
        "--rescan-every", type=int, default=None, metavar="N",
        help="--continuous: run one rescan round every N rounds "
             "(default: 2, alternating normal/rescan; 1 rescans every "
             "round)")
    parser.add_argument(
        "--force-block-rescan", action="store_true",
        help="--continuous: run up to 4096 /20 blocks every rescan round, "
             "even when exact server rescans are due")
    parser.add_argument(
        "--node-id", metavar="ID", default=None,
        help="--continuous: stable node id for shared work claims; default "
             "is stored in continuous_node_id next to --state-file")
    parser.add_argument(
        "--ramdb", action="store_true",
        help="--continuous: buffer findings in memory and upload them after "
             "each batch instead of writing to a local database (lower "
             "disk/SQLite overhead on slow systems)")
    parser.add_argument(
        "--rounds", type=int, default=None, metavar="N",
        help="--continuous/--revive-offline: stop after N rounds; "
             "--whitelist-loop: stop after N probes (testing)")
    parser.add_argument(
        "--backend", default="auto",
        choices=("auto", "masscan", "minescan", "python"),
        help="discovery backend (default: auto, masscan first)")
    parser.add_argument(
        "--ports", default="25565",
        help='ports to scan, e.g. "25565" or "25565,25566" (default: 25565); '
             'in --continuous this sets the broad-strategy ports '
             '(slash0/slash16*/slash24a)')
    parser.add_argument(
        "--rate", type=int, default=scanner.MASSCAN_DEFAULT_RATE,
        help="masscan packets/sec (default: %(default)s)")
    parser.add_argument(
        "--wait", type=int, default=scanner.MASSCAN_DEFAULT_WAIT,
        help="masscan post-scan wait seconds (default: %(default)s)")
    parser.add_argument(
        "--max-hosts", type=int, default=scanner.NETWORK_SCAN_MAX_HOSTS,
        help="Python-backend host cap (default: %(default)s)")
    args = parser.parse_args(argv)

    if not args.sync and args.targets is None and not args.export \
            and args.init_db is None and not args.continuous \
            and not args.local_continuous \
            and not args.whitelist_loop \
            and not args.high_res \
            and not args.revive_offline \
            and args.import_prism is None \
            and args.recheck_whitelist is None and args.set_whitelist is None \
            and args.recheck_cracked is None and args.set_cracked is None \
            and args.op_finder is None and args.seen_coords is None \
            and args.rescan is None \
            and not args.download_db and not args.vacuum_db \
            and not args.dedupe and not args.prune_activity:
        parser.print_help()
        return 2
    if args.whitelist_loop and (args.continuous or args.high_res
                                or args.local_continuous):
        print("error: --whitelist-loop cannot be combined with "
              "--continuous/--local-continuous/--high-res", flush=True)
        return 2
    if args.revive_offline and (args.continuous or args.high_res
                                or args.local_continuous
                                or args.whitelist_loop
                                or args.targets is not None):
        print("error: --revive-offline cannot be combined with "
              "--continuous/--local-continuous/--high-res/--whitelist-loop "
              "or a direct --scan target list", flush=True)
        return 2
    if args.ramdb and not args.continuous:
        print("error: --ramdb requires --continuous (shared queue mode)",
              flush=True)
        return 2
    install_signal_handlers()
    if not args.ramdb:
        try:
            scanner.init_server_db()
        except db_format.UnsupportedFormatError as exc:
            if not (args.download_db or args.init_db is not None
                    or args.import_prism is not None):
                print(f"error: {exc}", flush=True)
                return 2
            print(f"warning: {exc}; use --download-db to replace it", flush=True)
        except Exception as exc:
            print(f"warning: DB init failed: {exc}")
        try:
            scanner.init_notes_db()
        except Exception as exc:
            print(f"warning: notes DB init failed: {exc}")
    rc = 0
    try:
        if args.init_db is not None:
            rc = cmd_init_db(*args.init_db) or rc
        if args.import_prism is not None:
            rc = cmd_import_prism(args.import_prism) or rc
        if args.download_db:
            rc = cmd_download_db() or rc
        if args.vacuum_db:
            rc = cmd_vacuum_db() or rc
        if args.dedupe:
            rc = cmd_dedupe() or rc
        if args.prune_activity:
            rc = cmd_prune_activity() or rc
        if args.sync:
            rc = cmd_sync(args.sync_upload_only) or rc
        if args.recheck_whitelist is not None:
            rc = cmd_recheck_whitelist(args.recheck_whitelist) or rc
        if args.set_whitelist is not None:
            rc = cmd_set_whitelist(*args.set_whitelist) or rc
        if args.recheck_cracked is not None:
            rc = cmd_recheck_cracked(args.recheck_cracked) or rc
        if args.set_cracked is not None:
            rc = cmd_set_cracked(*args.set_cracked) or rc
        if args.op_finder is not None:
            rc = cmd_op_finder(
                args.op_finder,
                continue_after_op=args.op_finder_continue,
                commands=args.op_finder_command) or rc
        if args.seen_coords is not None:
            rc = cmd_seen_coords(args.seen_coords) or rc
        if args.rescan is not None:
            rc = cmd_rescan(args.rescan) or rc
        if (args.continuous or args.high_res or args.local_continuous
                or args.revive_offline):
            rc = cmd_continuous(args) or rc
        if args.whitelist_loop:
            rc = cmd_whitelist_loop(args) or rc
        if args.targets is not None:
            rc = cmd_scan(args) or rc
        if args.export:
            # --export runs even if a scan failed (rc preserved).
            rc = cmd_export(args.export) or rc
    finally:
        if _CLI_STOP.is_set():
            # Interrupted: don't let the interpreter's atexit hook join
            # worker threads (that is the classic "Ctrl+C hangs" path).
            try:
                sys.stdout.flush()
                sys.stderr.flush()
            except Exception:
                pass
            os._exit(rc or 130)
    return rc


if __name__ == "__main__":
    sys.exit(main())
