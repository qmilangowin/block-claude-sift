#!/usr/bin/env python3
"""Read-only scanner and post-block verifier for Sift Science (s-cdn.anthropic.com)
telemetry in Claude Desktop and browser caches on macOS and Windows.

Privacy defaults:
- Never modifies files, never deletes caches, never makes network requests.
- Redacts account UUIDs, session IDs, chat UUIDs, and custom page/chat titles by default.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import sys
import urllib.parse
import zlib
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SIFT_HOST = "s-cdn.anthropic.com"
SIFT_PATTERNS = (
    b"s-cdn.anthropic.com",
    b"siftscience",
    b"sift.com",
    b"hexagon-cdn",
    b"hexagon-analytics",
)
URL_RE = re.compile(rb"https?://s-cdn\.anthropic\.com[^\x00-\x20\"<>\\]+")
ANY_URL_RE = re.compile(rb"https?://([a-zA-Z0-9.-]+)([^\x00-\x20\"<>\\]*)")
DATE_RE = re.compile(rb"(?i)date:\s*([^\r\n\x00]{10,40})")
UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I
)

MAX_FILE_BYTES = 20 * 1024 * 1024

STANDARD_TITLES = {
    "",
    "Claude",
    "Claude Desktop",
    "Claude in Chrome",
    "Projects - Claude",
    "Artifacts - Claude",
    "Your library - Claude",
    "New session - Claude",
    "New chat - Claude",
    "Scheduled tasks - Claude",
    "Scheduled Tasks - Claude",
    "Chats - Claude",
    "Settings - Claude",
    "Log in - Claude",
    "Sign in - Claude",
    "Sign in or create an account | Claude.ai",
}


def fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mask_uuids(text: str) -> str:
    return UUID_RE.sub("<UUID>", text)


def parse_iso_utc(raw: str) -> float:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def hosts_file_path() -> Path:
    if platform.system() == "Windows":
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        return Path(system_root) / "System32" / "drivers" / "etc" / "hosts"
    return Path("/etc/hosts")


def check_hosts_block() -> dict[str, Any]:
    hpath = hosts_file_path()
    result: dict[str, Any] = {
        "path": str(hpath),
        "readable": False,
        "ipv4_blocked": False,
        "ipv6_blocked": False,
        "matching_lines": [],
    }
    try:
        lines = hpath.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        result["error"] = str(exc)
        return result

    result["readable"] = True
    for raw in lines:
        stripped = raw.split("#", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 2:
            continue
        ip, hosts = parts[0], [h.lower() for h in parts[1:]]
        if SIFT_HOST in hosts:
            result["matching_lines"].append(stripped)
            if ip in ("0.0.0.0", "127.0.0.1"):
                result["ipv4_blocked"] = True
            if ip in ("::", "::0", "::1", "0:0:0:0:0:0:0:0"):
                result["ipv6_blocked"] = True
    return result


def discover_targets() -> list[tuple[str, str, list[Path]]]:
    """Return list of (app_name, kind, [paths_to_scan])."""
    system = platform.system()
    home = Path.home()
    targets: list[tuple[str, str, list[Path]]] = []

    if system == "Darwin":
        claude_base = home / "Library" / "Application Support" / "Claude"
        claude_cache = claude_base / "Cache" / "Cache_Data"
        if not claude_cache.exists():
            claude_cache = claude_base / "Cache.noindex" / "Cache_Data"
        targets.append(("Claude Desktop", "claude_desktop", [claude_cache]))

        caches = home / "Library" / "Caches"
        targets.extend(
            [
                ("Google Chrome", "browser", [caches / "Google" / "Chrome"]),
                ("Brave", "browser", [caches / "BraveSoftware" / "Brave-Browser"]),
                ("Microsoft Edge", "browser", [caches / "Microsoft Edge"]),
                ("Arc", "browser", [caches / "Arc"]),
                ("Vivaldi", "browser", [caches / "Vivaldi"]),
                ("Firefox", "browser", [caches / "Firefox"]),
                ("Safari", "browser", [caches / "com.apple.Safari"]),
                (
                    "Claude Code CLI (caches)",
                    "claude_cli",
                    [
                        home / ".claude" / "cache",
                        home / ".claude" / "telemetry",
                        home / ".claude" / "statsig",
                        caches / "claude-cli-nodejs",
                    ],
                ),
            ]
        )
    elif system == "Windows":
        appdata = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
        local = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
        targets.append(
            ("Claude Desktop", "claude_desktop", [appdata / "Claude" / "Cache" / "Cache_Data"])
        )

        def chromium_cache_dirs(user_data: Path) -> list[Path]:
            found: list[Path] = []
            if not user_data.exists():
                return found
            try:
                for entry in user_data.iterdir():
                    if not entry.is_dir():
                        continue
                    for sub in (entry / "Cache" / "Cache_Data", entry / "Code Cache" / "js"):
                        if sub.exists():
                            found.append(sub)
            except OSError:
                pass
            return found

        def firefox_cache_dirs(profiles_root: Path) -> list[Path]:
            found: list[Path] = []
            if not profiles_root.exists():
                return found
            try:
                for entry in profiles_root.iterdir():
                    c2 = entry / "cache2" / "entries"
                    if c2.exists():
                        found.append(c2)
            except OSError:
                pass
            return found

        targets.extend(
            [
                ("Google Chrome", "browser", chromium_cache_dirs(local / "Google" / "Chrome" / "User Data")),
                ("Microsoft Edge", "browser", chromium_cache_dirs(local / "Microsoft" / "Edge" / "User Data")),
                ("Brave", "browser", chromium_cache_dirs(local / "BraveSoftware" / "Brave-Browser" / "User Data")),
                ("Vivaldi", "browser", chromium_cache_dirs(local / "Vivaldi" / "User Data")),
                ("Firefox", "browser", firefox_cache_dirs(local / "Mozilla" / "Firefox" / "Profiles")),
                (
                    "Claude Code CLI (caches)",
                    "claude_cli",
                    [
                        home / ".claude" / "cache",
                        home / ".claude" / "telemetry",
                        home / ".claude" / "statsig",
                        local / "claude-cli-nodejs",
                    ],
                ),
            ]
        )
    else:
        config = home / ".config"
        cache = home / ".cache"
        targets.extend(
            [
                ("Claude Desktop", "claude_desktop", [config / "Claude" / "Cache" / "Cache_Data"]),
                ("Google Chrome", "browser", [cache / "google-chrome"]),
                ("Chromium", "browser", [cache / "chromium"]),
                ("Brave", "browser", [cache / "BraveSoftware" / "Brave-Browser"]),
                ("Firefox", "browser", [cache / "mozilla" / "firefox"]),
                (
                    "Claude Code CLI (caches)",
                    "claude_cli",
                    [home / ".claude" / "cache", home / ".claude" / "telemetry", home / ".claude" / "statsig"],
                ),
            ]
        )

    return targets


def inspect_script_payload(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"gzip_decompressed": False, "contains_fingerprint": False, "contains_hexagon": False}
    gz_pos = data.find(b"\x1f\x8b\x08")
    if gz_pos == -1:
        return info
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data[gz_pos:]).decode("utf-8", "replace")
        info["gzip_decompressed"] = True
        info["decompressed_bytes"] = len(dec)
        info["contains_fingerprint"] = "fingerprint" in dec.lower()
        info["contains_hexagon"] = "hexagon" in dec.lower()
    except Exception:
        pass
    return info


def scan_target(
    name: str,
    kind: str,
    paths: list[Path],
    show_titles: bool = False,
    since_ts: float | None = None,
) -> dict[str, Any]:
    existing_paths = []
    unreadable_paths = []
    for p in paths:
        try:
            if p.exists():
                existing_paths.append(p)
        except PermissionError as exc:
            unreadable_paths.append({"path": str(p), "error": str(exc)})
        except OSError:
            pass

    report: dict[str, Any] = {
        "app": name,
        "kind": kind,
        "paths_scanned": [str(p) for p in existing_paths],
        "unreadable_paths": unreadable_paths,
        "files_scanned": 0,
        "beacon_count": 0,
        "script_count": 0,
        "other_sift_ref_count": 0,
        "sift_tls_cert_files": 0,
        "chat_url_beacon_count": 0,
        "custom_title_beacon_count": 0,
        "earliest_beacon_utc": None,
        "latest_beacon_utc": None,
        "page_url_patterns": {},
        "beacons": [],
        "scripts": [],
    }

    if since_ts is not None:
        report["post_since"] = {
            "since_utc": fmt_ts(since_ts),
            "new_cache_files": 0,
            "new_sift_beacons": 0,
            "new_sift_scripts": 0,
            "fallback_sift_hits": 0,
            "contacted_hosts": [],
        }

    if not existing_paths:
        return report

    seen_real: set[str] = set()
    page_url_counts: Counter[str] = Counter()
    beacon_mtimes: list[float] = []
    post_hosts: set[str] = set()

    for base in existing_paths:
        try:
            resolved = str(base.resolve())
        except OSError:
            resolved = str(base)
        if resolved in seen_real:
            continue
        seen_real.add(resolved)

        try:
            walker = os.walk(base)
            for root, _dirs, files in walker:
                for fname in files:
                    fpath = Path(root) / fname
                    if fpath.is_symlink():
                        continue
                    try:
                        st = fpath.stat()
                        if st.st_size == 0 or st.st_size > MAX_FILE_BYTES:
                            continue
                        data = fpath.read_bytes()
                    except PermissionError as exc:
                        unreadable_paths.append({"path": str(fpath), "error": str(exc)})
                        continue
                    except OSError:
                        continue

                    report["files_scanned"] += 1

                    # Post-block verification tracking
                    if since_ts is not None and st.st_mtime >= since_ts:
                        report["post_since"]["new_cache_files"] += 1
                        key_match = ANY_URL_RE.search(data[:512])
                        if key_match:
                            host = key_match.group(1).decode("ascii", "replace").lower()
                            post_hosts.add(host)
                            full_key = key_match.group(0).lower()
                            if any(pat in full_key for pat in SIFT_PATTERNS):
                                if b"s-cdn.anthropic.com/images/" in full_key:
                                    report["post_since"]["new_sift_beacons"] += 1
                                elif b"s-cdn.anthropic.com/" in full_key and full_key.endswith(b".js"):
                                    report["post_since"]["new_sift_scripts"] += 1
                                else:
                                    report["post_since"]["fallback_sift_hits"] += 1

                    if b"s-cdn.anthropic.com" not in data:
                        continue

                    has_sift_cert = b"Sift Science, Inc." in data and b"hexagon-cdn" in data
                    if has_sift_cert:
                        report["sift_tls_cert_files"] += 1

                    urls = sorted(set(u.decode("utf-8", "replace") for u in URL_RE.findall(data)))
                    if not urls:
                        report["other_sift_ref_count"] += 1
                        continue

                    for u in urls:
                        parsed = urllib.parse.urlsplit(u)
                        if parsed.path.endswith(".gif"):
                            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                            page_u = qs.get("u", [""])[0]
                            title = qs.get("t", [""])[0]
                            ref = qs.get("rf", [""])[0]
                            ui = qs.get("ui", [""])[0]
                            http_dates = DATE_RE.findall(data)

                            masked_u = mask_uuids(page_u.split("?")[0])
                            if masked_u:
                                page_url_counts[masked_u] += 1

                            is_chat = "/chat/" in page_u or "/chat/" in ref
                            is_custom_title = title.strip() not in STANDARD_TITLES
                            if is_chat:
                                report["chat_url_beacon_count"] += 1
                            if is_custom_title:
                                report["custom_title_beacon_count"] += 1

                            beacon_mtimes.append(st.st_mtime)
                            report["beacon_count"] += 1

                            entry: dict[str, Any] = {
                                "file": str(fpath),
                                "mtime_utc": fmt_ts(st.st_mtime),
                                "http_date": http_dates[0].decode("ascii", "replace") if http_dates else None,
                                "beacon_path": parsed.path,
                                "param_count": len(qs),
                                "has_account_uuid": bool(UUID_RE.fullmatch(ui)),
                                "has_sift_tls_cert": has_sift_cert,
                                "page_url": masked_u,
                                "is_chat_url": is_chat,
                                "is_custom_title": is_custom_title,
                                "title": title if (not is_custom_title or show_titles) else f"<REDACTED len={len(title)}>",
                            }
                            report["beacons"].append(entry)
                        elif parsed.path.endswith(".js"):
                            report["script_count"] += 1
                            sinfo = inspect_script_payload(data)
                            report["scripts"].append(
                                {
                                    "file": str(fpath),
                                    "mtime_utc": fmt_ts(st.st_mtime),
                                    "url": u[:140],
                                    "has_sift_tls_cert": has_sift_cert,
                                    **sinfo,
                                }
                            )
                        else:
                            report["other_sift_ref_count"] += 1
        except PermissionError as exc:
            unreadable_paths.append({"path": str(base), "error": str(exc)})

    if beacon_mtimes:
        report["earliest_beacon_utc"] = fmt_ts(min(beacon_mtimes))
        report["latest_beacon_utc"] = fmt_ts(max(beacon_mtimes))
    report["page_url_patterns"] = dict(page_url_counts.most_common(20))
    report["beacons"].sort(key=lambda b: b["mtime_utc"])
    if since_ts is not None:
        report["post_since"]["contacted_hosts"] = sorted(post_hosts)

    return report


def print_human_report(summary: dict[str, Any], since_mode: bool) -> None:
    print(f"=== Claude Sift Science ({SIFT_HOST}) Scan ===")
    print(f"OS: {summary['os']}  |  Scanned at: {summary['scanned_at_utc']}")

    hosts = summary["hosts_block"]
    if not hosts["readable"]:
        print(f"Hosts file ({hosts['path']}): UNREADABLE ({hosts.get('error')})")
    elif hosts["ipv4_blocked"] and hosts["ipv6_blocked"]:
        print(f"Hosts block ({hosts['path']}): ACTIVE (IPv4 + IPv6 blocked)")
    elif hosts["ipv4_blocked"] or hosts["ipv6_blocked"]:
        print(
            f"Hosts block ({hosts['path']}): PARTIAL "
            f"(IPv4={hosts['ipv4_blocked']}, IPv6={hosts['ipv6_blocked']})"
        )
    else:
        print(f"Hosts block ({hosts['path']}): NOT BLOCKED")

    print()
    total_beacons = 0
    total_chat_beacons = 0
    total_custom_titles = 0
    total_cert_files = 0

    for r in summary["results"]:
        if not r["paths_scanned"] and not r["unreadable_paths"]:
            continue
        total_beacons += r["beacon_count"]
        total_chat_beacons += r["chat_url_beacon_count"]
        total_custom_titles += r["custom_title_beacon_count"]
        total_cert_files += r["sift_tls_cert_files"]

        print(f"[{r['app']}]")
        if r["unreadable_paths"]:
            for u in r["unreadable_paths"][:3]:
                print(f"  ! Unreadable: {u['path']} ({u['error']})")
        print(
            f"  Files scanned: {r['files_scanned']} | "
            f"Beacons (.gif): {r['beacon_count']} | "
            f"Sift JS: {r['script_count']} | "
            f"Sift TLS cert files: {r['sift_tls_cert_files']}"
        )
        if r["beacon_count"] > 0:
            print(f"  Beacon date range: {r['earliest_beacon_utc']} -> {r['latest_beacon_utc']}")
            print(
                f"  /chat/ URL beacons: {r['chat_url_beacon_count']} | "
                f"Custom/private titles: {r['custom_title_beacon_count']}"
            )
            if r["page_url_patterns"]:
                top_urls = ", ".join(f"{u} ({c})" for u, c in list(r["page_url_patterns"].items())[:6])
                print(f"  Captured URLs (UUIDs masked): {top_urls}")
        verified_js = [s for s in r["scripts"] if s.get("gzip_decompressed")]
        if verified_js:
            s = verified_js[0]
            markers = []
            if s.get("contains_fingerprint"):
                markers.append("FingerprintJS")
            if s.get("contains_hexagon"):
                markers.append("hexagon")
            marker_str = " + ".join(markers) if markers else "no markers"
            print(
                f"  Verified Sift JS: {s['url']} "
                f"(gzip -> {s.get('decompressed_bytes', 0):,} B; {marker_str} confirmed)"
            )
        if since_mode and "post_since" in r and r["kind"] == "claude_desktop":
            ps = r["post_since"]
            print(f"  Post-block check (since {ps['since_utc']}):")
            print(f"    New cache files written: {ps['new_cache_files']}")
            print(f"    New Sift beacons:        {ps['new_sift_beacons']}")
            print(f"    New Sift JS downloads:   {ps['new_sift_scripts']}")
            print(f"    Fallback Sift domains:   {ps['fallback_sift_hits']}")
            if ps["contacted_hosts"]:
                print(f"    Hosts contacted:         {', '.join(ps['contacted_hosts'])}")
        print()

    print("--- Summary ---")
    print(f"Total cached Sift beacons:     {total_beacons}")
    print(f"Beacons with /chat/ URLs:      {total_chat_beacons}")
    print(f"Beacons with custom titles:    {total_custom_titles}")
    print(f"Files with Sift Science cert:  {total_cert_files}")
    if total_beacons > 0 and total_chat_beacons == 0:
        print(
            "Note: Chromium/Electron caches are rolling caches that evict older entries. "
            "Zero /chat/ URLs in remaining cache does not guarantee none were sent earlier."
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only scan for Sift Science (s-cdn.anthropic.com) telemetry in Claude Desktop and browser caches."
    )
    parser.add_argument(
        "--since",
        metavar="ISO_UTC",
        help="Verify zero new Sift beacons/fallbacks after this UTC timestamp (e.g. 2027-01-01T13:02:00Z).",
    )
    parser.add_argument(
        "--show-titles",
        action="store_true",
        help="Show unredacted custom page/chat titles locally (off by default for privacy).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON.",
    )
    args = parser.parse_args()

    since_ts: float | None = None
    if args.since:
        try:
            since_ts = parse_iso_utc(args.since)
        except ValueError as exc:
            print(f"Invalid --since timestamp '{args.since}': {exc}", file=sys.stderr)
            return 2

    results = [
        scan_target(name, kind, paths, show_titles=args.show_titles, since_ts=since_ts)
        for name, kind, paths in discover_targets()
    ]

    summary = {
        "os": platform.system(),
        "scanned_at_utc": fmt_ts(datetime.now(tz=timezone.utc).timestamp()),
        "hosts_block": check_hosts_block(),
        "results": results,
    }

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print_human_report(summary, since_mode=since_ts is not None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
