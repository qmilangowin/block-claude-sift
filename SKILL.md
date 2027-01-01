---
name: block-claude-sift
description: >-
  Scan local Claude Desktop and browser caches on macOS or Windows for the
  CNAME-cloaked Sift Science tracker (s-cdn.anthropic.com), guide the user to
  block it via the hosts file, verify zero new beacons after restarting Claude
  Desktop, and provide a clean rollback. Use when a user asks to check for,
  audit, or block Anthropic's Sift Science tracker.
---

# Block Claude Sift Tracker (`s-cdn.anthropic.com`)

Audit whether the CNAME-cloaked third-party fraud tracker **Sift Science**
(`s-cdn.anthropic.com` -> `b-0.hexagon-cdn.com`) has cached telemetry beacons
from Claude Desktop or `claude.ai` browser sessions, then guide the user to
block it cleanly via their system `hosts` file and verify that the block works
without breaking Claude Desktop.

## Scope & Safety Rules

- **Strictly read-only automation:** The bundled scanner never edits `hosts`,
  never deletes cache files, and never makes network requests.
- **Privacy first:** Keep `--show-titles` OFF by default so private chat titles,
  account UUIDs, and chat UUIDs are redacted. Only pass `--show-titles` if the
  user explicitly asks to view their own cached titles locally.
- **Narrow block only:** Block **only** `s-cdn.anthropic.com` (IPv4 `0.0.0.0`
  and IPv6 `::`). Do **not** block `sift.com` or `siftscience.com` globally,
  which can break legitimate banking or e-commerce checkouts.
- **Never edit `hosts` silently:** Modifying `hosts` requires administrator
  privileges (`sudo` / elevated PowerShell). Always give the user exact,
  single-line, copy-paste-safe commands (never heredocs, which break when
  indented on copy-paste) and wait for confirmation.

---

## Step 1: Scan Local Caches

Run the bundled Python 3 scanner (stdlib only, works on macOS and Windows):

```bash
python3 ./scripts/scan_sift.py --json
```

*(On Windows, use `py ./scripts/scan_sift.py --json` or `python ./scripts/scan_sift.py --json`. On macOS, if running inside a sandbox that blocks `~/Library/Application Support/Claude`, re-run with permission to read that directory.)*

Report clearly to the user:

1. **Summary table by app** (Claude Desktop, Chrome, Brave, Edge, Arc, Vivaldi,
   Firefox, Safari, Claude Code CLI caches):
   - Cached `s-cdn.anthropic.com/images/*.gif` beacon count and date range
   - Cached `s-cdn.anthropic.com/js/s-*.js` / `s.js` count
   - Embedded `Sift Science, Inc.` / `b-0.hexagon-cdn.com` TLS cert count
   - Whether any `/chat/<UUID>` URLs or custom/private chat titles were found
2. **Rolling-cache caveat:** Chromium/Electron disk caches evict older entries.
   If `chat_url_beacon_count` is `0`, clarify that this reflects only the
   currently retained cache window — not proof that earlier chats were never
   sent.
3. **Claude Code CLI note:** Standalone `claude` CLI in the terminal does not
   bundle Sift (Sift is a browser DOM script in the `claude.ai` frontend). The
   only indirect touchpoints are browser OAuth login (`claude.ai/oauth/authorize`)
   and using Claude Code inside Claude Desktop's UI.
4. **Current `hosts` block status** from `hosts_block`.

If `s-cdn.anthropic.com` is already blocked for both IPv4 and IPv6, skip to
Step 3 (Verify) or offer Rollback (Step 4).

---

## Step 2: Guide the User to Block `s-cdn.anthropic.com`

Ask the user if they want to block `s-cdn.anthropic.com`, then provide the
single-line commands for their OS.

### macOS (Terminal)

1. Add IPv4 + IPv6 block entries to `/etc/hosts` (prompts for Mac password):

```zsh
printf '\n# Block Sift Science tracker on Claude\n0.0.0.0 s-cdn.anthropic.com\n:: s-cdn.anthropic.com\n' | sudo tee -a /etc/hosts
```

2. Flush DNS cache and confirm resolution:

```zsh
sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder && dscacheutil -q host -a name s-cdn.anthropic.com
```

Expected output includes `ip_address: 0.0.0.0` and `ipv6_address: ::`.

### Windows (PowerShell — Run as Administrator)

1. Add IPv4 + IPv6 block entries to `C:\Windows\System32\drivers\etc\hosts`:

```powershell
Add-Content -Path "$env:SystemRoot\System32\drivers\etc\hosts" -Value "`r`n# Block Sift Science tracker on Claude`r`n0.0.0.0 s-cdn.anthropic.com`r`n:: s-cdn.anthropic.com"
```

2. Flush DNS cache and confirm resolution:

```powershell
ipconfig /flushdns; Resolve-DnsName s-cdn.anthropic.com
```

Expected output returns `0.0.0.0` and `::`.

---

## Step 3: Restart Claude Desktop and Verify

1. Record the current UTC timestamp (ISO-8601, e.g. `2027-01-01T13:02:00Z`).
2. Instruct the user to **fully quit** Claude Desktop (`Cmd + Q` on macOS; right-click tray icon -> Quit on Windows) so existing QUIC/HTTP3 connections drop, then reopen it and use it normally (switch tabs, open a chat, send a quick message).
3. Run the post-block verification check:

```bash
python3 ./scripts/scan_sift.py --since <UTC_TIMESTAMP>
```

Confirm all four checks pass:
- `hosts_block`: `ipv4_blocked: true` and `ipv6_blocked: true`
- `post_since.new_cache_files > 0` (proves Claude Desktop wrote live traffic after restart)
- `post_since.new_sift_beacons == 0` and `post_since.new_sift_scripts == 0`
- `post_since.fallback_sift_hits == 0` (no fallback to `sift.com`, `siftscience`, `hexagon-cdn`, or `hexagon-analytics`)

---

## Step 4: Rollback (Unblock)

Always let the user know how to undo the change cleanly if anything breaks
(e.g. login/billing issues) or if Anthropic removes the tracker:

### macOS

```zsh
sudo sed -i '' '/# Block Sift Science tracker on Claude/d; /s-cdn\.anthropic\.com/d' /etc/hosts && sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder
```

### Windows (PowerShell — Run as Administrator)

```powershell
$h = "$env:SystemRoot\System32\drivers\etc\hosts"; (Get-Content $h) | Where-Object { $_ -notmatch 's-cdn\.anthropic\.com|# Block Sift Science tracker on Claude' } | Set-Content $h; ipconfig /flushdns
```
