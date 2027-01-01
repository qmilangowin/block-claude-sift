# block-claude-sift

Scan your Mac or Windows PC for cached telemetry from the third-party **Sift Science** fraud tracker embedded in Claude Desktop and `claude.ai` (`s-cdn.anthropic.com`), block it safely via your `hosts` file, and verify that zero new beacons are sent.

> **Background:** Based on forensic cache evidence published in [DavidBellamy/claude-sift-beacon-evidence](https://github.com/DavidBellamy/claude-sift-beacon-evidence), Claude's web frontend (loaded by both browsers and the Electron-based Claude Desktop app) loads Sift Science via CNAME cloaking (`s-cdn.anthropic.com` -> `b-0.hexagon-cdn.com`). Its 1x1 `.gif` page-view beacons send your Claude account UUID, ~78 hardware/browser fingerprint parameters, the page URL, and `document.title` (which can include plaintext chat titles when triggered on a `/chat/` page).

## What is (and isn't) affected

- **Affected:** Claude Desktop (macOS & Windows) and `claude.ai` in web browsers (Chrome, Brave, Edge, Arc, Firefox, etc.).
- **Not affected:** The standalone **Claude Code CLI** in your terminal (it does not bundle Sift; only the browser OAuth login page or using Claude Code inside the Claude Desktop UI touches `claude.ai`).

---

## Option A: Use without an AI agent (friends & family)

Requires **Python 3** (pre-installed on macOS; available from [python.org](https://www.python.org/downloads/) or Microsoft Store on Windows). The scanner script is **100% read-only**, makes **no network requests**, and **redacts sensitive IDs and private chat titles by default**.

### 1. Scan your machine

Download the latest zip from **Releases** (or clone this repo), unzip it, open a terminal in that folder, and run:

**macOS:**
```zsh
python3 scripts/scan_sift.py
```

**Windows (PowerShell):**
```powershell
py scripts/scan_sift.py
```

*(To see unredacted custom titles locally on your own machine, add `--show-titles`.)*

### 2. Block `s-cdn.anthropic.com` (IPv4 + IPv6)

This blocks **only** Anthropic's cloaked Sift subdomain so banking and shopping websites that use Sift directly keep working normally.

**macOS (Terminal — prompts for your Mac password):**
```zsh
printf '\n# Block Sift Science tracker on Claude\n0.0.0.0 s-cdn.anthropic.com\n:: s-cdn.anthropic.com\n' | sudo tee -a /etc/hosts
sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder && dscacheutil -q host -a name s-cdn.anthropic.com
```
Confirm you see `0.0.0.0` and `::`.

**Windows (PowerShell — Run as Administrator):**
```powershell
Add-Content -Path "$env:SystemRoot\System32\drivers\etc\hosts" -Value "`r`n# Block Sift Science tracker on Claude`r`n0.0.0.0 s-cdn.anthropic.com`r`n:: s-cdn.anthropic.com"
ipconfig /flushdns; Resolve-DnsName s-cdn.anthropic.com
```
Confirm you see `0.0.0.0` and `::`.

### 3. Restart Claude Desktop and verify

1. Fully quit Claude Desktop (`Cmd + Q` on macOS, or right-click the system tray icon -> Quit on Windows).
2. Reopen Claude Desktop and browse/chat normally.
3. Run the post-block verification check using the UTC time right after Step 2 (replace the timestamp below):

```zsh
python3 scripts/scan_sift.py --since 2027-01-01T13:02:00Z
```

You should see new cache files written by Claude Desktop, **0** new Sift beacons, **0** new Sift JS downloads, and **0** fallback Sift domains.

### 4. Undo / Rollback

If anything ever stops working (or Anthropic removes the tracker):

**macOS:**
```zsh
sudo sed -i '' '/# Block Sift Science tracker on Claude/d; /s-cdn\.anthropic\.com/d' /etc/hosts && sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder
```

**Windows (PowerShell — Run as Administrator):**
```powershell
$h = "$env:SystemRoot\System32\drivers\etc\hosts"; (Get-Content $h) | Where-Object { $_ -notmatch 's-cdn\.anthropic\.com|# Block Sift Science tracker on Claude' } | Set-Content $h; ipconfig /flushdns
```

---

## Option B: Install as an AI Agent Skill

Compatible with **Antigravity**, **Claude Code**, **Codex**, and **Cursor**.

Download and unzip into your skills directory:

- **Antigravity / Codex / Universal:** `~/.agents/skills/block-claude-sift/`
- **Claude Code:** `~/.claude/skills/block-claude-sift/`

Then ask your agent: *"Run `block-claude-sift` to check my laptop for Claude's Sift tracker and help me block it."*

---

## Disclaimer & Legal Notices

- **Non-affiliation & Trademarks:** This repository is an independent community utility and is not affiliated with, endorsed by, sponsored by, or supported by Anthropic, PBC or Sift Science, Inc. *Claude*, *Claude Code*, and *Anthropic* are trademarks of Anthropic, PBC, referenced strictly for identification and compatibility.
- **EU Text and Data Mining (TDM) Opt-Out:** Pursuant to **Article 4(3) of Directive (EU) 2019/790** (the EU Digital Single Market Copyright Directive), the author expressly reserves all rights against automated text and data mining (TDM), web scraping, and machine-learning/AI model training on the contents of this repository — including by Anthropic, PBC, its crawlers, and other AI training pipelines. Human use, inspection, and sharing of this tool remain freely permitted.
