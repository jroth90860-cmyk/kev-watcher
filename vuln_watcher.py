#!/usr/bin/env python3
"""vuln-watcher: daily summary of new, relevant vulnerabilities sent to Telegram.

Stage 1: CISA KEV catalog matched against installed dpkg packages and Docker images.
"""
import argparse
import fnmatch
import html
import json
import os
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"
ALIASES_FILE = BASE_DIR / "aliases.json"
STATE_FILE = BASE_DIR / "state.json"

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
TELEGRAM_API = "https://api.telegram.org"
HTTP_TIMEOUT = (10, 30)  # connect, read seconds
MAX_FEED_BYTES = 50 * 1024 * 1024
TELEGRAM_LIMIT = 4096
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
USER_AGENT = "vuln-watcher/1.0"


# ---------- config ----------

def load_env(path=ENV_FILE):
    """Parse a simple KEY=VALUE .env file. Missing file -> empty dict."""
    values = {}
    if not path.exists():
        return values
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def env_permissions_ok(path=ENV_FILE):
    """True if .env is absent or not readable by group/others."""
    if not path.exists():
        return True
    return stat.S_IMODE(path.stat().st_mode) & 0o077 == 0


# ---------- untrusted text ----------

def clean(text, limit=200):
    """Feed data is untrusted: coerce to str, drop control chars, cap length."""
    text = "" if text is None else str(text)
    text = "".join(ch for ch in text if ch.isprintable())
    return text[:limit]


def esc(text, limit=200):
    """Clean and escape for Telegram HTML parse mode."""
    return html.escape(clean(text, limit), quote=False)


# ---------- feeds ----------

class FeedError(Exception):
    pass


def fetch_json(url, session=None):
    """GET a URL and return parsed JSON, raising FeedError with a short reason."""
    get = (session or requests).get
    try:
        resp = get(url, timeout=HTTP_TIMEOUT, headers={"User-Agent": USER_AGENT}, stream=True)
        resp.raise_for_status()
        body = resp.raw.read(MAX_FEED_BYTES + 1, decode_content=True)
    except requests.Timeout:
        raise FeedError("timed out")
    except requests.HTTPError as e:
        raise FeedError(f"HTTP {e.response.status_code}")
    except requests.RequestException as e:
        raise FeedError(f"network error ({type(e).__name__})")
    if len(body) > MAX_FEED_BYTES:
        raise FeedError("response too large")
    try:
        return json.loads(body)
    except ValueError:
        raise FeedError("invalid JSON")


def parse_kev(data):
    """Validate KEV JSON and return a list of normalized entry dicts."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise FeedError("unexpected KEV format")
    entries = []
    for v in data["vulnerabilities"]:
        if not isinstance(v, dict):
            continue
        cve = clean(v.get("cveID"), 30)
        if not CVE_RE.match(cve):
            continue
        entries.append({
            "cve": cve,
            "vendor": clean(v.get("vendorProject")),
            "product": clean(v.get("product")),
            "name": clean(v.get("vulnerabilityName"), 300),
            "date_added": clean(v.get("dateAdded"), 10),
            "due": clean(v.get("dueDate"), 10),
            "ransomware": clean(v.get("knownRansomwareCampaignUse"), 20),
        })
    return entries


# ---------- inventory ----------

def run_cmd(args):
    """Run a fixed argv (never a shell). Returns stdout or None on any failure."""
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def parse_dpkg(output):
    pkgs = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            pkgs.append({"name": parts[0].split(":")[0], "version": parts[1], "source": "dpkg"})
    return pkgs


def parse_docker_image(ref):
    """'ghcr.io/org/app:1.2@sha256:..' -> ('app', '1.2')."""
    ref = ref.strip().split("@")[0]
    last = ref.rsplit("/", 1)[-1]
    name, _, tag = last.partition(":")
    return name, tag or "latest"


def parse_docker(output):
    seen, items = set(), []
    for line in output.splitlines():
        if not line.strip():
            continue
        name, tag = parse_docker_image(line)
        if (name, tag) not in seen:
            seen.add((name, tag))
            items.append({"name": name, "version": tag, "source": "docker"})
    return items


def get_inventory():
    out = run_cmd(["dpkg-query", "-W", "-f=${Package} ${Version}\n"])
    inventory = parse_dpkg(out) if out else []
    docker_out = run_cmd(["docker", "ps", "--format", "{{.Image}}"])  # None if no permission
    if docker_out:
        inventory += parse_docker(docker_out)
    return inventory, out is not None, docker_out is not None


# ---------- matching ----------

def normalize(text):
    """Lowercase and drop everything that isn't a letter or digit."""
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def load_aliases(path=ALIASES_FILE):
    """aliases.json: {"KEV product or vendor+product": ["pkg", "glob-*"]}. Keys starting with _ ignored."""
    if not path.exists():
        return {}
    raw = json.loads(path.read_text())
    return {normalize(k): [p.lower() for p in v] for k, v in raw.items()
            if not k.startswith("_") and isinstance(v, list)}


def match_kev(entries, inventory, aliases):
    """Match KEV entries to installed packages. This is the only matching logic.

    A KEV entry matches an installed item when either:
      - normalize(product) or normalize(vendor + product) equals normalize(package name), or
      - one of those keys is in the alias map and the package name matches an alias
        pattern (case-insensitive, shell-style globs allowed).
    Returns one dict per matched CVE with the list of matched packages.
    """
    by_norm = {}
    for item in inventory:
        by_norm.setdefault(normalize(item["name"]), []).append(item)

    matches = []
    for e in entries:
        keys = {normalize(e["product"]), normalize(e["vendor"] + e["product"])} - {""}
        hits = []
        for k in keys:
            hits += by_norm.get(k, [])
            for pattern in aliases.get(k, []):
                hits += [i for i in inventory if fnmatch.fnmatchcase(i["name"].lower(), pattern)]
        unique = list({(i["name"], i["version"], i["source"]): i for i in hits}.values())
        if unique:
            matches.append({**e, "packages": sorted(unique, key=lambda i: i["name"])})
    return matches


# ---------- state / dedupe ----------

def load_state(path=STATE_FILE):
    try:
        data = json.loads(path.read_text())
        if isinstance(data, dict) and isinstance(data.get("seen_kev"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"seen_kev": {}}


def save_state(state, path=STATE_FILE):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True))
    os.replace(tmp, path)


def filter_new(matches, state):
    return [m for m in matches if m["cve"] not in state["seen_kev"]]


def mark_seen(matches, state, today):
    for m in matches:
        state["seen_kev"].setdefault(m["cve"], today)


# ---------- message ----------

def display_product(vendor, product):
    """'Sudo'/'Sudo' -> 'Sudo'; 'GNU'/'GNU Bash' -> 'GNU Bash'; 'Linux'/'Kernel' -> 'Linux Kernel'."""
    if normalize(product).startswith(normalize(vendor)):
        return product
    return f"{vendor} {product}"


def primary_package(pkgs, kernel_release=None):
    """Prefer the running kernel's image so the line shows what is actually booted."""
    if kernel_release:
        for p in pkgs:
            if p["name"].endswith(kernel_release):
                return p
    return pkgs[0]


def format_kev_item(m, kernel_release=None):
    pkgs = m["packages"]
    first = primary_package(pkgs, kernel_release)
    pkg_txt = f"{esc(first['name'])} {esc(first['version'], 60)}"
    if first["source"] == "docker":
        pkg_txt += " (docker)"
    if len(pkgs) > 1:
        pkg_txt += f" +{len(pkgs) - 1} more"
    line = (f"• <b>{esc(m['cve'])}</b> — {esc(display_product(m['vendor'], m['product']), 120)}\n"
            f"  possible match: {pkg_txt}")
    if m["due"]:
        line += f"\n  KEV due {esc(m['due'])}"
    if m["ransomware"].lower() == "known":
        line += " · ransomware"
    return line


def truncate_items(header, items, footer, limit=TELEGRAM_LIMIT):
    """Join items under a header, dropping trailing items to fit Telegram's limit."""
    for n in range(len(items), -1, -1):
        rest = len(items) - n
        tail = [f"…and {rest} more"] if rest else []
        text = "\n".join([header, *items[:n], *tail, footer]).strip()
        if len(text) <= limit:
            return text
    return header[:limit]


def build_message(new_matches, errors, today, kernel_release=None):
    """Return the message text, or None if there is nothing to report."""
    if not new_matches and not errors:
        return None
    header = [f"<b>vuln-watcher {esc(today)}</b>"]
    for err in errors:
        header.append(f"⚠️ {esc(err)}")
    items = []
    if new_matches:
        header.append(f"\n<b>Actively exploited (KEV)</b> — {len(new_matches)} new possible match(es)")
        items = [format_kev_item(m, kernel_release) for m in new_matches]
    footer = "\n<i>Name-based matches: verify the package is actually affected.</i>" if new_matches else ""
    return truncate_items("\n".join(header), items, footer)


def sort_matches(matches):
    """Stage 1: newest KEV additions first."""
    return sorted(matches, key=lambda m: (m["date_added"], m["cve"]), reverse=True)


# ---------- telegram ----------

def send_telegram(token, chat_id, text):
    """Send a message. Errors are reported without the URL (it contains the token)."""
    url = f"{TELEGRAM_API}/bot{token}/sendMessage"
    payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
               "disable_web_page_preview": True}
    try:
        resp = requests.post(url, json=payload, timeout=HTTP_TIMEOUT)
    except requests.RequestException as e:
        raise RuntimeError(f"Telegram send failed: {type(e).__name__}") from None
    if resp.status_code != 200:
        desc = ""
        try:
            desc = clean(resp.json().get("description"), 200)
        except ValueError:
            pass
        raise RuntimeError(f"Telegram send failed: HTTP {resp.status_code} {desc}".strip())


# ---------- main ----------

def main(argv=None):
    parser = argparse.ArgumentParser(description="Daily vulnerability summary to Telegram.")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the message instead of sending; do not update state")
    args = parser.parse_args(argv)

    if not env_permissions_ok():
        msg = ".env is readable by group/others; run: chmod 600 .env"
        if not args.dry_run:
            print(f"error: {msg}", file=sys.stderr)
            return 2
        print(f"warning: {msg}", file=sys.stderr)

    env = load_env()
    token = env.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = env.get("TELEGRAM_CHAT_ID", "")
    if not args.dry_run and not (token and chat_id):
        print("error: TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must be set in .env", file=sys.stderr)
        return 2

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    errors = []

    inventory, dpkg_ok, docker_ok = get_inventory()
    if not dpkg_ok:
        errors.append("dpkg-query failed; package inventory empty")
    if not docker_ok:
        print("note: docker not readable, skipping container images", file=sys.stderr)

    try:
        entries = parse_kev(fetch_json(KEV_URL))
    except FeedError as e:
        entries = []
        errors.append(f"CISA KEV feed unavailable: {e}")

    aliases = load_aliases()
    matches = match_kev(entries, inventory, aliases)
    state = load_state()
    new = sort_matches(filter_new(matches, state))
    print(f"note: {len(inventory)} installed items, {len(entries)} KEV entries, "
          f"{len(matches)} matches, {len(new)} new", file=sys.stderr)

    text = build_message(new, errors, today, os.uname().release)
    if text is None:
        print("nothing new; no message sent", file=sys.stderr)
        return 0

    if args.dry_run:
        print(text)
        return 0

    try:
        send_telegram(token, chat_id, text)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    mark_seen(new, state, today)
    save_state(state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
