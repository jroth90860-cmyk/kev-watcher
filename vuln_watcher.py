#!/usr/bin/env python3
"""vuln-watcher: daily summary of new, relevant vulnerabilities sent to Telegram.

Sources: CISA KEV catalog (name-matched to installed packages and Docker images, then
checked against Ubuntu's CVE OVAL data), pending Ubuntu security updates from the local
apt cache, and FIRST EPSS scores.
"""
import argparse
import bz2
import fnmatch
import html
import io
import json
import os
import re
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

import defusedxml
import defusedxml.ElementTree as SafeET
import requests

BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"
ALIASES_FILE = BASE_DIR / "aliases.json"
STATE_FILE = BASE_DIR / "state.json"
NVD_CACHE_FILE = BASE_DIR / "nvd_cache.json"
DEFAULT_DOCKER_IMAGES_FILE = Path("/var/lib/vuln-watcher/docker-images.txt")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
TELEGRAM_API = "https://api.telegram.org"
OVAL_URL = "https://security-metadata.canonical.com/oval/com.ubuntu.{}.cve.oval.xml.bz2"
USN_URL = "https://ubuntu.com/security/notices.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OS_RELEASE = Path("/etc/os-release")
HTTP_TIMEOUT = (10, 30)  # connect, read seconds
MAX_FEED_BYTES = 50 * 1024 * 1024
MAX_OVAL_XML_BYTES = 1024 * 1024 * 1024  # decompressed cap (noble is ~240 MB)
TELEGRAM_LIMIT = 4096
EPSS_BATCH = 50
STALE_SECONDS = 2 * 86400
APT_STAMPS = [Path("/var/lib/apt/periodic/update-success-stamp"), Path("/var/lib/apt/lists/partial")]
USN_PAGE_LIMIT = 20  # API-enforced maximum
USN_SCAN_PAGES = 15  # cap on newest-notices pages scanned per run when matching by package name
NVD_CVES_PER_USN_CAP = 8  # some kernel USNs list dozens of CVEs; bound NVD lookups per package
NVD_RATE_DELAY = 6.0  # seconds between requests without an API key (NVD: 5 req / 30s)
NVD_RATE_DELAY_KEYED = 0.6  # with NVD_API_KEY (NVD: 50 req / 30s)
USN_RATE_DELAY = 0.5  # courtesy pacing between back-to-back ubuntu.com requests

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
USN_RE = re.compile(r"^[A-Z]{2,4}-\d{1,6}-\d{1,3}$")
CODENAME_RE = re.compile(r"^[a-z]{3,20}$")
DEB_VERSION_RE = re.compile(r"^(?:\d+:)?[0-9][A-Za-z0-9.+~:-]*$")
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")
APT_RE = re.compile(r"^(?P<name>[^/\s]+)/(?P<sources>\S+)\s+(?P<candidate>\S+)\s+\S+"
                    r"\s+\[upgradable from: (?P<installed>[^\]\s]+)\]")
WEBHOOK_RE = re.compile(r"^(?:127\.0\.0\.1|10\.0\.0\.(?P<last>25[0-4]|2[0-4]\d|1\d\d|[1-9]\d|[1-9]))"
                        r"(?::(?P<port>\d{1,5}))?$")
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


def fetch_bytes(url, session=None, headers=None):
    """GET an https URL with certificate verification and no redirects (so a redirect can
    never downgrade to plain http). Returns the body, raising FeedError with a short reason."""
    if not url.startswith("https://"):
        raise FeedError("refusing non-HTTPS URL")
    get = (session or requests).get
    req_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    try:
        resp = get(url, timeout=HTTP_TIMEOUT, headers=req_headers, stream=True,
                   verify=True, allow_redirects=False)
        if resp.is_redirect:
            raise FeedError(f"unexpected redirect (HTTP {resp.status_code})")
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
    return body


def fetch_json(url, session=None, headers=None):
    """GET an https URL and return parsed JSON, raising FeedError with a short reason."""
    body = fetch_bytes(url, session, headers)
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


def parse_epss(data):
    """FIRST EPSS response -> {cve: score 0..1}. Invalid rows are dropped."""
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise FeedError("unexpected EPSS format")
    scores = {}
    for row in data["data"]:
        if not isinstance(row, dict):
            continue
        cve = clean(row.get("cve"), 30)
        try:
            score = float(row.get("epss"))
        except (TypeError, ValueError):
            continue
        if CVE_RE.match(cve) and 0.0 <= score <= 1.0:
            scores[cve] = score
    return scores


def fetch_epss(cves, fetch=fetch_json):
    """Fetch EPSS scores in batches. CVE IDs are regex-validated, so they are URL-safe."""
    cves = sorted({c for c in cves if CVE_RE.match(c)})
    scores = {}
    for i in range(0, len(cves), EPSS_BATCH):
        batch = cves[i:i + EPSS_BATCH]
        scores.update(parse_epss(fetch(f"{EPSS_URL}?cve={','.join(batch)}")))
    return scores


# ---------- Ubuntu Security Notices (package/CVE mapping) ----------
# https://ubuntu.com/security/notices.json returns {"notices": [...], "total_results": N, ...}.
# There is no package-name filter, only "release" (codename) and "cves" (exact CVE id), with a
# server-enforced max page size of 20. So CVEs we already know (from KEV) are looked up directly
# ("cves="); packages (from pending apt updates, which carry no CVE id) are found by scanning the
# newest notices for this release until all wanted package names are seen or the page cap is hit.

def parse_usn_page(data, codename):
    """Validate a notices.json page and return [{"id", "cves", "packages"}, ...] for `codename`.

    `packages` is {package name: version} from this notice's release_packages[codename] only --
    a notice's release_packages lists every release it ever applied to, not just the one we asked
    the "release" filter for.
    """
    if not isinstance(data, dict) or not isinstance(data.get("notices"), list):
        raise FeedError("unexpected USN format")
    out = []
    for n in data["notices"]:
        if not isinstance(n, dict):
            continue
        nid = clean(n.get("id"), 20)
        if not USN_RE.match(nid):
            continue
        cves = sorted({c for c in (n.get("cves_ids") or []) if isinstance(c, str) and CVE_RE.match(c)})
        release_packages = n.get("release_packages")
        items = release_packages.get(codename) if isinstance(release_packages, dict) else None
        packages = {}
        if isinstance(items, list):
            for p in items:
                if isinstance(p, dict) and isinstance(p.get("name"), str):
                    name = clean(p["name"], 100)
                    if name:
                        packages[name] = clean(p.get("version"), 100)
        out.append({"id": nid, "cves": cves, "packages": packages})
    return out


def usn_lookup_by_cve(codename, cves, fetch=fetch_json, sleep=time.sleep):
    """Exact reverse lookup: newest USN for this release that lists each CVE.

    Returns ({cve: usn_id or None}, error). `error` is the last FeedError message seen, or None;
    lookups keep going for the remaining CVEs even after one fails.
    """
    result, error = {}, None
    for i, cve in enumerate(sorted({c for c in cves if CVE_RE.match(c)})):
        if i:
            sleep(USN_RATE_DELAY)
        query = urlencode({"release": codename, "cves": cve, "limit": 1, "order": "newest"})
        try:
            notices = parse_usn_page(fetch(f"{USN_URL}?{query}"), codename)
        except FeedError as e:
            result[cve] = None
            error = error or str(e)
            continue
        result[cve] = notices[0]["id"] if notices else None
    return result, error


def usn_lookup_by_package(codename, package_names, fetch=fetch_json, max_pages=USN_SCAN_PAGES,
                          sleep=time.sleep):
    """Scan the newest USNs for this release for the given package names.

    Returns ({package name: (usn_id, [cve, ...])}, error). Stops as soon as every package is
    found, or after `max_pages` pages (bounding the request count for packages with no recent
    notice at all).
    """
    wanted = set(package_names)
    found, error = {}, None
    for page in range(max_pages):
        if not wanted:
            break
        if page:
            sleep(USN_RATE_DELAY)
        query = urlencode({"release": codename, "limit": USN_PAGE_LIMIT,
                           "offset": page * USN_PAGE_LIMIT, "order": "newest"})
        try:
            notices = parse_usn_page(fetch(f"{USN_URL}?{query}"), codename)
        except FeedError as e:
            error = error or str(e)
            break
        if not notices:
            break
        for n in notices:
            hit = wanted & set(n["packages"])
            for name in hit:
                found[name] = (n["id"], n["cves"])
            wanted -= hit
    return found, error


# ---------- NVD CVSS v3.1 ----------

def parse_nvd_cvss(data):
    """Extract the primary CVSS v3.1 base score/severity from one NVD cves/2.0 response.
    Returns (score, severity) or None if the CVE has no v3.1 score (yet)."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise FeedError("unexpected NVD format")
    if not data["vulnerabilities"] or not isinstance(data["vulnerabilities"][0], dict):
        return None
    cve = data["vulnerabilities"][0].get("cve")
    metrics = cve.get("metrics") if isinstance(cve, dict) else None
    v31 = metrics.get("cvssMetricV31") if isinstance(metrics, dict) else None
    if not isinstance(v31, list) or not v31:
        return None
    entry = next((m for m in v31 if isinstance(m, dict) and m.get("type") == "Primary"), v31[0])
    cvss_data = entry.get("cvssData") if isinstance(entry, dict) else None
    if not isinstance(cvss_data, dict):
        return None
    try:
        score = float(cvss_data["baseScore"])
    except (KeyError, TypeError, ValueError):
        return None
    severity = clean(cvss_data.get("baseSeverity"), 20).upper()
    if not (0.0 <= score <= 10.0) or severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        return None
    return score, severity


def fetch_nvd_cvss(cve, headers, fetch=fetch_json):
    url = f"{NVD_URL}?{urlencode({'cveId': cve})}"
    return parse_nvd_cvss(fetch(url, None, headers))


def _valid_cvss_entry(rec):
    if not isinstance(rec, dict):
        return False
    score, severity = rec.get("score"), rec.get("severity")
    return (
        isinstance(score, (int, float)) and not isinstance(score, bool)
        and 0.0 <= score <= 10.0
        and severity in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    )


def load_nvd_cache(path=NVD_CACHE_FILE):
    try:
        data = json.loads(path.read_text())
        if isinstance(data, dict):
            return {cve: rec for cve, rec in data.items() if _valid_cvss_entry(rec)}
    except (OSError, ValueError):
        pass
    return {}


def save_nvd_cache(cache, path=NVD_CACHE_FILE):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cache, indent=1, sort_keys=True))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def enrich_cvss(cves, cache, api_key, fetch=fetch_json, sleep=time.sleep):
    """Fetch and cache CVSS v3.1 scores for CVEs not already in `cache`.

    One request per missing CVE, paced to stay under NVD's rate limit. A CVE that NVD has no
    v3.1 score for yet is left out of the cache (so it is retried, and shows "CVSS pending")
    rather than cached as permanently absent. Returns (cache_changed, error).
    """
    missing = sorted({c for c in cves if CVE_RE.match(c) and c not in cache})
    headers = {"apiKey": api_key} if api_key else None
    delay = NVD_RATE_DELAY_KEYED if api_key else NVD_RATE_DELAY
    changed, error = False, None
    for i, cve in enumerate(missing):
        if i:
            sleep(delay)
        try:
            result = fetch_nvd_cvss(cve, headers, fetch)
        except FeedError as e:
            error = error or str(e)
            continue
        if result:
            score, severity = result
            cache[cve] = {"score": score, "severity": severity}
            changed = True
    return changed, error


def pick_cve(cves, cvss_cache):
    """Pick one CVE from a USN's list to show: the highest already-scored CVSS, else the
    lowest CVE id (deterministic, and typically the oldest/most-established of the batch)."""
    if not cves:
        return None
    scored = [(cvss_cache[c]["score"], c) for c in cves if c in cvss_cache]
    if scored:
        return max(scored)[1]
    return min(cves)


def enrich_severity(new_kev, new_updates, codename, cvss_cache, api_key,
                    usn_fetch=fetch_json, nvd_fetch=fetch_json, sleep=time.sleep):
    """Populate m["usn"] for KEV matches and u["usn"]/u["severity_cve"] for updates, and fill
    `cvss_cache` with CVSS v3.1 scores for every CVE that will be displayed.

    KEV matches and updates already linked to a KEV CVE (u["kev_cves"]) already know their CVE,
    so get an exact reverse USN lookup. Updates with no KEV link have no CVE at all yet, so their
    package name is scanned for in the newest USNs; a USN may then list several CVEs, so we query
    NVD for a capped set of them and pick the highest-scoring one to display.

    Returns a list of error strings; failures degrade to "no CVE mapped" / "CVSS pending" rather
    than aborting the run.
    """
    errors = []
    if not codename:
        errors.append("Ubuntu USN lookup skipped: could not read Ubuntu release")
        return errors

    reverse_cves = {m["cve"] for m in new_kev}
    reverse_cves |= {u["kev_cves"][0] for u in new_updates if u["kev_cves"]}
    usn_by_cve = {}
    if reverse_cves:
        usn_by_cve, err = usn_lookup_by_cve(codename, reverse_cves, usn_fetch, sleep)
        if err:
            errors.append(f"Ubuntu USN lookup (by CVE) unavailable: {err}")

    for m in new_kev:
        m["usn"] = usn_by_cve.get(m["cve"])

    pkg_names = {u["name"] for u in new_updates if not u["kev_cves"]}
    usn_by_pkg = {}
    if pkg_names:
        usn_by_pkg, err = usn_lookup_by_package(codename, pkg_names, usn_fetch, sleep=sleep)
        if err:
            errors.append(f"Ubuntu USN lookup (by package) unavailable: {err}")

    candidate_cves = set(reverse_cves)
    for u in new_updates:
        if u["kev_cves"]:
            u["usn"] = usn_by_cve.get(u["kev_cves"][0])
            u["severity_cve"] = u["kev_cves"][0]
        elif u["name"] in usn_by_pkg:
            usn_id, cves = usn_by_pkg[u["name"]]
            capped = cves[:NVD_CVES_PER_USN_CAP]
            u["usn"] = usn_id
            u["_cve_candidates"] = capped
            candidate_cves |= set(capped)
        else:
            u["usn"] = None
            u["severity_cve"] = None

    if candidate_cves:
        changed, err = enrich_cvss(candidate_cves, cvss_cache, api_key, nvd_fetch, sleep)
        if err:
            errors.append(f"NVD CVSS lookup unavailable: {err}")
        if changed:
            save_nvd_cache(cvss_cache)

    for u in new_updates:
        if "_cve_candidates" in u:
            u["severity_cve"] = pick_cve(u.pop("_cve_candidates"), cvss_cache)

    return errors


# ---------- inventory ----------

def run_cmd(args):
    """Run a fixed argv (never a shell). Returns stdout or None on any failure."""
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=120, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def parse_dpkg(output):
    """Lines of 'package version' or tab-separated 'package<TAB>version<TAB>status-abbrev'.
    With a status column, only installed packages (second letter 'i') are kept: removed
    packages with leftover config ('rc') still report a version but are not installed."""
    pkgs = []
    for line in output.splitlines():
        parts = [p.strip() for p in line.split("\t")] if "\t" in line else line.split()
        if len(parts) < 2 or not parts[0] or not parts[1]:
            continue
        if len(parts) >= 3 and parts[2][1:2] != "i":
            continue
        pkgs.append({"name": parts[0].split(":")[0], "version": parts[1], "source": "dpkg"})
    return pkgs


def parse_docker_image(ref):
    """'ghcr.io/org/app:1.2@sha256:..' -> ('app', '1.2')."""
    ref = ref.strip().split("@")[0]
    last = ref.rsplit("/", 1)[-1]
    name, _, tag = last.partition(":")
    return name, tag or "latest"


def parse_docker(output):
    """Image refs, one per line. Lines that don't look like image refs are skipped."""
    seen, items = set(), []
    for line in output.splitlines()[:1000]:
        line = line.strip()
        if not IMAGE_RE.match(line):
            continue
        name, tag = parse_docker_image(line)
        if (name, tag) not in seen:
            seen.add((name, tag))
            items.append({"name": name, "version": tag, "source": "docker"})
    return items


def read_docker_images(path):
    """Read the root-written image list. Returns (items, age_seconds) or ([], None) if absent."""
    try:
        text = path.read_text(errors="replace")
        age = time.time() - path.stat().st_mtime
    except OSError:
        return [], None
    return parse_docker(text), age


def parse_apt_upgradable(output):
    pkgs = []
    for line in output.splitlines():
        m = APT_RE.match(line.strip())
        if m:
            pkgs.append({"name": m["name"], "installed": m["installed"],
                         "candidate": m["candidate"], "sources": m["sources"].split(",")})
    return pkgs


def security_only(pkgs):
    """Keep upgrades offered by a '-security' pocket (e.g. noble-security)."""
    return [p for p in pkgs if any(s.endswith("-security") for s in p["sources"])]


def apt_cache_age(stamps=APT_STAMPS):
    """Seconds since the last successful apt update, or None if unknown."""
    for p in stamps:
        try:
            return time.time() - p.stat().st_mtime
        except OSError:
            continue
    return None


def format_age(seconds):
    if seconds is None:
        return "unknown"
    hours = seconds / 3600
    return f"{hours:.0f}h" if hours < 48 else f"{hours / 24:.0f}d"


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
    Each matched package gets a dedupe "key": the glob pattern for glob matches (so a new
    linux-image-6.8.0-NNN does not re-report every kernel CVE), else the package name.
    Returns one dict per matched CVE with the list of matched packages.
    """
    by_norm = {}
    for item in inventory:
        by_norm.setdefault(normalize(item["name"]), []).append(item)

    matches = []
    for e in entries:
        keys = {normalize(e["product"]), normalize(e["vendor"] + e["product"])} - {""}
        hits = {}
        for k in keys:
            for i in by_norm.get(k, []):
                hits.setdefault((i["name"], i["version"], i["source"]), {**i, "key": i["name"]})
            for pattern in aliases.get(k, []):
                is_glob = any(c in pattern for c in "*?[")
                for i in inventory:
                    if fnmatch.fnmatchcase(i["name"].lower(), pattern):
                        hits.setdefault((i["name"], i["version"], i["source"]),
                                        {**i, "key": pattern if is_glob else i["name"]})
        if hits:
            matches.append({**e, "packages": sorted(hits.values(), key=lambda i: i["name"])})
    return matches


# ---------- Debian version comparison ----------
# Pure Python port of dpkg's verrevcmp(), so no downloaded string is ever passed to a command.

def _char_order(c):
    if c == "~":
        return -1
    if c.isascii() and c.isalpha():
        return ord(c)
    return ord(c) + 256


def _verrevcmp(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _char_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _char_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        first_diff = 0
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _split_version(v):
    if not isinstance(v, str) or not v.isascii() or not DEB_VERSION_RE.fullmatch(v):
        raise ValueError(f"not a Debian version: {clean(v, 60)!r}")
    epoch, rest = v.split(":", 1) if ":" in v else ("0", v)  # epoch: up to the first colon
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    if not upstream:
        raise ValueError(f"not a Debian version: {clean(v, 60)!r}")
    return int(epoch), upstream, revision


def compare_versions(a, b):
    """Negative, zero or positive like dpkg --compare-versions. ValueError on junk input."""
    ea, ua, ra = _split_version(a)
    eb, ub, rb = _split_version(b)
    if ea != eb:
        return ea - eb
    return _verrevcmp(ua, ub) or _verrevcmp(ra, rb)


# ---------- Ubuntu OVAL ----------
# Canonical's CVE OVAL lists, per release, every CVE that affects or affected an Ubuntu
# package, with the binary packages and fixed version. CVEs that never affected the release
# (e.g. fixed before it shipped) are absent. Only the OVAL constructs Canonical uses are
# supported; anything else makes the CVE "unverified" instead of silently passing or failing.

class OvalUnsupported(Exception):
    pass


def ubuntu_codename(path=OS_RELEASE):
    try:
        text = path.read_text()
    except OSError:
        return None
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "VERSION_CODENAME":
            value = value.strip().strip('"')
            return value if CODENAME_RE.match(value) else None
    return None


class CappedReader:
    """File wrapper that raises FeedError once more than `limit` bytes were read."""

    def __init__(self, f, limit):
        self.f, self.left = f, limit

    def read(self, n=-1):
        data = self.f.read(n if n and n > 0 else 1 << 20)
        self.left -= len(data)
        if self.left < 0:
            raise FeedError("OVAL too large")
        return data


def _local(el):
    return el.tag.rsplit("}", 1)[-1]


def _criteria_tree(el):
    kind, neg = _local(el), el.get("negate") == "true"
    if kind == "criteria":
        return ("criteria", el.get("operator", "AND"), neg, [_criteria_tree(c) for c in el])
    if kind == "criterion":
        return ("criterion", el.get("test_ref"), neg)
    if kind == "extend_definition":
        return ("extend", el.get("applicability_check") == "true", neg)
    return ("unknown", kind, neg)


def _local_variable(el):
    """Only the shape Canonical uses for the running kernel: literal + regex capture of uname."""
    unsupported = {"kind": "unsupported"}
    concat = [c for c in el if _local(c) == "concat"]
    if len(concat) != 1:
        return unsupported
    prefix, pattern = "", None
    for c in concat[0]:
        kind = _local(c)
        if kind == "literal_component" and pattern is None:
            prefix += c.text or ""
        elif kind == "regex_capture" and pattern is None:
            comps = list(c)
            if len(comps) != 1 or comps[0].get("item_field") != "os_release":
                return unsupported
            pattern = c.get("pattern")
        else:
            return unsupported
    if not pattern:
        return unsupported
    return {"kind": "uname_capture", "prefix": prefix, "pattern": pattern}


def parse_oval(stream, cves):
    """Stream-parse OVAL XML with defusedxml (no DTDs, entities or external references).

    Keeps definitions only for the given CVEs, plus all tests/objects/states/variables.
    """
    oval = {"generated": "", "defs": {}, "tests": {}, "objects": {}, "states": {}, "vars": {}}
    for _, el in SafeET.iterparse(stream, events=("end",), forbid_dtd=True):
        kind, el_id = _local(el), el.get("id")
        if kind == "timestamp" and not oval["generated"]:
            oval["generated"] = clean(el.text, 10)
        elif kind == "definition":
            if el.get("class") == "vulnerability":
                refs = {r.get("ref_id") for r in el.iter()
                        if _local(r) == "reference" and r.get("source") == "CVE"}
                wanted = refs & cves
                if wanted:
                    crit = [c for c in el if _local(c) == "criteria"]
                    tree = _criteria_tree(crit[0]) if len(crit) == 1 else ("unknown", "criteria", False)
                    for cve in wanted:
                        oval["defs"].setdefault(cve, []).append(tree)
            el.clear()
        elif kind.endswith("_test") and el_id:
            refs = {_local(c): c.get(f"{_local(c)}_ref") for c in el}
            oval["tests"][el_id] = {"kind": kind, "check": el.get("check"),
                                    "existence": el.get("check_existence"),
                                    "object": refs.get("object"), "state": refs.get("state")}
            el.clear()
        elif kind.endswith("_object") and el_id:
            obj = {"kind": kind}
            for c in el:
                if _local(c) == "name":
                    obj["name_var"] = c.get("var_ref")
                    obj["name"] = (c.text or "").strip()
                elif _local(c) == "var_ref":
                    obj["var"] = (c.text or "").strip()
            oval["objects"][el_id] = obj
            el.clear()
        elif kind.endswith("_state") and el_id:
            oval["states"][el_id] = {"kind": kind, "fields": {
                _local(c): (c.get("operation", "equals"), (c.text or "").strip(), c.get("datatype"))
                for c in el}}
            el.clear()
        elif kind == "constant_variable" and el_id:
            oval["vars"][el_id] = {"kind": "constant",
                                   "values": [(v.text or "").strip() for v in el if _local(v) == "value"]}
            el.clear()
        elif kind == "local_variable" and el_id:
            oval["vars"][el_id] = _local_variable(el)
            el.clear()
    return oval


def fetch_oval(codename, cves, session=None):
    body = fetch_bytes(OVAL_URL.format(codename), session)
    stream = CappedReader(bz2.BZ2File(io.BytesIO(body)), MAX_OVAL_XML_BYTES)
    try:
        oval = parse_oval(stream, set(cves))
    except (OSError, EOFError, ValueError, SafeET.ParseError, defusedxml.DefusedXmlException) as e:
        raise FeedError(f"unreadable ({type(e).__name__})")
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", oval["generated"]):
        raise FeedError("no generation timestamp")
    return oval


def _single_field(state, name):
    if set(state["fields"]) != {name}:
        raise OvalUnsupported(f"state fields {sorted(state['fields'])}")
    return state["fields"][name]


def _lt(a, b):
    try:
        return compare_versions(a, b) < 0
    except ValueError as e:
        raise OvalUnsupported(str(e))


def _eval_test(test_id, oval, host):
    """Return (result, findings). A finding is {name, version, fixed|None}."""
    test = oval["tests"].get(test_id)
    if not test:
        raise OvalUnsupported("missing test")
    obj = oval["objects"].get(test["object"])
    state = oval["states"].get(test["state"]) if test["state"] else None
    if obj is None or (test["state"] and state is None):
        raise OvalUnsupported("missing object/state")
    kernel = {"name": host["kernel_pkg"], "version": host["kernel_pkg_version"]}

    if test["kind"] == "dpkginfo_test":
        if test["check"] != "at least one" or test["existence"] != "at_least_one_exists":
            raise OvalUnsupported("dpkginfo check mode")
        if obj.get("name_var"):
            var = oval["vars"].get(obj["name_var"], {})
            if var.get("kind") != "constant":
                raise OvalUnsupported("package name variable")
            names = var["values"]
        else:
            names = [obj.get("name", "")]
        present = [(n, host["dpkg"][n]) for n in names if n in host["dpkg"]]
        if state is None:  # Ubuntu: affected, no fix yet
            hits = [(n, v, None) for n, v in present]
        else:
            op, fixed, datatype = _single_field(state, "evr")
            if op != "less than" or datatype != "debian_evr_string":
                raise OvalUnsupported(f"evr {op}")
            hits = [(n, v, fixed) for n, v in present if _lt(v, fixed)]
        return bool(hits), [{"name": n, "version": v, "fixed": f} for n, v, f in hits]

    if test["kind"] == "uname_test":  # "Is kernel flavour X running?" (optionally on arch Y)
        if state is None:
            raise OvalUnsupported("uname test without state")
        fields = state["fields"]
        if "os_release" not in fields or set(fields) - {"os_release", "machine_class"}:
            raise OvalUnsupported(f"state fields {sorted(fields)}")
        op, pattern, _ = fields["os_release"]
        if op != "pattern match":
            raise OvalUnsupported(f"uname {op}")
        ok = re.search(pattern, host["kernel"]) is not None
        if "machine_class" in fields:  # e.g. linux-riscv also reports 6.8.0-NN-generic
            mop, machine, _ = fields["machine_class"]
            if mop != "equals":
                raise OvalUnsupported(f"machine_class {mop}")
            ok = ok and machine == host["machine"]
        return ok, [{**kernel, "fixed": None}] if ok else []

    if test["kind"] == "variable_test":  # running kernel version < fixed version
        if test["check"] != "all" or state is None:
            raise OvalUnsupported("variable check mode")
        var = oval["vars"].get(obj.get("var"), {})
        if var.get("kind") != "uname_capture":
            raise OvalUnsupported("variable source")
        m = re.search(var["pattern"], host["kernel"])
        if not m or not m.groups():
            raise OvalUnsupported("kernel release not recognised")
        op, fixed, datatype = _single_field(state, "value")
        if op != "less than" or datatype != "debian_evr_string":
            raise OvalUnsupported(f"variable {op}")
        ok = _lt(var["prefix"] + m.group(1), fixed)
        return ok, [{**kernel, "fixed": fixed}] if ok else []

    raise OvalUnsupported(test["kind"])


def eval_criteria(node, oval, host):
    """Evaluate a criteria tree. Findings only come from branches that are true."""
    kind, neg = node[0], node[2]
    if kind == "criteria":
        op, children = node[1], node[3]
        results = [eval_criteria(c, oval, host) for c in children]
        if op == "AND":
            ok = all(r for r, _ in results)
        elif op == "OR":
            ok = any(r for r, _ in results)
        else:
            raise OvalUnsupported(f"operator {op}")
        findings = [f for r, fs in results if r for f in fs] if ok else []
    elif kind == "criterion":
        ok, findings = _eval_test(node[1], oval, host)
    elif kind == "extend" and node[1]:
        ok, findings = True, []  # "this release is installed": we fetched this release's file
    else:
        raise OvalUnsupported(f"criteria element {node[1]}")
    if neg:
        return not ok, []
    return ok, findings


def _strip_epoch0(v):
    return v[2:] if v and v.startswith("0:") else v


def ubuntu_findings(cve, oval, host):
    """Per-package verdicts for one CVE: {name: {version, fixed}} (fixed None = no fix yet)."""
    out = {}
    for tree in oval["defs"].get(cve, []):
        ok, findings = eval_criteria(tree, oval, host)
        for f in findings if ok else []:
            cur = out.get(f["name"])
            if cur is None or (cur["fixed"] is None and f["fixed"]):
                out[f["name"]] = {"version": f["version"], "fixed": _strip_epoch0(f["fixed"])}
    return out


def host_facts(inventory, kernel_release, machine):
    dpkg = {i["name"]: i["version"] for i in inventory if i["source"] == "dpkg"}
    kernel_pkg = f"linux-image-{kernel_release}"
    return {"dpkg": dpkg, "kernel": kernel_release, "machine": machine, "kernel_pkg": kernel_pkg,
            "kernel_pkg_version": dpkg.get(kernel_pkg, kernel_release)}


def verify_kev(matches, oval, host):
    """Keep only KEV name matches that Ubuntu's OVAL says affect this host.

    Per match:
      - CVE in OVAL: packages become the installed binaries Ubuntu flags (installed version
        below the fixed version, or no fix yet). None flagged -> dropped.
      - CVE not in OVAL: dropped (never affected this release), unless KEV added it after the
        OVAL file was generated -> kept as "unverified".
      - OVAL rule we can't evaluate, or a Docker image -> kept as "unverified".
    Dedupe keys are preserved for packages that were name-matched (e.g. 'linux-image-*').
    Returns (kept, counts).
    """
    kept, counts = [], {"affected": 0, "unverified": 0, "dropped": 0}
    for m in matches:
        dpkg_pkgs = [p for p in m["packages"] if p["source"] == "dpkg"]
        pkgs = [{**p, "status": "unverified", "note": "container image"}
                for p in m["packages"] if p["source"] != "dpkg"]
        if dpkg_pkgs:
            if m["cve"] not in oval["defs"]:
                if m["date_added"] > oval["generated"]:
                    pkgs += [{**p, "status": "unverified", "note": "not in Ubuntu data yet"}
                             for p in dpkg_pkgs]
            else:
                try:
                    found = ubuntu_findings(m["cve"], oval, host)
                except OvalUnsupported:
                    pkgs += [{**p, "status": "unverified", "note": "Ubuntu rule not understood"}
                             for p in dpkg_pkgs]
                else:
                    keys = {p["name"]: p["key"] for p in dpkg_pkgs}
                    pkgs += [{"name": name, "version": f["version"], "source": "dpkg",
                              "key": keys.get(name, name), "status": "affected", "fixed": f["fixed"]}
                             for name, f in sorted(found.items())]
        if not pkgs:
            counts["dropped"] += 1
            continue
        counts["affected" if any(p["status"] == "affected" for p in pkgs) else "unverified"] += 1
        kept.append({**m, "packages": pkgs})
    return kept, counts


# ---------- state / dedupe ----------

def load_state(path=STATE_FILE):
    state = {}
    try:
        data = json.loads(path.read_text())
        if isinstance(data, dict):
            state = data
    except (OSError, ValueError):
        pass
    for k in ("seen_kev", "seen_updates"):
        if not isinstance(state.get(k), dict):
            state[k] = {}
    return state


def save_state(state, path=STATE_FILE):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def kev_key(match, pkg):
    return f"{match['cve']}|{pkg['key']}"


def update_key(pkg):
    return f"{pkg['name']}|{pkg['candidate']}"


def filter_new(matches, state):
    """Keep matches with at least one unseen (CVE, package) pair; drop the seen packages."""
    seen = state["seen_kev"]
    out = []
    for m in matches:
        pkgs = [p for p in m["packages"] if kev_key(m, p) not in seen]
        if pkgs:
            out.append({**m, "packages": pkgs})
    return out


def mark_seen(matches, state, today):
    for m in matches:
        for p in m["packages"]:
            state["seen_kev"].setdefault(kev_key(m, p), today)


def filter_new_updates(updates, state):
    return [u for u in updates if update_key(u) not in state["seen_updates"]]


def mark_updates_seen(updates, state, today):
    for u in updates:
        state["seen_updates"].setdefault(update_key(u), today)


# ---------- enrichment / sorting ----------

def link_updates(updates, all_matches):
    """Attach KEV CVEs whose matched packages include the update's package."""
    by_pkg = {}
    for m in all_matches:
        for p in m["packages"]:
            if p["source"] == "dpkg":
                by_pkg.setdefault(p["name"], set()).add(m["cve"])
    return [{**u, "kev_cves": sorted(by_pkg.get(u["name"], ()))} for u in updates]


def item_epss(item, epss):
    cves = [item["cve"]] if "cve" in item else item.get("kev_cves", [])
    scores = [epss[c] for c in cves if c in epss]
    return max(scores) if scores else None


def best_cvss(item, cvss_cache):
    """Highest known CVSS v3.1 base score for an item's displayed CVE, or None."""
    cve = item.get("cve") or item.get("severity_cve")
    return cvss_cache.get(cve, {}).get("score") if cve else None


def sort_items(items, epss, cvss_cache=None):
    """KEV-linked items first, then highest CVSS, then highest EPSS, then name.
    Works for KEV items and updates."""
    cvss_cache = cvss_cache or {}

    def key(item):
        is_kev = "cve" in item or bool(item.get("kev_cves"))
        cvss = best_cvss(item, cvss_cache)
        score = item_epss(item, epss)
        return (not is_kev, -(cvss if cvss is not None else -1.0),
                -(score if score is not None else -1.0), item.get("cve", item.get("name")))
    return sorted(items, key=key)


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


def format_epss_pct(score):
    if score is None:
        return "n/a"
    pct = score * 100
    return "<0.1%" if pct < 0.1 else f"{pct:.1f}%"


def format_epss(score):
    return f"EPSS {format_epss_pct(score)}"


def cvss_display(cvss_cache, cve):
    rec = cvss_cache.get(cve) if cve else None
    return f"{rec['score']:.1f} ({esc(rec['severity'], 20)})" if rec else "CVSS pending"


def format_severity_line(usn, cve, cvss_cache, epss, is_kev):
    """'USN | CVE | CVSS score (severity) | EPSS pct | KEV yes/no', or 'no CVE mapped'
    when no CVE at all could be found for this item. A KEV match always has its CVE, even
    when no matching USN has been published yet, so that case still shows CVE/CVSS/EPSS/KEV
    rather than collapsing to 'no CVE mapped'."""
    if not cve:
        return "no CVE mapped"
    return (f"{esc(usn, 20) if usn else 'no USN'} | {esc(cve, 30)} | {cvss_display(cvss_cache, cve)} | "
            f"{format_epss_pct(epss.get(cve))} | KEV: {'yes' if is_kev else 'no'}")


def format_kev_item(m, epss, pending, kernel_release=None, cvss_cache=None):
    pkgs = m["packages"]
    first = primary_package(pkgs, kernel_release)
    pkg_txt = f"{esc(first['name'])} {esc(first['version'], 60)}"
    if first["source"] == "docker":
        pkg_txt += " (docker)"
    if len(pkgs) > 1:
        pkg_txt += f" +{len(pkgs) - 1} more"
    details = [format_epss(epss.get(m["cve"]))]
    if first.get("status") == "affected":
        details.append(f"fixed in {esc(first['fixed'], 60)}" if first.get("fixed")
                       else "no Ubuntu fix yet")
    elif first.get("status") == "unverified":
        details.append(f"unverified: {esc(first.get('note', ''), 60)}")
    if m["due"]:
        details.append(f"due {esc(m['due'])}")
    if m["ransomware"].lower() == "known":
        details.append("ransomware")
    if any(p["name"] in pending for p in pkgs):
        details.append("⬆ update pending")
    sev_line = format_severity_line(m.get("usn"), m["cve"], cvss_cache or {}, epss, True)
    return (f"• <b>{esc(m['cve'])}</b> {esc(display_product(m['vendor'], m['product']), 120)}\n"
            f"  {pkg_txt}\n  {' · '.join(details)}\n  {sev_line}")


def format_update_item(u, epss, cvss_cache=None):
    line = f"• <b>{esc(u['name'])}</b> {esc(u['installed'], 60)} → {esc(u['candidate'], 60)}"
    if u["kev_cves"]:
        cves = ", ".join(esc(c) for c in u["kev_cves"][:3])
        more = f" +{len(u['kev_cves']) - 3}" if len(u["kev_cves"]) > 3 else ""
        line += f"\n  KEV {cves}{more} · {format_epss(item_epss(u, epss))}"
    severity_cve = u.get("severity_cve")
    is_kev_cve = bool(severity_cve) and severity_cve in u.get("kev_cves", [])
    sev_line = format_severity_line(u.get("usn"), severity_cve, cvss_cache or {}, epss, is_kev_cve)
    line += f"\n  {sev_line}"
    return line


def fit(render, sections, limit=TELEGRAM_LIMIT):
    """Drop items from the longest section until render(sections) fits Telegram's limit."""
    shown = [len(s) for s in sections]
    while True:
        text = render(shown)
        if len(text) <= limit or not any(shown):
            return text[:limit]
        i = max(range(len(shown)), key=lambda j: shown[j])
        shown[i] -= 1


def build_message(new_kev, new_updates, total_updates, errors, notes, today, epss,
                  kernel_release=None, cvss_cache=None):
    """Return the message text, or None if there is nothing new and no errors."""
    if not new_kev and not new_updates and not errors:
        return None
    pending = {u["name"] for u in new_updates}
    kev_lines = [format_kev_item(m, epss, pending, kernel_release, cvss_cache) for m in new_kev]
    upd_lines = [format_update_item(u, epss, cvss_cache) for u in new_updates]

    def render(shown):
        out = [f"<b>vuln-watcher {esc(today)}</b>"]
        out += [f"⚠️ {esc(e)}" for e in errors]
        out += [esc(n) for n in notes]
        for title, lines, n in (
                (f"Actively exploited (KEV) — {len(kev_lines)} new", kev_lines, shown[0]),
                (f"Security updates pending — {len(upd_lines)} new, {total_updates} total",
                 upd_lines, shown[1])):
            if lines:
                out.append(f"\n<b>{title}</b>")
                out += lines[:n]
                if len(lines) > n:
                    out.append(f"…and {len(lines) - n} more")
        if any(p.get("status") != "affected" for m in new_kev for p in m["packages"]):
            out.append("\n<i>Unverified items are name matches Ubuntu's data could not confirm.</i>")
        return "\n".join(out)

    return fit(render, [kev_lines, upd_lines])


# ---------- forwarding ----------

def webhook_url_allowed(url):
    """Only plain http to 127.0.0.1 or 10.0.0.1-254, optional port, no credentials."""
    if not isinstance(url, str) or not url.startswith("http://"):
        return False
    rest = url[len("http://"):]
    hostport, sep, _path = rest.partition("/")
    if any(c in hostport for c in "@?#\\[] ") or any(not c.isprintable() for c in url):
        return False
    m = WEBHOOK_RE.match(hostport)
    if not m:
        return False
    return m["port"] is None or 1 <= int(m["port"]) <= 65535


def forward_payload(new_kev, epss, today):
    return {
        "source": "vuln-watcher",
        "host": clean(os.uname().nodename, 64),
        "date": today,
        "kev_matches": [{
            "cve": m["cve"], "vendor": m["vendor"], "product": m["product"],
            "vulnerability_name": m["name"], "date_added": m["date_added"],
            "due_date": m["due"], "known_ransomware": m["ransomware"],
            "epss": epss.get(m["cve"]),
            "packages": [{"name": p["name"], "version": p["version"], "source": p["source"],
                          "ubuntu_status": p.get("status"), "fixed_version": p.get("fixed")}
                         for p in m["packages"]],
            "match_type": ("ubuntu-oval" if all(p.get("status") == "affected" for p in m["packages"])
                           else "unverified (name-based)"),
        } for m in new_kev],
    }


def forward(url, payload):
    """POST JSON to the webhook. Redirects are not followed (they could leave the allowlist)."""
    if not webhook_url_allowed(url):
        raise RuntimeError("FORWARD_WEBHOOK_URL refused: only http://10.0.0.x or http://127.0.0.1")
    try:
        resp = requests.post(url, json=payload, timeout=HTTP_TIMEOUT, allow_redirects=False)
    except requests.RequestException as e:
        raise RuntimeError(f"forward failed: {type(e).__name__}") from None
    if not 200 <= resp.status_code < 300:
        raise RuntimeError(f"forward failed: HTTP {resp.status_code}")


# ---------- telegram ----------

def send_telegram(token, chat_id, text):
    """Send a message. Errors are reported without the URL (it contains the token)."""
    url = f"{TELEGRAM_API}/bot{token}/sendMessage"
    payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
               "disable_web_page_preview": True}
    try:
        resp = requests.post(url, json=payload, timeout=HTTP_TIMEOUT, verify=True,
                             allow_redirects=False)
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

def log(msg):
    print(msg, file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Daily vulnerability summary to Telegram.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true",
                      help="print the message instead of sending; no forwarding, no state update")
    mode.add_argument("--baseline", action="store_true",
                      help="record current KEV matches as seen without sending anything")
    args = parser.parse_args(argv)

    if not env_permissions_ok():
        msg = ".env is readable by group/others; run: chmod 600 .env"
        if not args.dry_run:
            log(f"error: {msg}")
            return 2
        log(f"warning: {msg}")

    env = load_env()
    token = env.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = env.get("TELEGRAM_CHAT_ID", "")
    webhook = env.get("FORWARD_WEBHOOK_URL", "")
    if not (args.dry_run or args.baseline) and not (token and chat_id):
        log("error: TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must be set in .env")
        return 2

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    errors, notes = [], []

    # Inventory
    dpkg_out = run_cmd(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n"])
    inventory = parse_dpkg(dpkg_out) if dpkg_out else []
    if dpkg_out is None:
        errors.append("dpkg-query failed; package inventory empty")
    docker_file = Path(env.get("DOCKER_IMAGES_FILE") or DEFAULT_DOCKER_IMAGES_FILE)
    images, docker_age = read_docker_images(docker_file)
    inventory += images
    if docker_age is None:
        log(f"note: {docker_file} not readable, skipping container images")
    elif docker_age > STALE_SECONDS:
        notes.append(f"Docker image list is {format_age(docker_age)} old")

    # KEV
    try:
        entries = parse_kev(fetch_json(KEV_URL))
    except FeedError as e:
        entries = []
        errors.append(f"CISA KEV feed unavailable: {e}")
    name_matches = match_kev(entries, inventory, load_aliases())

    # Ubuntu OVAL: keep only matches Ubuntu says affect this host. If the check can't run,
    # report no KEV items (and mark none seen) so the next run checks them properly.
    matches, oval_ok = [], False
    if name_matches:
        codename = ubuntu_codename()
        try:
            if not codename:
                raise FeedError("cannot read Ubuntu release from /etc/os-release")
            oval = fetch_oval(codename, {m["cve"] for m in name_matches})
        except FeedError as e:
            errors.append(f"Ubuntu OVAL unavailable ({e}); KEV matches not checked")
        else:
            oval_ok = True
            matches, counts = verify_kev(name_matches, oval,
                                         host_facts(inventory, os.uname().release,
                                                    os.uname().machine))
            log(f"note: Ubuntu {codename} OVAL {oval['generated']}: {len(name_matches)} KEV name "
                f"matches -> {counts['affected']} affected, {counts['unverified']} unverified, "
                f"{counts['dropped']} not affected")
    state = load_state()

    if args.baseline:
        if not entries or (name_matches and not oval_ok):
            log(f"error: baseline needs the KEV feed and Ubuntu OVAL: {'; '.join(errors)}")
            return 1
        before = len(state["seen_kev"])
        mark_seen(matches, state, today)
        save_state(state)
        log(f"baseline: {len(matches)} KEV matches, "
            f"{len(state['seen_kev']) - before} (CVE, package) pairs recorded; nothing sent")
        return 0

    # Security updates
    apt_out = run_cmd(["apt", "list", "--upgradable"])
    if apt_out is None:
        errors.append("apt list --upgradable failed")
    updates = link_updates(security_only(parse_apt_upgradable(apt_out or "")), matches)
    cache_age = apt_cache_age()
    stale = " (stale: run apt update)" if cache_age is None or cache_age > STALE_SECONDS else ""
    notes.append(f"apt cache age: {format_age(cache_age)}{stale}")

    new_kev = filter_new(matches, state)
    new_updates = filter_new_updates(updates, state)

    # Severity scoring: USN (package/CVE mapping) + NVD CVSS v3.1, cached locally
    cvss_cache = load_nvd_cache()
    errors += enrich_severity(new_kev, new_updates, ubuntu_codename(), cvss_cache,
                              env.get("NVD_API_KEY", ""))

    # EPSS for every CVE we will show
    cves = ({m["cve"] for m in new_kev} | {c for u in new_updates for c in u["kev_cves"]}
           | {u["severity_cve"] for u in new_updates if u.get("severity_cve")})
    epss = {}
    if cves:
        try:
            epss = fetch_epss(cves)
        except FeedError as e:
            errors.append(f"EPSS unavailable: {e}")
    new_kev = sort_items(new_kev, epss, cvss_cache)
    new_updates = sort_items(new_updates, epss, cvss_cache)

    log(f"note: {len(inventory)} installed items ({len(images)} docker), {len(entries)} KEV entries, "
        f"{len(matches)} KEV matches ({len(new_kev)} new), "
        f"{len(updates)} security updates ({len(new_updates)} new)")

    # Forwarding (KEV matches only)
    if webhook and new_kev:
        if args.dry_run:
            verdict = "allowed" if webhook_url_allowed(webhook) else "REFUSED"
            log(f"dry-run: would forward {len(new_kev)} KEV matches (webhook URL {verdict})")
        else:
            try:
                forward(webhook, forward_payload(new_kev, epss, today))
            except RuntimeError as e:
                errors.append(str(e))

    text = build_message(new_kev, new_updates, len(updates), errors, notes, today, epss,
                         os.uname().release, cvss_cache)
    if text is None:
        log("nothing new; no message sent")
        return 0

    if args.dry_run:
        print(text)
        return 0

    try:
        send_telegram(token, chat_id, text)
    except RuntimeError as e:
        log(f"error: {e}")
        return 1
    mark_seen(new_kev, state, today)
    mark_updates_seen(new_updates, state, today)
    save_state(state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
