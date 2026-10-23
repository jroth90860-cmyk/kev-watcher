import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import vuln_watcher as vw  # noqa: E402

DATA = Path(__file__).resolve().parent / "data"
TODAY = "2026-10-23"


def load_sample():
    entries = vw.parse_kev(json.loads((DATA / "kev_sample.json").read_text()))
    inventory = vw.parse_dpkg((DATA / "dpkg_sample.txt").read_text())
    inventory += vw.parse_docker((DATA / "docker_sample.txt").read_text())
    aliases = vw.load_aliases(vw.BASE_DIR / "aliases.json")
    return entries, inventory, aliases


def sample_matches():
    return vw.match_kev(*load_sample())


def sample_updates(matches=None):
    pkgs = vw.parse_apt_upgradable((DATA / "apt_upgradable_sample.txt").read_text())
    return vw.link_updates(vw.security_only(pkgs), matches if matches is not None else sample_matches())


def sample_epss():
    return vw.parse_epss(json.loads((DATA / "epss_sample.json").read_text()))


def empty_state():
    return {"seen_kev": {}, "seen_updates": {}}


class ParseTests(unittest.TestCase):
    def test_parse_kev_skips_invalid_ids_and_garbage(self):
        entries, _, _ = load_sample()
        cves = [e["cve"] for e in entries]
        self.assertIn("CVE-2024-1086", cves)
        self.assertNotIn("not-a-cve; rm -rf /", cves)
        self.assertEqual(len(entries), 8)

    def test_parse_kev_rejects_wrong_shape(self):
        with self.assertRaises(vw.FeedError):
            vw.parse_kev({"nope": []})
        with self.assertRaises(vw.FeedError):
            vw.parse_kev(["list"])

    def test_parse_docker_images(self):
        self.assertEqual(vw.parse_docker_image("n8nio/n8n:1.80.0"), ("n8n", "1.80.0"))
        self.assertEqual(vw.parse_docker_image("ollama/ollama"), ("ollama", "latest"))
        self.assertEqual(vw.parse_docker_image("registry.local:5000/team/app:2.1@sha256:ab"), ("app", "2.1"))
        items = vw.parse_docker((DATA / "docker_sample.txt").read_text())
        names = [i["name"] for i in items]
        self.assertEqual(names.count("n8n"), 1)  # deduped
        self.assertEqual(len(items), 5)  # hostile lines dropped
        self.assertFalse(any(c in "".join(names) for c in ";$<> "))

    def test_read_docker_images_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "docker-images.txt"
            self.assertEqual(vw.read_docker_images(p), ([], None))  # absent
            p.write_text("n8nio/n8n:1.80.0\n")
            items, age = vw.read_docker_images(p)
            self.assertEqual(items[0]["name"], "n8n")
            self.assertLess(age, 60)

    def test_parse_epss_validates_rows(self):
        scores = sample_epss()
        self.assertAlmostEqual(scores["CVE-2021-3156"], 0.94011)
        self.assertNotIn("CVE-2099-0001", scores)  # out of range
        self.assertNotIn("CVE-2025-68613", scores)  # not a number
        self.assertNotIn("<script>", scores)
        with self.assertRaises(vw.FeedError):
            vw.parse_epss({"status": "OK"})

    def test_fetch_epss_batches(self):
        cves = [f"CVE-2024-{i:05d}" for i in range(120)] + ["bad; id"]
        urls = []

        def fake_fetch(url):
            urls.append(url)
            return {"data": []}

        vw.fetch_epss(cves, fetch=fake_fetch)
        self.assertEqual(len(urls), 3)  # 50 + 50 + 20
        self.assertTrue(all(u.startswith(vw.EPSS_URL + "?cve=CVE-") for u in urls))
        self.assertEqual(sum(u.count("CVE-") for u in urls), 120)
        self.assertFalse(any("bad" in u for u in urls))


class MatchTests(unittest.TestCase):
    def setUp(self):
        self.matches = {m["cve"]: m for m in sample_matches()}

    def names(self, cve):
        return [p["name"] for p in self.matches[cve]["packages"]]

    def test_exact_name_match(self):
        self.assertEqual(self.names("CVE-2021-3156"), ["sudo"])

    def test_alias_match(self):
        self.assertEqual(self.names("CVE-2023-38408"), ["openssh-client", "openssh-server"])
        self.assertEqual(self.names("CVE-2021-4034"), ["polkitd"])

    def test_alias_glob_uses_vendor_plus_product(self):
        self.assertEqual(self.names("CVE-2024-1086"),
                         ["linux-image-6.8.0-146-generic", "linux-image-6.8.0-147-generic",
                          "linux-image-virtual"])

    def test_dedupe_keys(self):
        keys = {p["name"]: p["key"] for p in self.matches["CVE-2024-1086"]["packages"]}
        self.assertEqual(set(keys.values()), {"linux-image-*"})  # glob -> pattern
        keys = {p["name"]: p["key"] for p in self.matches["CVE-2023-38408"]["packages"]}
        self.assertEqual(keys, {"openssh-client": "openssh-client", "openssh-server": "openssh-server"})

    def test_android_kernel_does_not_match_linux_kernel(self):
        self.assertNotIn("CVE-2023-0266", self.matches)

    def test_docker_image_match(self):
        pkg = self.matches["CVE-2025-68613"]["packages"][0]
        self.assertEqual((pkg["name"], pkg["version"], pkg["source"]), ("n8n", "1.80.0", "docker"))

    def test_unrelated_product_no_match(self):
        self.assertNotIn("CVE-2020-1472", self.matches)

    def test_normalize(self):
        self.assertEqual(vw.normalize("Bourne-Again Shell (Bash)"), "bourneagainshellbash")
        self.assertEqual(vw.normalize("OpenSSH"), vw.normalize("openssh"))

    def test_matching_is_case_insensitive(self):
        entries = [{"cve": "CVE-2000-0001", "vendor": "X", "product": "SUDO",
                    "name": "", "date_added": "", "due": "", "ransomware": ""}]
        inv = [{"name": "sudo", "version": "1", "source": "dpkg"}]
        self.assertEqual(len(vw.match_kev(entries, inv, {})), 1)


class DedupeTests(unittest.TestCase):
    def test_filter_and_mark_seen_by_cve_and_package(self):
        matches = sample_matches()
        state = empty_state()
        state["seen_kev"]["CVE-2021-3156|sudo"] = "2026-01-01"
        state["seen_kev"]["CVE-2023-38408|openssh-server"] = "2026-01-01"
        new = {m["cve"]: m for m in vw.filter_new(matches, state)}
        self.assertNotIn("CVE-2021-3156", new)
        # openssh-server seen, openssh-client not: item stays, only with the new package
        self.assertEqual([p["name"] for p in new["CVE-2023-38408"]["packages"]], ["openssh-client"])
        vw.mark_seen(new.values(), state, TODAY)
        self.assertEqual(vw.filter_new(matches, state), [])
        self.assertEqual(state["seen_kev"]["CVE-2021-3156|sudo"], "2026-01-01")  # first-seen kept

    def test_new_package_for_seen_cve_is_reported(self):
        matches = sample_matches()
        state = empty_state()
        vw.mark_seen(matches, state, TODAY)
        sudo_entry = next(m for m in matches if m["cve"] == "CVE-2021-3156")
        later = [{**sudo_entry, "packages": sudo_entry["packages"] +
                  [{"name": "sudo-ldap", "version": "1", "source": "dpkg", "key": "sudo-ldap"}]}]
        new = vw.filter_new(later, state)
        self.assertEqual([p["name"] for p in new[0]["packages"]], ["sudo-ldap"])

    def test_new_kernel_image_does_not_re_report(self):
        matches = sample_matches()
        state = empty_state()
        vw.mark_seen(matches, state, TODAY)
        k = next(m for m in matches if m["cve"] == "CVE-2024-1086")
        later = [{**k, "packages": k["packages"] + [
            {"name": "linux-image-6.8.0-150-generic", "version": "6.8.0-150.150",
             "source": "dpkg", "key": "linux-image-*"}]}]
        self.assertEqual(vw.filter_new(later, state), [])

    def test_updates_dedupe_by_package_and_candidate(self):
        updates = sample_updates()
        state = empty_state()
        vw.mark_updates_seen(updates, state, TODAY)
        self.assertEqual(vw.filter_new_updates(updates, state), [])
        bumped = [{**updates[0], "candidate": updates[0]["candidate"] + "+1"}]
        self.assertEqual(len(vw.filter_new_updates(bumped, state)), 1)

    def test_state_roundtrip_and_corrupt_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.json"
            self.assertEqual(vw.load_state(path), empty_state())  # missing
            vw.save_state({"seen_kev": {"CVE-2024-1086|linux-image-*": TODAY}, "seen_updates": {}}, path)
            self.assertIn("CVE-2024-1086|linux-image-*", vw.load_state(path)["seen_kev"])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            path.write_text("{not json")
            self.assertEqual(vw.load_state(path), empty_state())


class SecurityFilterTests(unittest.TestCase):
    def test_only_security_pocket(self):
        pkgs = vw.parse_apt_upgradable((DATA / "apt_upgradable_sample.txt").read_text())
        self.assertEqual(len(pkgs), 6)  # "Listing..." and "N:" lines ignored
        sec = vw.security_only(pkgs)
        self.assertEqual([p["name"] for p in sec], ["sudo", "libc6", "vim"])
        sudo = sec[0]
        self.assertEqual(sudo["installed"], "1.9.15p5-3ubuntu5.24.04.4")
        self.assertEqual(sudo["candidate"], "1.9.15p5-3ubuntu5.24.04.5")

    def test_link_updates_to_kev(self):
        by_name = {u["name"]: u for u in sample_updates()}
        self.assertEqual(by_name["sudo"]["kev_cves"], ["CVE-2021-3156", "CVE-2099-0001"])
        self.assertEqual(by_name["vim"]["kev_cves"], [])

    def test_apt_cache_age(self):
        with tempfile.TemporaryDirectory() as d:
            stamp = Path(d) / "stamp"
            stamp.touch()
            os.utime(stamp, (time.time() - 3 * 3600,) * 2)
            self.assertAlmostEqual(vw.apt_cache_age([Path(d) / "missing", stamp]), 3 * 3600, delta=60)
            self.assertIsNone(vw.apt_cache_age([Path(d) / "missing"]))
        self.assertEqual(vw.format_age(3 * 3600), "3h")
        self.assertEqual(vw.format_age(5 * 86400), "5d")


class SortTests(unittest.TestCase):
    def test_kev_items_sorted_by_epss(self):
        items = vw.sort_items(sample_matches(), sample_epss())
        cves = [m["cve"] for m in items]
        self.assertEqual(cves[:4], ["CVE-2021-3156", "CVE-2021-4034", "CVE-2023-38408", "CVE-2024-1086"])
        self.assertEqual(set(cves[4:]), {"CVE-2025-68613", "CVE-2099-0001"})  # no EPSS -> last

    def test_updates_kev_linked_first_then_epss(self):
        matches = sample_matches()
        polkit = vw.parse_apt_upgradable(
            "polkitd/noble-security 124-2ubuntu1.24.04.5 amd64 [upgradable from: 124-2ubuntu1.24.04.4]")
        updates = sample_updates(matches) + vw.link_updates(polkit, matches)
        names = [u["name"] for u in vw.sort_items(updates, sample_epss())]
        # sudo (KEV, EPSS 0.94) > polkitd (KEV, 0.88) > libc6 (no KEV) = vim (no KEV), by name
        self.assertEqual(names, ["sudo", "polkitd", "libc6", "vim"])

    def test_kev_before_non_kev_even_with_no_epss(self):
        items = [{"name": "a", "kev_cves": []}, {"name": "b", "kev_cves": ["CVE-2000-0001"]}]
        self.assertEqual([i["name"] for i in vw.sort_items(items, {})], ["b", "a"])


class MessageTests(unittest.TestCase):
    def setUp(self):
        self.epss = sample_epss()
        self.matches = vw.sort_items(sample_matches(), self.epss)
        self.updates = vw.sort_items(sample_updates(), self.epss)

    def msg(self, kev=None, updates=None, errors=(), notes=(), kernel=None):
        kev = self.matches if kev is None else kev
        updates = self.updates if updates is None else updates
        return vw.build_message(kev, updates, len(updates), list(errors), list(notes), TODAY,
                                self.epss, kernel)

    def test_nothing_new_means_no_message(self):
        self.assertIsNone(vw.build_message([], [], 5, [], ["apt cache age: 3h"], TODAY, {}))

    def test_feed_error_is_reported(self):
        msg = vw.build_message([], [], 0, ["CISA KEV feed unavailable: timed out"], [], TODAY, {})
        self.assertIn("CISA KEV feed unavailable: timed out", msg)

    def test_sections_and_fields(self):
        msg = self.msg(notes=["apt cache age: 3h"])
        self.assertIn("apt cache age: 3h", msg)
        self.assertIn("<b>Actively exploited (KEV) — 6 new possible</b>", msg)
        self.assertIn("<b>Security updates pending — 3 new, 3 total</b>", msg)
        self.assertIn("<b>CVE-2021-3156</b> Sudo\n  sudo 1.9.15p5-3ubuntu5.24.04.4\n"
                      "  EPSS 94.0% · due 2022-04-27 · ⬆ update pending", msg)
        self.assertIn("<b>CVE-2024-1086</b> Linux Kernel", msg)
        self.assertIn("EPSS 1.2% · due 2024-06-20 · ransomware", msg)
        self.assertIn("<b>sudo</b> 1.9.15p5-3ubuntu5.24.04.4 → 1.9.15p5-3ubuntu5.24.04.5\n"
                      "  KEV CVE-2021-3156, CVE-2099-0001 · EPSS 94.0%", msg)
        self.assertIn("<b>vim</b> 2:9.1.0016-1ubuntu7.20 → 2:9.1.0016-1ubuntu7.21", msg)
        self.assertIn("(docker)", msg)
        self.assertIn("EPSS n/a", msg)

    def test_epss_format(self):
        self.assertEqual(vw.format_epss(0.9997), "EPSS 100.0%")
        self.assertEqual(vw.format_epss(0.0123), "EPSS 1.2%")
        self.assertEqual(vw.format_epss(0.0004), "EPSS <0.1%")
        self.assertEqual(vw.format_epss(None), "EPSS n/a")

    def test_kev_section_comes_first(self):
        msg = self.msg()
        self.assertLess(msg.index("Actively exploited"), msg.index("Security updates pending"))

    def test_untrusted_text_is_escaped(self):
        msg = self.msg()
        self.assertIn("&lt;b&gt;Evil&lt;/b&gt; &amp; Co", msg)
        self.assertNotIn("<b>Evil</b>", msg)
        self.assertNotIn("<i>x</i>", msg)

    def test_running_kernel_shown_first(self):
        msg = self.msg(kernel="6.8.0-147-generic")
        self.assertIn("linux-image-6.8.0-147-generic 6.8.0-147.147 +2 more", msg)

    def test_message_respects_telegram_limit(self):
        msg = self.msg(kev=self.matches * 200, updates=self.updates * 200)
        self.assertLessEqual(len(msg), vw.TELEGRAM_LIMIT)
        self.assertIn("Actively exploited", msg)
        self.assertIn("Security updates pending", msg)  # both sections survive truncation
        self.assertEqual(msg.count("…and"), 2)


class WebhookTests(unittest.TestCase):
    def test_allowed(self):
        for url in ["http://127.0.0.1/hook", "http://127.0.0.1:5678/webhook/kev",
                    "http://10.0.0.1/", "http://10.0.0.254:8080/x", "http://10.0.0.7"]:
            self.assertTrue(vw.webhook_url_allowed(url), url)

    def test_refused(self):
        for url in ["https://127.0.0.1/hook", "http://localhost/", "http://10.0.0.255/",
                    "http://10.0.0.0/", "http://10.0.0.256/", "http://10.0.0.010/",
                    "http://10.0.1.5/", "http://10.0.0.5.evil.com/", "http://127.0.0.1.nip.io/",
                    "http://127.0.0.1@evil.com/", "http://evil.com@127.0.0.1/",
                    "http://127.0.0.1:80@evil.com/", "http://127.0.0.1#@evil.com/",
                    "http://127.0.0.1?@evil.com/", "http://127.0.0.1\\@evil.com/",
                    "http://127.0.0.1:99999/", "http://127.0.0.1:/", "http://[::1]/",
                    "http://0x7f000001/", "http://2130706433/", "ftp://127.0.0.1/",
                    "http://127.0.0.1\n.evil.com/", "HTTP://127.0.0.1/", "", None,
                    "http://8.8.8.8/", "//127.0.0.1/"]:
            self.assertFalse(vw.webhook_url_allowed(url), repr(url))

    def test_allowed_urls_resolve_to_allowed_host(self):
        # Make sure requests' URL parser agrees with ours on the host.
        from urllib3.util import parse_url
        for url in ["http://127.0.0.1:5678/webhook/kev", "http://10.0.0.7/a@b"]:
            self.assertIn(parse_url(url).host, {"127.0.0.1", "10.0.0.7"})

    def test_forward_refuses_bad_url_without_network(self):
        with mock.patch.object(vw.requests, "post") as post:
            with self.assertRaisesRegex(RuntimeError, "refused"):
                vw.forward("http://evil.com/", {})
            post.assert_not_called()

    def test_forward_no_redirects_and_kev_only_payload(self):
        payload = vw.forward_payload(sample_matches(), sample_epss(), TODAY)
        self.assertEqual(set(payload), {"source", "host", "date", "kev_matches"})
        self.assertEqual(len(payload["kev_matches"]), 6)
        json.dumps(payload)  # serializable
        resp = mock.Mock(status_code=200)
        with mock.patch.object(vw.requests, "post", return_value=resp) as post:
            vw.forward("http://127.0.0.1:5678/hook", payload)
        self.assertFalse(post.call_args.kwargs["allow_redirects"])
        resp.status_code = 302
        with mock.patch.object(vw.requests, "post", return_value=resp):
            with self.assertRaisesRegex(RuntimeError, "HTTP 302"):
                vw.forward("http://127.0.0.1:5678/hook", payload)


class SafetyTests(unittest.TestCase):
    def test_env_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".env"
            self.assertTrue(vw.env_permissions_ok(p))  # absent is fine
            p.write_text("A=1\n")
            os.chmod(p, 0o644)
            self.assertFalse(vw.env_permissions_ok(p))
            os.chmod(p, 0o600)
            self.assertTrue(vw.env_permissions_ok(p))

    def test_load_env(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".env"
            p.write_text('# c\nTELEGRAM_BOT_TOKEN="abc:def"\nTELEGRAM_CHAT_ID=42\nbad line\n')
            self.assertEqual(vw.load_env(p), {"TELEGRAM_BOT_TOKEN": "abc:def", "TELEGRAM_CHAT_ID": "42"})

    def test_telegram_error_does_not_leak_token(self):
        token = "123:SECRET"
        err = vw.requests.ConnectionError(f"Max retries for url /bot{token}/sendMessage")
        with mock.patch.object(vw.requests, "post", side_effect=err):
            with self.assertRaises(RuntimeError) as ctx:
                vw.send_telegram(token, "1", "hi")
        self.assertNotIn("SECRET", str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

    def test_fetch_errors_become_feed_errors(self):
        with mock.patch.object(vw.requests, "get", side_effect=vw.requests.Timeout()):
            with self.assertRaisesRegex(vw.FeedError, "timed out"):
                vw.fetch_json("https://example.invalid")


if __name__ == "__main__":
    unittest.main()
