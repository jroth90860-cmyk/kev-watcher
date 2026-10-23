import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import vuln_watcher as vw  # noqa: E402

DATA = Path(__file__).resolve().parent / "data"


def load_sample():
    entries = vw.parse_kev(json.loads((DATA / "kev_sample.json").read_text()))
    inventory = vw.parse_dpkg((DATA / "dpkg_sample.txt").read_text())
    inventory += vw.parse_docker((DATA / "docker_sample.txt").read_text())
    aliases = vw.load_aliases(vw.BASE_DIR / "aliases.json")
    return entries, inventory, aliases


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
        self.assertEqual(sum(1 for i in items if i["name"] == "n8n"), 1)  # deduped


class MatchTests(unittest.TestCase):
    def setUp(self):
        entries, inventory, aliases = load_sample()
        self.matches = {m["cve"]: m for m in vw.match_kev(entries, inventory, aliases)}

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
    def test_filter_and_mark_seen(self):
        entries, inventory, aliases = load_sample()
        matches = vw.match_kev(entries, inventory, aliases)
        state = {"seen_kev": {"CVE-2021-3156": "2026-01-01"}}
        new = vw.filter_new(matches, state)
        self.assertNotIn("CVE-2021-3156", [m["cve"] for m in new])
        self.assertEqual(len(new), len(matches) - 1)
        vw.mark_seen(new, state, "2026-10-23")
        self.assertEqual(vw.filter_new(matches, state), [])
        self.assertEqual(state["seen_kev"]["CVE-2021-3156"], "2026-01-01")  # first-seen kept

    def test_state_roundtrip_and_corrupt_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.json"
            self.assertEqual(vw.load_state(path), {"seen_kev": {}})  # missing
            vw.save_state({"seen_kev": {"CVE-2024-1086": "2026-10-23"}}, path)
            self.assertIn("CVE-2024-1086", vw.load_state(path)["seen_kev"])
            path.write_text("{not json")
            self.assertEqual(vw.load_state(path), {"seen_kev": {}})


class MessageTests(unittest.TestCase):
    def setUp(self):
        entries, inventory, aliases = load_sample()
        self.matches = vw.sort_matches(vw.match_kev(entries, inventory, aliases))

    def test_nothing_new_means_no_message(self):
        self.assertIsNone(vw.build_message([], [], "2026-10-23"))

    def test_feed_error_is_reported(self):
        msg = vw.build_message([], ["CISA KEV feed unavailable: timed out"], "2026-10-23")
        self.assertIn("CISA KEV feed unavailable: timed out", msg)

    def test_untrusted_text_is_escaped(self):
        msg = vw.build_message(self.matches, [], "2026-10-23")
        self.assertIn("&lt;b&gt;Evil&lt;/b&gt; &amp; Co", msg)
        self.assertNotIn("<b>Evil</b>", msg)
        self.assertNotIn("<i>x</i>", msg)  # control chars stripped, tags escaped

    def test_message_shows_kev_product_and_package_version(self):
        msg = vw.build_message(self.matches, [], "2026-10-23")
        self.assertIn("CVE-2021-3156", msg)
        self.assertIn("— Sudo\n", msg)
        self.assertIn("— Linux Kernel\n", msg)
        self.assertIn("possible match: sudo 1.9.15p5-3ubuntu5.24.04.4", msg)
        self.assertIn("+2 more", msg)  # kernel images collapsed
        self.assertIn("KEV due 2024-06-20 · ransomware", msg)

    def test_running_kernel_shown_first(self):
        msg = vw.build_message(self.matches, [], "2026-10-23", "6.8.0-147-generic")
        self.assertIn("possible match: linux-image-6.8.0-147-generic 6.8.0-147.147 +2 more", msg)

    def test_message_respects_telegram_limit(self):
        many = self.matches * 200
        msg = vw.build_message(many, [], "2026-10-23")
        self.assertLessEqual(len(msg), vw.TELEGRAM_LIMIT)
        self.assertIn("more", msg)

    def test_sort_newest_first(self):
        dates = [m["date_added"] for m in self.matches]
        self.assertEqual(dates, sorted(dates, reverse=True))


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
