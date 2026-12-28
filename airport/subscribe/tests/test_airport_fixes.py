# -*- coding: utf-8 -*-

import argparse
import base64
import email.message
import gzip
import inspect
import io
import json
import os
import re
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import airport
import collect
import discovery
import mailtm
import utils
from config import models, parse
from crawl import base, extract, helpers
from crawl import models as crawl_models
from crawl.channels import page


class FakeResponse:
    def __init__(self, body=b"", code=200, headers=None):
        self._body = body if isinstance(body, bytes) else body.encode()
        self._code = code
        self.headers = email.message.Message()
        for key, value in headers or []:
            self.headers.add_header(key, value)
        self._pos = 0

    def getcode(self):
        return self._code

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def read(self, n=None):
        if n is None:
            data = self._body[self._pos :]
            self._pos = len(self._body)
            return data
        data = self._body[self._pos : self._pos + n]
        self._pos += len(data)
        return data

    def close(self):
        pass


class CollectFixesTest(unittest.TestCase):
    def test_merge_crawled_keeps_existing_fields(self):
        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            out = os.path.join(td, "out")
            os.makedirs(data)
            os.makedirs(out)
            with open(os.path.join(data, "domains.txt"), "w", encoding="utf8") as f:
                f.write("a.example.com@#@#COUPON@#@#INV@#@#/api/v1/\n")
            captured = {}

            def fake_assign_sites(sites, **kw):
                captured["sites"] = sites
                return [], {}

            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "AIRPORT_OUTPUT", out), \
                 mock.patch.object(
                     collect,
                     "collect_airport",
                     return_value={
                         "a.example.com": discovery.AirportRecord(
                             domain="a.example.com", coupon="", invite_code="", api_prefix=""
                         )
                     },
                 ), \
                 mock.patch.object(collect.AirPort, "enable_special_protocols", return_value=False), \
                 mock.patch.object(collect.pipeline, "assign_sites", side_effect=fake_assign_sites), \
                 mock.patch.object(collect, "naming_task", return_value="task"):
                collect.assign(bin_name="x", overwrite=True, skip_existing_subs=True, display=False)
            site = captured["sites"][0]
            self.assertEqual(site.coupon, "COUPON")
            self.assertEqual(site.invite_code, "INV")
            self.assertEqual(site.api_prefix, "/api/v1/")

    def test_load_exist_skips_none_results(self):
        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            out = os.path.join(td, "out")
            os.makedirs(data)
            os.makedirs(out)
            with open(os.path.join(data, "subscribes.txt"), "w", encoding="utf8") as f:
                f.write("https://a.example.com/sub\nhttps://b.example.com/sub\n")
            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "AIRPORT_OUTPUT", out), \
                 mock.patch.object(collect.AirPort, "enable_special_protocols", return_value=False), \
                 mock.patch.object(collect.utils, "multi_thread_run", return_value=[None, (True, False)]):
                tasks = collect.assign(
                    bin_name="x",
                    refresh=True,
                    subscribes_file="subscribes.txt",
                    skip_existing_subs=False,
                    display=False,
                )
            self.assertEqual(len(tasks), 1)
            self.assertIn(tasks[0].nodes.subscribe_list()[0], {"https://a.example.com/sub", "https://b.example.com/sub"})

    def test_keep_subscription_transient_and_domain_key(self):
        self.assertTrue(collect._keep_subscription((True, False)))
        self.assertTrue(collect._keep_subscription((False, False)))
        self.assertFalse(collect._keep_subscription((False, True)))
        self.assertFalse(collect._keep_subscription(None))
        self.assertEqual(collect._domain_key("http://www.Foo.com/sub"), collect._domain_key("https://foo.com/sub"))

    def test_assign_blocked_valid_scheme_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            out = os.path.join(td, "out")
            os.makedirs(data)
            os.makedirs(out)
            with open(os.path.join(data, "domains.txt"), "w", encoding="utf8") as f:
                f.write("https://a.example.com\n")
            with open(os.path.join(out, "blocked-domains.txt"), "w", encoding="utf8") as f:
                f.write("http://a.example.com\t2026-12-28\n")
            with open(os.path.join(out, "valid-domains.txt"), "w", encoding="utf8") as f:
                f.write("https://a.example.com\n")
            captured = {}

            def fake_assign_sites(sites, **kw):
                captured["sites"] = sites
                return [], {}

            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "AIRPORT_OUTPUT", out), \
                 mock.patch.object(collect.AirPort, "enable_special_protocols", return_value=False), \
                 mock.patch.object(collect.pipeline, "assign_sites", side_effect=fake_assign_sites), \
                 mock.patch.object(collect, "naming_task", return_value="task"):
                collect.assign(bin_name="x", skip_discover=True, skip_existing_subs=True, display=False)
            self.assertEqual(len(captured["sites"]), 1)
            self.assertEqual(captured["sites"][0].domain, "https://a.example.com")

    def test_aggregate_skip_dump_raw_cleans_fields_and_workspace(self):
        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            os.makedirs(data)
            proxies = [
                {
                    "name": "n1",
                    "type": "ss",
                    "server": "1.1.1.1",
                    "port": 443,
                    "sub": "https://www.Example.com/sub",
                    "liveness": True,
                },
                {
                    "name": "n2",
                    "type": "ss",
                    "server": "2.2.2.2",
                    "port": 443,
                    "sub": "https://b.example.com/sub",
                    "liveness": True,
                },
            ]
            cleanup_calls = []
            args = argparse.Namespace(
                invisible=True, key="", gist="", overwrite=False, pages=1, easygoing=False,
                num=1, refresh=False, skip_captcha=False, custom_sites="", skip_discover=True,
                discover_only=False, skip_existing_subs=True, shard_index=0, shard_count=1,
                retry=1, skip=True, threads=1, url="https://www.google.com/generate_204",
                delay=5000, targets=["clash"], all=True, ignore_default_filters=False,
                dump_raw=True, no_push=True, life=0, flow=0,
            )
            dummy = mock.Mock()
            dummy.nodes.subscribe_list.return_value = ["https://old.example.com/sub"]
            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "PATH", td), \
                 mock.patch.object(collect.executable, "which_bin", return_value=("clash", "subconverter")), \
                 mock.patch.object(collect, "assign", return_value=[dummy]), \
                 mock.patch.object(collect.pipeline, "execute_tasks", return_value=[(1, proxies)]), \
                 mock.patch.object(
                     collect.workflow, "cleanup", side_effect=lambda w, f: cleanup_calls.append((w, f))
                 ):
                collect.aggregate(args)
            import yaml

            raw = yaml.safe_load(open(os.path.join(data, "raw-proxies.yaml"), encoding="utf8"))
            for item in raw["proxies"]:
                self.assertNotIn("liveness", item)
                self.assertNotIn("sub", item)
            with open(os.path.join(data, "valid-domains.txt"), encoding="utf8") as f:
                domains = f.read().splitlines()
            self.assertEqual(domains, ["https://b.example.com", "https://example.com"])
            self.assertEqual(cleanup_calls[0][1], ["config.yaml"])

    def test_aggregate_non_skip_dynamic_ports_and_errors(self):
        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            os.makedirs(data)
            os.makedirs(os.path.join(td, "subconverter"))
            proxies = [
                {
                    "name": "n1",
                    "type": "ss",
                    "server": "1.1.1.1",
                    "port": 443,
                    "sub": "https://www.Example.com/sub",
                    "liveness": True,
                }
            ]
            args = argparse.Namespace(
                invisible=True, key="", gist="", overwrite=False, pages=1, easygoing=False,
                num=1, refresh=False, skip_captcha=False, custom_sites="", skip_discover=True,
                discover_only=False, skip_existing_subs=True, shard_index=0, shard_count=1,
                retry=1, skip=False, threads=1, url="https://www.google.com/generate_204",
                delay=5000, targets=["clash"], all=True, ignore_default_filters=False,
                dump_raw=False, no_push=True, life=0, flow=0,
            )
            dummy = mock.Mock()
            dummy.nodes.subscribe_list.return_value = ["https://old.example.com/sub"]

            class FakeProc:
                def __init__(self):
                    self.terminated = False

                def poll(self):
                    return None

                def terminate(self):
                    self.terminated = True

                def wait(self, timeout=None):
                    return 0

                def kill(self):
                    pass

            class FakeConn:
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            proc = FakeProc()
            gen_calls = []

            def fake_generate(path, items, filename, **kwargs):
                gen_calls.append(kwargs)
                return items

            def fake_convert(binname, artifact):
                fn = collect.subconverter.get_filename(target="clash")
                with open(os.path.join(td, "subconverter", fn), "w", encoding="utf8") as f:
                    f.write("proxies: []\n")
                return True

            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "PATH", td), \
                 mock.patch.object(collect.executable, "which_bin", return_value=("clash", "subconverter")), \
                 mock.patch.object(collect, "assign", return_value=[dummy]), \
                 mock.patch.object(collect.pipeline, "execute_tasks", return_value=[(1, proxies)]), \
                 mock.patch.object(collect.clash, "generate_config", side_effect=fake_generate), \
                 mock.patch.object(collect.utils, "chmod", return_value=None), \
                 mock.patch.object(collect.subprocess, "Popen", return_value=proc), \
                 mock.patch.object(collect.socket, "create_connection", return_value=FakeConn()), \
                 mock.patch.object(collect.utils, "multi_thread_run", return_value=[True]), \
                 mock.patch.object(collect.subconverter, "generate_conf", return_value=True), \
                 mock.patch.object(collect.subconverter, "convert", side_effect=fake_convert), \
                 mock.patch.object(collect.workflow, "cleanup", return_value=None):
                collect.aggregate(args)
            self.assertTrue(gen_calls and gen_calls[0].get("controller", "").startswith("127.0.0.1:"))
            self.assertGreater(gen_calls[0].get("mixed_port", 0), 0)
            self.assertTrue(proc.terminated)

            with mock.patch.object(collect.executable, "which_bin", side_effect=RuntimeError("unsupported")):
                with self.assertRaises(SystemExit) as ctx:
                    collect.aggregate(args)
                self.assertEqual(ctx.exception.code, 1)

            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "PATH", td), \
                 mock.patch.object(collect.executable, "which_bin", return_value=("clash", "subconverter")), \
                 mock.patch.object(collect, "assign", return_value=[dummy]), \
                 mock.patch.object(collect.pipeline, "execute_tasks", return_value=[(1, proxies)]), \
                 mock.patch.object(collect.clash, "generate_config", side_effect=fake_generate), \
                 mock.patch.object(collect.utils, "chmod", side_effect=RuntimeError("chmod failed")):
                with self.assertRaises(SystemExit) as ctx:
                    collect.aggregate(args)
                self.assertEqual(ctx.exception.code, 1)


class AirportFixesTest(unittest.TestCase):
    def test_order_plan_cooldown_only_when_plan_fetch_confirmed(self):
        ap = airport.AirPort(name="t", site="https://example.com")
        blocked = []
        with mock.patch.object(airport.renewal, "get_free_plan", return_value=None), \
             mock.patch.object(airport, "_record_blocked_domain", side_effect=lambda d, r="": blocked.append((d, r))), \
             mock.patch.object(airport.AirPort, "_plan_fetch_ok", return_value=False):
            self.assertFalse(ap.order_plan("a@b.com", "pw"))
        self.assertEqual(blocked, [])
        with mock.patch.object(airport.renewal, "get_free_plan", return_value=None), \
             mock.patch.object(airport, "_record_blocked_domain", side_effect=lambda d, r="": blocked.append((d, r))), \
             mock.patch.object(airport.AirPort, "_plan_fetch_ok", return_value=True):
            self.assertFalse(ap.order_plan("a@b.com", "pw"))
        self.assertEqual(blocked[0][1], "no_free_plan")

    def test_plan_fetch_ok_checks_free_plan_and_coupon(self):
        ap = airport.AirPort(name="t", site="https://example.com")
        free_plan = json.dumps({"data": [{"id": 1, "month_price": 0, "transfer_enable": 100}]})
        paid_plan = json.dumps({"data": [{"id": 1, "month_price": 10, "transfer_enable": 100}]})
        with mock.patch.object(utils, "http_get", return_value=free_plan):
            self.assertFalse(ap._plan_fetch_ok("c=1", "", 1))
        with mock.patch.object(utils, "http_get", return_value=paid_plan):
            self.assertTrue(ap._plan_fetch_ok("c=1", "", 1))
        ap.coupon = "FREE"
        with mock.patch.object(utils, "http_get", return_value=paid_plan):
            self.assertFalse(ap._plan_fetch_ok("c=1", "", 1))
        ap.coupon = ""
        self.assertFalse(ap._plan_fetch_ok("", "", 1))

    def test_hy2_protocol(self):
        self.assertTrue(airport.AirPort.check_protocol("hy2://pass@host:443?sni=a.com#n"))
        self.assertEqual(helpers._looks_like_subscription(b"hy2://pass@host:443?sni=a.com#n\n"), "yes")

    def test_register_non_json_does_not_recurse(self):
        ap = airport.AirPort(name="t", site="https://example.com")
        resp = FakeResponse(b"<html>challenge</html>", headers=[("Set-Cookie", "sid=1; Path=/")])
        calls = []

        def fake_open(*a, **kw):
            calls.append(1)
            return resp

        with mock.patch.object(utils, "safe_urlopen", side_effect=fake_open), \
             mock.patch.object(airport.AirPort, "order_plan", return_value=False), \
             mock.patch.object(airport.renewal, "get_subscribe_info", return_value=None):
            ck, auth = ap.register("a@b.com", "pw", retry=2)
        self.assertEqual(len(calls), 1)
        self.assertEqual((ck, auth), ("sid=1", ""))

    def test_register_redirect_updates_endpoints(self):
        ap = airport.AirPort(name="t", site="https://old.example.com")
        err = urllib.error.HTTPError(
            "https://old.example.com/api/v1/passport/auth/register",
            302,
            "Found",
            {"Location": "https://new.example.com/api/v1/passport/auth/register"},
            io.BytesIO(b""),
        )
        resp = FakeResponse(b'{"data":{"token":"tok"}}')
        with mock.patch.object(utils, "safe_urlopen", side_effect=[err, resp]), \
             mock.patch.object(airport.AirPort, "order_plan", return_value=False), \
             mock.patch.object(airport.renewal, "get_subscribe_info", return_value=None):
            ap.register("a@b.com", "pw", retry=2)
        self.assertEqual(ap.ref, "https://new.example.com")
        self.assertEqual(ap.fetch, "https://new.example.com/api/v1/user/server/fetch")
        self.assertEqual(ap.send_email, "https://new.example.com/api/v1/passport/comm/sendEmailVerify")

    def test_register_redirect_without_prefix_resets_api_prefix(self):
        ap = airport.AirPort(name="t", site="https://old.example.com")
        err = urllib.error.HTTPError(
            "https://old.example.com/api/v1/passport/auth/register",
            302,
            "Found",
            {"Location": "https://new.example.com/passport/auth/register"},
            io.BytesIO(b""),
        )
        resp = FakeResponse(b'{"data":{"token":"tok"}}')
        with mock.patch.object(utils, "safe_urlopen", side_effect=[err, resp]), \
             mock.patch.object(airport.AirPort, "order_plan", return_value=False), \
             mock.patch.object(airport.renewal, "get_subscribe_info", return_value=None):
            ap.register("a@b.com", "pw", retry=2)
        self.assertEqual(ap.api_prefix, "/")
        self.assertEqual(ap.fetch, "https://new.example.com/user/server/fetch")

    def test_decode_convert_exception_returns_empty(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(airport, "PATH", td), \
                 mock.patch.object(airport.subconverter, "generate_conf", return_value=True), \
                 mock.patch.object(airport.subconverter, "convert", side_effect=ValueError("missing bin")):
                out = airport.AirPort.decode(
                    "vless://uuid@example.com:443#n", program="x", artifact="art", use_subconverter=True
                )
            self.assertEqual(out, [])

    def test_whitelist_normalization(self):
        with mock.patch.object(utils, "http_get", return_value='{"data":{"email_whitelist_suffix":"gmail.com"}}'):
            rr = airport.AirPort.get_register_require("https://example.com")
        self.assertEqual(rr.whitelist, ["gmail.com"])
        with mock.patch.object(utils, "http_get", return_value='{"data":{"email_whitelist_suffix":" gmail.com "}}'):
            rr = airport.AirPort.get_register_require("https://example.com")
        self.assertEqual(rr.whitelist, ["gmail.com"])
        with mock.patch.object(utils, "http_get", return_value='{"data":{"email_whitelist_suffix":{"a":"b"}}}'):
            rr = airport.AirPort.get_register_require("https://example.com")
        self.assertEqual(rr.whitelist, [])


class DiscoveryFixesTest(unittest.TestCase):
    def test_telegram_pages(self):
        html = '<link href="https://t.me/s/chan?before=123" rel="canonical">'
        with mock.patch.object(discovery.utils, "http_get", return_value=html):
            self.assertEqual(discovery.count_telegram_pages("chan"), 123)
        src = discovery.TelegramSource(channel="chan", page_num=3)
        with mock.patch.object(discovery, "count_telegram_pages", return_value=0):
            self.assertEqual(src._page_urls(), ["https://t.me/s/chan"])
        with mock.patch.object(discovery, "count_telegram_pages", return_value=100):
            urls = src._page_urls()
        self.assertEqual(urls[0], "https://t.me/s/chan")
        self.assertEqual(len(urls), 3)
        self.assertIn("?before=100", urls[1])

    def test_domain_validator_keeps_domain_on_fetch_failure(self):
        with mock.patch.object(utils, "http_get", return_value=""):
            accepted, _ = discovery.DomainValidator().validate("https://example.com")
        self.assertTrue(accepted)

    def test_domain_validator_rejects_malformed_url(self):
        for bad in ("not a url", "https://", ""):
            accepted, _ = discovery.DomainValidator().validate(bad)
            self.assertFalse(accepted, bad)

    def test_probe_direct_sub_url_dns_transient(self):
        with mock.patch.object(helpers, "_check_url_safety", side_effect=[(False, "dns_error"), (False, "dns_error")]), \
             mock.patch.object(discovery.time, "sleep", return_value=None):
            self.assertTrue(discovery.probe_direct_sub_url("https://example.com/sub"))
        with mock.patch.object(helpers, "_check_url_safety", return_value=(False, "unsafe")):
            self.assertFalse(discovery.probe_direct_sub_url("https://example.com/sub"))


class MailtmFixesTest(unittest.TestCase):
    def test_multiple_set_cookie(self):
        em = mailtm.Emailnator()
        resp = FakeResponse(
            b"<html></html>",
            headers=[
                ("Set-Cookie", "XSRF-TOKEN=abc%3D; Path=/; HttpOnly"),
                ("Set-Cookie", "gmailnator_session=xyz123; Path=/; HttpOnly"),
            ],
        )
        with mock.patch.object(utils, "safe_urlopen", return_value=resp):
            cookies, xsrf = em._get_xsrf_token(retry=1)
        self.assertIn("XSRF-TOKEN=abc%3D", cookies)
        self.assertIn("gmailnator_session=xyz123", cookies)
        self.assertEqual(xsrf, "abc=")

    def test_monitor_account_returns_only_new_message(self):
        class FakeMail(mailtm.TemporaryMail):
            def __init__(self, seq):
                self.seq = seq
                self.i = 0

            def get_messages(self, account):
                idx = min(self.i, len(self.seq) - 1)
                self.i += 1
                return self.seq[idx]

        old = mailtm.Message(text="welcome", id="1")
        new = mailtm.Message(text="code 123456", id="2")
        acc = mailtm.Account(address="a@b.com")
        self.assertIsNone(FakeMail([[old], [old]]).monitor_account(acc, timeout=0, sleep=1))
        self.assertIs(FakeMail([[old], [old, new]]).monitor_account(acc, timeout=1, sleep=1), new)

    def test_mailtm_jwt_failure(self):
        mt = mailtm.MailTM()
        with mock.patch.object(mt, "generate_address", return_value="a@b.com"), \
             mock.patch.object(mt, "_make_account_request", return_value={"id": "1", "address": "a@b.com"}), \
             mock.patch.object(mt, "_generate_jwt", return_value=False):
            self.assertIsNone(mt.get_account())

    def test_message_id_validation(self):
        self.assertTrue(mailtm._is_valid_message_id("eyJpZCI6MX0"))
        self.assertTrue(mailtm._is_valid_message_id("ab-c_d"))
        self.assertFalse(mailtm._is_valid_message_id("!!!bad"))
        self.assertFalse(mailtm._is_valid_message_id(""))

    def test_guerrilla_fetches_full_body(self):
        gm = mailtm.GuerrillaMail()
        list_json = json.dumps(
            {"list": [{"mail_id": "2", "mail_from": "x@y.com", "mail_excerpt": "x" * 60, "mail_subject": "s"}]}
        )
        full_json = json.dumps({"mail_body": "your code is 654321"})
        with mock.patch.object(utils, "http_get", side_effect=[list_json, full_json]) as m:
            msgs = gm.get_messages(mailtm.Account(address="a@b.com", id="sid"))
        self.assertIn("654321", msgs[0].text)
        self.assertEqual(m.call_count, 2)

    def test_get_account_signatures_and_retry(self):
        for cls in (mailtm.TempMailPlus, mailtm.MailDrop, mailtm.GuerrillaMail, mailtm.Emailnator):
            self.assertIn("retry", inspect.signature(cls.get_account).parameters)
        em = mailtm.Emailnator()
        seen = {}

        def fake_xsrf(retry=3):
            seen["retry"] = retry
            return "", ""

        with mock.patch.object(em, "_get_xsrf_token", side_effect=fake_xsrf):
            self.assertIsNone(em.get_account(retry=2))
        self.assertEqual(seen["retry"], 2)

    def test_emailnator_requires_session_cookie(self):
        em = mailtm.Emailnator()
        resp = FakeResponse(b"<html></html>", headers=[("Set-Cookie", "XSRF-TOKEN=abc%3D; Path=/")])
        with mock.patch.object(utils, "safe_urlopen", return_value=resp) as m:
            cookies, xsrf = em._get_xsrf_token(retry=2)
        self.assertEqual(m.call_count, 2)
        self.assertNotIn("gmailnator_session=", cookies)
        with mock.patch.object(em, "_get_xsrf_token", return_value=("XSRF-TOKEN=abc%3D", "abc=")):
            self.assertIsNone(em.get_account(retry=1))

    def test_monitor_account_initial_fetch_retry(self):
        class FakeMail(mailtm.TemporaryMail):
            def __init__(self, seq):
                self.seq = seq
                self.i = 0

            def get_messages(self, account):
                idx = min(self.i, len(self.seq) - 1)
                self.i += 1
                return self.seq[idx]

        old = mailtm.Message(text="welcome", id="1")
        new = mailtm.Message(text="code 123456", id="2")
        acc = mailtm.Account(address="a@b.com")
        with mock.patch.object(mailtm.time, "sleep", return_value=None):
            got = FakeMail([[], [old], [old, new]]).monitor_account(acc, timeout=1, sleep=1)
        self.assertIs(got, new)

    def test_rootsh_cookie_and_bool(self):
        rs = mailtm.RootSh()
        resp = FakeResponse(
            b'<html><li><a href="javascript:;">example.com</a></li></html>',
            headers=[("Set-Cookie", "a=1; Path=/"), ("Set-Cookie", "b=2; Path=/")],
        )
        with mock.patch.object(utils, "safe_urlopen", return_value=resp):
            domains = rs.get_domains_list()
        self.assertEqual(domains, ["example.com"])
        self.assertIn("a=1", rs.headers["Cookie"])
        self.assertIn("b=2", rs.headers["Cookie"])
        rs2 = mailtm.RootSh()
        with mock.patch.object(rs2, "generate_address", return_value="a@b.com"), \
             mock.patch.object(utils, "safe_urlopen", return_value=FakeResponse(b'{"success": true}')):
            acc = rs2.get_account()
        self.assertIsNotNone(acc)


class CrawlHelpersFixesTest(unittest.TestCase):
    def test_is_expired_zero_semantics(self):
        self.assertEqual(helpers.is_expired("upload=0; download=0; total=0; expire=9999999999"), (True, False))
        self.assertEqual(helpers.is_expired("upload=0; download=0; total=0; expire=0"), (True, False))
        self.assertEqual(helpers.is_expired("upload=0; download=0; total=107374182400; expire=0"), (True, False))
        self.assertEqual(helpers.is_expired("expire=9999999999"), (True, False))
        self.assertEqual(helpers.is_expired("upload=0; download=0; total=107374182400; expire=1"), (False, True))

    def test_looks_like_subscription_utf8_and_base64(self):
        data = b"a" * 8191 + "中文节点".encode("utf-8")
        self.assertNotEqual(helpers._looks_like_subscription(data[:8192]), "no")
        data2 = b"vless://uuid@example.com:443#n\n" + b"x" * 9000 + b"\xff"
        self.assertEqual(helpers._looks_like_subscription(data2), "yes")
        b64 = base64.urlsafe_b64encode(b"vless://uuid@example.com:443#n\n").decode().rstrip("=")
        self.assertEqual(helpers._looks_like_subscription(b64.encode()), "yes")
        err = base64.b64encode(b"Subscription expired please contact support").decode()
        self.assertNotEqual(helpers._looks_like_subscription(err.encode()), "yes")
        self.assertNotEqual(helpers._looks_like_subscription(b"a" * 40), "yes")

    def test_check_status_transient_gzip_retry_and_dns(self):
        body = b"vless://uuid@example.com:443?security=tls#n\n"
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", side_effect=urllib.error.URLError("x")):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (False, False))
        gz = gzip.compress(body)
        resp = FakeResponse(gz, headers=[("Content-Encoding", "gzip"), ("Content-Type", "text/plain")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=resp):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (True, False))
        err = urllib.error.HTTPError("https://example.com/sub", 429, "Too Many", {}, io.BytesIO(b"rate"))
        ok_resp = FakeResponse(body, headers=[("Content-Type", "text/plain")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", side_effect=[err, ok_resp]) as m:
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=2), (True, False))
            self.assertEqual(m.call_count, 2)
        err2 = urllib.error.HTTPError("https://example.com/sub", 400, "Bad", {}, io.BytesIO(b"TOKEN IS ERROR"))
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", side_effect=err2):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (False, True))
        with mock.patch.object(helpers, "_check_url_safety", return_value=(False, "dns_error")) as m, \
             mock.patch.object(helpers.time, "sleep", return_value=None):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=2), (False, False))
            self.assertEqual(m.call_count, 2)
        with mock.patch.object(helpers, "_check_url_safety", return_value=(False, "unsafe")):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (False, True))

    def test_check_status_utf8_boundary_base64_and_surge(self):
        body = b"vless://u@a.com:443?security=tls#n\n" + b"#" + ("中文" * 5000).encode("utf-8")
        resp = FakeResponse(body, headers=[("Content-Type", "text/plain")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=resp):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (True, False))
        err_page = base64.b64encode(
            b"<html><body><h1>Subscription expired</h1><p>Please contact support.</p></body></html>"
        )
        resp2 = FakeResponse(err_page, headers=[("Content-Type", "text/plain")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=resp2):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (False, True))
        surge = b"[Proxy]\nDIRECT = direct\n" + b"x" * 40
        surge_b64 = base64.urlsafe_b64encode(surge).decode().rstrip("=")
        resp3 = FakeResponse(surge_b64.encode(), headers=[("Content-Type", "text/plain")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=resp3):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (True, False))

    def test_check_status_gzip_output_limit(self):
        body = b"vless://uuid@example.com:443#n\n" + b"x" * 200000
        gz = gzip.compress(body)
        resp = FakeResponse(gz, headers=[("Content-Encoding", "gzip")])
        raw = helpers._read_subscription_body(resp, content_encoding="gzip")
        self.assertIsNotNone(raw)
        self.assertLessEqual(len(raw), helpers._VALIDATE_UNIDENTIFIED_BYTES)

    def test_check_url_safety_uses_tri_state_without_extra_dns(self):
        import urlvalidator

        with mock.patch.object(urlvalidator, "check_url_safety", create=True, return_value=(False, "dns_error")) as m, \
             mock.patch.object(helpers.socket, "getaddrinfo", side_effect=AssertionError("must not resolve twice")):
            self.assertEqual(helpers._check_url_safety("https://example.com/sub"), (False, "dns_error"))
            self.assertEqual(m.call_count, 1)

    def test_fetch_jobs_single_and_is_reachable_http_error(self):
        ctx = crawl_models.CrawlContext(
            mode=0, include_nodes=False, max_fails=1, exclude="", task=models.TaskParams(),
            storage=None, pushtool=None,
        )
        with mock.patch.object(page.PageChannel, "fetch", return_value=crawl_models.ChannelResult()):
            self.assertIsInstance(helpers.fetch_jobs(page.PageChannel(), ctx), crawl_models.ChannelResult)
        err = urllib.error.HTTPError("https://example.com", 404, "Not Found", {}, io.BytesIO(b""))
        with mock.patch.object(utils, "safe_urlopen", side_effect=err):
            self.assertFalse(helpers.is_reachable("https://example.com", retry=1))


class ExtractFixesTest(unittest.TestCase):
    def test_protocol_regex_ipv6_and_special(self):
        ipv6 = "vless://uuid@[2001:db8::1]:443?security=tls#n"
        self.assertEqual(re.findall(extract.PROTOCOL_REGEX, ipv6, flags=re.I), [ipv6])
        special = "trojan://p@ss!word@example.com:443?sni=a.com#n"
        self.assertEqual(re.findall(extract.PROTOCOL_REGEX, special, flags=re.I), [special])

    def test_include_exclude_query_and_entities(self):
        content = (
            "https://a.example.com/api/v1/client/subscribe?token=abcdef0123456789abcdef0123456789abcdef0123&flag=clash\n"
            "https://b.example.com/api/v1/client/subscribe?token=abcdef0123456789"
        )
        res = extract.extract_subscribes(content, include=r"a\.example\.com")
        self.assertEqual(len(res.items), 1)
        self.assertIn("a.example.com", res.items[0].url)
        self.assertIn("&flag=clash", res.items[0].url)
        res2 = extract.extract_subscribes(content, exclude=r"A\.EXAMPLE\.COM")
        self.assertEqual(len(res2.items), 1)
        self.assertIn("b.example.com", res2.items[0].url)
        agg = (
            "https://agg.example.com/sub?target=clash&url="
            "https%3A%2F%2Fsub.example.com%2Fapi%2Fv1%2Fclient%2Fsubscribe%3Ftoken%3Dabc%2Bdef%2B1234567890"
        )
        res3 = extract.extract_subscribes(agg)
        self.assertTrue(res3.items)
        self.assertIn("token=abc+def+1234567890", res3.items[0].url)
        res4 = extract.extract_subscribes("https://x.example.com/sub?target=clash&amp;flag=1")
        self.assertTrue(res4.items)
        self.assertIn("&flag=1", res4.items[0].url)


class ConfigCrawlFixesTest(unittest.TestCase):
    def test_site_roundtrip(self):
        data = {
            "sites": [
                {
                    "name": "s",
                    "domain": "https://example.com",
                    "subscribe": "https://example.com/sub",
                    "uris": ["vless://x"],
                    "proxies": [{"name": "p", "type": "ss"}],
                    "skip_cache": True,
                    "allow_nonstandard": True,
                    "persist_only": True,
                    "discovered": True,
                }
            ]
        }
        cfg = models.ProcessConfig.parse(data)
        site = cfg.sites[0]
        self.assertEqual(site.nodes.uris, ["vless://x"])
        self.assertEqual(site.nodes.proxies, [{"name": "p", "type": "ss"}])
        self.assertTrue(site.skip_cache and site.allow_nonstandard and site.persist_only and site.discovered)
        cfg2 = models.ProcessConfig.parse(cfg.to_dict())
        site2 = cfg2.sites[0]
        self.assertEqual(site2.nodes.uris, ["vless://x"])
        self.assertEqual(site2.nodes.proxies, [{"name": "p", "type": "ss"}])
        self.assertTrue(site2.skip_cache and site2.allow_nonstandard and site2.persist_only and site2.discovered)

    def test_task_params_and_boundaries(self):
        site = models.SiteConfig(check_alive=False, enable=False)
        models.TaskParams(enable=True, check_alive=True).apply_to_site(site)
        self.assertTrue(site.enable and site.check_alive)
        with self.assertRaises(parse.ParseError):
            models.PageJob.parse(parse.Node({"url": "https://example.com", "headers": ["x"]}))
        with self.assertRaises(parse.ParseError):
            models.PageJob.parse(
                parse.Node(
                    {"url": "https://example.com", "paged": True, "placeholder": "{}", "start": 1, "end": 2000}
                )
            )
        job = models.PageJob(url="https://example.com/{}", paged=True, placeholder="{}", start=1, end=2000)
        self.assertEqual(job.expand_urls(), [])
        self.assertTrue(models.NodeInput(subscribe=[123]).empty())
        tp = models.TaskParams(push_to=["a"])
        merged = tp.merge(models.TaskParams())
        merged.push_to.append("b")
        self.assertEqual(tp.push_to, ["a"])
        with self.assertRaises(parse.ParseError):
            models.GroupConfig.parse("g", parse.Node({"targets": {"Clash": "a", "clash": "b"}}))
        cfg = models.CrawlConfig.parse(
            parse.Node({"repositories": None, "pages": None, "scripts": None}), models.StorageConfig()
        )
        self.assertIsNone(cfg.repositories)
        self.assertIsNone(cfg.pages)
        self.assertIsNone(cfg.scripts)

    def test_parse_trim_and_finite(self):
        obj = parse.ObjectNode({"password": " pw "})
        self.assertEqual(obj.string("password", trim=False), " pw ")
        self.assertEqual(obj.string("password"), "pw")
        with self.assertRaises(parse.ParseError):
            parse.ObjectNode({"x": float("nan")}).number("x")
        with self.assertRaises(parse.ParseError):
            parse.ObjectNode({"x": float("inf")}).number("x")
        with self.assertRaises(parse.ParseError):
            parse.ObjectNode({"x": 10**400}).number("x")

    def test_channel_result_dedupe_and_page_channel(self):
        cr = crawl_models.ChannelResult()
        cr.add_subscribe("https://a.example.com/sub", "x")
        cr.add_subscribe("https://a.example.com/sub", "x")
        self.assertEqual(len(cr.items), 1)
        cr2 = crawl_models.ChannelResult()
        cr2.add_subscribe("https://a.example.com/sub", "x")
        cr.merge(cr2)
        self.assertEqual(len(cr.items), 1)
        ctx = crawl_models.CrawlContext(
            mode=0, include_nodes=False, max_fails=1, exclude="", task=models.TaskParams(),
            storage=None, pushtool=None,
        )
        job = models.PageJob(url="https://example.com", task=models.TaskParams(push_to=["dest"]))
        captured = {}

        def fake_fetch_jobs(jobs, ctx):
            captured["jobs"] = jobs
            return crawl_models.ChannelResult()

        with mock.patch.object(helpers, "fetch_jobs", side_effect=fake_fetch_jobs):
            page.PageChannel().crawl([job], ctx)
        self.assertEqual(captured["jobs"][0].push_to, ["dest"])
        pc = page.PageChannel(url="https://example.com", headers={"Referer": "https://ref.example.com"})
        seen_headers = {}

        def fake_http_get(url, headers=None, **kw):
            seen_headers.update(headers or {})
            return ""

        with mock.patch.object(page.utils, "http_get", side_effect=fake_http_get):
            pc.fetch(ctx)
        self.assertIn("User-Agent", seen_headers)
        self.assertEqual(seen_headers.get("Referer"), "https://ref.example.com")
        with mock.patch.object(page.PageChannel, "fetch", return_value=crawl_models.ChannelResult()) as m:
            pc.fetch_many(ctx, "https://example.com")
            self.assertEqual(m.call_count, 1)
            self.assertEqual(m.call_args.kwargs.get("url"), "https://example.com")
        with mock.patch.object(base.logger, "warning") as w:
            base.register_channel(page.PageChannel())
            self.assertTrue(w.called)


if __name__ == "__main__":
    unittest.main()
