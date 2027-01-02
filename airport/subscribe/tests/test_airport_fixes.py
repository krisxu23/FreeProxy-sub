# -*- coding: utf-8 -*-

import argparse
import base64
import email.message
import gzip
import http.client
import importlib.util
import inspect
import io
import json
import os
import re
import socket
import sys
import tempfile
import time
import types
import unittest
import urllib.error
import zlib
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
        self.status = code
        self.closed = False
        self.headers = email.message.Message()
        for key, value in headers or []:
            self.headers.add_header(key, value)
        self._pos = 0

    def getcode(self):
        return self._code

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def geturl(self):
        return getattr(self, "url", "")

    def read(self, n=None):
        if n is None:
            data = self._body[self._pos :]
            self._pos = len(self._body)
            return data
        data = self._body[self._pos : self._pos + n]
        self._pos += len(data)
        return data

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
        return False


class ChunkedResponse(FakeResponse):
    def __init__(self, chunks, headers=None):
        super().__init__(b"", headers=headers)
        self._chunks = list(chunks)

    def read(self, n=None):
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        if n is not None and len(chunk) > n:
            self._chunks.insert(0, chunk[n:])
            chunk = chunk[:n]
        return chunk


class ReadTimeoutResponse(FakeResponse):
    def read(self, n=None):
        raise TimeoutError("read timeout")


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
                 mock.patch.object(collect.utils, "http_get", return_value='{"meta":true}'), \
                 mock.patch.object(collect.utils, "multi_thread_run", return_value=[True]), \
                 mock.patch.object(collect.subconverter, "generate_conf", return_value=True), \
                 mock.patch.object(collect.subconverter, "convert", side_effect=fake_convert), \
                 mock.patch.object(collect.workflow, "cleanup", return_value=None):
                collect.aggregate(args)
            self.assertTrue(gen_calls and gen_calls[0].get("controller", "").startswith("127.0.0.1:"))
            self.assertGreater(gen_calls[0].get("mixed_port", 0), 0)
            self.assertTrue(proc.terminated)

            old_calls = []

            def old_generate(path, items, filename):
                old_calls.append(1)
                return items

            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "PATH", td), \
                 mock.patch.object(collect.executable, "which_bin", return_value=("clash", "subconverter")), \
                 mock.patch.object(collect, "assign", return_value=[dummy]), \
                 mock.patch.object(collect.pipeline, "execute_tasks", return_value=[(1, proxies)]), \
                 mock.patch.object(collect.clash, "generate_config", new=old_generate), \
                 mock.patch.object(collect.utils, "chmod", return_value=None), \
                 mock.patch.object(collect.subprocess, "Popen", return_value=FakeProc()), \
                 mock.patch.object(collect.utils, "http_get", return_value='{"meta":true}'), \
                 mock.patch.object(collect.utils, "multi_thread_run", return_value=[True]), \
                 mock.patch.object(collect.subconverter, "generate_conf", return_value=True), \
                 mock.patch.object(collect.subconverter, "convert", side_effect=fake_convert), \
                 mock.patch.object(collect.workflow, "cleanup", return_value=None):
                collect.aggregate(args)
            self.assertTrue(old_calls)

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


    def test_naming_task_sanitizes_port_and_ipv6(self):
        for url in ("https://example.com:8443", "https://[2001:db8::1]"):
            name = helpers.naming_task(url)
            self.assertNotIn(":", name)
            self.assertNotIn("[", name)
            self.assertNotIn("]", name)

    def test_aggregate_skip_empty_nodes_exits(self):
        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            os.makedirs(data)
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
            proxies = [{"name": "n1", "type": "ss", "server": "1.1.1.1", "port": 443}]
            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "PATH", td), \
                 mock.patch.object(collect.executable, "which_bin", return_value=("clash", "subconverter")), \
                 mock.patch.object(collect, "assign", return_value=[dummy]), \
                 mock.patch.object(collect.pipeline, "execute_tasks", return_value=[(1, proxies)]), \
                 mock.patch.object(collect.clash, "filter_proxies", return_value={"proxies": []}):
                with self.assertRaises(SystemExit) as ctx:
                    collect.aggregate(args)
                self.assertEqual(ctx.exception.code, 0)


    def test_read_text_file_tolerant_and_bom(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "a.txt")
            with open(path, "wb") as f:
                f.write(b"\xef\xbb\xbfhttps://a.example.com/sub\n")
            self.assertEqual(collect._read_text_file(path), "https://a.example.com/sub\n")
            bad = os.path.join(td, "bad.txt")
            with open(bad, "wb") as f:
                f.write(b"\xff\xfe\x00bad")
            self.assertIsInstance(collect._read_text_file(bad), str)
            self.assertEqual(collect._read_text_file(os.path.join(td, "missing.txt")), "")

    def test_load_exist_handles_bom(self):
        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            out = os.path.join(td, "out")
            os.makedirs(data)
            os.makedirs(out)
            with open(os.path.join(data, "subscribes.txt"), "wb") as f:
                f.write(b"\xef\xbb\xbfhttps://a.example.com/sub\n")
            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "AIRPORT_OUTPUT", out), \
                 mock.patch.object(collect.AirPort, "enable_special_protocols", return_value=False), \
                 mock.patch.object(collect.utils, "multi_thread_run", return_value=[(True, False)]):
                tasks = collect.assign(
                    bin_name="x",
                    refresh=True,
                    subscribes_file="subscribes.txt",
                    skip_existing_subs=False,
                    display=False,
                )
            self.assertEqual(len(tasks), 1)
            self.assertEqual(tasks[0].nodes.subscribe_list()[0], "https://a.example.com/sub")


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
        with mock.patch.object(utils, "http_get", return_value='{"data": []}'):
            self.assertFalse(ap._plan_fetch_ok("c=1", "", 1))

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
            {"Location": "https://old.example.com/api/v2/passport/auth/register"},
            io.BytesIO(b""),
        )
        resp = FakeResponse(b'{"data":{"token":"tok"}}')
        with mock.patch("urlvalidator.check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", side_effect=[err, resp]), \
             mock.patch.object(airport.AirPort, "order_plan", return_value=False), \
             mock.patch.object(airport.renewal, "get_subscribe_info", return_value=None):
            ap.register("a@b.com", "pw", retry=2)
        self.assertEqual(ap.ref, "https://old.example.com")
        self.assertEqual(ap.fetch, "https://old.example.com/api/v2/user/server/fetch")
        self.assertEqual(ap.send_email, "https://old.example.com/api/v2/passport/comm/sendEmailVerify")

    def test_register_redirect_without_prefix_resets_api_prefix(self):
        ap = airport.AirPort(name="t", site="https://old.example.com")
        err = urllib.error.HTTPError(
            "https://old.example.com/api/v1/passport/auth/register",
            302,
            "Found",
            {"Location": "https://old.example.com/passport/auth/register"},
            io.BytesIO(b""),
        )
        resp = FakeResponse(b'{"data":{"token":"tok"}}')
        with mock.patch("urlvalidator.check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", side_effect=[err, resp]), \
             mock.patch.object(airport.AirPort, "order_plan", return_value=False), \
             mock.patch.object(airport.renewal, "get_subscribe_info", return_value=None):
            ap.register("a@b.com", "pw", retry=2)
        self.assertEqual(ap.api_prefix, "/")
        self.assertEqual(ap.fetch, "https://old.example.com/user/server/fetch")

    def test_register_redirect_blocks_cross_origin_and_downgrade(self):
        for loc in (
            "https://evil.example.com/api/v1/passport/auth/register",
            "http://old.example.com/api/v1/passport/auth/register",
        ):
            ap = airport.AirPort(name="t", site="https://old.example.com")
            err = urllib.error.HTTPError(
                "https://old.example.com/api/v1/passport/auth/register",
                302,
                "Found",
                {"Location": loc},
                io.BytesIO(b""),
            )
            with mock.patch("urlvalidator.check_url_safety", return_value=(True, "ok")), \
                 mock.patch.object(utils, "safe_urlopen", side_effect=[err]) as m:
                self.assertEqual(ap.register("a@b.com", "pw", retry=2), ("", ""))
            self.assertEqual(m.call_count, 1)
            self.assertEqual(ap.ref, "https://old.example.com")

        ap2 = airport.AirPort(name="t", site="https://old.example.com")
        err2 = urllib.error.HTTPError(
            "https://old.example.com/api/v1/passport/auth/register",
            302,
            "Found",
            {"Location": "http://127.0.0.1/api/v1/passport/auth/register"},
            io.BytesIO(b""),
        )
        with mock.patch("urlvalidator.check_url_safety", return_value=(False, "unsafe")), \
             mock.patch.object(utils, "safe_urlopen", side_effect=[err2]):
            self.assertEqual(ap2.register("a@b.com", "pw", retry=2), ("", ""))
        self.assertEqual(ap2.ref, "https://old.example.com")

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
        with mock.patch.object(
            utils,
            "http_get",
            return_value='{"data":{"email_whitelist_suffix":[".Gmail.com"," Example.com ",".gmail.com"]}}',
        ):
            rr = airport.AirPort.get_register_require("https://example.com")
        self.assertEqual(rr.whitelist, ["gmail.com", "example.com"])
        with mock.patch.object(utils, "http_get", return_value='{"data":{"email_whitelist_suffix":{"a":"b"}}}'):
            rr = airport.AirPort.get_register_require("https://example.com")
        self.assertEqual(rr.whitelist, [])


    def test_register_require_bool_flags(self):
        with mock.patch.object(
            utils,
            "http_get",
            return_value='{"data":{"is_email_verify":"0","is_invite_force":"0","is_recaptcha":"0"}}',
        ):
            rr = airport.AirPort.get_register_require("https://example.com")
        self.assertFalse(rr.verify or rr.invite or rr.recaptcha)
        with mock.patch.object(
            utils,
            "http_get",
            return_value='{"data":{"is_email_verify":"1","is_invite_force":"true","is_recaptcha":"yes"}}',
        ):
            rr2 = airport.AirPort.get_register_require("https://example.com")
        self.assertTrue(rr2.verify and rr2.invite and rr2.recaptcha)

    def test_register_token_only_success(self):
        ap = airport.AirPort(name="t", site="https://example.com")
        resp = FakeResponse(b'{"data":{"token":"tok123"}}')
        with mock.patch.object(utils, "safe_urlopen", return_value=resp), \
             mock.patch.object(airport.AirPort, "order_plan", return_value=True), \
             mock.patch.object(airport.renewal, "get_subscribe_info", return_value=None), \
             mock.patch.object(airport, "_record_extra_subscribe", return_value=None):
            ck, auth = ap.register("a@b.com", "pw", retry=1)
        self.assertEqual(auth, "tok123")
        self.assertIn("token=tok123", ap._last_register_sub)

    def test_decode_artifact_sanitized_and_generate_ini_cleaned(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "subconverter"))
            captured = {}

            def fake_gen(filepath, name, source, dest, *args):
                captured.update({"name": name, "source": source, "dest": dest})
                with open(filepath, "w", encoding="utf8") as f:
                    f.write("[section]\n")
                return True

            def fake_convert(binname, artifact):
                with open(os.path.join(td, "subconverter", f"{artifact}.yaml"), "w", encoding="utf8") as f:
                    f.write("proxies:\n  - name: n\n    type: ss\n    server: 1.1.1.1\n    port: 443\n")
                return True

            with mock.patch.object(airport, "PATH", td), \
                 mock.patch.object(airport.time, "sleep", return_value=None), \
                 mock.patch.object(airport.subconverter, "generate_conf", side_effect=fake_gen), \
                 mock.patch.object(airport.subconverter, "convert", side_effect=fake_convert):
                out = airport.AirPort.decode(
                    "vless://uuid@example.com:443#n",
                    program="x",
                    artifact="examplecom:8443-abc",
                    use_subconverter=True,
                    do_verify=False,
                )
            self.assertTrue(out)
            self.assertEqual(captured["name"], "examplecom-8443-abc")
            self.assertNotIn(":", captured["source"])
            self.assertNotIn(":", captured["dest"])
            self.assertFalse(os.path.exists(os.path.join(td, "subconverter", "generate.ini")))

    def test_parse_unique_artifacts(self):
        ap = airport.AirPort(
            name="t",
            site="https://example.com",
            nodes=models.NodeInput(subscribe=["https://a.example.com/sub", "https://b.example.com/sub"]),
        )
        artifacts = []

        def fake_decode(text, artifact="", **kwargs):
            artifacts.append(artifact)
            return []

        with mock.patch.object(ap, "_fetch_text", return_value="vless://uuid@example.com:443#n"), \
             mock.patch.object(airport.AirPort, "decode", side_effect=fake_decode):
            ap.parse("", "", 1, 1, "x")
        self.assertEqual(len(artifacts), 2)
        self.assertNotEqual(artifacts[0], artifacts[1])

    def test_fetch_text_bounded_decompress(self):
        ap = airport.AirPort(name="t", site="https://example.com")
        resp = FakeResponse(b"x" * 100, headers=[("Content-Encoding", "gzip")])
        with mock.patch.object(utils, "safe_urlopen", return_value=resp), \
             mock.patch.object(
                 helpers, "decompress_limited", return_value=(b"vless://uuid@example.com:443#n", "ok")
             ) as dec:
            text = ap._fetch_text("https://example.com/sub", 1)
        self.assertEqual(text, "vless://uuid@example.com:443#n")
        self.assertTrue(dec.called)

    def test_get_subscribe_temp_email_continues_after_send_failure(self):
        ap = airport.AirPort(name="t", site="https://example.com")
        rr = airport.RegisterRequire(verify=True, invite=False, recaptcha=False, whitelist=[], api_prefix="/api/v1/")
        m1 = mock.Mock()
        m1.api_address = "m1"
        m1.get_account.return_value = mailtm.Account(address="a@m1.com")
        m1.monitor_account.return_value = mailtm.Message(text="code 123456", id="1")
        m1.extract_mask.return_value = "123456"
        m1.delete_account.return_value = True
        m2 = mock.Mock()
        m2.api_address = "m2"
        m2.get_account.return_value = mailtm.Account(address="a@m2.com")
        m2.monitor_account.return_value = mailtm.Message(text="code 123456", id="2")
        m2.extract_mask.return_value = "123456"
        m2.delete_account.return_value = True
        with mock.patch.object(mailtm, "create_candidates", return_value=[m1, m2]), \
             mock.patch.object(airport.AirPort, "sen_email_verify", side_effect=[False, True]), \
             mock.patch.object(airport.AirPort, "register", return_value=("ck", "auth")):
            ck, auth = ap.get_subscribe(retry=1, rr=rr)
        self.assertEqual((ck, auth), ("ck", "auth"))
        self.assertEqual(m1.get_account.call_count, 1)
        self.assertEqual(m2.get_account.call_count, 1)


    def test_fetch_text_retries_read_timeout_and_plain_gzip(self):
        ap = airport.AirPort(name="t", site="https://example.com")
        body = b"vless://uuid@example.com:443?security=tls#n\n"
        with mock.patch.object(airport.time, "sleep", return_value=None), \
             mock.patch.object(
                 utils, "safe_urlopen", side_effect=[ReadTimeoutResponse(), FakeResponse(body)]
             ) as m:
            text = ap._fetch_text("https://example.com/sub", 2)
        self.assertEqual(m.call_count, 2)
        self.assertEqual(text, body.decode().strip())
        resp = FakeResponse(body, headers=[("Content-Encoding", "gzip")])
        with mock.patch.object(utils, "safe_urlopen", return_value=resp):
            text2 = ap._fetch_text("https://example.com/sub", 1)
        self.assertEqual(text2, body.decode().strip())
        self.assertTrue(resp.closed)

    def test_check_protocol_ipv6_and_decode_base64(self):
        link = "vless://uuid@[2001:db8::1]:443?security=tls#n"
        self.assertTrue(airport.AirPort.check_protocol(link))
        self.assertTrue(airport.AirPort.check_protocol("ssh://u:p@1.2.3.4:22"))
        self.assertFalse(airport.AirPort.check_protocol("https://example.com/404"))
        self.assertTrue(airport.AirPort.check_protocol("https://user:pass@1.2.3.4:8080"))
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "subconverter"))
            captured = {}

            def fake_gen(filepath, name, source, dest, *args):
                with open(os.path.join(td, "subconverter", source), encoding="utf8") as f:
                    captured["source"] = f.read()
                return False

            with mock.patch.object(airport, "PATH", td), \
                 mock.patch.object(airport.time, "sleep", return_value=None), \
                 mock.patch.object(airport.subconverter, "generate_conf", side_effect=fake_gen):
                airport.AirPort.decode(link, program="x", artifact="art", use_subconverter=True)
            self.assertEqual(base64.b64decode(captured["source"]).decode().strip(), link)

    def test_decode_sleep_outside_lock(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "subconverter"))
            states = []

            def fake_sleep(_):
                states.append(airport._SUBCONVERTER_LOCK.locked())

            with mock.patch.object(airport, "PATH", td), \
                 mock.patch.object(airport.time, "sleep", side_effect=fake_sleep), \
                 mock.patch.object(airport.subconverter, "generate_conf", return_value=False):
                airport.AirPort.decode("vless://uuid@example.com:443#n", program="x", artifact="art")
            # R4-18: 已删除无条件随机 sleep; 若将来恢复, 也不得在锁内 sleep
            self.assertTrue(all(state is False for state in states))

    def test_sen_email_verify_bool_normalization(self):
        ap = airport.AirPort(name="t", site="https://example.com")
        for raw, expected in ((b'{"data":"false"}', False), (b'{"data":"0"}', False), (b'{"data":"true"}', True)):
            resp = FakeResponse(raw)
            with mock.patch.object(utils, "safe_urlopen", return_value=resp):
                self.assertIs(ap.sen_email_verify("a@b.com", retry=1), expected)
            self.assertTrue(resp.closed)

    def test_register_closes_response(self):
        ap = airport.AirPort(name="t", site="https://example.com")
        resp = FakeResponse(b'{"data":{"token":"tok"}}')
        with mock.patch.object(utils, "safe_urlopen", return_value=resp), \
             mock.patch.object(airport.AirPort, "order_plan", return_value=False), \
             mock.patch.object(airport.renewal, "get_subscribe_info", return_value=None):
            ap.register("a@b.com", "pw", retry=1)
        self.assertTrue(resp.closed)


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
        with mock.patch.object(discovery, "count_telegram_pages", return_value=100000):
            capped = discovery.TelegramSource(channel="chan", page_num=sys.maxsize)._page_urls()
        self.assertLessEqual(len(capped), 51)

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


    def test_probe_direct_sub_url_rejects_bad_gzip(self):
        bad = FakeResponse(b"not-a-gzip-stream", headers=[("Content-Encoding", "gzip")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=bad):
            self.assertFalse(discovery.probe_direct_sub_url("https://example.com/sub"))
        html = FakeResponse(gzip.compress(b"<html>not a subscription</html>"), headers=[("Content-Encoding", "gzip")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=html):
            self.assertFalse(discovery.probe_direct_sub_url("https://example.com/sub"))
        good = FakeResponse(
            gzip.compress(b"vless://uuid@example.com:443#n\n"),
            headers=[("Content-Encoding", "gzip")],
        )
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=good):
            self.assertTrue(discovery.probe_direct_sub_url("https://example.com/sub"))

    def test_follow_redirect_ssrf_no_retry(self):
        with mock.patch.object(
            utils, "safe_urlopen", side_effect=urllib.error.URLError("SSRF blocked unsafe URL: x")
        ) as m, mock.patch.object(discovery.time, "sleep") as sleeper:
            self.assertEqual(discovery.follow_redirect("https://example.com", retry=3), "")
        self.assertEqual(m.call_count, 1)
        sleeper.assert_not_called()
        with mock.patch.object(
            utils, "safe_urlopen", side_effect=urllib.error.URLError("unsafe legacy renegotiation disabled")
        ) as m2, mock.patch.object(discovery.time, "sleep"):
            self.assertEqual(discovery.follow_redirect("https://example.com", retry=2), "")
        self.assertEqual(m2.call_count, 2)
        resp = mock.MagicMock()
        resp.__enter__.return_value = resp
        resp.geturl.return_value = "https://final.example.com"
        with mock.patch.object(utils, "safe_urlopen", return_value=resp):
            self.assertEqual(discovery.follow_redirect("https://example.com", retry=1), "https://final.example.com")
        self.assertTrue(resp.__exit__.called)

    def test_fetch_path_bounded_decompress(self):
        resp = FakeResponse(gzip.compress(b"a" * (3 * 1024 * 1024)), headers=[("Content-Encoding", "gzip")])
        resp.url = "https://example.com/env.js"
        with mock.patch.object(utils, "safe_urlopen", return_value=resp):
            blocked, content = discovery.BackendResolver()._fetch_path("https://example.com", "/env.js", 1)
        self.assertFalse(blocked)
        self.assertEqual(len(content), 2 * 1024 * 1024)

    def test_domain_validator_gmail_alias_whitelist(self):
        rr = airport.RegisterRequire(
            verify=True, invite=False, recaptcha=False, whitelist=[".Gmail.com"], api_prefix="/api/v1/"
        )
        with mock.patch.object(airport.AirPort, "get_register_require", return_value=rr):
            accepted, _ = discovery.DomainValidator().validate("https://example.com", allow_gmail_alias=True)
        self.assertTrue(accepted)


    def test_domain_validator_rejects_private_urls(self):
        validator = discovery.DomainValidator()
        self.assertFalse(validator.validate("http://127.0.0.1:8080")[0])
        self.assertFalse(validator.validate("http://10.0.0.1")[0])

    def test_fetch_path_transient_error_not_blocked(self):
        resolver = discovery.BackendResolver()
        err = urllib.error.URLError(socket.gaierror("dns fail"))
        with mock.patch.object(utils, "safe_urlopen", side_effect=err):
            self.assertEqual(resolver._fetch_path("https://example.com", "/env.js", 2), (False, ""))
        with mock.patch.object(utils, "safe_urlopen", side_effect=err):
            self.assertEqual(resolver.resolve("https://example.com", retry=1), "https://example.com")

    def test_discover_merges_non_empty_fields(self):
        class FakeSource:
            def __init__(self, name, record, persist=False):
                self.name = name
                self.record = record
                self.persist = persist

            def crawl(self, options):
                return [self.record]

        s1 = FakeSource("s1", discovery.AirportRecord(domain="https://a.example.com", coupon="CODE1"), persist=True)
        s2 = FakeSource("s2", discovery.AirportRecord(domain="https://a.example.com", coupon=""), persist=True)
        collector = discovery.AirportCollector(sources=[s1, s2], options=mock.Mock())
        discovered, persisted = collector._discover()
        self.assertEqual(discovered["https://a.example.com"].coupon, "CODE1")
        self.assertEqual(persisted["https://a.example.com"].coupon, "CODE1")

    def test_telegram_huge_cursor_bounded(self):
        with mock.patch.object(discovery, "count_telegram_pages", return_value=10**9):
            urls = discovery.TelegramSource(channel="chan", page_num=sys.maxsize)._page_urls()
        self.assertLessEqual(len(urls), 51)
        self.assertIn("?before=1000000000", urls[1])
        self.assertIn("?before=999999980", urls[2])

    def test_fetch_path_http_error_closed(self):
        err = urllib.error.HTTPError("https://example.com/env.js", 404, "Not Found", {}, io.BytesIO(b""))
        err.close = mock.Mock()
        with mock.patch.object(utils, "safe_urlopen", side_effect=err):
            self.assertEqual(discovery.BackendResolver()._fetch_path("https://example.com", "/env.js", 1), (False, ""))
        self.assertTrue(err.close.called)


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
            def __init__(self, seq, ok_seq=None):
                self.seq = seq
                self.ok_seq = ok_seq
                self.i = 0

            def get_messages(self, account):
                idx = min(self.i, len(self.seq) - 1)
                self.i += 1
                if self.ok_seq is not None:
                    self._last_fetch_ok = self.ok_seq[min(idx, len(self.ok_seq) - 1)]
                return self.seq[idx]

        old = mailtm.Message(text="welcome", id="1")
        new = mailtm.Message(text="code 123456", id="2")
        failed = mailtm.Message(text="", id="0", failed=True)
        acc = mailtm.Account(address="a@b.com")
        with mock.patch.object(mailtm.time, "sleep", return_value=None):
            got = FakeMail([[], [new], [new]], [False, True, True]).monitor_account(acc, timeout=1, sleep=1)
        self.assertIs(got, new)
        with mock.patch.object(mailtm.time, "sleep", return_value=None):
            got_failed = FakeMail([[failed], [new], [new]], [False, True, True]).monitor_account(
                acc, timeout=1, sleep=1
            )
        self.assertIs(got_failed, new)
        with mock.patch.object(mailtm.time, "sleep", return_value=None):
            self.assertIsNone(FakeMail([[], [], []], [False, False, False]).monitor_account(acc, timeout=1, sleep=1))
        with mock.patch.object(mailtm.time, "sleep", return_value=None):
            self.assertIs(FakeMail([[], [new]], [True, True]).monitor_account(acc, timeout=1, sleep=1), new)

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
        self.assertEqual(helpers.is_expired("upload=100; download=0; total=100; expire=9999999999"), (False, True))
        self.assertEqual(
            helpers.is_expired("upload=0; download=0; total=107374182400; expire=9999999999", spare_time=99999999),
            (False, True),
        )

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
        for payload in (
            b"\xef\xbb\xbfvless://u@a.com:443?security=tls#n\n",
            b"https://user:pass@1.2.3.4:8080/api/v1/client/subscribe?token=abcdefghijklmnop\n",
            b"ssh://user:pass@1.2.3.4:22\n",
            b'[{"server":"1.2.3.4","server_port":443,"protocol":"vmess"}]',
        ):
            encoded = base64.b64encode(payload).decode()
            self.assertEqual(helpers._looks_like_subscription(encoded.encode()), "yes", payload)
        self.assertEqual(helpers._looks_like_subscription(b"proxy-providers:\n  p: {}\n"), "yes")
        self.assertEqual(helpers._looks_like_subscription(b"# comment\nhttps://u:p@1.2.3.4:8080/sub?target=clash\n"), "yes")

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


    def test_gzip_url_and_content_type(self):
        body = b"vless://uuid@example.com:443?security=tls#n\n"
        gz = gzip.compress(body)
        resp = FakeResponse(gz, headers=[("Content-Type", "application/gzip")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=resp):
            self.assertEqual(helpers.check_status("https://example.com/sub.txt.gz", retry=1), (True, False))
        self.assertFalse(
            helpers._should_reject_response(
                FakeResponse(headers=[("Content-Type", "application/gzip")]),
                url="https://example.com/sub.txt.gz",
            )
        )
        self.assertTrue(
            helpers._should_reject_response(
                FakeResponse(headers=[("Content-Type", "application/gzip")]),
                url="https://example.com/sub",
            )
        )

    def test_http_error_closed(self):
        err = urllib.error.HTTPError("https://example.com/sub", 404, "Not Found", {}, io.BytesIO(b"missing"))
        err.close = mock.Mock()
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", side_effect=err):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (False, True))
        self.assertTrue(err.close.called)

    def test_read_subscription_gzip_edges(self):
        body = b"vless://uuid@example.com:443#n\n"
        gz = gzip.compress(body)
        raw = helpers._read_subscription_body(ChunkedResponse([gz[:1], gz[1:]]), content_encoding="")
        self.assertEqual(raw, body)
        multi = gzip.compress(b"# comment\n") + gzip.compress(body)
        raw2 = helpers._read_subscription_body(FakeResponse(multi), content_encoding="gzip")
        self.assertIn(b"vless://", raw2)
        raw3 = helpers._read_subscription_body(FakeResponse(body), content_encoding="gzip")
        self.assertEqual(raw3, body)
        raw4 = helpers._read_subscription_body(FakeResponse(gz + b"garbage"), content_encoding="gzip")
        self.assertEqual(raw4, body)
        raw5 = helpers._read_subscription_body(FakeResponse(gz + b"\x00" * 16), content_encoding="gzip")
        self.assertEqual(raw5, body)

    def test_decompress_limited(self):
        data = gzip.compress(b"a" * 100000)
        out, status = helpers.decompress_limited(data, "gzip", 1000)
        self.assertEqual(len(out), 1000)
        self.assertEqual(status, "truncated")
        self.assertEqual(helpers.read_response_limited(FakeResponse(b"x" * 5000), 1000), b"x" * 1000)
        _, invalid = helpers.decompress_limited(b"not-gzip", "gzip", 1000)
        self.assertEqual(invalid, "invalid")


    def test_mailtm_get_account_rejects_list_response(self):
        mt = mailtm.MailTM()
        with mock.patch.object(mt, "generate_address", return_value="a@b.com"),              mock.patch.object(mt, "_make_account_request", return_value=["id", "address"]):
            self.assertIsNone(mt.get_account(retry=1))


    def test_mailtm_last_fetch_ok_after_detail_parse(self):
        mt = mailtm.MailTM()
        mt.auth_headers = {"Authorization": "Bearer x"}
        acc = mailtm.Account(address="a@b.com", id="1")
        listing = json.dumps({"hydra:member": [{"id": "1", "from": {}, "to": [], "subject": "s", "intro": ""}]})
        with mock.patch.object(utils, "http_get", side_effect=[listing, ""]):
            msgs = mt.get_messages(acc)
        self.assertEqual(len(msgs), 1)
        self.assertTrue(msgs[0].failed)
        self.assertFalse(mt._last_fetch_ok)
        with mock.patch.object(utils, "http_get", return_value=json.dumps({"hydra:member": []})):
            msgs2 = mt.get_messages(acc)
        self.assertEqual(msgs2, [])
        self.assertTrue(mt._last_fetch_ok)

    def test_mailtm_make_account_request_non_json_no_retry(self):
        mt = mailtm.MailTM()
        resp = FakeResponse(b"<html>not json</html>", code=200)
        with mock.patch.object(utils, "safe_urlopen", return_value=resp) as m:
            result = mt._make_account_request("accounts", "a@b.com", "pw", retry=3)
        self.assertEqual(result, {})
        self.assertEqual(m.call_count, 1)
        self.assertTrue(resp.closed)

    def test_rootsh_get_domains_closes_response(self):
        rs = mailtm.RootSh()
        resp = FakeResponse(
            b'<html><li><a href="javascript:;">example.com</a></li></html>',
            headers=[("Set-Cookie", "a=1; Path=/")],
        )
        with mock.patch.object(utils, "safe_urlopen", return_value=resp):
            domains = rs.get_domains_list()
        self.assertEqual(domains, ["example.com"])
        self.assertTrue(resp.closed)


    def test_looks_like_subscription_rejects_html_and_plain_pages(self):
        for payload in (
            b"<div>\nhttps://example.com/error\n</div>",
            b"<!-- page -->\nhttps://example.com/login\n",
            b"<meta charset=utf-8>\nhttps://example.com/blocked\n",
            b"Please visit\nhttps://example.com/help\nfor help",
            b"https://example.com/404",
        ):
            self.assertNotEqual(helpers._looks_like_subscription(payload), "yes", payload)
        resp = FakeResponse(b"<div>\nhttps://example.com/error\n</div>")
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=resp):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (False, True))

    def test_check_status_403_token_error_not_retried(self):
        err = urllib.error.HTTPError("https://example.com/sub", 403, "Forbidden", {}, io.BytesIO(b"token is error"))
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", side_effect=err) as m:
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=3), (False, True))
        self.assertEqual(m.call_count, 1)

    def test_check_status_read_timeout_and_short_subscription(self):
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=ReadTimeoutResponse()):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (False, False))
        for body in (b"trojan://pw@a.com:443#n", b"hy2://pw@a.com:443#n"):
            with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
                 mock.patch.object(utils, "safe_urlopen", return_value=FakeResponse(body)):
                self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (True, False), body)
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=FakeResponse(b"abc")):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (False, True))

    def test_is_expired_tolerance(self):
        now = int(time.time())
        self.assertEqual(
            helpers.is_expired(f"upload=0; download=0; total=100; expire={now - 3600}", tolerance=2),
            (False, False),
        )
        self.assertEqual(
            helpers.is_expired(f"upload=0; download=0; total=100; expire={now - 3600}", tolerance=0),
            (False, True),
        )
        self.assertEqual(
            helpers.is_expired(f"upload=0; download=0; total=100; expire={now - 3 * 3600}", tolerance=2),
            (False, True),
        )

    def test_decompress_limited_brotli_bounded(self):
        class FakeDecompressor:
            def process(self, data):
                return b"a" * 5000

        fake = types.SimpleNamespace(Decompressor=FakeDecompressor)
        with mock.patch.dict(sys.modules, {"brotli": fake}):
            out, status = helpers.decompress_limited(b"x", "br", 1000)
        self.assertEqual(len(out), 1000)
        self.assertEqual(status, "truncated")
        unbounded = types.SimpleNamespace(decompress=lambda data: b"a" * 5000)
        with mock.patch.dict(sys.modules, {"brotli": unbounded}):
            out, status = helpers.decompress_limited(b"x", "br", 1000)
        self.assertEqual(out, b"x")
        self.assertEqual(status, "plain")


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


    def test_include_extra_extraction_and_gzip_url(self):
        res = extract.extract_subscribes(
            "https://x.example.com/custom/abcdef",
            include=r"https://x\.example\.com/custom/[a-z]+",
        )
        self.assertEqual(len(res.items), 1)
        self.assertEqual(res.items[0].url, "https://x.example.com/custom/abcdef")
        res2 = extract.extract_subscribes(
            "https://example.com/sub.txt.gz",
            include=r"https://example\.com/sub\.txt\.gz",
        )
        self.assertEqual(len(res2.items), 1)
        self.assertEqual(res2.items[0].url, "https://example.com/sub.txt.gz")


    def test_include_prefix_does_not_create_truncated_urls(self):
        url = "https://example.com/api/v1/client/subscribe?token=abcdef0123456789abcdef0123456789abcdef0123"
        for pattern in (r"https://example\.com", r"https://example\.com/api", r"https://example\.com/api/v1/client/subscribe"):
            res = extract.extract_subscribes(url, include=pattern)
            self.assertEqual([item.url for item in res.items], [url], pattern)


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


    def test_config_null_handling(self):
        self.assertEqual(models.RenewConfig.parse(parse.Node({"accounts": None})).accounts, [])
        self.assertEqual(models.TelegramConfig.parse(parse.Node({"channels": None})).channels, {})
        self.assertEqual(models.TwitterConfig.parse(parse.Node({"users": None})).users, {})
        self.assertEqual(models.StorageConfig.parse(parse.Node({"items": None})).items, {})
        cfg = models.ProcessConfig.parse({"groups": None, "sites": None})
        self.assertEqual(cfg.groups, {})
        self.assertEqual(cfg.sites, [])
        with self.assertRaises(parse.ParseError) as ctx:
            models.GroupConfig.parse("g", parse.Node({"targets": None}))
        self.assertIn("at least one conversion target", str(ctx.exception))

    def test_task_params_null_merge(self):
        override = models.TaskParams.parse(parse.Node({"include": None, "exclude": None, "push_to": None}))
        self.assertIsNone(override.include)
        self.assertIsNone(override.exclude)
        self.assertIsNone(override.push_to)
        base = models.TaskParams(include="abc", exclude="def", push_to=["x"])
        merged = base.merge(override)
        self.assertEqual(merged.include, "abc")
        self.assertEqual(merged.exclude, "def")
        self.assertEqual(merged.push_to, ["x"])

    def test_page_job_limits(self):
        with self.assertRaises(parse.ParseError):
            models.PageJob.parse(
                parse.Node({"url": "https://e.com/{}", "paged": True, "placeholder": "{}", "start": 0, "end": 1000})
            )
        job = models.PageJob.parse(
            parse.Node({"url": "https://e.com/{}", "paged": True, "placeholder": "{}", "start": 0, "end": 999})
        )
        self.assertEqual(len(job.expand_urls()), 1000)
        with self.assertRaises(parse.ParseError):
            models.PageJob.parse(parse.Node({"url": [f"https://e.com/{i}" for i in range(1001)]}))
        job2 = models.PageJob(url=[f"https://e.com/{i}" for i in range(1001)])
        self.assertEqual(len(job2.expand_urls()), 1000)

    def test_config_duplicate_trimmed_keys(self):
        with self.assertRaises(parse.ParseError):
            models.ProcessConfig.parse(
                {"groups": {"a": {"targets": {"clash": "x"}}, " a": {"targets": {"clash": "y"}}}}
            )
        with self.assertRaises(parse.ParseError):
            models.TelegramConfig.parse(parse.Node({"channels": {"a": {}, " a": {}}}))
        with self.assertRaises(parse.ParseError):
            models.TwitterConfig.parse(parse.Node({"users": {"a": {}, " a": {}}}))
        with self.assertRaises(parse.ParseError):
            models.StorageConfig.parse(parse.Node({"items": {"a": {}, " a": {}}}))
        with self.assertRaises(parse.ParseError):
            models.ScriptJob.parse(parse.Node({"plugin": "p", "persist": {"a": "1", " a": "2"}}))


class VpngateFixesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "..", "scripts", "vpngate_source.py")
        )
        spec = importlib.util.spec_from_file_location("vpngate_source_test", path)
        cls.vgs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.vgs)

    def test_public_server_rejects_noncanonical_and_local(self):
        for host in (
            "2130706433",
            "0177.0.0.1",
            "0x7f000001",
            "127.1",
            "localhost.localdomain",
            "foo.home.arpa",
            "foo.local",
            "127.0.0.1",
        ):
            self.assertFalse(self.vgs._is_public_server(host), host)
        self.assertFalse(self.vgs._is_public_server("example.com"))
        self.assertTrue(self.vgs._is_public_server("1.2.3.4"))

    def test_pick_int_skips_invalid_values(self):
        rows = self.vgs._parse_mirror_json(
            [{"IP": "1.2.3.4", "config_b64": "YWJj", "Ping": "unknown", "ping": 50, "Score": "N/A", "score": 99}]
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ping"], 50)
        self.assertEqual(rows[0]["score"], 99)


class Round3FixesTest(unittest.TestCase):
    def test_validate_merges_duplicate_backend_fields(self):
        class FakeValidator:
            def __init__(self):
                self.calls = []

            def validate(self, domain, allow_gmail_alias, skip_captcha, api_prefix=""):
                self.calls.append(domain)
                return True, "/api/v1/"

        validator = FakeValidator()
        collector = discovery.AirportCollector(
            sources=[], options=discovery.CollectOptions(display=False), validator=validator
        )
        records = [
            discovery.AirportRecord(
                domain="https://same.example.com",
                coupon="CODE1",
                invite_code="INV1",
                api_prefix="/api/v1/",
                source="a",
            ),
            discovery.AirportRecord(
                domain="https://same.example.com",
                coupon="",
                invite_code="",
                api_prefix="/api?scheme=",
                source="b",
            ),
        ]
        result = collector._validate(records)
        self.assertEqual(len(validator.calls), 1)
        self.assertEqual(result["https://same.example.com"].coupon, "CODE1")
        self.assertEqual(result["https://same.example.com"].invite_code, "INV1")

    def test_resolve_preserves_api_prefix(self):
        class FakeResolver:
            def resolve(self, domain):
                return "https://same.example.com"

        collector = discovery.AirportCollector(
            sources=[], options=discovery.CollectOptions(display=False), resolver=FakeResolver()
        )
        resolved = collector._resolve(
            {
                "https://a.example.com": discovery.AirportRecord(
                    domain="https://a.example.com", api_prefix="/api?scheme="
                )
            }
        )
        self.assertEqual(resolved[0].api_prefix, "/api?scheme=")

    def test_monitor_account_retries_partial_failure_and_skips_failed_new_message(self):
        class FakeMail(mailtm.TemporaryMail):
            def __init__(self, seq, ok_seq):
                self.seq = seq
                self.ok_seq = ok_seq
                self.i = 0

            def get_messages(self, account):
                idx = min(self.i, len(self.seq) - 1)
                self.i += 1
                self._last_fetch_ok = self.ok_seq[min(idx, len(self.ok_seq) - 1)]
                return self.seq[idx]

        old = mailtm.Message(text="old", id="1")
        new = mailtm.Message(text="code 123456", id="2")
        acc = mailtm.Account(address="a@b.com")
        with mock.patch.object(mailtm.time, "sleep", return_value=None):
            got = FakeMail([[old], [old], [old, new]], [False, True, True]).monitor_account(
                acc, timeout=1, sleep=1
            )
        self.assertIs(got, new)

        failed = mailtm.Message(text="", id="2", failed=True)
        ok = mailtm.Message(text="code 123456", id="2")
        with mock.patch.object(mailtm.time, "sleep", return_value=None):
            got2 = FakeMail([[old], [old, failed], [old, ok]], [True, False, True]).monitor_account(
                acc, timeout=1, sleep=1
            )
        self.assertIs(got2, ok)

    def test_emailnator_marks_failed_detail_message(self):
        em = mailtm.Emailnator()
        acc = mailtm.Account(address="a@b.com")
        listing = json.dumps({"messageData": [{"messageID": "QUJDREVGR0g=", "from": "x", "subject": "s"}]})
        with mock.patch.object(em, "_get_messages", side_effect=[listing, "", listing, "code 123456"]):
            first = em.get_messages(acc)
            first_ok = em._last_fetch_ok
            second = em.get_messages(acc)
        self.assertFalse(first_ok)
        self.assertTrue(first[0].failed)
        self.assertTrue(em._last_fetch_ok)
        self.assertFalse(second[0].failed)

    def test_register_retries_incomplete_read(self):
        class IncompleteResponse(FakeResponse):
            def read(self, n=None):
                raise http.client.IncompleteRead(b"abc")

        ap = airport.AirPort(name="t", site="https://example.com")
        ok = FakeResponse(b'{"data":{"token":"tok"}}')
        with mock.patch.object(utils, "safe_urlopen", side_effect=[IncompleteResponse(), ok]) as m, \
             mock.patch.object(airport.AirPort, "order_plan", return_value=False), \
             mock.patch.object(airport.renewal, "get_subscribe_info", return_value=None):
            ck, auth = ap.register("a@b.com", "pw", retry=2)
        self.assertEqual(m.call_count, 2)
        self.assertEqual(auth, "tok")

    def test_fetch_text_local_file_tolerates_non_utf8(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "bad.txt")
            with open(path, "wb") as f:
                f.write(b"\xff\xfe\x00bad")
            ap = airport.AirPort(name="t", site="https://example.com")
            text = ap._fetch_text("file:///" + path.replace("\\", "/"), 1)
        self.assertIsInstance(text, str)

    def test_fetch_path_urlerror_classification(self):
        resolver = discovery.BackendResolver()
        with mock.patch.object(
            utils, "safe_urlopen", side_effect=urllib.error.URLError("SSRF blocked unsafe URL: x")
        ) as m:
            blocked, content = resolver._fetch_path("https://example.com", "/env.js", 3)
        self.assertFalse(blocked)
        self.assertEqual(m.call_count, 1)
        with mock.patch.object(
            utils, "safe_urlopen", side_effect=urllib.error.URLError(socket.timeout("timed out"))
        ) as m2:
            resolver._fetch_path("https://example.com", "/env.js", 3)
        self.assertEqual(m2.call_count, 3)

    def test_get_account_non_json_does_not_retry(self):
        rs = mailtm.RootSh()
        with mock.patch.object(rs, "generate_address", return_value="a@b.com"), \
             mock.patch.object(utils, "safe_urlopen", return_value=FakeResponse(b"<html>not json</html>")) as m:
            self.assertIsNone(rs.get_account(retry=3))
        self.assertEqual(m.call_count, 1)

        em = mailtm.Emailnator()
        with mock.patch.object(
            em, "_get_xsrf_token", return_value=("gmailnator_session=x; XSRF-TOKEN=y", "y")
        ), mock.patch.object(utils, "safe_urlopen", return_value=FakeResponse(b"<html>not json</html>")) as m2:
            self.assertIsNone(em.get_account(retry=3))
        self.assertEqual(m2.call_count, 1)

    def test_telegram_page_urls_boundaries(self):
        src = discovery.TelegramSource("chan", 50)
        with mock.patch.object(discovery, "count_telegram_pages", return_value=20):
            urls = src._page_urls()
        self.assertEqual(urls, ["https://t.me/s/chan", "https://t.me/s/chan?before=20"])
        with mock.patch.object(discovery, "count_telegram_pages", return_value=100):
            urls = src._page_urls()
        self.assertEqual(len(urls), 6)
        self.assertEqual(urls[-1], "https://t.me/s/chan?before=20")
        with mock.patch.object(discovery, "count_telegram_pages", return_value=1000):
            urls = src._page_urls()
        self.assertEqual(len(urls), 50)
        self.assertNotIn("?before=0", urls)
        self.assertEqual(urls[-1], "https://t.me/s/chan?before=40")

    def test_aggregate_empty_nodes_cleans_workspace(self):
        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            os.makedirs(data)
            args = argparse.Namespace(
                invisible=True, key="", gist="", overwrite=False, pages=1, easygoing=False,
                num=1, refresh=False, skip_captcha=False, custom_sites="", skip_discover=True,
                discover_only=False, skip_existing_subs=True, shard_index=0, shard_count=1,
                retry=1, skip=True, threads=1, url="https://www.google.com/generate_204",
                delay=5000, targets=["clash"], all=True, ignore_default_filters=False,
                dump_raw=True, no_push=True, life=0, flow=0,
            )
            dummy = mock.Mock()
            dummy.nodes.subscribe_list.return_value = []
            proxies = [{"name": "n1", "type": "ss", "server": "1.1.1.1", "port": 443}]
            cleanup_calls = []
            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "PATH", td), \
                 mock.patch.object(collect.executable, "which_bin", return_value=("clash", "subconverter")), \
                 mock.patch.object(collect, "assign", return_value=[dummy]), \
                 mock.patch.object(collect.pipeline, "execute_tasks", return_value=[(1, proxies)]), \
                 mock.patch.object(collect.clash, "filter_proxies", return_value={"proxies": []}), \
                 mock.patch.object(
                     collect.workflow, "cleanup", side_effect=lambda w, f: cleanup_calls.append((w, f))
                 ):
                with self.assertRaises(SystemExit):
                    collect.aggregate(args)
            self.assertIn((os.path.join(td, "clash"), ["config.yaml"]), cleanup_calls)
            self.assertIn((os.path.join(td, "subconverter"), ["generate.ini"]), cleanup_calls)

    def test_moakt_no_redirect_aliases(self):
        cls = mailtm.MOAKT.NoRedirect
        for name in ("http_error_301", "http_error_303", "http_error_307", "http_error_308"):
            self.assertIs(getattr(cls, name), cls.http_error_302)

    def test_extract_direct_sub_candidates_handles_nested_div(self):
        html = (
            '<div class="tgme_widget_message_text js-message_text">'
            "<div>inner</div> https://b.example.com/api/v1/client/subscribe?token=abcdefghijklmnop"
            "</div>"
        )
        candidates = discovery._extract_direct_sub_candidates_from_html(html)
        self.assertIn("https://b.example.com/api/v1/client/subscribe?token=abcdefghijklmnop", candidates)

    def test_gist_bom_stripped_in_parse_records_and_load_exist(self):
        records = discovery.parse_records("\ufeffhttps://a.example.com@#@#CODE\n", "@#@#")
        self.assertIn("https://a.example.com", records)
        self.assertEqual(records["https://a.example.com"].coupon, "CODE")

        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            out = os.path.join(td, "out")
            os.makedirs(data)
            os.makedirs(out)
            fake_push = mock.Mock()
            fake_push.raw_url.return_value = "https://gist.example/raw/subscribes.txt"
            with mock.patch.object(collect, "DATA_BASE", data), \
                 mock.patch.object(collect, "AIRPORT_OUTPUT", out), \
                 mock.patch.object(collect.push, "PushToGist", return_value=fake_push), \
                 mock.patch.object(
                     collect.utils,
                     "http_get",
                     return_value="\ufeffhttps://a.example.com/sub\nhttps://b.example.com/sub\n",
                 ), \
                 mock.patch.object(collect.AirPort, "enable_special_protocols", return_value=False), \
                 mock.patch.object(collect.utils, "multi_thread_run", return_value=[(True, False), (True, False)]):
                tasks = collect.assign(
                    bin_name="x",
                    refresh=True,
                    username="u",
                    gist_id="g",
                    access_token="t",
                    subscribes_file="subscribes.txt",
                    skip_existing_subs=False,
                    display=False,
                )
            urls = {url for task in tasks for url in task.nodes.subscribe_list()}
            self.assertEqual(urls, {"https://a.example.com/sub", "https://b.example.com/sub"})

    def test_assign_empty_local_domains_falls_back_to_repo(self):
        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            out = os.path.join(td, "out")
            os.makedirs(data)
            os.makedirs(out)
            with open(os.path.join(data, "domains.txt"), "w", encoding="utf8") as f:
                f.write("")
            with open(os.path.join(out, "domains.txt"), "w", encoding="utf8") as f:
                f.write("https://repo.example.com@#@#CODE\n")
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
            self.assertEqual(captured["sites"][0].domain, "https://repo.example.com")

    def test_register_require_html_falls_back_to_another_prefix(self):
        calls = []

        def fake_http_get(url, **kw):
            calls.append(url)
            if "/api?scheme=" in url:
                return '{"data":{"is_email_verify":0,"is_invite_force":0,"is_recaptcha":0}}'
            return "<html>not found</html>"

        with mock.patch.object(utils, "http_get", side_effect=fake_http_get):
            rr = airport.AirPort.get_register_require("https://example.com", default=True)
        self.assertEqual(len(calls), 2)
        self.assertFalse(rr.verify or rr.invite or rr.recaptcha)

    def test_looks_like_subscription_allows_html_in_comments_and_yaml_names(self):
        comment = '# 官网: <a href="https://example.com">example</a>\nvless://u@a.com:443?security=tls#n\n'.encode()
        yaml_text = "proxies:\n  - name: 香港 <p> 专线\n    type: ss\n    server: a.com\n    port: 443\n".encode()
        self.assertEqual(helpers._looks_like_subscription(comment), "yes")
        self.assertEqual(helpers._looks_like_subscription(yaml_text), "yes")
        self.assertEqual(helpers._looks_like_subscription(base64.b64encode(comment)), "yes")
        self.assertEqual(helpers._looks_like_subscription(base64.b64encode(yaml_text)), "yes")
        raw = helpers._read_subscription_body(
            ChunkedResponse([comment[:40], comment[40:]]), content_encoding=""
        )
        self.assertIn(b"vless://", raw)

    def test_looks_like_subscription_rejects_http_url_with_port_or_userinfo(self):
        for payload in (
            b"https://example.com:8080/error",
            b"https://user@example.com/error",
            b"http://example.com:80/blocked",
        ):
            self.assertNotEqual(helpers._looks_like_subscription(payload), "yes", payload)
            resp = FakeResponse(payload)
            with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
                 mock.patch.object(utils, "safe_urlopen", return_value=resp):
                self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (False, True), payload)
        self.assertEqual(
            helpers._looks_like_subscription(
                b"https://user:pass@1.2.3.4:8080/api/v1/client/subscribe?token=abcdefghijklmnop"
            ),
            "yes",
        )

    def test_include_extraction_separators(self):
        cases = [
            ("官网:https://b.example.com/custom/sub", r"https://b\.example\.com/custom", "https://b.example.com/custom/sub"),
            ("url=https://b.example.com/custom/sub", r"https://b\.example\.com/custom", "https://b.example.com/custom/sub"),
            ("`https://b.example.com/custom/sub`", r"https://b\.example\.com/custom", "https://b.example.com/custom/sub"),
        ]
        for content, include, expected in cases:
            result = extract.extract_subscribes(content, include=include)
            urls = [item.url for item in result.items]
            self.assertIn(expected, urls, content)
        result = extract.extract_subscribes(
            "https://a.example.com/x,https://b.example.com/y", include=r"https://[ab]\.example\.com"
        )
        self.assertEqual([item.url for item in result.items], ["https://a.example.com/x", "https://b.example.com/y"])

    def test_is_expired_normalizes_none_and_strings(self):
        self.assertEqual(
            helpers.is_expired("upload=0; download=0; total=100; expire=9999999999", remain=None),
            (True, False),
        )
        self.assertEqual(
            helpers.is_expired(
                "upload=0; download=0; total=100; expire=9999999999",
                remain="bad",
                spare_time=None,
                tolerance="x",
            ),
            (True, False),
        )

    def test_read_subscription_body_raw_deflate_and_brotli(self):
        body = b"vless://u@a.com:443?security=tls#n\n"
        compressor = zlib.compressobj(wbits=-15)
        raw_deflate = compressor.compress(body) + compressor.flush()
        resp = FakeResponse(raw_deflate, headers=[("Content-Encoding", "deflate")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=resp):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (True, False))

        resp_br = FakeResponse(b"fake-br", headers=[("Content-Encoding", "br")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=resp_br), \
             mock.patch.object(helpers, "_brotli_module", return_value=None), \
             mock.patch.object(utils, "_decompress_brotli_limited", return_value=body):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (True, False))

        brotli_mod = helpers._brotli_module()
        if brotli_mod is not None:
            resp_br_real = FakeResponse(brotli_mod.compress(body), headers=[("Content-Encoding", "br")])
            with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
                 mock.patch.object(utils, "safe_urlopen", return_value=resp_br_real):
                self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (True, False))

    def test_extract_long_token_keeps_query(self):
        token = "a" * 70
        content = f"https://example.com/api/v1/client/subscribe?token={token}&flag=clash"
        result = extract.extract_subscribes(content)
        urls = [item.url for item in result.items]
        self.assertTrue(urls)
        self.assertIn(token, urls[0])
        self.assertIn("flag=clash", urls[0])

    def test_check_status_http_error_body_encoding(self):
        for body, headers in (
            (gzip.compress(b"token is error"), {"Content-Encoding": "gzip"}),
            (b"\xff\xfe token is error", {}),
        ):
            err = urllib.error.HTTPError(
                "https://example.com/sub", 403, "Forbidden", headers, io.BytesIO(body)
            )
            with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
                 mock.patch.object(utils, "safe_urlopen", side_effect=err) as m:
                self.assertEqual(helpers.check_status("https://example.com/sub", retry=3), (False, True))
            self.assertEqual(m.call_count, 1)

    def test_page_channel_masks_target_in_log(self):
        channel = page.PageChannel(url="https://example.com/sub?token=secret123456")
        with mock.patch.object(page, "isurl", return_value=False), \
             mock.patch.object(page.logger, "error") as log:
            channel.fetch(None, url="https://example.com/sub?token=secret123456")
        message = log.call_args[0][0]
        self.assertNotIn("secret123456", message)
        self.assertIn("***", message)

    def test_load_records_rejects_oversized_local_file(self):
        class LocalPush(helpers.PushTo):
            def __init__(self, path):
                super().__init__()
                self.path = path

            def validate(self, item):
                return True

            def raw_url(self, item):
                return "file:///" + self.path.replace("\\", "/")

        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "records.json")
            with open(path, "w", encoding="utf8") as f:
                f.write("{}")
            item = models.StorageItem(filename="records.json")
            with mock.patch.object(helpers.os.path, "getsize", return_value=17 * 1024 * 1024):
                self.assertEqual(helpers.load_records(LocalPush(path), item), {})


class Shard4RegressionTest(unittest.TestCase):
    def test_s4_01_extract_replace_and_order(self):
        content = (
            "https://b.example.com/api/v1/client/subscribe?token=bbbbbbbbbbbbbbbb\n"
            "https://a.example.com/api/v1/client/subscribe?token=aaaaaaaaaaaaaaaa\n"
        )
        task = models.TaskParams(push_to=None)
        res = extract.extract_subscribes(content, push_to=["g1"], task=task)
        self.assertEqual(
            res.nodes.subscribe_list(),
            [
                "https://b.example.com/api/v1/client/subscribe?token=bbbbbbbbbbbbbbbb",
                "https://a.example.com/api/v1/client/subscribe?token=aaaaaaaaaaaaaaaa",
            ],
        )
        self.assertIsNone(task.push_to)

    def test_s4_02_redirect_strips_credentials_cross_origin(self):
        import urllib.request

        handler = utils._SafeRedirectHandler()
        req = urllib.request.Request(
            "https://a.example.com/start",
            headers={
                "Authorization": "Bearer secret",
                "Cookie": "sid=1",
                "Proxy-Authorization": "Basic abc",
                "X-Keep": "ok",
            },
        )
        with mock.patch.object(utils, "_validate_url_with_retry", return_value=(True, "ok")):
            out = handler.redirect_request(req, None, 302, "Found", {}, "https://b.example.com/end")
        self.assertNotIn("Authorization", out.headers)
        self.assertNotIn("Cookie", out.headers)
        self.assertNotIn("Proxy-authorization", out.headers)
        self.assertEqual(out.headers.get("X-keep"), "ok")

    def test_s4_03_isurl_rejects_private_ftp_userinfo(self):
        import urlvalidator

        for bad in (
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost:9090/",
            "ftp://example.com/sub",
            "https://user:pass@example.com/sub",
        ):
            self.assertFalse(urlvalidator.isurl(bad), bad)
        self.assertTrue(urlvalidator.isurl("https://example.com/sub?token=abc"))
        with mock.patch.object(urlvalidator, "_resolve_host", return_value=["127.0.0.1"]):
            self.assertEqual(
                urlvalidator.resolve_safe_addresses("http://127.0.0.1:9090/version", allow_local_controller=True)[0],
                True,
            )

    def test_s4_04_subconverter_ignore_exclude_semantics(self):
        import subconverter

        with tempfile.TemporaryDirectory() as td:
            p1 = os.path.join(td, "default.ini")
            p2 = os.path.join(td, "ignored.ini")
            self.assertTrue(subconverter.generate_conf(p1, "a", "s.yaml", "d.yaml", "clash", ignore_exclude=False))
            self.assertTrue(subconverter.generate_conf(p2, "a", "s.yaml", "d.yaml", "clash", ignore_exclude=True))
            self.assertIn("exclude=", open(p1, encoding="utf8").read())
            self.assertNotIn("exclude=", open(p2, encoding="utf8").read())

    def test_s4_05_get_subscribe_cleanup_on_send_failure(self):
        import threading

        ap = airport.AirPort(name="t", site="https://example.com")
        rr = airport.RegisterRequire(verify=True, invite=False, recaptcha=False, whitelist=[], api_prefix="/api/v1/")
        m = mock.Mock()
        m.api_address = "m1"
        acc = mailtm.Account(address="a@m1.com")
        m.get_account.return_value = acc
        seen_events = []

        def fake_monitor(account, timeout=40, sleep=1, stop_event=None):
            seen_events.append(stop_event)
            if stop_event is not None:
                stop_event.wait(5)
            return None

        m.monitor_account.side_effect = fake_monitor
        with mock.patch.object(mailtm, "create_candidates", return_value=[m]), \
             mock.patch.object(airport.AirPort, "sen_email_verify", return_value=False):
            self.assertEqual(ap.get_subscribe(retry=1, rr=rr), ("", ""))
        self.assertTrue(seen_events and isinstance(seen_events[0], threading.Event) and seen_events[0].is_set())
        m.delete_account.assert_called_once_with(account=acc)

    def test_s4_06_mailtm_bounded_gzip_and_pool_helpers_brotli_refusal(self):
        import pool_helpers

        fake_mod = types.SimpleNamespace(decompress=lambda d: (_ for _ in ()).throw(AssertionError("unbounded called")))
        with mock.patch.dict(sys.modules, {"brotli": fake_mod}):
            self.assertIsNone(pool_helpers._decompress_brotli(b"abc", 10))
        with mock.patch.object(pool_helpers, "decode_response_ex", return_value=("", "too_large")):
            self.assertIsInstance(mailtm._decode_body(gzip.compress(b"x" * 10)), str)

    def test_s4_07_push_stateless_is_success(self):
        import push

        client = push.PushToPastefy(token="tok")
        self.assertFalse(hasattr(client, "_last_body"))
        self.assertTrue(client._is_success(FakeResponse(b"", code=200), body=b'{"success": true}'))
        self.assertFalse(client._is_success(FakeResponse(b"", code=200), body=b'{"success": false}'))
        self.assertEqual(client._local_path("", "."), "")
        self.assertEqual(client._local_path("", "/etc/passwd"), "")
        self.assertIn("a%20b", push.PushToQBin("tok").raw_url(models.StorageItem(file_id="a b", password="p")))

    def test_s4_08_s4_14_merge_shards_scientific_and_require_complete(self):
        import merge_shards

        resp = FakeResponse(
            b"vless://uuid@example.com:443#n\n",
            headers=[("subscription-userinfo", "upload=0; download=0; total=1e10; expire=9999999999")],
        )
        with mock.patch("urlvalidator.check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(utils, "safe_urlopen", return_value=resp):
            self.assertEqual(merge_shards.check_sub_health("https://example.com/sub"), (True, "ok"))

        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "repo")
            data = os.path.join(td, "data")
            out = os.path.join(repo, "output", "airport-pool")
            shards = os.path.join(td, "shards")
            os.makedirs(out)
            os.makedirs(data)
            os.makedirs(shards)
            sentinel = "https://keep.example.com/sub\n"
            with open(os.path.join(out, "subscribes.txt"), "w", encoding="utf8") as f:
                f.write(sentinel)
            with mock.patch.object(merge_shards, "REPO_ROOT", repo), \
                 mock.patch.object(merge_shards, "DATA_BASE", data), \
                 mock.patch.object(
                     sys,
                     "argv",
                     ["merge_shards.py", "--shards-dir", shards, "--shard-count", "2", "--require-complete-shards", "--no-push"],
                 ):
                with self.assertRaises(SystemExit) as ctx:
                    merge_shards.main()
            self.assertEqual(ctx.exception.code, 1)
            self.assertEqual(open(os.path.join(out, "subscribes.txt"), encoding="utf8").read(), sentinel)

        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "repo")
            data = os.path.join(td, "data")
            out = os.path.join(repo, "output", "airport-pool")
            shards = os.path.join(td, "shards")
            os.makedirs(out)
            os.makedirs(data)
            os.makedirs(os.path.join(shards, "shard-0"))
            today = time.strftime("%Y-%m-%d", time.gmtime())
            with open(os.path.join(out, "valid-domains.txt"), "w", encoding="utf8") as f:
                f.write("https://dead.example.com\n")
            with open(os.path.join(out, "blocked-domains.txt"), "w", encoding="utf8") as f:
                f.write(f"https://dead.example.com\t{today}\n")
            with mock.patch.object(merge_shards, "REPO_ROOT", repo), \
                 mock.patch.object(merge_shards, "DATA_BASE", data), \
                 mock.patch.object(
                     sys,
                     "argv",
                     ["merge_shards.py", "--shards-dir", shards, "--shard-count", "1", "--no-push"],
                 ):
                merge_shards.main()
            self.assertEqual(open(os.path.join(out, "valid-domains.txt"), encoding="utf8").read(), "")
            self.assertIn("https://dead.example.com", open(os.path.join(out, "blocked-domains.txt"), encoding="utf8").read())

    def test_s4_09_br_unavailable_returns_unknown(self):
        resp = FakeResponse(b"\x8b\x01\x02binary-br", headers=[("Content-Encoding", "br")])
        with mock.patch.object(helpers, "_check_url_safety", return_value=(True, "ok")), \
             mock.patch.object(helpers, "_brotli_module", return_value=None), \
             mock.patch.object(utils, "_decompress_brotli_limited", return_value=None), \
             mock.patch.object(utils, "safe_urlopen", return_value=resp):
            self.assertEqual(helpers.check_status("https://example.com/sub", retry=1), (False, False))

    def test_s4_10_s4_11_discovery_regex_and_path(self):
        resolver = discovery.BackendResolver()
        resp = FakeResponse(b'window.routerBase="https://api.example.com", other="https://x.com"')
        resp.url = "https://example.com/env.js?v=123"
        with mock.patch.object(utils, "safe_urlopen", return_value=resp):
            res = resolver._probe_env("https://example.com", retry=1)
        self.assertFalse(res.blocked)
        self.assertEqual(res.backend, "https://api.example.com")

    def test_s4_12_unicode_escape_preserves_utf8(self):
        ap = airport.AirPort(name="t", site="https://example.com")
        msg = "错误：\\u672c\\u7ad9\\u5df2\\u5173\\u95ed".encode("utf-8")
        err = urllib.error.HTTPError("https://example.com/api/v1/passport/auth/register", 403, "Forbidden", {}, io.BytesIO(msg))
        blocked = []
        with mock.patch.object(utils, "safe_urlopen", side_effect=err), \
             mock.patch.object(airport, "_record_blocked_domain", side_effect=lambda d, r="": blocked.append((d, r))):
            self.assertEqual(ap.register("a@b.com", "pw", retry=1), ("", ""))
        self.assertTrue(blocked)
        self.assertIn("本站已关闭", blocked[0][1])

    def test_s4_15_renewal_guards(self):
        import renewal

        self.assertFalse(renewal.flow("https://example.com/path", {}, cookies="c"))
        self.assertEqual(renewal._decode_account_field("QWRtaW4x", "password", "example.com"), "QWRtaW4x")
        with mock.patch.object(utils, "http_get", return_value=""):
            self.assertEqual(renewal.unclosed_ticket("https://example.com", {"a": "b"})[0], -2)
        with mock.patch.object(renewal, "unclosed_ticket", return_value=(-2, -1, "")), \
             mock.patch.object(utils, "safe_urlopen") as m:
            self.assertFalse(renewal.submit_ticket("https://example.com", "c", {"subject": "s", "message": "m"}))
            m.assert_not_called()

    def test_s4_16_multi_thread_run_deepcopies_tuple_default(self):
        def boom(_):
            raise RuntimeError("x")

        out = utils.multi_thread_run(boom, [1, 2], num_threads=2, default=(-1, []))
        self.assertIsNot(out[0][1], out[1][1])
        out[0][1].append("only-zero")
        self.assertEqual(out[1][1], [])

    def test_s4_18_workflow_standard_sub_and_refresh(self):
        import workflow

        self.assertTrue(workflow.standard_sub("https://a.example.com:8443/link/abc123?sub=12&flag=clash"))
        self.assertTrue(workflow.standard_sub("https://a.example.com/api/v1/client/subscribe?token=abcdefgh&flag=clash"))
        site = models.SiteConfig(
            name="pure",
            domain="https://pure.example.com",
            origin="PAGE",
            errors=0,
            nodes=models.NodeInput(subscribe=""),
        )
        cfg = models.ProcessConfig(sites=[site], update=models.UpdateConfig(enable=True, item=models.StorageItem(file_id="x")))
        fp = mock.Mock()
        fp.validate.return_value = True
        fp.push_to.return_value = True
        workflow.refresh(cfg, fp, {"https://other.example.com/sub": False})
        self.assertEqual(cfg.sites[0].errors, 0)

    def test_s4_19_pool_helpers_yaml_scalar_escapes_and_pipeline_no_mutate(self):
        import pipeline
        import pool_helpers

        self.assertEqual(pool_helpers._yaml_scalar(r'"a \"quoted\" node"'), 'a "quoted" node')
        self.assertEqual(pool_helpers._yaml_scalar("'it''s ok'"), "it's ok")
        site = models.SiteConfig(name="MySite-1", domain="https://example.com")
        pipeline.assign_sites([site], {}, 1, "bin", special_protocols=False)
        self.assertEqual(site.name, "MySite-1")
        self.assertEqual(site.origin, "")

    def test_s4_20_clash_is_mihomo_cached(self):
        import clash

        clash._MIHOMO_CACHE.clear()
        with tempfile.TemporaryDirectory() as td:
            clash_dir = os.path.join(td, "clash")
            os.makedirs(clash_dir)
            binpath = os.path.join(clash_dir, "clash-bin")
            with open(binpath, "wb") as f:
                f.write(b"fake")
            fake_file = os.path.join(td, "subscribe", "clash.py")
            with mock.patch.object(clash, "__file__", fake_file), \
                 mock.patch.object(clash.executable, "which_bin", return_value=("clash-bin", "sub")), \
                 mock.patch.object(clash.utils, "chmod", return_value=None), \
                 mock.patch.object(clash.utils, "cmd", return_value=(True, "Mihomo Meta v1.19")) as cmd:
                self.assertTrue(clash.is_mihomo())
                self.assertTrue(clash.is_mihomo())
                self.assertEqual(cmd.call_count, 1)

    def test_s4_13_collect_reads_extra_subs_in_standard_mode(self):
        with tempfile.TemporaryDirectory() as td:
            data = os.path.join(td, "data")
            os.makedirs(data)
            os.makedirs(os.path.join(td, "subconverter"))
            with open(os.path.join(data, "subscribes-extra.txt"), "w", encoding="utf8") as f:
                f.write("https://extra.example.com/sub\nnot-a-url\n")
            proxies = [
                {
                    "name": "n1",
                    "type": "ss",
                    "server": "1.1.1.1",
                    "port": 443,
                    "sub": "https://base.example.com/sub",
                    "liveness": True,
                }
            ]
            args = argparse.Namespace(
                invisible=True, key="", gist="", overwrite=False, pages=1, easygoing=False,
                num=1, refresh=False, skip_captcha=False, custom_sites="", skip_discover=True,
                discover_only=False, skip_existing_subs=True, shard_index=0, shard_count=1,
                retry=1, skip=True, threads=1, url="https://www.google.com/generate_204",
                delay=5000, targets=["clash"], all=True, ignore_default_filters=False,
                dump_raw=False, no_push=True, life=0, flow=0,
            )
            dummy = mock.Mock()
            dummy.nodes.subscribe_list.return_value = []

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
                 mock.patch.object(collect.clash, "filter_proxies", return_value={"proxies": proxies}), \
                 mock.patch.object(collect.subconverter, "generate_conf", return_value=True), \
                 mock.patch.object(collect.subconverter, "convert", side_effect=fake_convert), \
                 mock.patch.object(collect.workflow, "cleanup", return_value=None):
                collect.aggregate(args)
            with open(os.path.join(data, "subscribes.txt"), encoding="utf8") as f:
                subs = f.read().splitlines()
            self.assertIn("https://extra.example.com/sub", subs)
            self.assertIn("https://base.example.com/sub", subs)
            with open(os.path.join(data, "valid-domains.txt"), encoding="utf8") as f:
                domains = f.read().splitlines()
            self.assertIn("https://extra.example.com", domains)

    def test_s4_17_push_and_renewal_logs_redacted(self):
        import push
        import renewal

        client = push.PushToPastefy(token="tok")
        item = models.StorageItem(file_id="f")
        resp = FakeResponse(
            b'{"success": false, "token": "secret123", "url": "https://api.example.com/x?token=secret456"}',
            code=200,
        )
        with mock.patch.object(utils, "safe_urlopen", return_value=resp), \
             mock.patch.object(push, "logger") as log:
            self.assertFalse(client.push_to(content="x", item=item, retry=1))
        logged = " ".join(str(c) for c in log.mock_calls)
        self.assertNotIn("secret123", logged)
        self.assertNotIn("secret456", logged)
        with mock.patch.object(
            utils, "safe_urlopen", side_effect=RuntimeError("boom https://api.example.com/x?token=secret789")
        ), mock.patch.object(push, "logger") as log2:
            self.assertFalse(client.push_to(content="x", item=item, retry=1))
        logged2 = " ".join(str(c) for c in log2.mock_calls)
        self.assertNotIn("secret789", logged2)
        body = renewal._safe_log_body('{"token": "secretabc", "url": "https://a.com/x?key=secretdef"}')
        self.assertNotIn("secretabc", body)
        self.assertNotIn("secretdef", body)

    def test_low_severity_clash_mailtm_airport_collect_merge(self):
        import clash
        import merge_shards
        import pool_helpers

        # clash: 移除旧 YouTube remote.js 测试地址, strict 模式仍使用 DOWNLOAD_URL
        seen_urls = []

        def fake_http_get(url, **kwargs):
            seen_urls.append(url)
            return '{"delay": 100}'

        with mock.patch.object(clash.utils, "http_get", side_effect=fake_http_get):
            self.assertTrue(clash.check({"name": "n"}, "127.0.0.1:9090", 5000, "https://www.google.com/generate_204", 5000, True))
        self.assertEqual(len(seen_urls), 3)
        self.assertIn("generate_204", seen_urls[1])
        self.assertFalse(any("player_ias" in u for u in seen_urls))
        self.assertTrue(any("10mb.test" in u or "v2rayN" in u for u in seen_urls[2:]))

        # mailtm: RootSh gzip 解码有上限, 超限不抛异常也不返回垃圾数据
        html = '<li><a href="javascript:;">mail.example.com</a></li>'
        resp = FakeResponse(gzip.compress(html.encode("utf8")))
        with mock.patch.object(mailtm.utils, "safe_urlopen", return_value=resp):
            self.assertEqual(mailtm.RootSh().get_domains_list(), ["mail.example.com"])
        with mock.patch.object(mailtm.utils, "safe_urlopen", return_value=FakeResponse(b"\x1f\x8b" + b"x" * 64)), \
             mock.patch.object(pool_helpers, "decode_response_ex", return_value=("", "too_large")):
            self.assertEqual(mailtm.RootSh().get_domains_list(), [])

        # airport: 节点名清洗后为空时不再因 self.name 为空触发 IndexError
        ap = airport.AirPort(name="", site="https://example.com")
        nodes = models.NodeInput(proxies=[{"name": "---", "type": "ss", "server": "1.1.1.1", "port": 443}])
        with mock.patch.object(airport, "is_mihomo", return_value=False), \
             mock.patch.object(airport, "verify", return_value=True):
            out = ap.parse("", "", 1, 1, "x", nodes=nodes)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0]["name"].startswith("ST-"))

        # collect: COLLECT_RETRY 非数字环境变量回退默认值
        with mock.patch.dict(os.environ, {"COLLECT_RETRY": "bad"}):
            self.assertEqual(collect._env_int("COLLECT_RETRY", 2), 2)
        with mock.patch.dict(os.environ, {"COLLECT_RETRY": "3"}):
            self.assertEqual(collect._env_int("COLLECT_RETRY", 2), 3)

        # merge_shards: 分片目录名含 glob 元字符时仍可读取
        with tempfile.TemporaryDirectory() as td:
            shards = os.path.join(td, "shards[1]")
            os.makedirs(shards)
            with open(os.path.join(shards, "subscribes.txt"), "w", encoding="utf8") as f:
                f.write("https://a.example.com/sub\n")
            lines_by_name, missing, *_ = merge_shards._collect_shard_lines(shards, 1)
            self.assertEqual(missing, [])
            self.assertEqual(lines_by_name["subscribes.txt"], [["https://a.example.com/sub"]])

    def test_config_bonus_audit_guards(self):
        with self.assertRaises(parse.ParseError):
            models.StorageItem.parse(parse.Node({"file_id": "a", "expire": -1}))
        with self.assertRaises(parse.ParseError):
            models.ScriptJob.parse(parse.Node({"plugin": "p", "persist": {"a": 123}}))


if __name__ == "__main__":
    unittest.main()
