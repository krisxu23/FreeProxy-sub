# -*- coding: utf-8 -*-
"""Regression tests for FREE-7-01..39 and FREE-8-01..57 (airport/subscribe scope)."""

import base64
import datetime
import gzip
import http.client
import io
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import unittest
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, patch

SUB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if SUB_DIR not in sys.path:
    sys.path.insert(0, SUB_DIR)

import clash
import executable
import merge_shards
import origin
import pipeline
import pool_helpers
import push
import renewal
import subconverter
import urlvalidator
import utils
import workflow
from config.models import (
    CrawlConfig,
    CrawlPersist,
    GroupConfig,
    NodeInput,
    ProcessConfig,
    RenewAccount,
    RenewConfig,
    RenewJob,
    SiteConfig,
    StorageConfig,
    StorageItem,
    UpdateConfig,
)
from outbound import proxy_exists, verify
from outbound.base import get_verifier
from outbound.common import (
    QuotedStr,
    check_optional_port,
    check_ports,
    check_required_port,
    ensure_non_negative_number,
    ensure_number,
    finalize_auth,
    normalize_name,
    normalize_server,
    parse_port_ranges,
    quote_numeric_fields,
    verify_bbr_profile,
    verify_congestion_controller,
    verify_traffic,
)
from outbound.tls import verify_optional_str_dict, verify_reality_opts
from outbound.transport import (
    verify_grpc_opts,
    verify_h2_opts,
    verify_http_opts,
    verify_mekya_opts,
    verify_mkcp_opts,
    verify_ws_opts,
    verify_xhttp_opts,
)

TESTS = []


def register(fn):
    TESTS.append(fn)
    return fn


class FakeResponse:
    def __init__(self, code=200, body=b"", headers=None, status=200):
        self.code = code
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.reads = 0

    def getcode(self):
        return self.code

    def read(self, size=None):
        self.reads += 1
        if self.reads > 1:
            raise RuntimeError("response body already consumed")
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


# ------------------------- FREE-7 -------------------------


@register
def test_free7_01_clash_check_allows_local_controller():
    captured = {}

    def fake_get(**kwargs):
        captured.update(kwargs)
        return '{"delay": 100}'

    with patch.object(utils, "http_get", side_effect=fake_get):
        assert clash.check({"name": "x"}, "127.0.0.1:9090", 5000, "https://www.google.com/generate_204", 5000, False) is True
    assert captured.get("allow_local_controller") is True
    assert urlvalidator.check_url_safety("http://127.0.0.1:9090/proxies/x/delay", allow_local_controller=True) == (True, "ok")
    assert urlvalidator.is_safe_public_url("http://127.0.0.1:9090/proxies/x/delay") is False


@register
def test_free7_02_dns_failure_is_transient():
    with patch.object(urlvalidator, "check_url_safety", return_value=(False, "dns_error")):
        assert merge_shards.check_sub_health("https://example.com/sub") == (True, "transient_dns")
    with patch.object(urlvalidator, "check_url_safety", return_value=(False, "unsafe")):
        assert merge_shards.check_sub_health("https://example.com/sub") == (False, "unsafe_url")
    assert urlvalidator.check_url_safety("https://example.com/sub")[1] in ("ok", "dns_error")


@register
def test_free7_03_repo_valid_domains_readback():
    with tempfile.TemporaryDirectory() as td:
        repo = os.path.join(td, "repo")
        data = os.path.join(td, "data")
        out = os.path.join(repo, "output", "airport-pool")
        shards = os.path.join(td, "shards")
        os.makedirs(out)
        os.makedirs(data)
        os.makedirs(shards)
        open(os.path.join(out, "valid-domains.txt"), "w", encoding="utf8").write("https://keep.example.com\n")
        with patch.object(merge_shards, "REPO_ROOT", repo), patch.object(merge_shards, "DATA_BASE", data), patch.object(
            sys, "argv", ["merge_shards.py", "--shards-dir", shards, "--shard-count", "1", "--skip-health-check", "--no-push"]
        ):
            merge_shards.main()
        assert "https://keep.example.com" in open(os.path.join(out, "valid-domains.txt"), encoding="utf8").read()


@register
def test_free7_04_subconverter_missing_binary_returns_false():
    assert subconverter.convert("definitely-missing-binary") is False
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "subconverter"))
        open(os.path.join(td, "subconverter", "bin"), "w").write("x")
        with patch.object(subconverter, "PATH", td), patch.object(subconverter.utils, "chmod", side_effect=RuntimeError("no")):
            assert subconverter.convert("bin") is False


@register
def test_free7_05_coupon_only_renewal_is_not_attempted():
    account = RenewAccount(
        email=base64.b64encode(b"u@example.com").decode(),
        password=base64.b64encode(b"pw").decode(),
    )
    job = RenewJob(account=account, coupon_code="coupon")
    info = renewal.SubscribeInfo(
        plan_id=1,
        renew_enable=True,
        reset_enable=False,
        used_rate=0.0,
        expired_days=1,
        package="",
        sub_url="u",
        reset_day=365,
    )
    calls = []
    with patch.object(renewal, "get_cookies", return_value=("c", "a")), patch.object(
        renewal, "get_subscribe_info", return_value=info
    ), patch.object(renewal, "get_payment_method", return_value=[1]), patch.object(
        renewal, "flow", side_effect=lambda **kw: calls.append(kw) or True
    ):
        assert renewal.add_traffic_flow("https://example.com", job) == "u"
    assert calls == []
    info2 = renewal.SubscribeInfo(
        plan_id=1,
        renew_enable=True,
        reset_enable=False,
        used_rate=0.0,
        expired_days=1,
        package="month_price",
        sub_url="u",
        reset_day=365,
    )
    with patch.object(renewal, "get_cookies", return_value=("c", "a")), patch.object(
        renewal, "get_subscribe_info", return_value=info2
    ), patch.object(renewal, "get_payment_method", return_value=[1]), patch.object(
        renewal, "flow", side_effect=lambda **kw: calls.append(kw) or True
    ):
        assert renewal.add_traffic_flow("https://example.com", job) == "u"
    assert len(calls) == 1


@register
def test_free7_06_non_idempotent_posts_do_not_retry_parse_errors():
    calls = []

    def fake_open(req, timeout=10, context=None):
        calls.append(req.full_url)
        return FakeResponse(200, b"not json")

    with patch.object(utils, "safe_urlopen", side_effect=fake_open):
        assert renewal.order("https://example.com/api/v1/user/order/save", {}, {}, retry=3) is None
    assert len(calls) == 1
    calls.clear()
    with patch.object(utils, "safe_urlopen", side_effect=fake_open):
        assert renewal.payment("https://example.com/api/v1/user/order/checkout", {}, {}, retry=3) is False
    assert len(calls) == 1
    calls.clear()
    with patch.object(utils, "safe_urlopen", side_effect=fake_open), patch.object(
        renewal, "unclosed_ticket", return_value=(-1, -1, "")
    ):
        assert renewal.submit_ticket("https://example.com", "c", {"subject": "s", "message": "m"}, retry=3) is False
    assert len(calls) == 1


@register
def test_free7_07_push_local_raw_url_uses_local_basedir():
    with tempfile.TemporaryDirectory() as td:
        with patch.dict(os.environ, {"LOCAL_BASEDIR": td}):
            client = push.PushToLocal()
            assert client._storage("hello", "f.txt", "sub") is True
            item = StorageItem(folder_id="sub", file_id="f.txt")
            expected = utils.FILEPATH_PROTOCAL + os.path.realpath(os.path.join(td, "sub", "f.txt"))
            assert client.raw_url(item) == expected
            assert os.path.exists(os.path.join(td, "sub", "f.txt"))


@register
def test_free7_08_executewrapper_catches_exceptions():
    task = workflow.TaskConfig(name="n", bin_name="b", taskid=7)
    with patch.object(workflow, "execute", side_effect=RuntimeError("boom")):
        assert workflow.executewrapper(task) == (7, [])
    assert utils._safe_invoke(lambda: (_ for _ in ()).throw(RuntimeError("x"))) is None


@register
def test_free7_09_empty_merge_overwrites_old_files():
    with tempfile.TemporaryDirectory() as td:
        repo = os.path.join(td, "repo")
        data = os.path.join(td, "data")
        out = os.path.join(repo, "output", "airport-pool")
        shards = os.path.join(td, "shards")
        os.makedirs(out)
        os.makedirs(data)
        os.makedirs(shards)
        open(os.path.join(out, "subscribes.txt"), "w", encoding="utf8").write("https://old.example.com/sub\n")
        open(os.path.join(out, "domains.txt"), "w", encoding="utf8").write("https://old.example.com\n")
        open(os.path.join(out, "blocked-domains.txt"), "w", encoding="utf8").write("https://old.example.com\t2026-12-27\n")
        open(os.path.join(out, "transient-failures.json"), "w", encoding="utf8").write('{"https://old.example.com/sub":{"count":2}}')
        with patch.object(merge_shards, "REPO_ROOT", repo), patch.object(merge_shards, "DATA_BASE", data), patch.object(
            merge_shards, "check_sub_health", return_value=(False, "HTTP 404")
        ), patch.object(
            sys, "argv", ["merge_shards.py", "--shards-dir", shards, "--shard-count", "1", "--no-push"]
        ):
            merge_shards.main()
        assert open(os.path.join(out, "subscribes.txt"), encoding="utf8").read() == ""
        assert open(os.path.join(out, "valid-domains.txt"), encoding="utf8").read() == ""
        assert open(os.path.join(out, "domains.txt"), encoding="utf8").read() == ""
        assert json.load(open(os.path.join(out, "transient-failures.json"), encoding="utf8")) == {}


@register
def test_free7_10_health_check_exception_not_healthy():
    with tempfile.TemporaryDirectory() as td:
        repo = os.path.join(td, "repo")
        data = os.path.join(td, "data")
        out = os.path.join(repo, "output", "airport-pool")
        shards = os.path.join(td, "shards")
        os.makedirs(out)
        os.makedirs(data)
        os.makedirs(shards)
        open(os.path.join(out, "subscribes.txt"), "w", encoding="utf8").write("https://a.example.com/sub\n")
        with patch.object(merge_shards, "REPO_ROOT", repo), patch.object(merge_shards, "DATA_BASE", data), patch.object(
            merge_shards, "check_sub_health", side_effect=RuntimeError("boom")
        ), patch.object(
            sys, "argv", ["merge_shards.py", "--shards-dir", shards, "--shard-count", "1", "--no-push"]
        ):
            merge_shards.main()
        state = json.load(open(os.path.join(out, "transient-failures.json"), encoding="utf8"))
        assert state["https://a.example.com/sub"]["reason"] == "transient_check_error"


@register
def test_free7_11_domain_key_unifies_scheme():
    assert pool_helpers.domain_key("http://example.com/a") == pool_helpers.domain_key("https://example.com/b") == "example.com"
    kept, dropped = merge_shards.cap_subs_per_domain(
        ["http://example.com/a", "https://example.com/b", "https://example.com/c"], 2
    )
    assert dropped == 1 and len(kept) == 2
    with tempfile.TemporaryDirectory() as td:
        repo = os.path.join(td, "repo")
        data = os.path.join(td, "data")
        out = os.path.join(repo, "output", "airport-pool")
        shards = os.path.join(td, "shards")
        os.makedirs(out)
        os.makedirs(data)
        os.makedirs(shards)
        open(os.path.join(out, "valid-domains.txt"), "w", encoding="utf8").write("https://example.com\n")
        open(os.path.join(out, "blocked-domains.txt"), "w", encoding="utf8").write("http://example.com\t2026-12-27\n")
        open(os.path.join(out, "domains.txt"), "w", encoding="utf8").write("http://example.com\n")
        with patch.object(merge_shards, "REPO_ROOT", repo), patch.object(merge_shards, "DATA_BASE", data), patch.object(
            sys, "argv", ["merge_shards.py", "--shards-dir", shards, "--shard-count", "1", "--skip-health-check", "--no-push"]
        ):
            merge_shards.main()
        assert open(os.path.join(out, "blocked-domains.txt"), encoding="utf8").read() == ""
        assert "example.com" in open(os.path.join(out, "domains.txt"), encoding="utf8").read()


@register
def test_free7_12_ports_not_restricted_to_allowlist():
    for port in (8888, 9000, 10000, 3000, 8443, 2053):
        assert urlvalidator.is_safe_public_url(f"https://8.8.8.8:{port}/sub") is True


@register
def test_free7_13_flat_corrupt_and_extra_shards():
    with tempfile.TemporaryDirectory() as td:
        flat = os.path.join(td, "flat")
        os.makedirs(flat)
        open(os.path.join(flat, "subscribes.txt"), "wb").write(b"\xff\xfe\x00bad")
        lines, missing, corrupt, corrupt_files, extra, missing_files = merge_shards._collect_shard_lines(flat, 2)
        assert corrupt_files and missing == [0, 1]
        sh = os.path.join(td, "sh")
        os.makedirs(os.path.join(sh, "shard-0"))
        os.makedirs(os.path.join(sh, "shard-4"))
        open(os.path.join(sh, "shard-0", "subscribes.txt"), "w").write("https://a.example.com/s\n")
        open(os.path.join(sh, "shard-4", "subscribes.txt"), "w").write("https://b.example.com/s\n")
        lines, missing, corrupt, corrupt_files, extra, missing_files = merge_shards._collect_shard_lines(sh, 2)
        assert extra == ["4"] and missing == [1]
        assert ["https://b.example.com/s"] in lines["subscribes.txt"]


@register
def test_free7_14_15_gzip_and_node_detection():
    body = "\n".join(f"vless://abc#{i}" for i in range(2000)).encode()
    with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
        utils, "safe_urlopen", return_value=FakeResponse(200, gzip.compress(body), {"content-encoding": "gzip"})
    ):
        assert merge_shards.check_sub_health("https://example.com/sub") == (True, "ok")
    with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
        utils, "safe_urlopen", return_value=FakeResponse(200, zlib.compress(body), {"content-encoding": "deflate"})
    ):
        assert merge_shards.check_sub_health("https://example.com/sub") == (True, "ok")
    stub = "VLESS://abc#旧服务器已停运"
    assert merge_shards._check_subscription_nodes(stub) == (False, "notice_only_stub")
    encoded = base64.urlsafe_b64encode(stub.encode()).decode()
    assert merge_shards._check_subscription_nodes(encoded) == (False, "notice_only_stub")


@register
def test_free7_16_renewal_field_types():
    content = json.dumps(
        {
            "data": {
                "plan_id": "2",
                "subscribe_url": None,
                "expired_at": "4102444800000",
                "reset_day": "-1",
                "d": "10",
                "transfer_enable": "100",
                "plan": {"renew": "1", "reset_price": "0", "onetime_price": "0"},
            }
        }
    )
    with patch.object(utils, "http_get", return_value=content):
        info = renewal.get_subscribe_info("https://example.com", "c")
    assert info is not None and info.plan_id == 2 and info.package == "onetime_price"
    assert info.renew_enable is True and info.reset_enable is True and info.used_rate == 0.1
    assert info.reset_day == 365 and info.sub_url == ""
    plans = {"data": [{"id": 1, "month_price": 0, "onetime_price": 0, "transfer_enable": 10}, {"id": "bad", "month_price": None}]}
    with patch.object(utils, "http_get", return_value=json.dumps(plans)):
        plan = renewal.get_free_plan("https://example.com", "c")
    assert plan is not None and plan.package == "onetime_price"
    assert renewal.isfree("1", "month_price", "10", {"limit_period": "month_price", "type": "1", "value": "10"}) is True
    assert renewal.isfree("1", "month_price", "10", {"limit_period": "month_price", "type": "2", "value": "100"}) is True


@register
def test_free7_17_refresh_remark_and_atomic_write():
    class FakePush(push.PushTo):
        def __init__(self):
            super().__init__(token="t")
            self.name = "fake"
            self.pushed = []

        def validate(self, item):
            return isinstance(item, StorageItem) and bool(item.filename)

        def raw_url(self, item):
            return "https://example.com/raw"

        def push_to(self, content, item, group="", retry=5, **kwargs):
            self.pushed.append((content, group))
            return True

    fp = FakePush()
    cfg = ProcessConfig(
        crawl=CrawlConfig(persist=CrawlPersist(subscribe="crawled")),
        storage=StorageConfig(items={"crawled": StorageItem(filename="crawled.json")}),
        update=UpdateConfig(enable=False),
    )
    remark = json.dumps({"https://a.example.com/1": {"errors": 0}, "https://a.example.com/2": "bad"})
    with patch.object(utils, "http_get", return_value=remark), patch.object(workflow, "standard_sub", return_value=True):
        workflow.refresh(cfg, fp, {"https://a.example.com/1": False, "https://a.example.com/2": False})
    assert fp.pushed and json.loads(fp.pushed[0][0])["https://a.example.com/1"]["errors"] == 1
    cfg2 = ProcessConfig(
        sites=[SiteConfig(name="s", domain="https://a.example.com", nodes=NodeInput(subscribe="https://a.example.com/sub"))],
        update=UpdateConfig(enable=True, item=StorageItem(filename="config.json")),
    )
    fp2 = FakePush()
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "sub", "config.json")
        workflow.refresh(cfg2, fp2, None, filepath=path)
        assert os.path.exists(path) and json.load(open(path, encoding="utf8"))["sites"][0]["name"] == "s"
        assert fp2.pushed and fp2.pushed[0][1] == "update"


@register
def test_free7_18_19_20_clash_pipeline_cleanup():
    ports = iter([11111, 22222])
    captured = {}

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

    proc = FakeProc()

    def fake_gen(path, proxies, filename, controller="", mixed_port=0):
        captured["controller"] = controller
        captured["mixed_port"] = mixed_port
        return [dict(p, liveness=True, sub="s") for p in proxies]

    with patch.object(clash, "allocate_port", side_effect=lambda: next(ports)), patch.object(
        clash, "generate_config", side_effect=fake_gen
    ), patch.object(pipeline.subprocess, "Popen", return_value=proc), patch.object(
        pipeline.utils, "chmod"
    ), patch.object(pipeline.utils, "http_get", return_value="ok"), patch.object(
        pipeline.utils, "multi_thread_run", return_value=[True]
    ):
        result = pipeline.check_alive_proxies([{"name": "a"}], "clash", "/tmp/ws")
    assert captured == {"controller": "127.0.0.1:11111", "mixed_port": 22222}
    assert proc.terminated is True and result == [{"name": "a"}]
    with tempfile.TemporaryDirectory() as td:
        open(os.path.join(td, "config.yaml"), "w").write("x")
        workflow.cleanup(td)
        assert not os.path.exists(os.path.join(td, "config.yaml"))
    checks, nochecks = workflow.liveness_fillter([{"name": "a", "sub": "s", "liveness": True}])
    assert checks == [{"name": "a"}] and nochecks == []


@register
def test_free7_21_22_23_push_fixes():
    class TestPush(push.PushTo):
        def __init__(self):
            super().__init__(token="t")
            self.name = "test"
            self.errors = []

        def validate(self, item):
            return True

        def _generate_payload(self, content, item):
            return "https://example.com/x", b"{}", {}

        def _is_success(self, response):
            try:
                return json.loads(self._read_response_body(response)).get("success") is True
            except Exception:
                return False

        def _error_handler(self, group="", message=""):
            self.errors.append(message)

    tp = TestPush()
    resp = FakeResponse(200, b'{"success":false}')
    with patch.object(utils, "safe_urlopen", return_value=resp), patch.object(push.time, "sleep"):
        assert tp.push_to("c", StorageItem(), retry=1) is False
    assert tp.errors and "success" in tp.errors[0] and resp.reads == 1

    class BadPush(TestPush):
        def _generate_payload(self, content, item):
            raise ValueError("bad")

    assert BadPush().push_to("c", StorageItem(), retry=1) is False
    with patch.dict(os.environ, {"PUSH_TOKEN": "envtok"}):
        assert isinstance(push.get_instance(StorageConfig(engine="GIST", token="   ")), push.PushToGist)
    assert isinstance(push.get_instance(StorageConfig(engine="devbin", token="t")), push.PushToDevbin)
    assert isinstance(push.get_instance(StorageConfig(engine="LOCAL")), push.PushToLocal)
    with tempfile.TemporaryDirectory() as td:
        with patch.dict(os.environ, {"LOCAL_BASEDIR": td}):
            client = push.PushToLocal()
            assert client._storage("x", "f.txt", "../evil") is False
            assert client._storage("x", "f.txt", "sub") is True
    assert "a%20b.txt" in push.PushToGist("t").raw_url(StorageItem(username="u", gist_id="g", filename="a b.txt"))
    assert "p%20a" in push.PushToQBin("t").raw_url(StorageItem(file_id="f", password="p a"))


@register
def test_free7_24_25_26_27_renewal_workflow_pipeline():
    captured = {}

    def fake_login(url, params, headers, retry=3, jsonify=False):
        captured.update(headers)
        return ("a=b", "auth")

    with patch.object(renewal, "login", side_effect=fake_login):
        renewal.get_cookies("https://example.com", "u", "p")
    assert captured.get("origin") == "https://example.com" and captured.get("accept") == "*/*"
    resp = FakeResponse(200, b"not json")
    with patch.object(utils, "safe_urlopen", return_value=resp):
        assert renewal.login("https://example.com/login", {"a": 1}, {}, retry=1) == ("", "")
    assert resp.reads == 1
    site = SiteConfig(
        name="s", domain="https://a.example.com", nodes=NodeInput(subscribe="https://a.example.com/sub"), push_to=["g1", "unknown"]
    )
    groups = {"g1": GroupConfig(name="g1")}
    tasks, grouped = pipeline.assign_sites([site, site], groups, 2, "subconverter")
    assert len(tasks) == 1 and tasks[0].taskid == 1 and grouped == {"g1": [1]} and site.errors == 0


@register
def test_free7_28_29_urlvalidator_cgnat_and_dns_timeout():
    assert urlvalidator.is_safe_public_url("http://100.64.0.1/sub") is False
    assert urlvalidator.is_safe_public_url("http://100.127.255.254/sub") is False
    with patch.object(urlvalidator.socket, "getaddrinfo", side_effect=lambda *a, **k: time.sleep(0.3)):
        start = time.time()
        assert urlvalidator._resolve_host("slow.example.com", 80, timeout=0.05) is None
        assert time.time() - start < 0.25


@register
def test_free7_30_31_pool_helpers():
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "blocked.txt")
        open(path, "wb").write(b"\xff\xfe\x00bad")
        assert pool_helpers.load_blocked_map(path) == {}
    assert pool_helpers.decode_response_preview(gzip.compress(b"hello gzip"), "gzip") == "hello gzip"
    assert pool_helpers.decode_response_preview(zlib.compress(b"hello deflate"), "deflate") == "hello deflate"
    assert pool_helpers.is_html_body("\ufeff  <!DOCTYPE html><html>") is True


@register
def test_free7_32_33_subconverter_and_clash():
    with tempfile.TemporaryDirectory() as td:
        ini = os.path.join(td, "generate.ini")
        assert subconverter.generate_conf(ini, "art", "https://example.com/sub", "out.yaml", "clash&ver=5.5") is True
        assert "ver=5" in open(ini, encoding="utf8").read()
        with patch("builtins.open", side_effect=OSError("disk")):
            assert subconverter.generate_conf(ini, "art", "https://example.com/sub", "out.yaml", "clash") is False
    proxies = [
        {"type": "vless", "name": "b", "server": "1.2.3.4", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "sub": "s"},
        {"type": "http", "name": "", "server": "1.2.3.5", "port": 80},
    ]
    with tempfile.TemporaryDirectory() as td:
        out = clash.generate_config(td, proxies, "config.yaml", controller="127.0.0.1:12345", mixed_port=12346)
        text = open(os.path.join(td, "config.yaml"), encoding="utf8").read()
        assert "sub:" not in text and "liveness" not in text and "12345" in text and "12346" in text
        assert any("sub" in p for p in out) and os.listdir(td) == ["config.yaml"]


@register
def test_free7_34_35_36_37_38_39_misc():
    # 35 merge_config renew dedup + standard_sub
    s1 = SiteConfig(name="a", domain="https://a.example.com", renew=RenewConfig(accounts=[RenewAccount(email="u@e.com")]))
    s2 = SiteConfig(name="a", domain="https://a.example.com", renew=RenewConfig(accounts=[RenewAccount(email="u@e.com")]))
    s3 = SiteConfig(name="a", domain="https://a.example.com", renew=RenewConfig(accounts=[RenewAccount(email="v@e.com")]))
    assert len(workflow.merge_config([s1, s2])) == 1 and len(workflow.merge_config([s1, s3])) == 2
    assert workflow.standard_sub("https://a.example.com/api/v1/client/subscribe?token=abcdefgh") is True
    assert workflow.standard_sub("https://a.example.com/api/v1/client/subscribe?token=abc") is False
    # 36 convert_proxies cleanup
    with tempfile.TemporaryDirectory() as td:
        def fake_gen(**kw):
            open(kw["filepath"], "w").write("x")
            return True

        def fake_conv(binname, artifact="", cwd=None):
            open(os.path.join(td, "out.yaml"), "w").write("proxies: []")
            return True

        with patch.object(pipeline.subconverter, "generate_conf", side_effect=fake_gen), patch.object(
            pipeline.subconverter, "convert", side_effect=fake_conv
        ):
            assert pipeline.convert_proxies([{"name": "a"}], "bin", td, "src.yaml", "out.yaml", "art", "clash") == "proxies: []"
            assert os.listdir(td) == []
    # 37 payment strict bool
    for data, expected in [("yes", True), (True, True), (1, True), (False, False)]:
        body = json.dumps({"data": data}).encode()
        with patch.object(utils, "safe_urlopen", return_value=FakeResponse(200, body)):
            assert renewal.payment("https://example.com", {}, {}, retry=1) is expected
    # 39 HTTPError classification / SSL cert / BOM
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "x.txt")
        open(path, "wb").write(b"\xef\xbb\xbf# c\nhttps://a.example.com\n")
        assert merge_shards._read_lines(path) == ["https://a.example.com"]
    for code, expected in [(405, (False, "HTTP 405")), (429, (True, "transient_http_429")), (503, (True, "transient_http_503"))]:
        err = urllib.error.HTTPError("https://example.com", code, "x", {}, None)
        with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
            utils, "safe_urlopen", side_effect=err
        ):
            assert merge_shards.check_sub_health("https://example.com/sub") == expected
    with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
        utils, "safe_urlopen", side_effect=ssl.SSLCertVerificationError("bad")
    ):
        assert merge_shards.check_sub_health("https://example.com/sub") == (False, "ssl_cert_error")


# ------------------------- FREE-8 -------------------------


@register
def test_free8_01_02_03_05_07_10_11_12_13_16_18_19_utils():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path.startswith("/gbk"):
                body = "中文内容".encode("gbk")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)
            elif self.path.startswith("/big5"):
                body = "中文測試".encode("big5")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=big5")
                self.end_headers()
                self.wfile.write(body)
            elif self.path.startswith("/sjis"):
                body = "日本語".encode("shift_jis")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=shift_jis")
                self.end_headers()
                self.wfile.write(body)
            elif self.path.startswith("/gzip"):
                body = gzip.compress(b"hello gzip world")
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    try:
        assert utils.http_get(base + "/gbk", allow_local_controller=True) == "中文内容"
        assert utils.http_get(base + "/big5", allow_local_controller=True) == "中文測試"
        assert utils.http_get(base + "/sjis", allow_local_controller=True) == "日本語"
        assert utils.http_get(base + "/gzip", max_size=5, allow_local_controller=True) == "hello"
        assert utils.http_get(base + "/gzip", allow_local_controller=True) == "hello gzip world"
    finally:
        server.shutdown()
    assert utils.encoding_url("https://example.com/テスト/😀?q=a+b&c=中&a=") == (
        "https://example.com/%E3%83%86%E3%82%B9%E3%83%88/%F0%9F%98%80?q=a+b&c=%E4%B8%AD&a="
    )
    assert utils.hide("https://user:pass@example.com/sub/abcdef123?token=secret") == "https://example.com/***/abc***?***"
    assert utils.hide("abcdefghijklmnop") == "***"
    assert utils.extract_domain("https://example.com?x=1") == "example.com"
    assert utils.extract_domain("https://example.com#frag") == "example.com"
    assert utils.extract_domain("https://user:pass@example.com/p") == "example.com"
    assert utils.extract_domain("https://user:pass@example.com/p", True) == "https://example.com"
    assert utils.mask("https://example.com/sub/abcdef123?token=abcdef-ghijkl&flag=clash") == (
        "https://example.com/sub/***?token=abc***jkl&flag=clash"
    )
    assert utils.mask("https://example.com") == "https://example.com"
    assert utils.extract_cookie("a=b; c=d") == "a=b; c=d"
    assert utils.extract_cookie("a=; b=2") == "a=; b=2"
    assert utils.extract_cookie("a=1\na=2\nb=3") == "a=2; b=3"
    assert utils.isb64encode("abc-def_ghi") is True
    assert utils.isb64encode("abc", padding=False) is False
    assert utils._parse_dotenv_line("PASS=abc#def") == ("PASS", "abc#def")
    assert utils._parse_dotenv_line('QUOTED="hello world"') == ("QUOTED", "hello world")
    assert utils._parse_dotenv_line("A=1 # comment") == ("A", "1")
    assert len(utils.random_chars(100)) == 100
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "empty.txt")
        open(path, "w", encoding="utf8").write("keep")
        assert utils.write_file(path, []) is False and open(path, encoding="utf8").read() == "keep"
        assert utils.write_file(path, [], overwrite_empty=True) is True and open(path, encoding="utf8").read() == ""
    assert utils.cmd([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2) == (False, "timeout")
    opener = utils._build_safe_opener("http://127.0.0.1:7890")
    proxy_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert proxy_handlers and proxy_handlers[0].proxies == {"http": "http://127.0.0.1:7890", "https": "http://127.0.0.1:7890"}


@register
def test_free8_08_multi_thread_run_failure_wrapper():
    def boom(_):
        raise RuntimeError("boom")

    results = utils.multi_thread_run(boom, [1])
    assert len(results) == 1 and not results[0]
    assert results[0][0] is False and results[0][1] is False
    accepted, prefix = results[0]
    assert accepted is False and prefix is False
    results2 = utils.multi_thread_run(boom, [1], default="fallback")
    assert results2 == ["fallback"]


@register
def test_free8_09_14_15_17_http_and_dead_code():
    assert not hasattr(utils, "parse_token") and not hasattr(utils, "http_post") and not hasattr(utils, "NoRedirect")
    assert not hasattr(utils, "url_complete") and not hasattr(utils, "load_emoji_pattern") and not hasattr(utils, "get_emoji")
    assert utils.is_safe_public_url("https://example.com/sub") in (True, False)


@register
def test_free8_20_21_22_23_executable_logger_origin_init():
    with patch.object(executable.platform, "machine", return_value="ARM64"):
        assert executable.get_cpu_architecture() == "arm"
    with patch.object(executable, "get_cpu_architecture", return_value="unknown"):
        try:
            executable.which_bin()
            raise AssertionError("expected RuntimeError")
        except RuntimeError:
            pass
    import logger as lg

    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "x.log")
        handler = lg._LazyRotatingFileHandler(path)
        handler.setFormatter(lg.logging.Formatter("%(message)s"))
        assert not os.path.exists(path)
        handler.emit(lg.logging.LogRecord("x", lg.logging.INFO, "f", 1, "hello", (), None))
        handler.close()
        assert os.path.exists(path) and open(path, encoding="utf8").read().strip() == "hello"
    assert lg.logger.propagate is False and lg.logger.name == "freeproxy"
    assert origin.Origin.get_expire("unknown") == origin.Origin.OWNED.value.expire
    try:
        origin.ExpireInfo("a", 1).expire = 2
        raise AssertionError("expected frozen")
    except Exception:
        pass
    init_text = open(os.path.join(SUB_DIR, "__init__.py"), encoding="utf8").read()
    assert "sys.path" not in init_text


@register
def test_free8_24_25_26_27_28_29_30_31_32_33_34_35_common():
    item = {"type": "VLESS", "name": "n", "server": "example.com", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}
    assert verify(item) is True and item["type"] == "vless"
    bad = {"type": "vless", "name": "n", "server": "EXAMPLE.COM", "port": 443, "uuid": "bad", "dialer-proxy": "x"}
    assert verify(bad) is False and bad["server"] == "EXAMPLE.COM" and bad["dialer-proxy"] == "x"
    vless = {"type": "vless", "name": "a", "server": "1.2.3.4", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}
    assert proxy_exists({"type": "http", "name": "b", "server": "1.2.3.4", "port": 443}, {"1.2.3.4:443": [vless]}) is False
    assert proxy_exists(
        {"type": "socks5", "name": "b", "server": "1.2.3.4", "port": 443},
        {"1.2.3.4:443": [{"type": "http", "name": "c", "server": "1.2.3.4", "port": 443}]},
    ) is False
    assert verify({"type": "rematch", "name": "n"}) is False
    assert verify({"type": "rematch", "name": "n", "target-rematch-name": "x"}) is True
    assert normalize_name({"name": None}) is False
    assert normalize_server({"server": None}) is False
    d = {"server": "[2001:db8::1]"}
    assert normalize_server(d) is True and d["server"] == "2001:db8::1"
    for value in (True, ["a"], "   "):
        assert finalize_auth({"password": value}, "password") is False
    x = {"password": "123"}
    assert finalize_auth(x, "password") is True and isinstance(x["password"], QuotedStr)
    for value in ("1.5", 1.5, -1):
        assert ensure_non_negative_number({"x": value}, "x") is False
    x = {"x": "1e3"}
    assert ensure_non_negative_number(x, "x") is True and x["x"] == 1000
    x = {"x": "123"}
    assert ensure_number(x, "x") is True and x["x"] == 123
    x = {"username": " 123 "}
    quote_numeric_fields(x, ("username",))
    assert x["username"] == "123"
    assert check_ports(True, None, "ss") is False and check_ports(443.5, None, "ss") is False
    x = {"port": "443"}
    assert check_required_port(x, "ss") is True and x["port"] == 443
    for port in (0, False, []):
        assert check_ports(port, "20000-30000", "hysteria2") is False
    assert check_ports(None, "20000-30000", "hysteria2") is True
    x = {"up": None}
    assert verify_traffic(x, "up") is True and "up" not in x
    x = {"up": "NULL"}
    assert verify_traffic(x, "up") is True and "up" not in x
    x = {"congestion-controller": None}
    assert verify_congestion_controller(x) is True and "congestion-controller" not in x
    x = {"bbr-profile": None}
    assert verify_bbr_profile(x) is True and "bbr-profile" not in x


@register
def test_free8_36_37_38_39_40_41_42_43_44_45_46_47_48_49_50_51_52_53_54_55_56_57_outbound():
    x = {"type": "http", "name": "n", "server": "a.com", "port": 80, "username": 0, "password": 0}
    assert verify(x) is True and x["username"] == "0" and x["password"] == "0"
    assert verify({"type": "http", "name": "n", "server": "a.com", "port": 80, "username": True}) is False
    x = {"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "auth-str": "", "auth_str": "secret", "up": "10 Mbps", "down": "10 Mbps"}
    assert verify(x) is True
    x = {"type": "mieru", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p", "transport": "tcp"}
    assert verify(x) is True and x["transport"] == "TCP"
    for network in ("zzzzzzzzzzzzzzzz", 1234567890123456):
        assert verify({"type": "zerotier", "name": "n", "network": network}) is False
    x = {"type": "zerotier", "name": "n", "network": "0123456789ABCDEF"}
    assert verify(x) is True and x["network"] == "0123456789abcdef"
    assert verify({"type": "easytier", "name": "n", "network-name": "net", "peers": [{}]}) is False
    assert verify({"type": "easytier", "name": "n", "network-name": "net", "listeners": [None]}) is False
    assert verify({"type": "easytier", "name": "n", "network-name": "net", "peers": ["tcp://a"]}) is True
    assert verify(
        {
            "type": "tuic",
            "name": "n",
            "server": "a.com",
            "port": 443,
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "password": "p",
            "heartbeat-interval": -1,
        }
    ) is False
    assert verify(
        {
            "type": "ss",
            "name": "n",
            "server": "a.com",
            "port": 443,
            "cipher": "aes-128-gcm",
            "password": "p",
            "plugin": "shadow-tls",
            "plugin-opts": {"host": None},
        }
    ) is False
    assert verify(
        {
            "type": "ss",
            "name": "n",
            "server": "a.com",
            "port": 443,
            "cipher": "aes-128-gcm",
            "password": "p",
            "plugin": "shadow-tls",
            "plugin-opts": {"host": "a", "password": "p", "version": 3},
        }
    ) is True
    assert verify(
        {
            "type": "ss",
            "name": "n",
            "server": "a.com",
            "port": 443,
            "cipher": "aes-128-gcm",
            "password": "p",
            "plugin": "kcptun",
            "plugin-opts": {},
        }
    ) is False
    assert verify(
        {
            "type": "ss",
            "name": "n",
            "server": "a.com",
            "port": 443,
            "cipher": "aes-128-gcm",
            "password": "p",
            "plugin": "",
            "plugin-opts": {"a": "b"},
        }
    ) is False
    ssr1 = {"type": "ssr", "name": "n", "server": "a.com", "port": 443, "cipher": "aes-128-cfb", "password": "p1", "obfs": "plain", "protocol": "origin"}
    ssr2 = dict(ssr1, password="p2")
    assert get_verifier("ssr").duplicate_key(ssr1) != get_verifier("ssr").duplicate_key(ssr2)
    assert verify({"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "0123456789ab", "version": 6}, True) is True
    assert verify({"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "0123456789ab", "version": 6}, False) is False
    assert verify({"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "p", "version": 4}, False) is False
    x = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "p", "obfs-opts": {}}
    assert verify(x) is True and "obfs-opts" not in x
    x = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "p", "obfs-opts": {"mode": None}}
    assert verify(x) is True and "obfs-opts" not in x
    assert verify({"type": "sudoku", "name": "n", "server": "a.com", "port": 443, "key": "k", "padding-min": 2.9, "padding-max": 2.1}) is True
    x = {"type": "sudoku", "name": "n", "server": "a.com", "port": 443, "key": "k", "httpmask": {"mode": None}}
    assert verify(x) is True and "mode" not in x["httpmask"]
    for sid in ("ab cd", "  ", "abc", "00" * 9):
        assert verify_reality_opts({"reality-opts": {"public-key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc", "short-id": sid}}) is False
    assert verify_reality_opts({"reality-opts": {"public-key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc", "short-id": "0123abcd"}}) is True
    assert verify_optional_str_dict({"shadow-tls-opts": {}}, "shadow-tls-opts", ("host", "password", "version")) is False
    assert verify_optional_str_dict({"shadow-tls-opts": {"host": "a", "password": "p", "version": 3}}, "shadow-tls-opts", ("host", "password", "version")) is True
    x = {"type": "anytls", "name": "n", "server": "a.com", "port": 443, "password": "p", "shadow-tls-opts": {}}
    assert verify(x) is True and "shadow-tls-opts" not in x
    assert verify_ws_opts({"ws-opts": {}}, "ws") is True
    assert verify_http_opts({"http-opts": {"headers": {"X-A": "b"}}}, "http") is False
    assert verify_h2_opts({"h2-opts": {"path": 123}}, "h2") is False
    x = {"mkcp-opts": {"header": None}}
    assert verify_mkcp_opts(x, "mkcp") is True and "header" not in x["mkcp-opts"]
    assert verify_xhttp_opts({"xhttp-opts": {"headers": {"X": 1}}}, "xhttp") is False
    x = {"type": "trojan", "name": "n", "server": "a.com", "port": 443, "password": "p", "network": "httpupgrade", "ws-opts": {"path": "/x"}}
    assert verify(x) is True and x["network"] == "ws" and x["ws-opts"]["v2ray-http-upgrade"] is True
    x = {"type": "trojan", "name": "n", "server": "a.com", "port": 443, "password": "p", "reality-opts": {"public-key": "bad"}}
    assert verify(x, False) is True and "reality-opts" not in x
    x = {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "network": "httpupgrade", "ws-opts": {"path": "/x"}}
    assert verify(x) is True and x["network"] == "ws"
    valid_key = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
    for enc, expected in [
        ("mlkem768x25519plus.native.1rtt.x", False),
        ("mlkem768x25519plus.native.1rtt.", False),
        ("mlkem768x25519plus.native.1rtt.x!", False),
        (f"mlkem768x25519plus.native.1rtt.{valid_key}", True),
        (f"mlkem768x25519plus.native.1rtt.100-35-35.{valid_key}", True),
    ]:
        assert verify(
            {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "encryption": enc}
        ) is expected
    x = {"type": "vmess", "name": "n", "server": "a.com", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": 0, "cipher": "auto", "network": "tcp"}
    assert verify(x, False) is True
    x = {"type": "vmess", "name": "n", "server": "a.com", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": 0, "cipher": "auto"}
    assert verify(x, False) is True and x["network"] == "tcp"
    x = {"type": "vmess", "name": "n", "server": "a.com", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": "0", "cipher": "auto"}
    assert verify(x) is True and x["alterId"] == 0
    assert verify({"type": "vmess", "name": "n", "server": "a.com", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": -1, "cipher": "auto"}) is False
    assert verify({"type": "vmess", "name": "n", "server": "a.com", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": 0.5, "cipher": "auto"}) is False
    x = {"type": "vmess", "name": "n", "server": "a.com", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "alterId": 0, "cipher": "auto", "network": "grpc", "grpc-opts": {"grpc-service-name": "s"}}
    assert verify(x, False) is True
    wg_priv = base64.b64encode(b"a" * 32).decode()
    wg_pub = base64.b64encode(b"b" * 32).decode()
    wg_pub2 = base64.b64encode(b"c" * 32).decode()
    for allowed in ("1.2.3.4/32", [], ["1.2.3.4/32"]):
        assert verify({"type": "wireguard", "name": "n", "private-key": wg_priv, "ip": "10.0.0.2/32", "peers": [{"public-key": wg_pub, "allowed-ips": allowed}]}) is (allowed == ["1.2.3.4/32"])
    wg1 = {"type": "wireguard", "name": "n", "private-key": wg_priv, "ip": "10.0.0.2/32", "peers": [{"public-key": wg_pub, "allowed-ips": ["1.2.3.4/32"]}]}
    wg2 = {"type": "wireguard", "name": "n", "private-key": wg_priv, "ip": "10.0.0.2/32", "peers": [{"public-key": wg_pub2, "allowed-ips": ["1.2.3.4/32"]}]}
    assert get_verifier("wireguard").duplicate_key(wg1) != get_verifier("wireguard").duplicate_key(wg2)


@register
def test_free28_n01_safe_ports_compat():
    from urlvalidator import SAFE_PORTS

    assert 9090 in SAFE_PORTS and 1 in SAFE_PORTS and 65535 in SAFE_PORTS
    assert 0 not in SAFE_PORTS and 65536 not in SAFE_PORTS


@register
def test_free28_n02_blocked_date_and_valid_display():
    today = datetime.datetime.now(datetime.timezone.utc).date()
    newer = today.isoformat()
    older = (today - datetime.timedelta(days=8)).isoformat()
    with tempfile.TemporaryDirectory() as td:
        repo = os.path.join(td, "repo")
        data = os.path.join(td, "data")
        out = os.path.join(repo, "output", "airport-pool")
        shards = os.path.join(td, "shards")
        os.makedirs(out)
        os.makedirs(data)
        os.makedirs(os.path.join(shards, "shard-0"))
        open(os.path.join(out, "blocked-domains.txt"), "w", encoding="utf8").write(
            f"https://example.com\t{newer}\n"
        )
        open(os.path.join(out, "valid-domains.txt"), "w", encoding="utf8").write("https://valid.example.com\n")
        open(os.path.join(shards, "shard-0", "blocked-domains.txt"), "w", encoding="utf8").write(
            f"http://example.com\t{older}\n"
        )
        open(os.path.join(shards, "shard-0", "subscribes.txt"), "w", encoding="utf8").write(
            "http://valid.example.com/sub\n"
        )
        with patch.object(merge_shards, "REPO_ROOT", repo), patch.object(merge_shards, "DATA_BASE", data), patch.object(
            sys, "argv", ["merge_shards.py", "--shards-dir", shards, "--shard-count", "1", "--skip-health-check", "--no-push"]
        ):
            merge_shards.main()
        blocked = open(os.path.join(out, "blocked-domains.txt"), encoding="utf8").read()
        assert f"https://example.com\t{newer}" in blocked
        valid = open(os.path.join(out, "valid-domains.txt"), encoding="utf8").read()
        assert "https://valid.example.com" in valid and "http://valid.example.com" not in valid


@register
def test_free28_n03_n12_health_exceptions():
    with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
        utils, "safe_urlopen", side_effect=http.client.BadStatusLine("bad")
    ):
        assert merge_shards.check_sub_health("https://example.com/sub") == (True, "transient_net")
    with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
        utils, "safe_urlopen", side_effect=urllib.error.URLError("SSRF blocked unsafe URL: x")
    ):
        assert merge_shards.check_sub_health("https://example.com/sub") == (False, "unsafe_url")


@register
def test_free28_n04_convert_proxies_path_escape():
    with tempfile.TemporaryDirectory() as td:
        ws = os.path.join(td, "ws")
        os.makedirs(ws)
        victim = os.path.join(td, "victim.txt")
        open(victim, "w", encoding="utf8").write("keep")
        assert pipeline.convert_proxies([{"name": "a"}], "bin", ws, "../victim.txt", "out.yaml", "art", "clash") == ""
        assert os.path.exists(victim)
        assert pipeline.convert_proxies([{"name": "a"}], "bin", ws, "src.yaml", "../victim.txt", "art", "clash") == ""
        assert os.path.exists(victim)


@register
def test_free28_n05_renewal_bool_fields():
    content = json.dumps(
        {
            "data": {
                "plan_id": 1,
                "subscribe_url": "u",
                "expired_at": 4102444800,
                "reset_day": 30,
                "d": 0,
                "transfer_enable": 100,
                "plan": {"renew": True, "reset_price": False, "month_price": 0},
            }
        }
    )
    with patch.object(utils, "http_get", return_value=content):
        info = renewal.get_subscribe_info("https://example.com", "c")
    assert info is not None and info.renew_enable is True and info.reset_enable is True
    plans = {"data": [{"id": 1, "month_price": 0, "renew": True, "transfer_enable": 10}]}
    with patch.object(utils, "http_get", return_value=json.dumps(plans)):
        plan = renewal.get_free_plan("https://example.com", "c")
    assert plan is not None and plan.renew is True
    assert renewal._to_int(True) == 1 and renewal._to_float(True) == 1.0


@register
def test_free28_n09_br_missing_not_pruned():
    with patch.object(pool_helpers, "_decompress_brotli", return_value=None):
        text, ok = pool_helpers.decode_response(b"compressed-bytes", "br")
        assert ok is True and text
    with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
        pool_helpers, "_decompress_brotli", return_value=None
    ), patch.object(
        utils, "safe_urlopen", return_value=FakeResponse(200, b"x" * 100, {"content-encoding": "br"})
    ):
        ok, reason = merge_shards.check_sub_health("https://example.com/sub")
        assert ok is True and reason != "decode_error"


@register
def test_free28_n10_pipeline_skip_strips_metadata():
    with tempfile.TemporaryDirectory() as td:
        result = pipeline.check_alive_proxies(
            [{"name": "a", "sub": "https://secret", "liveness": True}], "clash", td, skip=True
        )
    assert result == [{"name": "a"}]


@register
def test_free28_n11_utils_dns_error_rejected():
    with patch.object(utils, "check_url_safety", return_value=(False, "dns_error")), patch.object(
        utils.time, "sleep"
    ), patch.object(utils, "_build_safe_opener") as opener:
        assert utils.http_get("https://example.com/sub") == ""
        assert opener.call_count == 0
    with patch.object(utils, "check_url_safety", return_value=(False, "dns_error")), patch.object(utils.time, "sleep"):
        try:
            utils.safe_urlopen("https://example.com/sub")
            raise AssertionError("expected URLError")
        except urllib.error.URLError as e:
            assert "DNS resolution failed" in str(e)
    with patch.object(utils, "check_url_safety", return_value=(False, "dns_error")), patch.object(utils.time, "sleep"):
        try:
            utils._SafeRedirectHandler().redirect_request(None, None, 302, "Found", {}, "https://example.com/x")
            raise AssertionError("expected URLError")
        except urllib.error.URLError as e:
            assert "DNS resolution failed" in str(e)


@register
def test_free28_n15_renewal_cert_not_retried():
    calls = []

    def fake_open(req, timeout=10, context=None):
        calls.append(req.full_url)
        raise ssl.SSLCertVerificationError("bad cert")

    with patch.object(utils, "safe_urlopen", side_effect=fake_open):
        assert renewal.login("https://example.com/login", {"a": 1}, {}, retry=3) == ("", "")
    assert len(calls) == 1


@register
def test_free28_n16_non_numeric_extra_shard():
    with tempfile.TemporaryDirectory() as td:
        sh = os.path.join(td, "sh")
        os.makedirs(os.path.join(sh, "shard-0"))
        os.makedirs(os.path.join(sh, "shard-abc"))
        open(os.path.join(sh, "shard-0", "subscribes.txt"), "w").write("https://a.example.com/s\n")
        open(os.path.join(sh, "shard-abc", "subscribes.txt"), "w").write("https://b.example.com/s\n")
        lines, missing, corrupt, corrupt_files, extra, missing_files = merge_shards._collect_shard_lines(sh, 1)
        assert extra == ["abc"] and missing == []
        assert ["https://b.example.com/s"] in lines["subscribes.txt"]


@register
def test_free29_n01_n02_mask_hide_credentials():
    assert utils.mask("https://user:pass@example.com/sub/abcdef123?token=secret") == (
        "https://example.com/sub/***?token=***"
    )
    assert utils.mask("https://example.com/sub/abcdef?token=abcdef") == "https://example.com/sub/***?token=***"
    assert utils.hide("https://example.com/sub/abcde") == "https://example.com/***/***"


@register
def test_free29_n03_nested_null_cleanup():
    x = {
        "type": "vless",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "network": "xhttp",
        "xhttp-opts": {"mode": None, "path": "/x"},
    }
    assert verify(x) is True and "mode" not in x["xhttp-opts"]
    x = {
        "type": "vless",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "network": "xhttp",
        "xhttp-opts": {"mode": "", "path": "/x"},
    }
    assert verify(x) is True and "mode" not in x["xhttp-opts"]
    x = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "p", "obfs-opts": {"mode": "tls", "host": None}}
    assert verify(x) is True and "host" not in x["obfs-opts"]
    x = {
        "type": "anytls",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "password": "p",
        "shadow-tls-opts": {"host": "h", "password": "p", "version": 3, "extra": None},
    }
    assert verify(x) is True and "extra" not in x["shadow-tls-opts"]
    x = {
        "type": "sudoku",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "key": "k",
        "httpmask": {"mode": "auto", "foo": None},
    }
    assert verify(x) is True and "foo" not in x["httpmask"]


@register
def test_free29_n04_shadow_tls_version():
    base = {"type": "anytls", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    assert verify(dict(base, **{"shadow-tls-opts": {"host": "h", "password": "p", "version": 99}})) is False
    x = dict(base, **{"shadow-tls-opts": {"host": "h", "password": "p", "version": "3"}})
    assert verify(x) is True and x["shadow-tls-opts"]["version"] == 3
    ss = {
        "type": "ss",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "cipher": "aes-128-gcm",
        "password": "p",
        "plugin": "shadow-tls",
        "plugin-opts": {"host": "h", "password": "p", "version": "3"},
    }
    assert verify(ss) is True and ss["plugin-opts"]["version"] == 3
    ss["plugin-opts"]["version"] = 99
    assert verify(ss) is False


@register
def test_free29_n05_vmess_non_mihomo_cleanup():
    x = {
        "type": "vmess",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "alterId": 0,
        "cipher": "auto",
        "network": "tcp",
        "reality-opts": {"public-key": "bad"},
        "mkcp-opts": {"header": None},
        "mekya-opts": {"url": None},
    }
    assert verify(x, False) is True
    assert "reality-opts" not in x and "mkcp-opts" not in x and "mekya-opts" not in x


@register
def test_free29_n06_charset_decode():
    assert utils._decode_http_content("中文測試".encode("big5"), "", "text/html; charset=big5") == "中文測試"
    assert utils._decode_http_content("日本語".encode("shift_jis"), "", "text/html; charset=shift_jis") == "日本語"
    assert utils._decode_http_content("hello".encode("utf-16"), "", "text/html; charset=utf-16") == "hello"


@register
def test_free29_n07_isb64encode_padding():
    assert utils.isb64encode("ab=") is False
    assert utils.isb64encode("abc=") is True
    assert utils.isb64encode("abcd=") is False
    assert utils.isb64encode("ab==") is True
    assert utils.isb64encode("abc") is True
    assert utils.isb64encode("abc", padding=False) is False


@register
def test_free29_n09_which_bin_runtime_error_only():
    assert issubclass(executable.UnsupportedPlatformError, RuntimeError)
    assert not issubclass(executable.UnsupportedPlatformError, SystemExit)


@register
def test_free29_n10_openvpn_normalize():
    x = {
        "type": "openvpn",
        "name": "n",
        "server": "a.com",
        "port": 1194,
        "ca": "-----BEGIN CERTIFICATE-----\nTUlJQ2VnSUpBTUlC\n-----END CERTIFICATE-----",
        "username": "u",
        "password": "p",
        "proto": "UDP",
        "cipher": "aes-256-gcm",
        "auth": "sha256",
        "comp-lzo": "YES",
    }
    assert verify(x) is True
    assert x["proto"] == "udp" and x["cipher"] == "AES-256-GCM" and x["auth"] == "SHA256" and x["comp-lzo"] == "yes"


@register
def test_free29_n11_ensure_integer():
    base = {"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "auth-str": "p", "up": "10 Mbps", "down": "10 Mbps"}
    assert verify(dict(base, recv_window_conn="1.5")) is False
    x = dict(base, recv_window_conn="2")
    assert verify(x) is True and x["recv_window_conn"] == 2


@register
def test_free29_n12_opener_cache_context():
    ctx1, ctx2 = ssl.create_default_context(), ssl.create_default_context()
    opener1 = utils._build_safe_opener("", ctx1)
    opener2 = utils._build_safe_opener("", ctx2)
    assert opener1 is not opener2
    for _ in range(20):
        utils._build_safe_opener("", ssl.create_default_context())
    assert len(utils._OPENER_LOCAL.cache) <= 16



# ------------------------- FREE-39 -------------------------


@register
def test_free39_n01_n02_decode_limits_and_fallback():
    bomb = gzip.compress(b"0" * (2 * 1024 * 1024))
    text, reason = pool_helpers.decode_response_ex(bomb, "gzip", max_output=1024)
    assert text == "" and reason == "too_large"
    assert pool_helpers.decode_response(bomb, "gzip", max_output=1024) == ("", False)
    body = b"proxies:\n  - name: node1\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: x\n"
    text, reason = pool_helpers.decode_response_ex(body, "gzip")
    assert reason == "ok" and "proxies:" in text
    text, reason = pool_helpers.decode_response_ex(b"<html><body>hello</body></html>", "deflate")
    assert reason == "ok" and "<html>" in text
    text, reason = pool_helpers.decode_response_ex(b"\x00\x01\x02not compressed", "gzip")
    assert text == "" and reason == "decode_error"
    with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
        utils, "safe_urlopen", return_value=FakeResponse(200, body, {"content-encoding": "gzip"})
    ):
        assert merge_shards.check_sub_health("https://example.com/sub") == (True, "ok")
    with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
        utils, "safe_urlopen", return_value=FakeResponse(200, b"\x00\x01\x02not compressed", {"content-encoding": "gzip"})
    ):
        assert merge_shards.check_sub_health("https://example.com/sub") == (True, "transient_decode_error")
    with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
        utils, "safe_urlopen", return_value=FakeResponse(200, body, {"content-encoding": "gzip"})
    ), patch.object(pool_helpers, "decode_response_ex", return_value=("", "too_large")):
        assert merge_shards.check_sub_health("https://example.com/sub") == (True, "transient_decode_too_large")


@register
def test_free39_n03_n15_workflow_node_signature_dedup():
    t1 = workflow.TaskConfig(name="a", bin_name="b", domain="x.com", index=1, nodes=NodeInput(subscribe="https://x.com/s"))
    t2 = workflow.TaskConfig(name="a", bin_name="b", domain="x.com", index=1, nodes=NodeInput(uris=["vless://u1@x.com:443#a"]))
    t3 = workflow.TaskConfig(name="a", bin_name="b", domain="x.com", index=1, nodes=NodeInput(uris=["vless://u1@x.com:443#a"]))
    assert workflow.find_existing([t1], t2) is None
    assert workflow.find_existing([t2], t3) is t2
    s1 = SiteConfig(name="a", domain="https://a.example.com", nodes=NodeInput(subscribe=["https://x.com/s1", "https://x.com/s2"]))
    s2 = SiteConfig(name="a", domain="https://a.example.com", nodes=NodeInput(subscribe=["https://x.com/s2", "https://x.com/s1"]))
    s3 = SiteConfig(name="a", domain="https://a.example.com", nodes=NodeInput(subscribe=["https://x.com/s1", "https://x.com/s3"]))
    assert len(workflow.merge_config([s1, s2])) == 1
    assert len(workflow.merge_config([s1, s3])) == 2
    u1 = SiteConfig(name="a", domain="https://a.example.com", nodes=NodeInput(uris=["vless://u1@x.com:443#a"]))
    u2 = SiteConfig(name="a", domain="https://a.example.com", nodes=NodeInput(uris=["vless://u2@x.com:443#a"]))
    u3 = SiteConfig(name="a", domain="https://a.example.com", nodes=NodeInput(uris=["vless://u1@x.com:443#a"]))
    assert len(workflow.merge_config([u1, u2])) == 2
    assert len(workflow.merge_config([u1, u3])) == 1


@register
def test_free39_n04_n05_clash_yaml_and_domain():
    notice = "proxies:\n  - name: 剩余流量 100G\n    type: ss\n    server: 1.2.3.4\n    port: 1\n    cipher: aes-128-gcm\n    password: x\n"
    real = "proxies:\n  - name: node1\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: x\n"
    assert pool_helpers.is_subscription_body(notice.encode(), "") is False
    assert pool_helpers.is_subscription_body(b"proxies: []\n" + b"#" * 30, "") is False
    assert pool_helpers.is_subscription_body(real.encode(), "") is True
    assert merge_shards._check_subscription_nodes(notice) == (False, "notice_only_stub")
    assert merge_shards._check_subscription_nodes("proxies: []\n" + "#" * 30) == (False, "empty_proxies")
    assert merge_shards._check_subscription_nodes(real) == (True, "ok")
    assert pool_helpers._parse_domain("www.com")[1] == "www.com"
    assert pool_helpers._parse_domain("www.info")[1] == "www.info"
    assert pool_helpers._parse_domain("www.example.com")[1] == "example.com"


@register
def test_free39_n06_n07_n08_n09_cleanup_env_transient_shards():
    with tempfile.TemporaryDirectory() as td:
        for name in ("config.yaml", "raw-proxies.yaml", "generate.ini"):
            open(os.path.join(td, name), "w").write("x")
        workflow.cleanup(td, [])
        assert all(os.path.exists(os.path.join(td, name)) for name in ("config.yaml", "raw-proxies.yaml", "generate.ini"))
        workflow.cleanup(td)
        assert not any(os.path.exists(os.path.join(td, name)) for name in ("config.yaml", "raw-proxies.yaml", "generate.ini"))
    with patch.dict(os.environ, {"TRANSIENT_PRUNE_THRESHOLD": ""}):
        assert merge_shards._env_int("TRANSIENT_PRUNE_THRESHOLD", 5) == 5
    with patch.dict(os.environ, {"TRANSIENT_PRUNE_THRESHOLD": "abc"}):
        assert merge_shards._env_int("TRANSIENT_PRUNE_THRESHOLD", 5) == 5
    with patch.dict(os.environ, {"TRANSIENT_PRUNE_THRESHOLD": "7"}):
        assert merge_shards._env_int("TRANSIENT_PRUNE_THRESHOLD", 5) == 7
    with tempfile.TemporaryDirectory() as td:
        repo = os.path.join(td, "repo")
        data = os.path.join(td, "data")
        shards = os.path.join(td, "shards")
        out = os.path.join(repo, "output", "airport-pool")
        os.makedirs(out)
        os.makedirs(data)
        os.makedirs(os.path.join(shards, "shard-0"))
        open(os.path.join(shards, "shard-0", "subscribes.txt"), "w", encoding="utf8").write("https://a.example.com/s\n")
        open(os.path.join(out, "transient-failures.json"), "w", encoding="utf8").write(
            json.dumps({"https://a.com/s": {"count": 2}})
        )
        with patch.object(merge_shards, "REPO_ROOT", repo), patch.object(merge_shards, "DATA_BASE", data), patch.object(
            sys, "argv", ["merge_shards.py", "--shards-dir", shards, "--shard-count", "1", "--skip-health-check", "--no-push"]
        ):
            merge_shards.main()
        transient = json.loads(open(os.path.join(out, "transient-failures.json"), encoding="utf8").read())
        assert transient == {"https://a.com/s": {"count": 2}}
        report = json.loads(open(os.path.join(out, "merge-report.json"), encoding="utf8").read())
        assert report["partial_shards"] is True
        assert "shard-0/valid-domains.txt" in report["missing_files"]
        lines, missing, corrupt, corrupt_files, extra, missing_files = merge_shards._collect_shard_lines(shards, 1)
        assert missing == [] and "shard-0/valid-domains.txt" in missing_files


@register
def test_free39_n10_n11_n12_n13_n14_n16_misc():
    for value in ("true", "1", "yes", " TRUE ", "Yes"):
        assert renewal._truthy_flag(value) is True
    for value in ("false", "0", "no", "", None):
        assert renewal._truthy_flag(value) is False
    assert subconverter._is_safe_relative_path("a\x00b") is False
    assert subconverter._is_safe_relative_path("a\nb") is False
    with tempfile.TemporaryDirectory() as td:
        assert pipeline.convert_proxies([{"name": "a"}], "bin", td, "a\x00b", "out.yaml", "art", "clash") == ""
        assert pipeline.convert_proxies([{"name": "a"}], "bin", td, "src.yaml", "out\x00.yaml", "art", "clash") == ""
    checks, nochecks = workflow.liveness_fillter([{"name": "a", "liveness": True, "sub": "s", "_source_sub": "https://secret"}])
    assert checks == [{"name": "a"}] and nochecks == []
    filtered = clash.filter_proxies([{"name": "a", "type": "http", "server": "1.1.1.1", "port": 80, "_source_sub": "https://secret"}])
    assert filtered["proxies"] and all("_source_sub" not in p for p in filtered["proxies"])
    with tempfile.TemporaryDirectory() as td:
        ws = os.path.join(td, "ws")
        os.makedirs(ws)
        for bad in ("../escape.yaml", "a/b.yaml", "a\\b.yaml", "..", ".", "", "a\x00b"):
            try:
                clash.generate_config(ws, [], bad)
                raise AssertionError(f"accepted invalid filename {bad!r}")
            except ValueError:
                pass
        assert os.listdir(td) == ["ws"]
        clash.generate_config(ws, [], "config.yaml")
        assert os.path.exists(os.path.join(ws, "config.yaml"))
    assert renewal._decode_account_field(base64.b64encode(b"user@example.com").decode(), "email", "example.com") == "user@example.com"
    assert renewal._decode_account_field("user@example.com", "email", "example.com") == "user@example.com"
    captured = {}

    def fake_cookies(**kwargs):
        captured.update(kwargs)
        return {}, ""

    with patch.object(renewal, "get_cookies", side_effect=fake_cookies), patch.object(renewal, "get_subscribe_info", return_value=None):
        job = RenewJob(account=RenewAccount(email="user@example.com", password="plainpass"))
        assert renewal.add_traffic_flow("https://example.com", job) == ""
    assert captured["username"] == "user@example.com" and captured["password"] == "plainpass"

    class BadResponse(FakeResponse):
        def read(self, size=None):
            raise RuntimeError("weird")

    with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
        utils, "safe_urlopen", return_value=BadResponse()
    ):
        assert merge_shards.check_sub_health("https://example.com/sub") == (True, "transient_check_error")


# ------------------------- FREE-40 -------------------------


@register
def test_free40_n01_http_decompress_limit():
    bomb = gzip.compress(b"A" * (2 * 1024 * 1024))
    assert utils._decode_http_content(bomb, "gzip", "text/plain", max_output=1024) == "A" * 1024
    assert len(utils._decompress_http_content(bomb, "gzip", max_output=512)) == 512

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            self.wfile.write(bomb)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert utils.http_get(f"http://127.0.0.1:{port}/", max_size=128, allow_local_controller=True) == "A" * 128
    finally:
        server.shutdown()


@register
def test_free40_n02_n03_n04_hysteria_mieru_normalization():
    hy2 = {
        "type": "hysteria2",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "password": "p",
        "obfs": " salamander ",
        "obfs-password": "x",
        "bbr-profile": " standard ",
        "ip-version": " dual ",
    }
    assert verify(hy2) is True
    assert hy2["obfs"] == "salamander" and hy2["bbr-profile"] == "standard" and hy2["ip-version"] == "dual"
    hy1 = {
        "type": "hysteria",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "auth-str": "p",
        "up": "10 Mbps",
        "down": "10 Mbps",
        "protocol": " udp ",
    }
    assert verify(hy1) is True and hy1["protocol"] == "udp"
    assert verify({"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "auth-str": "p"}) is False
    assert verify({"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "auth-str": "p", "up": "0", "down": "10 Mbps"}) is False
    assert verify(
        {
            "type": "hysteria",
            "name": "n",
            "server": "a.com",
            "port": 443,
            "auth-str": "p",
            "up": "10 Mbps",
            "down": "10 Mbps",
            "hop-interval": "10-20",
        }
    ) is False
    x = {
        "type": "hysteria",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "auth-str": "p",
        "up": "10 Mbps",
        "down": "10 Mbps",
        "hop-interval": "30",
    }
    assert verify(x) is True and x["hop-interval"] == 30
    auth = base64.b64encode(b"user:pass").decode()
    x = {"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "auth": auth, "up": "10 Mbps", "down": "10 Mbps"}
    assert verify(x) is True and x["auth"] == auth
    assert verify(
        {
            "type": "hysteria",
            "name": "n",
            "server": "a.com",
            "port": 443,
            "auth": "not base64!",
            "up": "10 Mbps",
            "down": "10 Mbps",
        }
    ) is False
    x = {"type": "mieru", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p"}
    assert verify(x) is True and x["transport"] == "TCP"
    x = {
        "type": "mieru",
        "name": "n",
        "server": "a.com",
        "port": "",
        "port-range": "1000-2000",
        "username": "u",
        "password": "p",
        "transport": " tcp ",
        "multiplexing": " MULTIPLEXING_OFF ",
        "handshake-mode": " HANDSHAKE_STANDARD ",
    }
    assert verify(x) is True
    assert "port" not in x and x["transport"] == "TCP"
    assert x["multiplexing"] == "MULTIPLEXING_OFF" and x["handshake-mode"] == "HANDSHAKE_STANDARD"


@register
def test_free40_n05_n06_vpn_trojan_validation():
    key = base64.b64encode(b"a" * 32).decode()
    peer_key = base64.b64encode(b"b" * 32).decode()
    wg = {
        "type": "wireguard",
        "name": "n",
        "private-key": key,
        "ip": "10.0.0.2/32",
        "peers": [{"public-key": peer_key, "allowed-ips": ["0.0.0.0/0"]}],
    }
    assert verify(dict(wg)) is True
    assert verify(dict(wg, **{"private-key": "k"})) is False
    assert verify({k: v for k, v in wg.items() if k != "ip"}) is False
    assert verify(dict(wg, **{"reserved": [1, 2]})) is False
    assert verify(dict(wg, **{"reserved": [1, 2, 3]})) is True
    assert verify(dict(wg, peers=[{"public-key": peer_key, "allowed-ips": ["bad"]}])) is False
    masque_priv = "MHcCAQEEIJGC1IS7Ap2DY3LrhmfyVzaekJJHELSQXiQW4q0YF06boAoGCCqGSM49AwEHoUQDQgAEttmG8v8UZiLslV+nwUjmCPUlclt/vADti9+kUyCM0f21h6r37s8u/sd1M96GKdr1Ty51knoF7bgLBJN8WQm9hw=="
    masque_pub = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEttmG8v8UZiLslV+nwUjmCPUlclt/vADti9+kUyCM0f21h6r37s8u/sd1M96GKdr1Ty51knoF7bgLBJN8WQm9hw=="
    masque = {
        "type": "masque",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "private-key": masque_priv,
        "public-key": masque_pub,
        "ip": "10.0.0.2/32",
    }
    assert verify(dict(masque)) is True
    assert verify(dict(masque, **{"private-key": "k"})) is False
    assert verify({k: v for k, v in masque.items() if k != "ip"}) is False
    assert verify(dict(masque, **{"handshake-timeout": -1})) is False
    assert verify(dict(masque, **{"ip-stack": "bad"})) is False
    x = dict(masque, **{"network": " quic ", "handshake-timeout": 0, "ip-stack": {"mode": " gvisor "}})
    assert verify(x) is True and x["network"] == "quic" and x["ip-stack"]["mode"] == "gvisor"
    base = {"type": "trojan", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    assert verify(dict(base, **{"ss-opts": {"enabled": True}})) is False
    assert verify(dict(base, **{"ss-opts": {"enabled": True, "password": "x", "method": "BAD"}})) is False
    assert verify(dict(base, **{"ss-opts": {"enabled": "yes"}})) is False
    assert verify(dict(base, **{"ss-opts": {"enabled": False, "password": 123}})) is False
    x = dict(base, **{"ss-opts": {"enabled": True, "password": "x", "method": " aes-128-gcm "}})
    assert verify(x) is True and x["ss-opts"]["method"] == "aes-128-gcm"


@register
def test_free40_n07_snell_validation():
    base = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "0123456789ab"}
    assert verify(dict(base, **{"obfs-opts": {"mode": "shadow-tls"}})) is False
    assert verify(dict(base, **{"obfs-opts": {"mode": "restls"}})) is False
    assert verify(dict(base, **{"obfs-opts": {"mode": "jls"}})) is False
    x = dict(base, **{"obfs-opts": {"mode": "shadow-tls", "host": " h ", "password": " p ", "version": "3"}})
    assert verify(x) is True and x["obfs-opts"] == {"mode": "shadow-tls", "host": "h", "password": "p", "version": 3}
    x = dict(base, **{"obfs-opts": {"mode": "restls", "host": "h", "password": "p", "version-hint": "v"}})
    assert verify(x) is True
    x = dict(base, **{"obfs-opts": {"mode": "jls", "host": "h", "username": "u", "password": "p"}})
    assert verify(x) is True
    assert verify(dict(base, **{"obfs-opts": {"mode": "shadow-tls", "host": "h", "password": "p", "version": 3}}), False) is False
    assert verify(dict(base, **{"obfs-opts": {"mode": " tls "}}), False) is True
    x = dict(base, version=6, mode=" unshaped ")
    assert verify(x) is True and x["mode"] == "unshaped"
    assert verify(dict(base, version=6, mode="bad")) is False


@register
def test_free40_n08_n09_n10_ports_hop_traffic():
    x = {
        "type": "hysteria2",
        "name": "n",
        "server": "a.com",
        "password": "p",
        "port": "",
        "ports": "1000-2000",
        "up": "10 Mbps",
        "down": "10 Mbps",
    }
    assert verify(x) is True and "port" not in x
    x = {
        "type": "wireguard",
        "name": "n",
        "port": "",
        "private-key": base64.b64encode(b"a" * 32).decode(),
        "ip": "10.0.0.2/32",
        "peers": [{"public-key": base64.b64encode(b"b" * 32).decode(), "allowed-ips": ["0.0.0.0/0"]}],
    }
    assert verify(x) is True and "port" not in x
    x = {"type": "easytier", "name": "n", "port": "", "network-name": "net", "peers": ["tcp://a"]}
    assert verify(x) is True and "port" not in x
    hy2 = {"type": "hysteria2", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    for bad in ("10.0", "1e2", 30.5):
        assert verify(dict(hy2, **{"hop-interval": bad})) is False
    x = dict(hy2, **{"hop-interval": ""})
    assert verify(x) is True and x["hop-interval"] == ""
    x = dict(hy2, **{"hop-interval": 30})
    assert verify(x) is True and x["hop-interval"] == "30"
    x = dict(hy2, **{"hop-interval": " 10-20 "})
    assert verify(x) is True and x["hop-interval"] == "10-20"
    x = {"up": 0}
    assert verify_traffic(x, "up") is True and x["up"] == "0"
    x = {"up": " 10 Mbps "}
    assert verify_traffic(x, "up") is True and x["up"] == "10 Mbps"
    x = dict(hy2, up=0)
    assert verify(x) is True and x["up"] == "0"
    hy1 = {"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "auth-str": "p", "up": "10 Mbps", "down": "10 Mbps"}
    assert verify(dict(hy1, up="0")) is False


@register
def test_free40_n11_n12_n13_n14_utils_mask_hide_dotenv_br():
    assert utils.mask("example.com/sub?token=secret123456") == "***"
    assert utils.mask("token=secret123456") == "***"
    assert utils.mask("not a url") == "***"
    assert utils.hide("https://example.com/sub/abc") == "https://example.com/***/***"
    assert utils.hide("https://example.com/a/b/c") == "https://example.com/***/***/***"
    assert utils.hide("https://example.com/abcdef/abcde") == "https://example.com/abc***/***"
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, ".env")
        open(path, "wb").write(b"\xff\xfeA=1\n")
        utils.load_dotenv(path)
    with patch.dict(sys.modules, {"brotli": None, "brotlicffi": None}):
        assert utils._decompress_http_content(b"\x1b\x00compressed", "br") == b""
        assert utils._decode_http_content(b"\x1b\x00compressed", "br", "text/plain") == ""
    assert utils._decompress_http_content(b"\x1f\x8bnotgzip", "gzip") == b""
    assert utils._decompress_http_content(b"plain text", "gzip") == b"plain text"


@register
def test_free40_n15_n16_n17_n18_n19_n20_outbound_utils():
    uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    vless = {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": uuid}
    assert verify(dict(vless, alpn=["h2", None])) is False
    assert verify(dict(vless, alpn=[123])) is False
    x = dict(vless, alpn=[])
    assert verify(x) is True and x["alpn"] == []
    x = dict(vless, alpn=[" h2 ", "http/1.1"])
    assert verify(x) is True and x["alpn"] == ["h2", "http/1.1"]
    ws = dict(vless, network="ws")
    assert verify(dict(ws, **{"ws-opts": {"v2ray-http-upgrade": "yes"}})) is False
    assert verify(dict(ws, **{"ws-opts": {"v2ray-http-upgrade-fast-open": 1}})) is False
    assert verify(dict(ws, **{"ws-opts": {"max-early-data": -1}})) is False
    assert verify(dict(ws, **{"ws-opts": {"max-early-data": "2048"}})) is False
    assert verify(dict(ws, **{"ws-opts": {"early-data-header-name": 123}})) is False
    x = dict(
        ws,
        **{
            "ws-opts": {
                "v2ray-http-upgrade": True,
                "v2ray-http-upgrade-fast-open": False,
                "max-early-data": 2048,
                "early-data-header-name": "Sec-WebSocket-Protocol",
            }
        },
    )
    assert verify(x) is True
    x = {"shadow-tls-opts": {"host": " h ", "password": " p ", "version": "3"}}
    assert verify_optional_str_dict(x, "shadow-tls-opts", ("host", "password", "version")) is True
    assert x["shadow-tls-opts"] == {"host": "h", "password": "p", "version": 3}
    assert (
        verify_optional_str_dict(
            {"shadow-tls-opts": {"host": "h", "password": "p", "version": 3, "skip-cert-verify": "yes"}},
            "shadow-tls-opts",
            ("host", "password", "version"),
        )
        is False
    )
    x = {"shadow-tls-opts": {"host": "h", "password": "p", "version": 3, "skip-cert-verify": True, "alpn": [" h2 "], "sni": " s "}}
    assert verify_optional_str_dict(x, "shadow-tls-opts", ("host", "password", "version")) is True
    assert x["shadow-tls-opts"]["alpn"] == ["h2"] and x["shadow-tls-opts"]["sni"] == "s"
    x = {
        "type": "anytls",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "password": "p",
        "shadow-tls-opts": {"host": " h ", "password": " p ", "version": 3},
    }
    assert verify(x) is True and x["shadow-tls-opts"]["host"] == "h"
    x = {"bbr-profile": " standard "}
    assert verify_bbr_profile(x) is True and x["bbr-profile"] == "standard"
    x = {"bbr-profile": " "}
    assert verify_bbr_profile(x) is True and "bbr-profile" not in x
    assert parse_port_ranges("") is True
    assert parse_port_ranges("*") is True
    assert parse_port_ranges("1000-2000,") is True
    assert parse_port_ranges("1000-2000,,3000") is True
    assert parse_port_ranges(",".join(["1000"] * 28)) is True
    assert parse_port_ranges(",".join(["1000"] * 29)) is False
    assert parse_port_ranges("1000-") is False
    handler = utils._SafeRedirectHandler(allow_local_controller=True)
    assert handler.allow_local_controller is True
    captured = {}

    def fake_validate(url, allow_local_controller=False):
        captured["flag"] = allow_local_controller
        return True, "ok"

    req = urllib.request.Request("https://example.com")
    with patch.object(utils, "_validate_url_with_retry", side_effect=fake_validate):
        redirected = handler.redirect_request(req, None, 302, "Found", {}, "https://example.com/new")
    assert captured["flag"] is True and redirected.full_url == "https://example.com/new"
    opener_true = utils._build_safe_opener("", allow_local_controller=True)
    opener_false = utils._build_safe_opener("", allow_local_controller=False)
    assert opener_true is not opener_false
    handlers = [h for h in opener_true.handlers if isinstance(h, utils._SafeRedirectHandler)]
    assert handlers and handlers[0].allow_local_controller is True


# ------------------------- FREE-49 (12-29 r2) -------------------------


@register
def test_free49_n02_required_shard_files():
    with tempfile.TemporaryDirectory() as td:
        sh = os.path.join(td, "sh")
        os.makedirs(os.path.join(sh, "shard-0"))
        open(os.path.join(sh, "shard-0", "subscribes.txt"), "w", encoding="utf8").write("https://a.example.com/s\n")
        open(os.path.join(sh, "shard-0", "valid-domains.txt"), "w", encoding="utf8").write("https://a.example.com\n")
        lines, missing, corrupt, corrupt_files, extra, missing_files = merge_shards._collect_shard_lines(sh, 1)
        assert missing == [] and corrupt == [] and extra == [] and missing_files == []
        os.remove(os.path.join(sh, "shard-0", "valid-domains.txt"))
        lines, missing, corrupt, corrupt_files, extra, missing_files = merge_shards._collect_shard_lines(sh, 1)
        assert missing_files == ["shard-0/valid-domains.txt"]
    with tempfile.TemporaryDirectory() as td:
        repo = os.path.join(td, "repo")
        data = os.path.join(td, "data")
        shards = os.path.join(td, "shards")
        out = os.path.join(repo, "output", "airport-pool")
        os.makedirs(out)
        os.makedirs(data)
        os.makedirs(os.path.join(shards, "shard-0"))
        open(os.path.join(shards, "shard-0", "subscribes.txt"), "w", encoding="utf8").write("https://a.example.com/s\n")
        open(os.path.join(shards, "shard-0", "valid-domains.txt"), "w", encoding="utf8").write("https://a.example.com\n")
        with patch.object(merge_shards, "REPO_ROOT", repo), patch.object(merge_shards, "DATA_BASE", data), patch.object(
            sys, "argv", ["merge_shards.py", "--shards-dir", shards, "--shard-count", "1", "--skip-health-check", "--no-push"]
        ):
            merge_shards.main()
        report = json.loads(open(os.path.join(out, "merge-report.json"), encoding="utf8").read())
        assert report["partial_shards"] is False and report["missing_files"] == []
        assert not os.path.exists(os.path.join(out, "merge-notes.txt"))


@register
def test_free49_n03_n04_clash_yaml_scan_and_notice_variants():
    nodes = "\n".join(
        f"  - name: node{i}\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: x"
        for i in range(15000)
    )
    big = "proxies:\n" + nodes + "\n"
    start = time.perf_counter()
    names = pool_helpers.clash_proxy_names(big)
    elapsed = time.perf_counter() - start
    assert len(names) == 15000 and names[0] == "node0" and names[-1] == "node14999"
    assert elapsed < 2.0
    assert merge_shards._check_subscription_nodes(big) == (True, "ok")
    notice = "旧服务器已停运，请及时联系客服处理，感谢您的支持与理解。"
    assert merge_shards._check_subscription_nodes(notice) == (False, "notice_only_stub")
    assert pool_helpers.is_subscription_body(notice.encode(), "") is False
    clash_notice = "proxies:\n  - name: 剩余流量 100G\n    type: ss\n    server: 1.2.3.4\n    port: 1\n    cipher: aes-128-gcm\n    password: x\n"
    encoded = base64.b64encode(clash_notice.encode()).decode()
    assert merge_shards._check_subscription_nodes(encoded) == (False, "notice_only_stub")
    assert pool_helpers.is_subscription_body(encoded.encode(), "") is False
    assert merge_shards._check_subscription_nodes("#" * 2100 + "\n" + clash_notice) == (False, "notice_only_stub")
    invalid_yaml = "proxies:\n\t- name: 剩余流量 100G\n\t  type: ss\n"
    assert merge_shards._check_subscription_nodes(invalid_yaml) == (False, "notice_only_stub")
    real_clash = "proxies:\n  - name: node1\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: x\n"
    encoded_real = base64.b64encode(real_clash.encode()).decode()
    assert merge_shards._check_subscription_nodes(encoded_real) == (True, "ok")
    assert pool_helpers.is_subscription_body(encoded_real.encode(), "") is True


@register
def test_free49_n05_isurl_length_and_host_guard():
    for n in (2000, 4000, 8000, 12000):
        start = time.perf_counter()
        assert urlvalidator.isurl("https://" + "a" * n + "!") is False
        assert time.perf_counter() - start < 0.5
    assert urlvalidator.isurl("https://example.com/sub?token=abc") is True
    assert urlvalidator.isurl("https://" + "a" * 254 + ".com") is False


@register
def test_free49_n07_base64_decode_fallback():
    body = base64.b64encode(b"vless://u@a.com:443?security=tls#n\n" * 2)
    for encoding in ("gzip", "deflate"):
        text, reason = pool_helpers.decode_response_ex(body, encoding)
        assert reason == "ok" and text == body.decode()
        with patch.object(urlvalidator, "check_url_safety", return_value=(True, "ok")), patch.object(
            utils, "safe_urlopen", return_value=FakeResponse(200, body, {"content-encoding": encoding})
        ):
            assert merge_shards.check_sub_health("https://example.com/sub") == (True, "ok")


@register
def test_free49_n08_renewal_base64_whitespace():
    encoded = base64.b64encode(b"user@example.com").decode()
    wrapped = encoded[:4] + "\n" + encoded[4:]
    assert renewal._decode_account_field(wrapped, "email", "example.com") == "user@example.com"
    spaced = " " + encoded[:4] + " \t" + encoded[4:] + "\n"
    assert renewal._decode_account_field(spaced, "email", "example.com") == "user@example.com"
    assert renewal._decode_account_field("user@example.com", "email", "example.com") == "user@example.com"


@register
def test_free49_n09_merge_config_subset_order_independent():
    def make():
        s1 = SiteConfig(name="a", domain="https://a.example.com", nodes=NodeInput(subscribe="https://x.com/s1"))
        s2 = SiteConfig(
            name="a", domain="https://a.example.com", nodes=NodeInput(subscribe=["https://x.com/s1", "https://x.com/s2"])
        )
        return s1, s2

    for order in (0, 1):
        s1, s2 = make()
        merged = workflow.merge_config([s1, s2] if order == 0 else [s2, s1])
        assert len(merged) == 1
        assert sorted(merged[0].nodes.subscribe_list()) == ["https://x.com/s1", "https://x.com/s2"]
    s1, _ = make()
    s3 = SiteConfig(name="a", domain="https://a.example.com", nodes=NodeInput(subscribe="https://x.com/s3"))
    assert len(workflow.merge_config([s1, s3])) == 2


@register
def test_free49_n10_convert_proxies_passes_workspace_cwd():
    captured = {}
    with tempfile.TemporaryDirectory() as td:
        def fake_gen(**kw):
            open(kw["filepath"], "w").write("x")
            return True

        def fake_conv(binname, artifact="", cwd=None):
            captured["cwd"] = cwd
            open(os.path.join(td, "out.yaml"), "w").write("proxies: []")
            return True

        with patch.object(pipeline.subconverter, "generate_conf", side_effect=fake_gen), patch.object(
            pipeline.subconverter, "convert", side_effect=fake_conv
        ):
            assert pipeline.convert_proxies([{"name": "a"}], "bin", td, "src.yaml", "out.yaml", "art", "clash") == "proxies: []"
    assert captured["cwd"] == os.path.realpath(td)
    with tempfile.TemporaryDirectory() as td:
        ok, out = utils.cmd([sys.executable, "-c", "import os; print(os.getcwd())"], output=True, cwd=td)
        assert ok and os.path.realpath(out.strip()) == os.path.realpath(td)


# ------------------------- FREE-50 (12-29 r2) -------------------------


@register
def test_free50_n01_looks_like_text_non_ascii():
    data = ("中文内容" * 200).encode("utf-8")
    for size in (500, 512):
        sample = data[:size]
        assert utils._looks_like_text(sample) is True
        assert utils._decompress_http_content(sample, "gzip") == sample
        assert utils._decompress_http_content(sample, "deflate") == sample
    assert utils._looks_like_text(b"\x1f\x8bnotgzip") is False


@register
def test_free50_n02_http_get_raw_read_limit():
    class RecordingResponse:
        def __init__(self, body, headers=None):
            self.body = body
            self.headers = headers or {}
            self.read_sizes = []
            self.offset = 0

        def getcode(self):
            return 200

        def read(self, size=None):
            self.read_sizes.append(size)
            if size is None:
                data = self.body[self.offset :]
                self.offset = len(self.body)
                return data
            data = self.body[self.offset : self.offset + size]
            self.offset += len(data)
            return data

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeOpener:
        def __init__(self, response):
            self.response = response

        def open(self, request, timeout=None):
            return self.response

    plain = RecordingResponse(b"hello")
    with patch.object(utils, "_validate_url_with_retry", return_value=(True, "ok")), patch.object(
        utils, "_build_safe_opener", return_value=FakeOpener(plain)
    ):
        assert utils.http_get("https://example.com/") == "hello"
    assert plain.read_sizes and plain.read_sizes[0] == utils.DEFAULT_HTTP_MAX_RAW
    assert all(size is not None for size in plain.read_sizes)
    compressed = RecordingResponse(gzip.compress(b"hello"), {"Content-Encoding": "gzip"})
    with patch.object(utils, "_validate_url_with_retry", return_value=(True, "ok")), patch.object(
        utils, "_build_safe_opener", return_value=FakeOpener(compressed)
    ):
        assert utils.http_get("https://example.com/") == "hello"
    assert compressed.read_sizes and compressed.read_sizes[0] == utils.COMPRESSED_READ_LIMIT
    assert all(size is not None for size in compressed.read_sizes)

    class RecordingHTTPError(urllib.error.HTTPError):
        def __init__(self):
            super().__init__("https://example.com/", 500, "err", {}, io.BytesIO(b"x" * 100))
            self.read_sizes = []

        def read(self, size=None):
            self.read_sizes.append(size)
            return super().read(size)

    errors = []

    def fake_open(request, timeout=None):
        err = RecordingHTTPError()
        errors.append(err)
        raise err

    with patch.object(utils, "_validate_url_with_retry", return_value=(True, "ok")), patch.object(
        utils, "_build_safe_opener", return_value=FakeOpener(None)
    ), patch.object(FakeOpener, "open", side_effect=fake_open):
        assert utils.http_get("https://example.com/", retry=1) == ""
    assert errors and errors[0].read_sizes == [utils.COMPRESSED_READ_LIMIT]


@register
def test_free50_n03_snell_v6_v4_validation():
    base = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "0123456789ab"}
    assert verify(dict(base, version=6, psk="short")) is False
    assert verify(dict(base, version=6, psk="x" * 256)) is False
    assert verify(dict(base, version=6, psk="0123456789ab")) is True
    assert verify(dict(base, version=4, mode="unshaped")) is False
    assert verify(dict(base, version=6, mode="unshaped", **{"obfs-opts": {"mode": "tls"}})) is False
    assert verify(dict(base, version=6, mode="unshaped", **{"obfs-opts": {"mode": "http"}})) is False
    assert verify(dict(base, version=4, userkey="abc")) is False
    assert verify(dict(base, version=6, userkey="x" * 256)) is False
    assert verify(dict(base, version=6, userkey="abc")) is True


@register
def test_free50_n04_multi_member_gzip():
    data = gzip.compress(b"hello ") + gzip.compress(b"world")
    assert utils._decompress_http_content(data, "gzip") == b"hello world"
    assert utils._decode_http_content(data, "gzip", "text/plain") == "hello world"
    assert pool_helpers.decode_response_ex(data, "gzip") == ("hello world", "ok")


@register
def test_free50_n05_n06_alpn_and_port_range_semantics():
    uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    vless = {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": uuid}
    x = dict(vless, alpn=[])
    assert verify(x) is True and x["alpn"] == []
    x = {"shadow-tls-opts": {"host": "h", "password": "p", "version": 3, "alpn": []}}
    assert verify_optional_str_dict(x, "shadow-tls-opts", ("host", "password", "version")) is True
    assert x["shadow-tls-opts"]["alpn"] == []
    assert parse_port_ranges("80/*") is False
    assert parse_port_ranges("+80") is False
    assert parse_port_ranges("20-10") is True
    assert parse_port_ranges("0") is False
    assert parse_port_ranges("0-100") is False
    assert parse_port_ranges("[10]-[20]") is True
    assert parse_port_ranges("65536") is False
    assert check_ports(None, "*", "hysteria2") is False
    assert check_ports(None, "0", "hysteria2") is False
    assert check_ports(None, "1000-2000", "hysteria2") is True
    hy2 = {"type": "hysteria2", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    x = dict(hy2, **{"hop-interval": "20-10"})
    assert verify(x) is True and x["hop-interval"] == "10-20"
    x = dict(hy2, **{"hop-interval": "0-10"})
    assert verify(x) is True and x["hop-interval"] == "0-10"
    x = dict(hy2, **{"hop-interval": "[10]-[20]"})
    assert verify(x) is True and x["hop-interval"] == "10-20"
    x = dict(hy2, **{"hop-interval": "0"})
    assert verify(x) is True and x["hop-interval"] == "0"
    assert verify(dict(hy2, **{"hop-interval": "80/*"})) is False


@register
def test_free50_n07_legal_defaults_and_aliases():
    base = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "p"}
    x = dict(base, version=6, psk="0123456789ab", mode="")
    assert verify(x) is True and "mode" not in x
    x = dict(base, version=0)
    assert verify(x) is True and x["version"] == 1
    x = dict(base, version=5)
    assert verify(x) is True and x["version"] == 4
    tuic = {
        "type": "tuic",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "password": "p",
    }
    x = dict(tuic, **{"udp-relay-mode": ""})
    assert verify(x) is True and "udp-relay-mode" not in x
    x = dict(tuic, **{"udp-relay-mode": " quic "})
    assert verify(x) is True and x["udp-relay-mode"] == "quic"
    sq = {"type": "shadowquic", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p"}
    x = dict(sq, **{"quic-versions": ["1", "V1", "rfc9000", "rfc_9000", "2", "rfc9369"]})
    assert verify(x) is True and x["quic-versions"] == ["v1", "v1", "v1", "v1", "v2", "v2"]
    assert verify(dict(sq, **{"quic-versions": ["v3"]})) is False


@register
def test_free50_n08_residual_writebacks():
    tuic = {
        "type": "tuic",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "password": "p",
        "ip": " 1.2.3.4 ",
    }
    assert verify(tuic) is True and tuic["ip"] == "1.2.3.4"
    ss = {
        "type": "ss",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "cipher": "aes-128-gcm",
        "password": "p",
        "plugin": "shadow-tls",
        "plugin-opts": {"host": " h ", "password": " p ", "version": 3},
    }
    assert verify(ss) is True and ss["plugin-opts"]["host"] == "h" and ss["plugin-opts"]["password"] == "p"
    ss2 = {
        "type": "ss",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "cipher": "aes-128-gcm",
        "password": "p",
        "plugin": "restls",
        "plugin-opts": {"host": " h ", "password": " p ", "version-hint": " v "},
    }
    assert verify(ss2) is True and ss2["plugin-opts"] == {"host": "h", "password": "p", "version-hint": "v"}
    ss3 = {
        "type": "ss",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "cipher": "aes-128-gcm",
        "password": "p",
        "plugin": "jls",
        "plugin-opts": {"host": " h ", "username": " u ", "password": " p "},
    }
    assert verify(ss3) is True and ss3["plugin-opts"] == {"host": "h", "username": "u", "password": "p"}
    ss4 = {
        "type": "ss",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "cipher": "aes-128-gcm",
        "password": "p",
        "plugin": "kcptun",
        "plugin-opts": {"key": " k "},
    }
    assert verify(ss4) is True and ss4["plugin-opts"]["key"] == "k"
    trojan = {
        "type": "trojan",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "password": "p",
        "ss-opts": {"enabled": True, "password": " x ", "method": " aes-128-gcm "},
    }
    assert verify(trojan) is True and trojan["ss-opts"]["password"] == "x" and trojan["ss-opts"]["method"] == "aes-128-gcm"


# ------------------------- FREE-59 (12-29 r3) -------------------------


@register
def test_free59_n01_n02_n03_http_security_and_deadline():
    long_text = "旧服务器" * 20000
    start = time.monotonic()
    assert pool_helpers.NOTICE_STUB_RE.search(long_text) is None
    assert time.monotonic() - start < 0.5
    assert merge_shards._NOTICE_STUB_RE is pool_helpers.NOTICE_STUB_RE

    class Handler(BaseHTTPRequestHandler):
        hits = 0

        def do_GET(self):
            Handler.hits += 1
            body = b"vless://u@a.com:443#real-node"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        calls = []

        def fake_getaddrinfo(host, port_arg, *args, **kwargs):
            calls.append(host)
            if len(calls) == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port_arg))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.2", port_arg))]

        with patch.object(urlvalidator.socket, "getaddrinfo", side_effect=fake_getaddrinfo):
            with utils.safe_urlopen(f"http://pin.test:{port}/sub", timeout=2, allow_local_controller=True) as resp:
                assert resp.read().startswith(b"vless://")
        assert len(calls) == 1

        Handler.hits = 0
        calls.clear()

        def rebind_getaddrinfo(host, port_arg, *args, **kwargs):
            calls.append(host)
            if len(calls) == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port_arg))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port_arg))]

        with patch.object(urlvalidator.socket, "getaddrinfo", side_effect=rebind_getaddrinfo):
            try:
                utils.safe_urlopen(f"http://rebind.test:{port}/sub", timeout=0.3, allow_local_controller=True)
            except Exception:
                pass
        assert Handler.hits == 0 and len(calls) == 1

        class SlowHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "40")
                self.end_headers()
                for _ in range(40):
                    try:
                        self.wfile.write(b"x")
                        self.wfile.flush()
                    except Exception:
                        break
                    time.sleep(0.25)

            def log_message(self, *args):
                return

        slow = ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
        slow.daemon_threads = True
        slow_port = slow.server_address[1]
        slow_thread = threading.Thread(target=slow.serve_forever, daemon=True)
        slow_thread.start()
        try:
            started = time.monotonic()
            assert utils.http_get(
                f"http://127.0.0.1:{slow_port}/slow", timeout=1, retry=1, allow_local_controller=True
            ) == ""
            assert time.monotonic() - started < 2.5
        finally:
            slow.shutdown()
            slow.server_close()

        class SlowResponse:
            def read1(self, size):
                time.sleep(0.2)
                return b"x"

        try:
            utils.read_response_limited(SlowResponse(), 100, deadline=time.monotonic() + 0.3)
            raise AssertionError("expected deadline")
        except utils._DeadlineExceeded:
            pass
    finally:
        server.shutdown()
        server.server_close()


@register
def test_free59_n04_n05_renewal():
    content = json.dumps(
        {
            "data": {
                "plan_id": 1,
                "subscribe_url": "u",
                "expired_at": 4102444800,
                "reset_day": 30,
                "u": 80,
                "d": 10,
                "transfer_enable": 100,
                "plan": {"renew": True, "reset_price": 0, "month_price": 0},
            }
        }
    )
    with patch.object(utils, "http_get", return_value=content):
        info = renewal.get_subscribe_info("https://example.com", "c")
    assert info is not None and info.used_rate == 0.9

    calls = []

    def fake_payment(url, payload, headers, retry=3, jsonify=False):
        calls.append(("payment", payload.get("trade_no")))
        return True

    def fake_order(*args, **kwargs):
        calls.append(("order", None))
        return "TRADE_NEW"

    with patch.object(renewal, "fetch", return_value="TRADE_PENDING"), patch.object(
        renewal, "payment", side_effect=fake_payment
    ), patch.object(renewal, "order", side_effect=fake_order):
        assert renewal.flow(
            "https://example.com",
            {"package": "month_price", "plan_id": 1},
            cookies="c=1",
        ) is True
    assert calls == [("payment", "TRADE_PENDING")]


@register
def test_free59_n06_n07_n08_n09_workflow_pipeline():
    r1 = RenewJob(account=RenewAccount(email="a@x.com"), plan_id=1, package="month_price")
    r2 = RenewJob(account=RenewAccount(email="b@x.com"), plan_id=1, package="month_price")
    t1 = workflow.TaskConfig(name="a", bin_name="b", domain="x.com", index=1, nodes=NodeInput(), renew=r1)
    t2 = workflow.TaskConfig(name="a", bin_name="b", domain="x.com", index=1, nodes=NodeInput(), renew=r2)
    t3 = workflow.TaskConfig(name="a", bin_name="b", domain="x.com", index=1, nodes=NodeInput())
    assert workflow.find_existing([t1], t2) is None
    assert workflow.find_existing([t1], t3) is None

    s1 = SiteConfig(
        name="a",
        domain="https://a.example.com",
        renew=RenewConfig(
            accounts=[RenewAccount(email="a@x.com"), RenewAccount(email="b@x.com")],
            plan_id=1,
            package="month_price",
            coupon_code="C1",
        ),
    )
    s2 = SiteConfig(
        name="a",
        domain="https://a.example.com",
        renew=RenewConfig(
            accounts=[RenewAccount(email="b@x.com"), RenewAccount(email="c@x.com")],
            plan_id=2,
            package="year_price",
            coupon_code="C2",
        ),
    )
    merged = workflow.merge_config([s1, s2])
    assert len(merged) == 1
    assert sorted(a.email for a in merged[0].renew.accounts) == ["a@x.com", "b@x.com", "c@x.com"]
    assert merged[0].renew.plan_id == 1 and merged[0].renew.package == "month_price"
    assert merged[0].renew.coupon_code == "C1"

    s3 = SiteConfig(
        name="a",
        domain="https://a.example.com",
        renew=RenewConfig(accounts=[RenewAccount(email="b@x.com")]),
    )
    s4 = SiteConfig(
        name="a",
        domain="https://a.example.com",
        renew=RenewConfig(
            accounts=[RenewAccount(email="b@x.com")],
            plan_id=2,
            package="year_price",
            coupon_code="C2",
        ),
    )
    merged2 = workflow.merge_config([s3, s4])
    assert len(merged2) == 1
    assert merged2[0].renew.plan_id == 2 and merged2[0].renew.package == "year_price"
    assert merged2[0].renew.coupon_code == "C2"

    site = SiteConfig(
        name="s",
        domain="https://a.example.com",
        nodes=NodeInput(subscribe=["https://a.example.com/s1", "https://a.example.com/s2"]),
        renew=RenewConfig(accounts=[RenewAccount(email="a@x.com")]),
    )
    tasks, _ = pipeline.assign_sites([site], {}, 1, "bin")
    assert len(tasks) == 2
    assert {t.nodes.subscribe_list()[0] for t in tasks} == {
        "https://a.example.com/s1",
        "https://a.example.com/s2",
    }
    assert {t.renew.account.email if t.renew else None for t in tasks} == {"a@x.com", None}

    uri_site = SiteConfig(
        name="u",
        domain="https://u.example.com",
        nodes=NodeInput(uris=["vless://u@x.com:443#a"]),
        renew=RenewConfig(accounts=[RenewAccount(email="a@x.com"), RenewAccount(email="b@x.com")]),
    )
    uri_tasks, _ = pipeline.assign_sites([uri_site], {}, 1, "bin")
    assert len(uri_tasks) == 2
    assert {t.renew.account.email for t in uri_tasks} == {"a@x.com", "b@x.com"}

    class FakePush(push.PushTo):
        def __init__(self):
            super().__init__(token="t")
            self.name = "fake"

        def validate(self, item):
            return True

        def push_to(self, content, item, group="", retry=5, **kwargs):
            return True

    cfg = ProcessConfig(
        sites=[
            SiteConfig(
                name="s",
                domain="https://a.example.com",
                origin="TELEGRAM",
                nodes=NodeInput(subscribe="https://a.example.com/sub"),
            )
        ],
        update=UpdateConfig(enable=True, item=StorageItem(filename="config.json")),
    )
    for expected in (1, 2):
        workflow.refresh(cfg, FakePush(), {"https://a.example.com/sub": False})
        assert len(cfg.sites) == 1 and cfg.sites[0].errors == expected
    workflow.refresh(cfg, FakePush(), {"https://a.example.com/sub": False})
    assert cfg.sites == []


@register
def test_free59_n10_n11_n12_pool_notice_and_yaml():
    nested = "proxies:\n  - name: 剩余流量 100G\n    type: ss\n    plugin-opts:\n      name: nested-real\n"
    assert pool_helpers.clash_proxy_names(nested) == ["剩余流量 100G"]
    flow = "proxies: [{name: 剩余流量 100G, type: ss},\n  {name: real-node, type: ss}]\n"
    assert pool_helpers.clash_proxy_names(flow) == ["剩余流量 100G", "real-node"]
    large = nested + "#" * 70000 + "\n"
    assert pool_helpers.clash_proxy_names(large) == ["剩余流量 100G"]

    notice_uri = "vless://u@a.com:443?security=tls#剩余流量100G\nvless://u@b.com:443?security=tls#套餐到期"
    assert pool_helpers.is_subscription_body(notice_uri.encode(), "") is False
    assert merge_shards._check_subscription_nodes(notice_uri) == (False, "notice_only_stub")
    real_uri = "vless://u@a.com:443?security=tls#real-node"
    assert pool_helpers.is_subscription_body(real_uri.encode(), "") is True
    vmess_payload = base64.b64encode(json.dumps({"ps": "剩余流量 100G", "add": "a.com"}).encode()).decode()
    vmess = "vmess://" + vmess_payload
    assert pool_helpers.is_subscription_body(vmess.encode(), "") is False
    assert merge_shards._check_subscription_nodes(vmess) == (False, "notice_only_stub")
    query_notice = "vless://u@a.com:443?security=tls&type=ws&path=%2F%23剩余流量"
    assert pool_helpers.is_subscription_body(query_notice.encode(), "") is False


# ------------------------- FREE-60 (12-29 r3) -------------------------


@register
def test_free60_n01_n02_n03_n04_n05_validation():
    snell = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "0123456789a ", "version": 6}
    assert verify(snell) is False
    snell_ok = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": " 0123456789ab ", "version": 6}
    assert verify(snell_ok) is True and snell_ok["psk"] == "0123456789ab"

    hy = {"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "auth-str": "p", "up": "10 Mbps", "down": "10 Mbps"}
    assert verify(dict(hy, **{"disable-mtu-discovery": "true"})) is False
    assert verify(dict(hy, **{"disable-mtu-discovery": True})) is True
    assert verify(dict(hy, **{"disable_mtu_discovery": "true"})) is False
    for bad in ("100 mbps", "100.5 Mbps", "100 kbps", "100 MBPS"):
        assert verify(dict(hy, up=bad)) is False
    for good in ("100 Mbps", "100 Kbps", "100"):
        assert verify(dict(hy, up=good)) is True

    mieru = {"type": "mieru", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p"}
    for bad in ("443", "2000-1000", "0-100", "*", "1000/2000", "1000 - 2000"):
        assert verify(dict(mieru, **{"port": "", "port-range": bad})) is False
    assert verify(dict(mieru, **{"port": "", "port-range": "1000-2000"})) is True
    assert verify(dict(mieru, **{"port": "", "port-range": "1000-2000-3000"})) is False
    assert verify(dict(mieru, **{"port-range": ["1000-2000"]})) is False
    assert verify(dict(mieru, **{"traffic-pattern": "bad"})) is False
    valid_pattern = base64.b64encode(b"\x08\x01").decode()
    assert verify(dict(mieru, **{"traffic-pattern": valid_pattern})) is True

    assert parse_port_ranges([443]) is False
    assert parse_port_ranges(True) is False
    assert parse_port_ranges(None) is False
    assert parse_port_ranges("４４３") is False
    assert parse_port_ranges(443) is True
    hy2 = {"type": "hysteria2", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    assert verify(dict(hy2, **{"hop-interval": str(2**64)})) is False
    assert verify(dict(hy2, **{"hop-interval": str(2**64 - 1)})) is True
    assert verify(dict(hy2, **{"hop-interval": "４４３"})) is False
    from outbound.common import _parse_port

    assert _parse_port("²") is None
    vmess = {
        "type": "vmess",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "alterId": "²",
        "cipher": "auto",
    }
    assert verify(vmess) is False


@register
def test_free60_n06_n07_vpn_validation():
    priv = "MHcCAQEEIJGC1IS7Ap2DY3LrhmfyVzaekJJHELSQXiQW4q0YF06boAoGCCqGSM49AwEHoUQDQgAEttmG8v8UZiLslV+nwUjmCPUlclt/vADti9+kUyCM0f21h6r37s8u/sd1M96GKdr1Ty51knoF7bgLBJN8WQm9hw=="
    pub = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEttmG8v8UZiLslV+nwUjmCPUlclt/vADti9+kUyCM0f21h6r37s8u/sd1M96GKdr1Ty51knoF7bgLBJN8WQm9hw=="
    masque = {
        "type": "masque",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "private-key": priv,
        "public-key": pub,
        "ip": "10.0.0.2/32",
    }
    assert verify(dict(masque)) is True
    assert verify(dict(masque, **{"private-key": base64.b64encode(b"a" * 32).decode()})) is False
    assert verify(dict(masque, **{"ip-stack": "gvisor"})) is False
    assert verify(dict(masque, **{"ip-stack": {"mode": "gvisor", "congestion-controller": "bbr3"}})) is True
    assert verify(dict(masque, **{"ip-stack": {"mode": "bad"}})) is False
    assert verify(dict(masque, **{"mtu": "x"})) is False
    assert verify(dict(masque, **{"cwnd": -1})) is False
    assert verify(dict(masque, **{"dns": "1.1.1.1"})) is False
    assert verify(dict(masque, **{"network": "h3-l4proxy", "ip": None})) is True
    l4 = {k: v for k, v in masque.items() if k != "ip"}
    l4["network"] = "h3-l4proxy"
    assert verify(l4) is True

    cert = "-----BEGIN CERTIFICATE-----\nTUlJQ2VnSUpBTUlC\n-----END CERTIFICATE-----"
    key = "-----BEGIN PRIVATE KEY-----\nTUlJQ2VnSUpBTUlC\n-----END PRIVATE KEY-----"
    ovpn = {"type": "openvpn", "name": "n", "server": "a.com", "port": 1194, "ca": cert, "username": "u"}
    assert verify(dict(ovpn)) is True
    assert verify(dict(ovpn, ca="not a pem")) is False
    assert verify(dict(ovpn, dev="tap")) is False
    assert verify(dict(ovpn, **{"key-direction": "2"})) is False
    static_key = "-----BEGIN OpenVPN Static key V1-----\n" + ("ab" * 256) + "\n-----END OpenVPN Static key V1-----"
    assert verify(dict(ovpn, **{"tls-auth": static_key})) is True
    assert verify(dict(ovpn, **{"tls-auth": static_key, "tls-crypt": static_key})) is False
    v2_key = "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n" + base64.b64encode(b"v" * 300).decode() + "\n-----END OpenVPN tls-crypt-v2 client key-----"
    assert verify(dict(ovpn, **{"tls-crypt-v2": v2_key})) is True
    short_v2 = "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n" + base64.b64encode(b"v" * 10).decode() + "\n-----END OpenVPN tls-crypt-v2 client key-----"
    assert verify(dict(ovpn, **{"tls-crypt-v2": short_v2})) is False
    assert verify(dict(ovpn, ping=-1)) is False
    assert verify(dict(ovpn, **{"ip-stack": {"mode": "bad"}})) is False
    assert verify(dict(ovpn, proto="tcp-client", auth="SHA-1")) is True
    assert verify(dict(ovpn, **{"cert": cert, "key": key})) is True
    assert verify(dict(ovpn, cert=cert)) is False


@register
def test_free60_n08_n09_n10_n16_security_and_sudoku():
    sudoku = {"type": "sudoku", "name": "n", "server": "a.com", "port": 443, "key": "k"}
    assert verify(dict(sudoku, **{"padding-rate": 2})) is False
    assert verify(dict(sudoku, **{"padding-rate": 0.5})) is True
    assert verify(dict(sudoku, **{"http-mask-mode": "bad"})) is False
    assert verify(dict(sudoku, **{"http-mask": "yes"})) is False
    assert verify(dict(sudoku, **{"path-root": "a/b"})) is False
    assert verify(dict(sudoku, **{"server-key": "bad"})) is False
    assert verify(dict(sudoku, **{"udp-mode": "bad"})) is False
    assert verify(dict(sudoku, **{"table-type": "ascii"})) is True
    v2_key = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
    v2_server = base64.urlsafe_b64encode(b"s" * 32).decode().rstrip("=")
    v2 = dict(sudoku, key=v2_key, **{"server-key": v2_server})
    assert verify(dict(v2)) is True
    assert verify(dict(v2, **{"table-type": "up_ascii_down_entropy"})) is False
    assert verify(dict(v2, **{"httpmask": {"mode": "auto"}})) is False
    assert verify(dict(v2, **{"udp-mode": "on", "conns": 2})) is True

    uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    vless = {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": uuid}
    assert verify(dict(vless, **{"reality-opts": {"public-key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc"}})) is False
    assert verify(dict(vless, tls=True, **{"reality-opts": {"public-key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc"}})) is True
    assert verify(dict(vless, **{"shadow-tls-opts": {"password": "p", "version": 2}})) is False
    assert verify(dict(vless, tls=True, **{"shadow-tls-opts": {"password": "p", "version": 2}})) is True
    assert verify(
        dict(vless, tls=True, **{"shadow-tls-opts": {"password": "p"}, "jls-opts": {"username": "u", "password": "p"}})
    ) is False
    anytls = {"type": "anytls", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    assert verify(dict(anytls, **{"shadow-tls-opts": {"password": "p", "version": 2}})) is True
    assert verify(dict(anytls, **{"shadow-tls-opts": {"host": "h", "password": "p"}})) is True
    assert verify(dict(anytls, **{"jls-opts": {"username": "u", "password": "p"}})) is True
    assert verify(dict(anytls, **{"restls-opts": {"password": "p", "version-hint": "v"}})) is True
    assert verify(dict(anytls, **{"shadow-tls-opts": {"password": "p"}, "jls-opts": {"username": "u", "password": "p"}})) is False
    assert verify(dict(vless, flow="xtls")) is True
    x = dict(vless, flow="xtls")
    assert verify(x) is True and "flow" not in x

    valid_key = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
    for enc, expected in [
        ("mlkem768x25519plus.native.1rtt.100-111-1111", False),
        ("mlkem768x25519plus.native.1rtt.bad." + valid_key, False),
        ("mlkem768x25519plus.native.1rtt.1-2-3." + valid_key, False),
        ("mlkem768x25519plus.native.1rtt." + valid_key, True),
        ("mlkem768x25519plus.native.1rtt.100-35-35." + valid_key, True),
        ("mlkem768x25519plus.native.1rtt.100-35-35.50-0-0.100-35-35." + valid_key, True),
        ("mlkem768x25519plus.native.1rtt.100-40000-40000.50-0-0.100-40000-40000." + valid_key, False),
    ]:
        assert verify(dict(vless, encryption=enc)) is expected

    assert verify({"type": "rematch", "name": "n", "target-rematch-name": ""}) is True
    tuic = {
        "type": "tuic",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "token": "tok",
        "uuid": uuid,
        "password": "p",
    }
    assert verify(tuic) is True and "uuid" not in tuic and "password" not in tuic
    assert verify(dict(hy2 := {"type": "hysteria2", "name": "n", "server": "a.com", "port": 443, "password": "p"}, **{"congestion-controller": "bbr_meta_v1"})) is True


@register
def test_free60_n11_n12_n13_n14_n15_validation():
    wg_priv = base64.b64encode(b"a" * 32).decode()
    wg_pub = base64.b64encode(b"b" * 32).decode()
    wg = {
        "type": "wireguard",
        "name": "n",
        "private-key": wg_priv,
        "ip": "10.0.0.2/32",
        "peers": [{"public-key": wg_pub, "allowed-ips": ["0.0.0.0/0"]}],
    }
    assert verify(dict(wg, ip="10.0.0.1/32,10.0.0.2/32")) is False
    assert verify(dict(wg, ip=["10.0.0.1/32", "10.0.0.2/32"])) is False
    assert verify(dict(wg, ip="::1/128")) is True
    assert verify(dict(wg, peers={"a": "b"})) is False
    assert verify(dict(wg, peers=[{"public-key": wg_pub, "allowed-ips": ["0.0.0.0/0"], "pre-shared-key": "bad"}])) is False
    assert verify(dict(wg, peers=[{"public-key": wg_pub, "allowed-ips": ["0.0.0.0/0"], "reserved": [1, 2]}])) is False
    assert verify(dict(wg, **{"ip-stack": {"mode": "bad"}})) is False

    ssh = {"type": "ssh", "name": "n", "server": "a.com", "port": 22, "username": "u", "password": "p"}
    # S5-13: pure verify() validates relative path syntax only (no os.getcwd() disk probing)
    assert verify(dict(ssh, **{"private-key": "abc"})) is True
    assert verify(dict(ssh, **{"private-key": "../../evil"})) is False
    assert verify(dict(ssh, **{"private-key": "bad\x00key"})) is False
    ssh_str = lambda part: len(part).to_bytes(4, "big") + part
    ed_host = ssh_str(b"ssh-ed25519") + ssh_str(b"\x00" * 32)
    openssh_raw = (
        b"openssh-key-v1\x00"
        + ssh_str(b"none")
        + ssh_str(b"none")
        + ssh_str(b"")
        + (1).to_bytes(4, "big")
        + ssh_str(ed_host)
        + ssh_str(b"\x00" * 8)
    )
    pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(openssh_raw).decode() + "\n-----END OPENSSH PRIVATE KEY-----"
    assert verify(dict(ssh, **{"private-key": pem})) is True
    assert verify(dict(ssh, **{"host-key": ["bad"]})) is False
    good_host = "ssh-ed25519 " + base64.b64encode(ed_host).decode()
    assert verify(dict(ssh, **{"host-key": [good_host]})) is True
    alias = {"type": "ssh", "name": "n", "server": "a.com", "port": 22, "username": "u", "private_key": pem}
    assert verify(alias) is True and "private_key" not in alias and alias["private-key"] == pem

    ss = {
        "type": "ss",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "cipher": "aes-128-gcm",
        "password": "p",
        "plugin": "v2ray-plugin",
        "plugin-opts": {"mode": "websocket", "tls": "yes"},
    }
    assert verify(ss) is False
    assert verify(dict(ss, **{"plugin-opts": {"mode": "websocket", "headers": {"X": 1}}})) is False
    assert verify(dict(ss, **{"plugin-opts": {"mode": "websocket", "ech-opts": "bad"}})) is False
    ss_ok = {
        "type": "ss",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "cipher": "aes-128-gcm",
        "password": "p",
    }
    assert verify(dict(ss_ok, **{"udp-over-tcp-version": 5})) is False
    assert verify(dict(ss_ok, **{"udp-over-tcp": True, "udp-over-tcp-version": 2})) is True
    ss_shadow = dict(ss, plugin="shadow-tls", **{"plugin-opts": {"host": "h", "password": "p"}})
    assert verify(ss_shadow) is True and ss_shadow["plugin-opts"]["version"] == 2
    trojan = {"type": "trojan", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    x = dict(trojan, **{"ss-opts": {"enabled": True, "password": "x"}})
    assert verify(x) is True and x["ss-opts"]["method"] == "aes-128-gcm"
    x = dict(trojan, **{"ss-opts": {"enabled": True, "password": "x", "method": "AES-128-GCM"}})
    assert verify(x) is True and x["ss-opts"]["method"] == "aes-128-gcm"
    assert verify(dict(trojan, **{"ss-opts": {"enabled": True, "password": "x", "method": "none"}})) is False

    vless = {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"headers": {"X": ["a"]}}})) is False
    assert verify(dict(vless, **{"max-receive-buffer-per-stream": -1})) is False
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "中文"}})) is False
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"mode": "stream-one", "download-settings": {}}})) is False
    assert verify(dict(vless, network="grpc", **{"grpc-opts": {"ping-interval": "abc"}})) is False
    vmess = {
        "type": "vmess",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "alterId": 0,
        "cipher": "auto",
        "network": "mkcp",
    }
    assert verify(dict(vmess, **{"mkcp-opts": {"mtu": "abc"}})) is False
    assert verify(dict(vmess, network="mekya", **{"mekya-opts": {"max-write-size": "abc"}})) is False
    tt = {"type": "trusttunnel", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p"}
    assert verify(dict(tt, quic=True, alpn=["h2"])) is False
    assert verify(dict(tt, quic=False, alpn=["h2"])) is True
    assert verify(dict(tt, quic="true")) is False
    sq = {"type": "shadowquic", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p"}
    assert verify(dict(sq, cwnd="x")) is False
    anytls = {"type": "anytls", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    assert verify(dict(anytls, **{"disable-reuse": "yes"})) is False
    gost = {"type": "gost-relay", "name": "n", "server": "a.com", "port": 443}
    assert verify(dict(gost, forward="yes")) is False
    snell = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "p"}
    assert verify(dict(snell, **{"obfs-opts": {"mode": "shadow-tls", "password": "p", "alpn": "h2"}})) is False

    et = {"type": "easytier", "name": "n", "peers": ["tcp://a"]}
    assert verify(et) is True
    assert verify({"type": "easytier", "name": "n", "peers": [{"uri": "tcp://a"}]}) is False
    ts = {"type": "tailscale", "name": "n"}
    assert verify(dict(ts, **{"advertise-tags": ["bad tag"]})) is False
    assert verify(dict(ts, **{"advertise-tags": ["tag:server"]})) is True
    zt = {"type": "zerotier", "name": "n", "network": "0123456789abcdef"}
    assert verify(dict(zt, **{"identity-secret": "bad"})) is False
    assert verify(dict(zt, **{"identity-secret": "a" * 128})) is False
    zt_secret = "0123456789:0:" + "a" * 128 + ":" + "b" * 128
    assert verify(dict(zt, **{"identity-secret": zt_secret})) is True
    assert verify(dict(zt, mtu=100)) is False
    # S5-13: pure verify() validates relative path syntax only (no os.getcwd() disk probing)
    assert verify(dict(zt, **{"planet": "missing-file"})) is True
    assert verify(dict(zt, **{"planet": "../../evil"})) is False
    assert verify(dict(zt, **{"planet": "bad\x00planet"})) is False
    assert verify(dict(zt, orbit="bad")) is False
    assert verify(dict(zt, **{"tcp-fallback-mode": "bad"})) is False
    assert verify(dict(zt, **{"remote-trace-target": "bad"})) is False
    assert verify(dict(zt, **{"remote-trace-level": 5})) is True
    assert verify(dict(zt, **{"remote-trace-level": 31})) is False
    assert verify(dict(zt, **{"ip-stack": {"mode": "bad"}})) is False


@register
def test_free60_n17_n18_n19_n20_n21_misc():
    data = gzip.compress(b"hello") + b"\x1f\x8b\x00\x00"
    assert utils._decompress_http_content(data, "gzip") == b"hello"
    _text, _status = pool_helpers.decode_response_ex(data, "gzip")
    assert _status != "ok"

    hy = {"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "up": "10 Mbps", "down": "10 Mbps"}
    x = dict(hy, **{"auth-str": "", "auth_str": "secret"})
    assert verify(x) is True and x["auth-str"] == "secret" and "auth_str" not in x
    x = dict(hy, **{"auth-str": "x", "auth": ""})
    assert verify(x) is True and "auth" not in x
    assert verify(dict(hy, **{"auth-str": "x", "obfs-protocol": "bad"})) is False
    assert verify(dict(hy, **{"auth-str": "x", "obfs-protocol": "faketcp"})) is True

    assert verify_reality_opts({"reality-opts": {}}) is True
    assert verify_reality_opts({"reality-opts": {"public-key": ""}}) is True
    assert verify_reality_opts(
        {"reality-opts": {"public-key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc", "support-x25519mlkem768": "true"}}
    ) is False
    assert verify_reality_opts(
        {"reality-opts": {"public-key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc", "support-x25519mlkem768": True}}
    ) is True

    gost = {"type": "gost-relay", "name": "n", "server": "a.com", "port": 443}
    assert verify(dict(gost, username=True)) is False
    x = dict(gost, username="   ", password=" p ")
    assert verify(x) is True and "username" not in x and x["password"] == "p"
    x = dict(gost, username=123)
    assert verify(x) is True and x["username"] == "123"



@register
def test_free70_n01_n19_outbound_validation():
    zt = {"type": "zerotier", "name": "n", "network": "0123456789abcdef"}
    assert verify(dict(zt, **{"identity-secret": "0123456789:0:" + "a" * 128 + ":" + "b" * 128})) is True
    assert verify(dict(zt, **{"identity-secret": "a" * 128})) is False
    assert verify(dict(zt, **{"remote-trace-target": "a09acf0233"})) is True
    assert verify(dict(zt, **{"remote-trace-target": "0000000000"})) is False
    assert verify(dict(zt, mtu=20000)) is False
    assert verify(dict(zt, **{"physical-mtu": 510})) is True
    assert verify(dict(zt, **{"remote-trace-level": 10})) is True
    assert verify(dict(zt, **{"secondary-port": -1})) is True
    assert verify(dict(zt, **{"primary-port": 9993, "secondary-port": 9993})) is False
    assert verify(dict(zt, **{"tcp-fallback-relay": "bad"})) is False
    assert verify(dict(zt, **{"tcp-fallback-relay": "1.2.3.4:9993"})) is True
    assert verify(dict(zt, planet="C:/Windows/win.ini")) is False
    assert verify(dict(zt, orbit=[{"world": "0" * 16, "seed": "0123456789"}])) is False
    assert verify(dict(zt, orbit=[{"world": "0123456789abcdef", "seed": "0123456789"}, {"world": "0123456789abcdef", "seed": "012345678a"}])) is False
    assert verify(dict(zt, network="0" * 16)) is False
    assert verify(dict(zt, **{"state-dir": "../../evil"})) is False

    cert = "-----BEGIN CERTIFICATE-----\nTUlJQ2VnSUpBTUlC\n-----END CERTIFICATE-----"
    ovpn = {"type": "openvpn", "name": "n", "server": "a.com", "port": 1194, "ca": cert, "username": "u"}
    fake_key = "-----BEGIN OpenVPN Static key V1-----\n" + base64.b64encode(b"k" * 256).decode() + "\n-----END OpenVPN Static key V1-----"
    assert verify(dict(ovpn, **{"tls-auth": fake_key})) is False
    assert verify(dict(ovpn, **{"data-ciphers": "AES-128-GCM"})) is False
    assert verify(dict(ovpn, **{"peer-info": "x"})) is False
    assert verify(dict(ovpn, mtu="abc")) is False
    assert verify(dict(ovpn, **{"remote-dns-resolve": "yes"})) is False
    assert verify(dict(ovpn, password=True)) is False
    assert verify(dict(ovpn, ping=0)) is True
    assert verify(dict(ovpn, **{"tran-window": 10**18})) is False
    assert verify(dict(ovpn, proto="tcp4-client")) is True

    priv = "MHcCAQEEIJGC1IS7Ap2DY3LrhmfyVzaekJJHELSQXiQW4q0YF06boAoGCCqGSM49AwEHoUQDQgAEttmG8v8UZiLslV+nwUjmCPUlclt/vADti9+kUyCM0f21h6r37s8u/sd1M96GKdr1Ty51knoF7bgLBJN8WQm9hw=="
    pub = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEttmG8v8UZiLslV+nwUjmCPUlclt/vADti9+kUyCM0f21h6r37s8u/sd1M96GKdr1Ty51knoF7bgLBJN8WQm9hw=="
    masque = {"type": "masque", "name": "n", "server": "a.com", "port": 443, "private-key": priv, "public-key": pub, "ip": "10.0.0.2/32"}
    assert verify(dict(masque, **{"ip": "10.0.0.0/255.255.255.0"})) is False
    assert verify(dict(masque, uri=True)) is False
    assert verify(dict(masque, **{"name-cert-verify": True})) is False
    bad_priv = base64.b64encode(bytes.fromhex("3006020101040100")).decode()
    assert verify(dict(masque, **{"private-key": bad_priv})) is False

    ss = {"type": "ss", "name": "n", "server": "a.com", "port": 443, "cipher": "aes-128-gcm", "password": "p"}
    assert verify(dict(ss, plugin="shadow-tls", **{"plugin-opts": {"password": "p"}})) is False
    assert verify(dict(ss, plugin="kcptun", **{"plugin-opts": {"key": "k", "conn": "abc"}})) is False
    assert verify(dict(ss, plugin="kcptun", **{"plugin-opts": {"key": "k", "seed": "abc"}})) is True
    assert verify(dict(ss, **{"client-fingerprint": True})) is False
    assert verify(dict(ss, plugin="v2ray-plugin", **{"plugin-opts": {"mode": "websocket", "name-cert-verify": True}})) is False
    assert verify(dict(ss, plugin="v2ray-plugin", **{"plugin-opts": {"mode": "websocket", "ech-opts": {"enable": True, "config": "!!!"}}})) is False
    snell = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "p"}
    assert verify(dict(snell, reuse="yes")) is False
    assert verify(dict(snell, **{"client-fingerprint": True})) is False
    assert verify(dict(snell, **{"obfs-opts": {"mode": "shadow-tls", "password": "p"}})) is False

    uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    vmess = {"type": "vmess", "name": "n", "server": "a.com", "port": 443, "uuid": uuid, "alterId": 0, "cipher": "AUTO", "network": "tcp"}
    x = dict(vmess)
    assert verify(x) is True and x["cipher"] == "auto"
    assert verify(dict(vmess, **{"tlsmirror-opts": {"primary-key": "abc"}})) is False
    assert verify(dict(vmess, network="mkcp", tls=True, **{"shadow-tls-opts": {"password": "p"}})) is False
    assert verify(dict(vmess, **{"global-padding": "yes"})) is False
    assert verify(dict(vmess, **{"packet-encoding": True})) is False

    vless = {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": uuid}
    assert verify(dict(vless, **{"packet-addr": "yes"})) is False
    assert verify(dict(vless, **{"ws-headers": "x"})) is False
    assert verify(dict(vless, certificate=True)) is False
    trojan = {"type": "trojan", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    assert verify(dict(trojan, **{"name-cert-verify": True})) is False
    anytls = {"type": "anytls", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    assert verify(dict(anytls, **{"client-fingerprint": True})) is False
    assert verify(dict(anytls, **{"ech-opts": "x"})) is False
    assert verify(dict(anytls, **{"reality-opts": {"public-key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc"}, "shadow-tls-opts": {"password": "p"}})) is True

    tuic = {"type": "tuic", "name": "n", "server": "a.com", "port": 443, "uuid": uuid, "password": "p"}
    assert verify(dict(tuic, **{"udp-over-stream-version": 5})) is False
    assert verify(dict(tuic, cwnd="abc")) is False
    assert verify(dict(tuic, **{"ech-opts": {"enable": True, "config": "!!!"}})) is False
    assert verify(dict(tuic, token="t", uuid="bad")) is True
    assert verify(dict(tuic, **{"udp-relay-mode": "x"})) is True

    hy2 = {"type": "hysteria2", "name": "n", "server": "a.com", "port": 443}
    assert verify(dict(hy2)) is True
    assert verify(dict(hy2, up="100 mbps")) is False
    assert verify(dict(hy2, cwnd="abc")) is False
    assert verify(dict(hy2, **{"handshake-timeout": "x"})) is False
    assert verify(dict(hy2, **{"realm-opts": "x"})) is False
    x = dict(hy2, ports=443.0)
    assert verify(x) is True and x["ports"] == "443"
    hy = {"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "auth-str": "p", "up": "10 Mbps", "down": "10 Mbps"}
    x = dict(hy, protocol="")
    assert verify(x) is True and x["protocol"] == "udp"
    assert verify(dict(hy, **{"hop-interval": str(2**64 - 1)})) is False

    mieru = {"type": "mieru", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p"}
    assert verify(dict(mieru, **{"traffic-pattern": "aGVsbG8="})) is False
    assert verify(dict(mieru, **{"port": "", "port-range": "1000-2000abc"})) is False
    assert verify(dict(mieru, **{"port": "", "port-range": "+1000-2000"})) is True

    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "abc"}})) is True
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "abc", "session-length": "16"}})) is False
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "abc", "session-length": "1-2"}})) is False
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "HEX", "session-length": "8"}})) is True
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "Hex", "session-length": "8"}})) is False
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "uuid", "session-length": "1"}})) is True
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "uuid", "session-length": "abc"}})) is True
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "uuid", "session-length": True}})) is False
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-length": "abc"}})) is True
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "HEX", "session-length": "7-8"}})) is True
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"session-table": "HEX", "session-length": "7"}})) is False
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"download-settings": {"tls": "yes"}}})) is False
    assert verify(dict(vless, network="grpc", **{"grpc-opts": {"grpc-user-agent": True}})) is False
    assert verify(dict(vmess, network="http", **{"http-opts": {"method": True}})) is False

    sudoku = {"type": "sudoku", "name": "n", "server": "a.com", "port": 443, "key": "k"}
    assert verify(dict(sudoku, **{"custom-table": "zzzz"})) is False
    v2_key = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
    v2_server = base64.urlsafe_b64encode(b"s" * 32).decode().rstrip("=")
    v2 = dict(sudoku, key=v2_key, **{"server-key": v2_server})
    assert verify(dict(v2, **{"httpmask": {"host": "a/b"}})) is False
    assert verify(dict(v2, **{"udp-mode": "force", "httpmask": {"tls": False}})) is False
    assert verify(dict(v2, **{"httpmask": {"disable": True, "mode": "stream"}})) is True
    assert verify(dict(sudoku, **{"padding-min": 200})) is True

    wg_priv = base64.b64encode(b"a" * 32).decode()
    wg_pub = base64.b64encode(b"b" * 32).decode()
    wg = {"type": "wireguard", "name": "n", "private-key": wg_priv, "ip": "10.0.0.2/32", "peers": [{"public-key": wg_pub, "allowed-ips": ["0.0.0.0/0"]}]}
    assert verify(dict(wg, **{"amnezia-wg-option": {"h1": "100-200"}})) is True
    assert verify(dict(wg, **{"amnezia-wg-option": {"s3": "abc"}})) is False
    assert verify(dict(wg, **{"amnezia-wg-option": {"header-protection-key": "!!!"}})) is False
    assert verify(dict(wg, ip="10.0.0.0/255.255.255.0")) is False
    assert verify(dict(wg, **{"refresh-server-ip-interval": "abc"})) is False
    assert verify(dict(wg, reserved=[])) is True

    assert verify({"type": "easytier", "name": "n"}) is True
    assert verify({"type": "easytier", "name": "n", "mtu": "abc"}) is False
    assert verify({"type": "easytier", "name": "n", "state-dir": "../../evil"}) is False
    ts = {"type": "tailscale", "name": "n"}
    assert verify(dict(ts, hostname=True)) is False
    assert verify(dict(ts, **{"state-dir": "../../evil"})) is False
    assert verify(dict(ts, **{"advertise-tags": ["tag:1abc"]})) is False

    ssh = {"type": "ssh", "name": "n", "server": "a.com", "port": 22, "username": "u", "password": "p"}
    pem = "-----BEGIN OPENSSH PRIVATE KEY-----" + chr(10) + base64.b64encode(b"openssh-key-v1\x00" + b"\x00" * 32).decode() + chr(10) + "-----END OPENSSH PRIVATE KEY-----"
    assert verify(dict(ssh, **{"private-key": pem, "password": True})) is False
    assert verify(dict(ssh, **{"private-key": pem, "private-key-passphrase": True})) is False
    assert verify(dict(ssh, **{"host-key-algorithms": "ssh-rsa"})) is False
    fake_pem = "-----BEGIN OPENSSH PRIVATE KEY-----" + chr(10) + "AAAA" + chr(10) + "-----END OPENSSH PRIVATE KEY-----"
    assert verify(dict(ssh, **{"private-key": fake_pem})) is False
    generic_fake_pem = "-----BEGIN PRIVATE KEY-----" + chr(10) + "AAAA" + chr(10) + "-----END PRIVATE KEY-----"
    assert verify(dict(ssh, **{"private-key": generic_fake_pem})) is False
    assert verify(dict(ssh, **{"host-key": ["ssh-rsa AAAA"]})) is False
    assert verify(dict(ssh, **{"host-key": ["ssh-rsa AAAAB3NzaC1yc2EAAA=="]})) is False
    assert verify(dict(ssh, **{"private-key": "C:/Windows/win.ini"})) is False

    tt = {"type": "trusttunnel", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p"}
    assert verify(dict(tt, **{"client-fingerprint": True})) is False
    assert verify(dict(tt, **{"ech-opts": {"enable": True, "config": "!!!"}})) is False
    x = {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": uuid, "tls": True, "shadow-tls-opts": {}}
    assert verify(x) is True and "shadow-tls-opts" not in x
    x = {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": uuid, "tls": True, "restls-opts": {}}
    assert verify(x) is True and "restls-opts" not in x


@register
def test_free70_remaining_outbound_gaps():
    ss = {"type": "ss", "name": "n", "server": "a.com", "port": 443, "cipher": "aes-128-gcm", "password": "p"}
    assert verify(dict(ss, plugin="kcptun", **{"plugin-opts": {"key": "k", "nodelay": 1}})) is True
    assert verify(dict(ss, plugin="kcptun", **{"plugin-opts": {"key": "k", "nodelay": True}})) is False
    assert verify(dict(ss, plugin="kcptun", **{"plugin-opts": {"key": "k", "mtu": 1400}})) is True
    assert verify(dict(ss, plugin="kcptun", **{"plugin-opts": {"key": "k", "mtu": "abc"}})) is False

    wg_priv = base64.b64encode(b"a" * 32).decode()
    wg_pub = base64.b64encode(b"b" * 32).decode()
    wg = {
        "type": "wireguard",
        "name": "n",
        "private-key": wg_priv,
        "ip": "10.0.0.2/32",
        "peers": [{"public-key": wg_pub, "allowed-ips": ["0.0.0.0/0"]}],
    }
    assert verify(dict(wg, **{"amnezia-wg-option": {"j1": "10-20"}})) is True
    assert verify(dict(wg, **{"amnezia-wg-option": {"j1": 123}})) is True
    assert verify(dict(wg, **{"amnezia-wg-option": {"j1": True}})) is False
    assert verify(dict(wg, **{"amnezia-wg-option": {"rekey-after-time": "120"}})) is True
    assert verify(dict(wg, **{"amnezia-wg-option": {"rekey-after-time": 120}})) is True
    assert verify(dict(wg, **{"amnezia-wg-option": {"rekey-after-time": True}})) is False
    assert verify(dict(wg, **{"amnezia-wg-option": {"content-padding-addition": "10"}})) is True
    assert verify(dict(wg, **{"amnezia-wg-option": {"content-padding-addition": True}})) is False
    peer_reserved = dict(wg, peers=[{"public-key": wg_pub, "allowed-ips": ["0.0.0.0/0"], "reserved": []}])
    assert verify(peer_reserved) is True
    assert verify(dict(wg, peers=[{"public-key": wg_pub, "allowed-ips": ["10.0.0.0/255.255.255.0"]}])) is False

    hy2 = {"type": "hysteria2", "name": "n", "server": "a.com", "port": 443}
    assert verify(dict(hy2, password=True)) is False
    assert verify(dict(hy2, obfs=True)) is False
    assert verify(dict(hy2, up="100 Mbps", down="100 Mbps")) is True
    assert verify(dict(hy2, down="100.5 Mbps")) is False
    sq = {"type": "shadowquic", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p"}
    assert verify(dict(sq, up="100 Mbps", down="100 Mbps")) is True
    assert verify(dict(sq, up="100 mbps")) is False
    assert verify(
        dict(
            hy2,
            **{
                "realm-opts": {
                    "enable": True,
                    "server-url": "https://realm.example",
                    "token": "t",
                    "realm-id": "r",
                    "stun-servers": ["stun:1.2.3.4:3478"],
                    "sni": "s",
                    "skip-cert-verify": True,
                    "name-cert-verify": "n",
                    "fingerprint": "a" * 64,
                    "certificate": "c",
                    "private-key": "k",
                    "alpn": ["h3"],
                }
            },
        )
    ) is True
    assert verify(dict(hy2, **{"realm-opts": {"enable": True, "fingerprint": "f"}})) is False
    assert verify(dict(hy2, **{"realm-opts": {"enable": "yes"}})) is False
    assert verify(dict(hy2, **{"realm-opts": {"server-url": True}})) is False
    assert verify(dict(hy2, **{"realm-opts": {"stun-servers": "x"}})) is False
    assert verify(dict(hy2, **{"realm-opts": {"alpn": "x"}})) is False
    assert verify(dict(hy2, **{"realm-opts": {"skip-cert-verify": "yes"}})) is False

    hy = {"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "auth-str": "p", "up": "10 Mbps", "down": "10 Mbps"}
    assert verify(dict(hy, auth=True)) is False
    cert = "-----BEGIN CERTIFICATE-----\nTUlJQ2VnSUpBTUlC\n-----END CERTIFICATE-----"
    ovpn = {"type": "openvpn", "name": "n", "server": "a.com", "port": 1194, "ca": cert, "username": "u"}
    assert verify(dict(ovpn, username=True)) is False
    snell = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "p"}
    assert verify(
        dict(snell, **{"obfs-opts": {"mode": "restls", "host": "h", "password": "p", "version-hint": "v", "name-cert-verify": True}})
    ) is False

    uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    tuic = {"type": "tuic", "name": "n", "server": "a.com", "port": 443, "uuid": uuid, "password": "p"}
    assert verify(dict(tuic, token=True)) is False
    assert verify(dict(tuic, uuid=True)) is False
    vless_tls = {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": uuid, "tls": True}
    x = dict(vless_tls, **{"shadow-tls-opts": {"host": "h"}})
    assert verify(x) is True and "shadow-tls-opts" not in x
    x = dict(vless_tls, **{"shadow-tls-opts": {"version": 0}})
    assert verify(x) is True and "shadow-tls-opts" not in x
    x = dict(vless_tls, **{"shadow-tls-opts": {"version": 2}})
    assert verify(x) is True and x["shadow-tls-opts"]["version"] == 2
    x = dict(vless_tls, **{"restls-opts": {"host": "h"}})
    assert verify(x) is True and "restls-opts" not in x
    x = dict(vless_tls, **{"restls-opts": {"password": "", "version-hint": "", "restls-script": ""}})
    assert verify(x) is True and "restls-opts" not in x
    x = dict(vless_tls, **{"jls-opts": {"username": "", "password": ""}})
    assert verify(x) is True and "jls-opts" not in x
    assert verify(dict(vless_tls, **{"jls-opts": {}})) is False
    assert verify(dict(vless_tls, **{"jls-opts": {"username": "u"}})) is False

    vmess = {
        "type": "vmess",
        "name": "n",
        "server": "a.com",
        "port": 443,
        "uuid": uuid,
        "alterId": 0,
        "cipher": "auto",
        "network": "tcp",
    }
    vmess_tls = dict(vmess, tls=True)
    tm_key = base64.b64encode(b"k" * 32).decode()
    assert verify(dict(vmess_tls, **{"tlsmirror-opts": {"primary-key": tm_key}})) is True
    assert verify(dict(vmess, **{"tlsmirror-opts": {"primary-key": tm_key}})) is False
    assert verify(dict(vmess_tls, **{"tlsmirror-opts": {"primary-key": "abc"}})) is False
    x = dict(vmess_tls, **{"tlsmirror-opts": {"primary-key": ""}})
    assert verify(x) is True and "tlsmirror-opts" not in x
    assert verify(
        dict(vmess_tls, **{"tlsmirror-opts": {"primary-key": tm_key, "explicit-nonce-ciphersuites": [4865]}})
    ) is True
    assert verify(
        dict(vmess_tls, **{"tlsmirror-opts": {"primary-key": tm_key, "explicit-nonce-ciphersuites": ["x"]}})
    ) is False
    assert verify(
        dict(vmess_tls, **{"tlsmirror-opts": {"primary-key": tm_key, "sequence-watermarking-enabled": "yes"}})
    ) is False
    assert verify(
        dict(vmess_tls, **{"tlsmirror-opts": {"primary-key": tm_key, "transport-layer-padding": {"enabled": True}}})
    ) is True
    assert verify(
        dict(vmess_tls, **{"tlsmirror-opts": {"primary-key": tm_key, "transport-layer-padding": {"enabled": "yes"}}})
    ) is False

    zt = {"type": "zerotier", "name": "n", "network": "0123456789abcdef"}
    assert verify(dict(zt, **{"identity-secret": "0000000000:0:" + "a" * 128 + ":" + "b" * 128})) is False
    assert verify(dict(zt, **{"identity-secret": "ff00000000:0:" + "a" * 128 + ":" + "b" * 128})) is False
    assert verify(dict(zt, **{"remote-trace-target": "ff00000000"})) is False
    assert verify(dict(zt, orbit=[{"world": "0123456789abcdef", "seed": "0000000000"}])) is False
    assert verify(dict(zt, network="0000000000000001")) is False
    assert verify(dict(zt, network="ff00000000000000")) is True

    sudoku = {"type": "sudoku", "name": "n", "server": "a.com", "port": 443, "key": "k"}
    assert verify(dict(sudoku, **{"custom-table": "xpxvvpvv"})) is True
    assert verify(dict(sudoku, **{"custom-table": "XPXVVPVV"})) is True
    assert verify(dict(sudoku, **{"custom-table": "x p x p v v v v"})) is True
    assert verify(dict(sudoku, **{"custom-table": "xpxvvpv"})) is False
    assert verify(dict(sudoku, **{"custom-table": "xxxxvvvv"})) is False
    assert verify(dict(sudoku, **{"custom-tables": ["xpxvvpvv"]})) is True
    assert verify(dict(sudoku, **{"custom-tables": ["zzzz"]})) is False
    assert verify(dict(sudoku, **{"custom-table": "zzzz", "table-type": "prefer_ascii"})) is True
    v2_key = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
    v2_server = base64.urlsafe_b64encode(b"s" * 32).decode().rstrip("=")
    v2 = dict(sudoku, key=v2_key, **{"server-key": v2_server})
    assert verify(dict(v2, **{"httpmask": {"disable": True, "host": "a/b"}})) is True

    def varint(value):
        out = bytearray()
        while True:
            byte = value & 0x7F
            value >>= 7
            if value:
                out.append(byte | 0x80)
            else:
                out.append(byte)
                return bytes(out)

    def field_varint(number, value):
        return varint(number << 3) + varint(value)

    def field_bytes(number, payload):
        return varint((number << 3) | 2) + varint(len(payload)) + payload

    def tp(payload):
        return base64.b64encode(payload).decode()

    mieru = {"type": "mieru", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p"}
    assert verify(dict(mieru, **{"port-range": "1000-2000"})) is True
    assert verify(dict(mieru, **{"port-range": "1000-2000abc"})) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_varint(1, 1))})) is True
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(5, field_varint(1, 255)))})) is True
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(5, field_varint(1, 256)))})) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(4, field_varint(3, 12)))})) is True
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(4, field_varint(3, 13)))})) is False
    assert verify(
        dict(mieru, **{"traffic-pattern": tp(field_bytes(4, field_varint(3, 5) + field_varint(4, 4)))})
    ) is False
    assert verify(
        dict(mieru, **{"traffic-pattern": tp(field_bytes(4, field_bytes(5, b"000102030405060708090a0b")))})
    ) is True
    assert verify(
        dict(mieru, **{"traffic-pattern": tp(field_bytes(4, field_bytes(5, b"000102030405060708090a0b0c")))})
    ) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(4, field_bytes(5, b"zz")))})) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(4, field_bytes(5, b"\xff")))})) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(3, field_varint(2, 100)))})) is True
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(3, field_varint(2, 101)))})) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(3, field_varint(3, 1)))})) is True
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(3, field_varint(3, 2)))})) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(3, field_varint(6, 1)))})) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(3, field_varint(6, 2)))})) is True
    assert verify(
        dict(mieru, **{"traffic-pattern": tp(field_bytes(3, field_varint(4, 100) + field_varint(5, 50)))})
    ) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(6, field_varint(1, 4)))})) is True
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(6, field_varint(1, 5)))})) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(6, field_varint(2, 16)))})) is True
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(6, field_varint(2, 17)))})) is False
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_varint(7, 1))})) is True
    assert verify(dict(mieru, **{"traffic-pattern": tp(field_bytes(1, b"x"))})) is False


@register
def test_r3_outbound_fixes():
    import base64
    from outbound.hysteria import HysteriaVerifier
    from outbound.mieru import _to_int32
    from outbound.tls import verify_shadow_tls_opts, verify_tlsmirror_opts
    from outbound.vpn import MasqueVerifier

    # FREE-R3-03: hysteria recv_window* 保留兼容键名 (见 test_free29_n11) 并拒绝负值
    hy = {
        "type": "hysteria",
        "name": "h",
        "server": "a.com",
        "port": 443,
        "up": "10 Mbps",
        "down": "20 Mbps",
        "recv_window_conn": 1024,
        "recv-window": 2048,
    }
    assert HysteriaVerifier().verify_fields(hy, None) is True
    assert hy["recv_window_conn"] == 1024 and hy["recv-window"] == 2048
    assert HysteriaVerifier().verify_fields(dict(hy, **{"recv_window_conn": -1}), None) is False
    assert HysteriaVerifier().verify_fields(dict(hy, **{"recv-window": -1}), None) is False

    # FREE-R3-04: shadow-tls 纯空白密码应清空并删除整个 opts
    st = {"shadow-tls-opts": {"password": "   "}}
    assert verify_shadow_tls_opts(st) is True
    assert "shadow-tls-opts" not in st
    st2 = {"shadow-tls-opts": {"password": "  sec  "}}
    assert verify_shadow_tls_opts(st2) is True
    assert st2["shadow-tls-opts"]["password"] == "sec" and st2["shadow-tls-opts"]["version"] == 2

    # FREE-R3-05: tlsmirror primary-key 必须为规范标准 base64
    canon = base64.b64encode(b"\x01" * 32).decode("utf-8")
    tm_ok = {"tlsmirror-opts": {"primary-key": canon}}
    assert verify_tlsmirror_opts(tm_ok) is True
    # 末位多余比特 (仍可 b64decode 为相同长度或非规范重编码)
    raw_bad = canon[:-2] + "B="
    tm_bad = {"tlsmirror-opts": {"primary-key": raw_bad}}
    assert verify_tlsmirror_opts(tm_bad) is False

    # FREE-R3-06: MasqueVerifier.duplicate_key 忽略无效 peers 字段
    mv_obj = MasqueVerifier()
    k1 = mv_obj.duplicate_key({"private-key": "priv", "public-key": "pub"})
    k2 = mv_obj.duplicate_key({"private-key": "priv", "public-key": "pub", "peers": [{"public-key": "x"}]})
    assert k1 == k2 == ("masque", "priv", "pub")

    # FREE-R3-07: mieru _to_int32 拒绝超 32 位折叠畸形值
    assert _to_int32(5) == 5
    assert _to_int32(0xFFFFFFFFFFFFFFFF) == -1
    assert _to_int32((1 << 32) + 5) is None
    assert _to_int32(0x80000000) is None
    assert _to_int32(1 << 64) is None


@register
def test_r5_discovery_save_records_empty_overwrite():
    import os
    import tempfile
    from discovery import save_records

    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "domains.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("stale.example.com\n")
        save_records({}, p, ",")
        with open(p, "r", encoding="utf-8") as f:
            assert f.read() == ""


@register
def test_s5_outbound_fixes():
    import base64
    import os
    import tempfile
    from unittest.mock import patch
    from outbound import QuotedStr, endpoint_key, proxy_exists, verify
    from outbound.base import get_verifier
    from outbound.common import ensure_integer, normalize_server, parse_port_ranges
    from outbound.mieru import _valid_port_range
    from outbound.ssh import _valid_pem_private_key, _valid_private_key
    from outbound.transport import normalize_httpupgrade, parse_xhttp_range_bound
    from outbound.vless import verify_vless_encryption

    def der_tlv(tag: int, body: bytes) -> bytes:
        n = len(body)
        if n < 0x80:
            length = bytes([n])
        else:
            lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
            length = bytes([0x80 | len(lb)]) + lb
        return bytes([tag]) + length + body

    def der_seq(*items: bytes) -> bytes:
        return der_tlv(0x30, b"".join(items))

    def pem(label: str, raw: bytes) -> str:
        b64 = base64.b64encode(raw).decode("ascii")
        return f"-----BEGIN {label}-----\n{b64}\n-----END {label}-----"

    # S5-01: outer ASN.1 SEQUENCE unwrapped for RSA / EC / PKCS#8 / ENCRYPTED PEMs
    rsa_der = der_seq(*(der_tlv(0x02, bytes([i])) for i in range(9)))
    ec_der = der_seq(der_tlv(0x02, b"\x01"), der_tlv(0x04, b"\x02" * 32), der_tlv(0xA0, der_tlv(0x06, b"\x2a\x86\x48")))
    pkcs8_der = der_seq(der_tlv(0x02, b"\x00"), der_seq(der_tlv(0x06, b"\x2a")), der_tlv(0x04, b"\x01\x02"))
    enc_pkcs8_der = der_seq(der_seq(der_tlv(0x06, b"\x2a")), der_tlv(0x04, b"\x03\x04"))
    assert _valid_pem_private_key(pem("RSA PRIVATE KEY", rsa_der)) is True
    assert _valid_pem_private_key(pem("EC PRIVATE KEY", ec_der)) is True
    assert _valid_pem_private_key(pem("PRIVATE KEY", pkcs8_der)) is True
    assert _valid_pem_private_key(pem("ENCRYPTED PRIVATE KEY", enc_pkcs8_der)) is True
    assert _valid_pem_private_key(pem("RSA PRIVATE KEY", rsa_der + b"\x00")) is False
    assert _valid_pem_private_key(pem("PRIVATE KEY", der_tlv(0x02, b"\x00") + der_seq() + der_tlv(0x04, b"\x01"))) is False
    ssh_base = {"type": "ssh", "name": "s", "server": "a.com", "port": 22, "username": "u"}
    assert verify(dict(ssh_base, **{"private-key": pem("RSA PRIVATE KEY", rsa_der)})) is True

    # S5-02: strict_str rejects non-str enum/network/path/security values
    uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    vless = {"type": "vless", "name": "n", "server": "a.com", "port": 443, "uuid": uuid}
    assert normalize_httpupgrade({"network": ["bad"]}) is None
    assert normalize_httpupgrade({"network": True}) is None
    assert normalize_httpupgrade({"network": QuotedStr("ws")}) == "ws"
    assert verify(dict(vless, network=["bad"])) is False
    assert verify(dict(vless, flow=["bad"])) is False
    assert verify(dict(vless, encryption=["bad"])) is False
    assert verify(dict(vless, **{"ip-version": ["bad"]})) is False
    vmess = {"type": "vmess", "name": "n", "server": "a.com", "port": 443, "uuid": uuid, "alterId": 0}
    assert verify(dict(vmess, cipher=["bad"])) is False
    assert verify(dict(vmess, network=["bad"])) is False
    trojan = {"type": "trojan", "name": "n", "server": "a.com", "port": 443, "password": "p"}
    assert verify(dict(trojan, network=["bad"])) is False
    assert verify(dict(trojan, **{"ss-opts": {"enabled": True, "password": "p", "method": ["bad"]}})) is False
    ss = {"type": "ss", "name": "n", "server": "a.com", "port": 443, "cipher": "aes-128-gcm", "password": "p"}
    assert verify(dict(ss, plugin="shadow-tls", **{"plugin-opts": {"host": "h", "password": "p", "mode": ["bad"]}})) is False
    hy = {"type": "hysteria", "name": "n", "server": "a.com", "port": 443, "auth-str": "p", "up": "10 Mbps", "down": "10 Mbps"}
    assert verify(dict(hy, protocol=["bad"])) is False
    assert verify(dict(hy, **{"obfs-protocol": ["bad"]})) is False
    hy2 = {"type": "hysteria2", "name": "n", "server": "a.com", "port": 443}
    assert verify(dict(hy2, obfs=["bad"])) is False
    assert verify(dict(hy2, **{"bbr-profile": ["bad"]})) is False
    tuic_cc = {"type": "tuic", "name": "n", "server": "a.com", "port": 443, "uuid": uuid, "password": "p"}
    assert verify(dict(tuic_cc, **{"congestion-controller": ["bad"]})) is False
    snell = {"type": "snell", "name": "n", "server": "a.com", "port": 443, "psk": "0123456789ab", "version": 6}
    assert verify(dict(snell, mode=["bad"])) is False
    assert verify(dict(snell, **{"obfs-opts": {"mode": ["bad"]}})) is False
    mieru = {"type": "mieru", "name": "n", "server": "a.com", "port": 443, "username": "u", "password": "p"}
    assert verify(dict(mieru, transport=["bad"])) is False
    assert verify(dict(mieru, multiplexing=["bad"])) is False
    assert verify(dict(mieru, **{"handshake-mode": ["bad"]})) is False
    sudoku = {"type": "sudoku", "name": "n", "server": "a.com", "port": 443, "key": "k"}
    assert verify(dict(sudoku, **{"aead-method": ["bad"]})) is False
    assert verify(dict(sudoku, **{"table-type": ["bad"]})) is False
    assert verify(dict(sudoku, multiplex=["bad"])) is False
    assert verify(dict(sudoku, **{"udp-mode": ["bad"]})) is False
    assert verify(dict(sudoku, **{"http-mask-mode": ["bad"]})) is False
    assert verify(dict(sudoku, **{"http-mask-multiplex": ["bad"]})) is False
    tuic = {"type": "tuic", "name": "n", "server": "a.com", "port": 443, "uuid": uuid, "password": "p"}
    assert verify(dict(tuic, **{"udp-relay-mode": ["bad"]})) is False
    cert = "-----BEGIN CERTIFICATE-----\nTUlJQ2VnSUpBTUlC\n-----END CERTIFICATE-----"
    ovpn = {"type": "openvpn", "name": "n", "server": "a.com", "port": 1194, "ca": cert, "username": "u"}
    assert verify(dict(ovpn, proto=["bad"])) is False
    assert verify(dict(ovpn, cipher=["bad"])) is False
    assert verify(dict(ovpn, auth=["bad"])) is False
    assert verify(dict(ovpn, **{"comp-lzo": ["bad"]})) is False
    assert verify(dict(ovpn, dev=["bad"])) is False
    assert verify(dict(ovpn, **{"tls-auth": ["bad"]})) is False
    zt = {"type": "zerotier", "name": "n", "network": "0123456789abcdef"}
    assert verify(dict(zt, **{"tcp-fallback-mode": ["bad"]})) is False

    # S5-03: server-less endpoint_key buckets by type; duplicate_key includes protocol fields
    wg_priv = base64.b64encode(b"a" * 32).decode()
    wg_pub = base64.b64encode(b"b" * 32).decode()
    wg1 = {"type": "wireguard", "name": "wg1", "private-key": wg_priv, "ip": "10.0.0.2/32", "peers": [{"public-key": wg_pub, "allowed-ips": ["0.0.0.0/0"]}]}
    wg2 = dict(wg1, name="wg2")
    assert endpoint_key(wg1) == endpoint_key(wg2) == "wireguard"
    assert proxy_exists(wg2, {endpoint_key(wg1): [wg1]}) is True
    assert endpoint_key({"type": "direct", "name": "d1"}) == "direct:d1"
    et1 = {"type": "easytier", "name": "e1", "network-name": "net"}
    et2 = {"type": "easytier", "name": "e2", "network-name": "net"}
    assert endpoint_key(et1) == endpoint_key(et2) == "easytier"
    assert proxy_exists(et2, {endpoint_key(et1): [et1]}) is True
    ts1 = {"type": "tailscale", "name": "t1", "hostname": "h1"}
    ts2 = {"type": "tailscale", "name": "t2", "hostname": "h1"}
    assert endpoint_key(ts1) == endpoint_key(ts2) == "tailscale"
    assert proxy_exists(ts2, {endpoint_key(ts1): [ts1]}) is True
    assert endpoint_key(zt) == "zerotier"
    assert proxy_exists(dict(zt, name="n2"), {endpoint_key(zt): [zt]}) is True
    assert get_verifier("ss").duplicate_key(ss) != get_verifier("ss").duplicate_key(dict(ss, cipher="aes-256-gcm"))
    assert get_verifier("ss").duplicate_key(ss) != get_verifier("ss").duplicate_key(dict(ss, plugin="obfs", **{"plugin-opts": {"mode": "tls"}}))
    assert get_verifier("vless").duplicate_key(vless) != get_verifier("vless").duplicate_key(dict(vless, network="ws"))
    assert get_verifier("vless").duplicate_key(vless) != get_verifier("vless").duplicate_key(dict(vless, flow="xtls-rprx-vision"))
    assert get_verifier("vless").duplicate_key(vless) != get_verifier("vless").duplicate_key(dict(vless, tls=True))
    assert get_verifier("vmess").duplicate_key(vmess) != get_verifier("vmess").duplicate_key(dict(vmess, cipher="aes-128-gcm"))
    assert get_verifier("vmess").duplicate_key(vmess) != get_verifier("vmess").duplicate_key(dict(vmess, network="ws"))
    assert get_verifier("trojan").duplicate_key(trojan) != get_verifier("trojan").duplicate_key(dict(trojan, network="grpc"))
    assert get_verifier("trojan").duplicate_key(trojan) != get_verifier("trojan").duplicate_key(dict(trojan, **{"ss-opts": {"enabled": True, "password": "x"}}))
    assert get_verifier("snell").duplicate_key(dict(snell, version=3)) != get_verifier("snell").duplicate_key(dict(snell, version=4))
    assert get_verifier("mieru").duplicate_key(dict(mieru, transport="TCP")) != get_verifier("mieru").duplicate_key(dict(mieru, transport="UDP"))
    assert get_verifier("mieru").duplicate_key(dict(mieru, **{"port-range": "1000-2000"})) != get_verifier("mieru").duplicate_key(dict(mieru, **{"port-range": "3000-4000"}))
    raw_b64 = base64.b64encode(b"abc").decode()
    hy_auth_str = {"type": "hysteria", "name": "h", "server": "a.com", "port": 443, "auth-str": raw_b64, "up": "10 Mbps", "down": "10 Mbps"}
    hy_auth = {"type": "hysteria", "name": "h", "server": "a.com", "port": 443, "auth": raw_b64, "up": "10 Mbps", "down": "10 Mbps"}
    assert get_verifier("hysteria").duplicate_key(hy_auth_str) != get_verifier("hysteria").duplicate_key(hy_auth)

    # S5-04: idempotent second verify() call with QuotedStr fields
    reality_node = dict(
        vless,
        tls=True,
        **{"reality-opts": {"public-key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc", "short-id": "0123abcd"}},
    )
    assert verify(reality_node) is True
    assert isinstance(reality_node["reality-opts"]["short-id"], QuotedStr)
    assert verify(reality_node) is True
    num_auth = dict(trojan, password=1234)
    assert verify(num_auth) is True and isinstance(num_auth["password"], QuotedStr)
    assert verify(num_auth) is True

    # S5-05: explicit shadow-tls-opts.password: None preserved and rejected
    assert verify(dict(vless, tls=True, **{"shadow-tls-opts": {"password": None, "version": 2}})) is False
    assert verify(dict(vless, tls=True, **{"shadow-tls-opts": {"password": None}})) is False
    x_st = dict(vless, tls=True, **{"shadow-tls-opts": {"password": "sec", "version": 2, "extra": None}})
    assert verify(x_st) is True and "extra" not in x_st["shadow-tls-opts"]
    assert verify(
        dict(
            vless,
            network="xhttp",
            **{"xhttp-opts": {"download-settings": {"tls": True, "shadow-tls-opts": {"password": None, "version": 2}}}},
        )
    ) is False

    # S5-06: nested fingerprint validation via verify_fingerprint()
    valid_fp = "AB:" * 31 + "CD"
    expected_fp = valid_fp.replace(":", "").lower()
    snell_fp = dict(snell, version=3, **{"obfs-opts": {"mode": "tls", "fingerprint": valid_fp}})
    assert verify(snell_fp) is True and snell_fp["obfs-opts"]["fingerprint"] == expected_fp
    assert verify(dict(snell, version=3, **{"obfs-opts": {"mode": "tls", "fingerprint": "f"}})) is False
    vless_st_fp = dict(vless, tls=True, **{"shadow-tls-opts": {"password": "p", "version": 2, "fingerprint": valid_fp}})
    assert verify(vless_st_fp) is True and vless_st_fp["shadow-tls-opts"]["fingerprint"] == expected_fp
    assert verify(dict(vless, tls=True, **{"shadow-tls-opts": {"password": "p", "version": 2, "fingerprint": "bad"}})) is False
    xhttp_fp = dict(vless, network="xhttp", **{"xhttp-opts": {"download-settings": {"fingerprint": valid_fp}}})
    assert verify(xhttp_fp) is True and xhttp_fp["xhttp-opts"]["download-settings"]["fingerprint"] == expected_fp
    assert verify(dict(vless, network="xhttp", **{"xhttp-opts": {"download-settings": {"fingerprint": "bad"}}})) is False
    hy2_fp = dict(hy2, **{"realm-opts": {"enable": True, "fingerprint": valid_fp}})
    assert verify(hy2_fp) is True and hy2_fp["realm-opts"]["fingerprint"] == expected_fp
    assert verify(dict(hy2, **{"realm-opts": {"enable": True, "fingerprint": "f"}})) is False

    # S5-07: >2^53 integer string keeps exact precision
    big = {"n": "9007199254740993"}
    assert ensure_integer(big, "n") is True and big["n"] == 9007199254740993
    big_int = {"n": 9007199254740993}
    assert ensure_integer(big_int, "n") is True and big_int["n"] == 9007199254740993

    # S5-08: nan/inf rejected
    gost = {"type": "gost-relay", "name": "g", "server": "a.com", "port": 443}
    assert verify(dict(gost, username=float("nan"))) is False
    assert verify(dict(gost, password=float("inf"))) is False
    assert verify(dict(ovpn, password=float("nan"))) is False
    assert verify(dict(ovpn, username=float("inf"))) is False
    assert verify(dict(wg1, **{"amnezia-wg-option": {"j1": float("nan")}})) is False
    assert verify(dict(hy2, **{"realm-opts": {"enable": True, "realm-id": float("inf")}})) is False
    # S5-02/S5-08 补充: hysteria2 password / tuic token 的非 str 与非有限数不得穿透
    assert verify(dict(hy2, password=["bad"])) is False
    assert verify(dict(hy2, password={"x": 1})) is False
    assert verify(dict(hy2, password=float("nan"))) is False
    assert verify(dict(hy2, password=float("inf"))) is False
    assert verify(dict(tuic, token=["bad"])) is False
    assert verify(dict(tuic, token=float("inf"))) is False
    assert verify(dict(tuic, token=1234)) is True

    # S5-09: normalize_server rejects control chars/whitespace, host:port, invalid IPv6
    for bad_srv in ("bad\nevil.com", "bad host.com", "example.com:443", "1:2", "[bad", "a]b"):
        assert normalize_server({"server": bad_srv}) is False
    d_v6 = {"server": "[::1]"}
    assert normalize_server(d_v6) is True and d_v6["server"] == "0000:0000:0000:0000:0000:0000:0000:0001"

    # S5-10: sudoku custom-tables + custom-table & udp-mode force without httpmask
    assert verify(dict(sudoku, **{"custom-tables": ["xpxvvpvv"], "custom-table": "zzzz"})) is False
    v2_key = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
    v2_server = base64.urlsafe_b64encode(b"s" * 32).decode().rstrip("=")
    v2 = dict(sudoku, key=v2_key, **{"server-key": v2_server, "udp-mode": "force"})
    assert verify(dict(v2)) is False
    assert verify(dict(v2, httpmask={"tls": True})) is True

    # S5-11: trojan ss-opts validates SS-2022 key
    bad_ss2022 = dict(trojan, **{"ss-opts": {"enabled": True, "method": "2022-blake3-aes-128-gcm", "password": "short"}})
    assert verify(bad_ss2022) is False
    good_key = base64.b64encode(b"k" * 16).decode()
    good_ss2022 = dict(trojan, **{"ss-opts": {"enabled": True, "method": "2022-blake3-aes-128-gcm", "password": good_key}})
    assert verify(good_ss2022) is True

    # S5-12: port 0 rejected in port ranges
    assert parse_port_ranges("0") is False
    assert parse_port_ranges("0-100") is False

    # S5-13: explicit base_dir still validates files when passed; default does no os.getcwd() I/O
    with patch("outbound.ssh.os.getcwd", side_effect=AssertionError("cwd probed")):
        assert _valid_private_key("keys/id_rsa") is True
    with tempfile.TemporaryDirectory() as td:
        assert _valid_private_key("missing.pem", base_dir=td) is False
        key_path = os.path.join(td, "id_rsa.pem")
        with open(key_path, "w", encoding="utf-8") as f:
            f.write(pem("RSA PRIVATE KEY", rsa_der))
        assert _valid_private_key("id_rsa.pem", base_dir=td) is True

    # S5-14: isascii, canonical base64, IPv6 relay, symmetric port-range whitespace
    assert parse_xhttp_range_bound("\u0661\u0662") is None
    raw32 = b"\x01" * 32
    canon32 = base64.urlsafe_b64encode(raw32).decode("ascii").rstrip("=")
    assert verify_vless_encryption(f"mlkem768x25519plus.native.1rtt.{canon32}") is True
    # Flip unused padding bit of last base64url char
    non_canon = canon32[:-1] + "B"
    assert non_canon != canon32
    assert verify_vless_encryption(f"mlkem768x25519plus.native.1rtt.{non_canon}") is False
    assert verify(dict(zt, **{"tcp-fallback-relay": "[:::]:9993"})) is False
    assert verify(dict(zt, **{"tcp-fallback-relay": "[1:2]:9993"})) is False
    assert verify(dict(zt, **{"tcp-fallback-relay": "[2001:db8::1]:9993"})) is True
    assert _valid_port_range("1000- 2000") is False
    assert _valid_port_range("1000 -2000") is False
    assert _valid_port_range("1000-2000") is True


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for fn in TESTS:
        suite.addTest(unittest.FunctionTestCase(fn))
    return suite


def main():
    failed = []
    for fn in TESTS:
        try:
            fn()
            print(f"  PASS {fn.__name__}")
        except Exception as e:
            failed.append((fn.__name__, e))
            print(f"  FAIL {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(TESTS) - len(failed)}/{len(TESTS)} passed")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
