# -*- coding: utf-8 -*-

# @Author  : wzdnzd
# @Time    : 2022-07-15

import base64
import concurrent.futures
import json
import os
import random
import re
import socket
import ssl
import string
import threading
import time
import traceback
import urllib
import urllib.parse
import urllib.request
from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
from http.client import HTTPException, HTTPMessage, HTTPResponse
from urllib.request import Request

import mailtm
import pool_helpers
import renewal
import utils
import yaml
from config.models import NodeInput
from logger import logger
from outbound import verify

import subconverter
from clash import is_mihomo

_BLOCKED_LOCK = threading.Lock()
_SUBCONVERTER_LOCK = threading.Lock()
_HARD_BLOCK_KEYWORDS = (
    "本站已关闭",
    "关闭注册",
    "人机验证未通过",
    "图形验证码不正确",
    "Just a moment",
    "请将浏览器升级到最新版本",
    "非法注册链接",
)


def _record_blocked_domain(domain: str, reason: str = "") -> None:
    dom = pool_helpers.normalize_domain(domain)
    if not dom:
        return
    try:
        data_dir = os.path.join(PATH, "data")
        os.makedirs(data_dir, exist_ok=True)
        path = os.path.join(data_dir, "blocked-domains.txt")
        with _BLOCKED_LOCK:
            blocked = pool_helpers.load_blocked_map(path)
            if dom not in blocked:
                blocked[dom] = pool_helpers.today_str()
                pool_helpers.save_blocked_map(path, blocked)
    except Exception:
        pass


_SUBS_LOCK = threading.Lock()


def _record_extra_subscribe(url: str) -> None:
    u = (url or "").strip()
    if not u.startswith(("http://", "https://")):
        return
    try:
        data_dir = os.path.join(PATH, "data")
        os.makedirs(data_dir, exist_ok=True)
        path = os.path.join(data_dir, "subscribes-extra.txt")
        with _SUBS_LOCK:
            existing = set()
            if os.path.exists(path):
                with open(path, "r", encoding="utf8") as f:
                    existing = {ln.strip() for ln in f if ln.strip()}
            if u not in existing:
                with open(path, "a", encoding="utf8") as f:
                    f.write(f"{u}\n")
    except Exception:
        pass


def _is_hard_block_message(msg: str) -> bool:
    if not msg:
        return False
    low = msg.lower()
    return any(kw.lower() in low for kw in _HARD_BLOCK_KEYWORDS)


EMAILS_DOMAINS = [
    "gmail.com",
    "outlook.com",
    "163.com",
    "126.com",
    "sina.com",
    "hotmail.com",
    "qq.com",
    "foxmail.com",
    "yahoo.com",
]

PATH = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))

# 重命名分隔符
RENAME_SEPARATOR = "#@&#@"

# 重命名正则表达式组分隔符
RENAME_GROUP_SEPARATOR = "`"

# 生成随机字符串时候选字符
LETTERS = set(string.ascii_letters + string.digits)

# 常见非标准 API 前缀
ANOTHER_API_PREFIX = "/api?scheme="

# 标记数字位数
# SUFFIX_BITS = 2


class Category(Enum):
    # 远程订阅
    HTTP = 1

    # 本地文件
    FILE = 2

    # 单个节点链接
    LINK = 3


class _AirportSafeLoader(yaml.SafeLoader):
    pass


# deal with !<str> without mutating global yaml.SafeLoader / yaml.FullLoader
def str_constructor(loader: yaml.Loader, node: yaml.Node) -> str:
    return str(loader.construct_scalar(node))


_AirportSafeLoader.add_constructor("str", str_constructor)
_AirportSafeLoader.add_multi_constructor("str", lambda loader, suffix, node: str(node.value))

_UNQUOTED_IPV6 = re.compile(
    r"(?im)(?P<pre>(?:^|[\s,{])(?:server|ip|ipv6)\s*:\s*)" r'(?P<val>(?![\'"])\S*:\S*)' r"(?P<post>\s*(?:,|\}|$|\n|#))"
)


def quote_unquoted_ipv6(document: str) -> str:
    if not document:
        return ""

    def replacer(match: re.Match[str]) -> str:
        return f'{match.group("pre")}"{match.group("val")}"{match.group("post")}'

    return _UNQUOTED_IPV6.sub(replacer, document)


def lookup(name: str) -> Category:
    name = utils.trim(name)
    for item in Category:
        if item.name.lower() == name.lower():
            return item

    return Category.HTTP


@dataclass
class RegisterRequire:
    # 是否需要验证邮箱
    verify: bool

    # 是否需要邀请码
    invite: bool

    # 是否包含验证码
    recaptcha: bool

    # 邮箱域名白名单
    whitelist: list = field(default_factory=list)

    # 是否是 sspanel 面板
    sspanel: bool = False

    # 接口地址前缀
    api_prefix: str = ""


class NoRedirHandler(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req: Request, fp: HTTPResponse, code: int, msg: str, headers: HTTPMessage) -> HTTPResponse:
        return fp

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


def issspanel(domain: str) -> bool:
    def sniff(url: str) -> int:
        if utils.isblank(url):
            return -1

        try:
            allowed, _ = utils._validate_url_with_retry(url)
            if not allowed:
                return -2
            request = urllib.request.Request(url=url, headers={"User-Agent": utils.USER_AGENT}, method="GET")
            with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                return response.getcode()
        except urllib.error.HTTPError as e:
            code = e.code
            try:
                e.close()
            except Exception:
                pass
            return code
        except Exception:
            return -2

    return (
        False
        if (
            sniff(url=f"{domain}/api/v1/passport/auth/login") == 200
            or sniff(url=f"{domain}/api?scheme=passport/auth/login") == 200
        )
        else sniff(url=f"{domain}/auth/login") == 200
    )



def _is_json_object(value: object) -> bool:
    text = utils.trim(value).lstrip("\ufeff")
    return text.startswith("{") and text.endswith("}")


def _bool_flag(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _normalize_whitelist(items: object) -> list[str]:
    if isinstance(items, str):
        items = [items]
    if not isinstance(items, (list, tuple, set)):
        return []
    result = []
    for item in items:
        if isinstance(item, str):
            value = item.strip().lstrip(".").lower()
            if value:
                result.append(value)
    return list(dict.fromkeys(result))

class AirPort:
    def __init__(
        self,
        name: str,
        site: str,
        nodes: NodeInput | None = None,
        rename: str = "",
        exclude: str = "",
        include: str = "",
        check_alive: bool = True,
        coupon: str = "",
        api_prefix: str = "/api/v1/",
    ) -> None:
        if site.endswith("/"):
            site = site[: len(site) - 1]

        self.api_prefix = utils.get_subpath(api_prefix)
        self.nodes = nodes if isinstance(nodes, NodeInput) else NodeInput()
        subs = self.nodes.subscribe_list()
        sub = subs[0] if subs else ""
        if sub:
            if sub.startswith(utils.FILEPATH_PROTOCAL):
                ref = sub[8:]
            else:
                ref = utils.extract_domain(sub, include_protocal=True)

            self.fetch = ""
            self.ref = ref
            self.reg = ""
            self.registed = True
            self.send_email = ""
        else:
            self.registed = False
            self.ref = site
            self._rebuild_endpoints()
        self.name = name
        self.rename = rename
        self.exclude = exclude
        self.include = include
        self.check_alive = check_alive
        self.coupon = "" if utils.isblank(coupon) else coupon
        self.headers = {
            "User-Agent": utils.USER_AGENT,
            "Referer": self.ref + "/",
            "Origin": self.ref,
            "Host": utils.extract_domain(self.ref),
        }
        self.username = ""
        self.password = ""
        self.available = True

    def _rebuild_endpoints(self, reg_url: str | None = None) -> None:
        self.fetch = f"{self.ref}{self.api_prefix}user/server/fetch"
        self.send_email = f"{self.ref}{self.api_prefix}passport/comm/sendEmailVerify"
        self.reg = reg_url or f"{self.ref}{self.api_prefix}passport/auth/register"

    @staticmethod
    def get_register_require(
        domain: str,
        proxy: str = "",
        default: bool = True,
        api_prefix: str = "",
    ) -> RegisterRequire:
        domain = utils.extract_domain(url=domain, include_protocal=True)
        if not domain:
            return RegisterRequire(verify=default, invite=default, recaptcha=default)

        api_prefix = utils.trim(api_prefix)
        subpath = utils.get_subpath(api_prefix)
        prefixes = [api_prefix]
        if not api_prefix or subpath != ANOTHER_API_PREFIX:
            prefixes.append(ANOTHER_API_PREFIX)

        for idx, candidate in enumerate(prefixes):
            content = utils.http_get(
                url=f"{domain}{candidate}guest/comm/config",
                retry=2,
                proxy=proxy,
            )
            content = utils.trim(content).lstrip("\ufeff")
            payload = None
            if content.startswith("{") and content.endswith("}"):
                try:
                    parsed = json.loads(content)
                    if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict):
                        payload = parsed
                except Exception:
                    payload = None
            if payload is None:
                if idx + 1 < len(prefixes):
                    logger.debug(f"[QueryError] try to explore another register require, domain: {domain}")
                continue
            data = payload["data"]
            need_verify = _bool_flag(data.get("is_email_verify", 0))
            invite_force = _bool_flag(data.get("is_invite_force", 0))
            recaptcha = _bool_flag(data.get("is_recaptcha", 0))
            whitelist = _normalize_whitelist(data.get("email_whitelist_suffix", []))
            return RegisterRequire(
                verify=need_verify,
                invite=invite_force,
                recaptcha=recaptcha,
                whitelist=whitelist,
                api_prefix=candidate,
            )

        logger.debug(f"[QueryError] cannot get register require, domain: {domain}")
        return RegisterRequire(verify=default, invite=default, recaptcha=default)

    def sen_email_verify(self, email: str, retry: int = 3) -> bool:
        if not email.strip() or retry <= 0:
            return False
        params = {"email": email.strip()}

        data = urllib.parse.urlencode(params).encode(encoding="UTF8")
        headers = deepcopy(self.headers)

        headers["Content-Type"] = "application/x-www-form-urlencoded"
        if self.api_prefix == ANOTHER_API_PREFIX:
            headers["Content-Type"] = "application/json"
            data = json.dumps(params).encode(encoding="UTF8")

        try:
            request = urllib.request.Request(self.send_email, data=data, headers=headers, method="POST")
            with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                if not response or response.getcode() != 200:
                    return False
                payload = json.loads(utils.read_response_limited(response, 2 * 1024 * 1024))
            return _bool_flag(payload.get("data", False) if isinstance(payload, dict) else False)
        except urllib.error.HTTPError as e:
            try:
                e.close()
            except Exception:
                pass
            return False
        except Exception:
            return self.sen_email_verify(email=email, retry=retry - 1)

    def register(
        self, email: str, password: str, email_code: str = None, invite_code: str = None, retry: int = 3
    ) -> tuple[str, str]:
        if retry <= 0:
            logger.info(f"achieved max retry when register, domain: {self.ref}")
            return "", ""

        if not password:
            password = utils.random_chars(random.randint(10, 16), punctuation=False)

        params = {
            "email": email,
            "password": password,
        }
        if utils.trim(invite_code):
            params["invite_code"] = utils.trim(invite_code)
        if utils.trim(email_code):
            params["email_code"] = utils.trim(email_code)

        data = urllib.parse.urlencode(params).encode(encoding="UTF8")
        headers = deepcopy(self.headers)
        headers["Content-Type"] = "application/x-www-form-urlencoded"

        if self.api_prefix == ANOTHER_API_PREFIX:
            headers["Content-Type"] = "application/json"
            data = json.dumps(params).encode(encoding="UTF8")

        try:
            request = urllib.request.Request(self.reg, data=data, headers=headers, method="POST")
            with utils.safe_urlopen(request, timeout=12, context=utils.CTX) as response:
                code = 400 if not response else response.getcode()
                if code != 200:
                    logger.error(f"[RegisterError] request error when register, domain: {self.ref}, code={code}")
                    return "", ""

                self.username = email
                self.password = password

                cookies = utils.extract_cookie(utils.set_cookie_headers(response))  # B8: 全部 Set-Cookie 头
                body_raw = utils.read_response_limited(response, 2 * 1024 * 1024)
            try:
                payload = json.loads(body_raw)
                data = payload.get("data", {}) if isinstance(payload, dict) else {}
            except Exception:
                data = {}
            token, authorization = "", ""
            if isinstance(data, dict):
                token = data.get("token", "")
                authorization = data.get("auth_data", "")
            if not authorization and token:
                authorization = token

            # 先判断是否存在免费套餐，如果存在则购买
            ordered = self.order_plan(
                email=email,
                password=password,
                cookies=cookies,
                authorization=authorization,
            )
            self._last_order_ok = ordered

            subscribe_info = renewal.get_subscribe_info(
                domain=self.ref,
                cookies=cookies,
                authorization=authorization,
                api_prefix=self.api_prefix,
            )
            new_sub = ""
            if subscribe_info and subscribe_info.sub_url:
                new_sub = subscribe_info.sub_url
            elif token:
                subpath = utils.get_subpath(self.api_prefix)
                new_sub = f"{self.ref}{subpath}client/subscribe?token={token}"
            else:
                logger.error(f"[RegisterError] cannot get token when register, domain: {self.ref}")

            if new_sub:
                self._last_register_sub = new_sub
                if ordered:
                    _record_extra_subscribe(new_sub)
                if not self.nodes.subscribe_list():
                    self.nodes.subscribe = new_sub

            return cookies, authorization
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf8", errors="ignore")[:160].replace("\n", " ")
            except Exception:
                pass
            finally:
                try:
                    e.close()
                except Exception:
                    pass
            decoded_body = body
            if "\\u" in body:
                try:
                    decoded_body = re.sub(
                        r"\\u([0-9a-fA-F]{4})",
                        lambda m: chr(int(m.group(1), 16)),
                        body,
                    )
                except Exception:
                    decoded_body = body
            logger.warning(f"[RegisterError] HTTP {e.code}, domain: {self.ref}, msg: {utils.redact_text(body)}")
            if e.code in (301, 302, 307, 308) and retry > 1:
                loc = (e.headers.get("Location") if e.headers else "") or ""
                if loc:
                    new_reg = urllib.parse.urljoin(self.reg, loc.strip())
                    if new_reg.startswith(("http://", "https://")) and new_reg != self.reg:
                        from urlvalidator import check_url_safety

                        allowed, reason = check_url_safety(new_reg)
                        if not allowed:
                            logger.warning(
                                f"[RegisterRedirect] blocked unsafe redirect ({reason}): {utils.mask(new_reg)}"
                            )
                            return "", ""
                        old_origin = utils._url_origin(self.reg)
                        new_origin = utils._url_origin(new_reg)
                        if old_origin != new_origin:
                            logger.warning(
                                f"[RegisterRedirect] refusing cross-origin/downgrade credential replay: {utils.mask(self.reg)} -> {utils.mask(new_reg)}"
                            )
                            return "", ""
                        self.reg = new_reg
                        new_ref = utils.extract_domain(new_reg, include_protocal=True)
                        if new_ref:
                            self.ref = new_ref
                            if "/api?scheme=" in new_reg:
                                self.api_prefix = "/api?scheme="
                            else:
                                marker = "/passport/auth/register"
                                if marker in new_reg:
                                    prefix_path = new_reg.split(marker, maxsplit=1)[0]
                                    derived = prefix_path[len(self.ref) :] if prefix_path.startswith(self.ref) else ""
                                    self.api_prefix = derived if derived.endswith("/") else derived + "/"
                                    if not derived:
                                        self.api_prefix = "/"
                                else:
                                    path = urllib.parse.urlparse(new_reg).path
                                    for suffix in ("/passport/auth/register", "/auth/register", "/register"):
                                        if path.endswith(suffix):
                                            prefix = path[: -len(suffix)]
                                            self.api_prefix = (
                                                prefix + "/" if prefix and not prefix.endswith("/") else (prefix or "/")
                                            )
                                            break
                                    else:
                                        self.api_prefix = "/"
                            self._rebuild_endpoints(reg_url=new_reg)
                            self.headers["Referer"] = self.ref + "/"
                            self.headers["Origin"] = self.ref
                            _rp = urllib.parse.urlparse(self.ref)
                            self.headers["Host"] = _rp.netloc or utils.extract_domain(self.ref)
                        logger.info(f"[RegisterRedirect] HTTP {e.code} -> {new_reg}")
                        return self.register(email, password, email_code, invite_code, retry - 1)
            if _is_hard_block_message(decoded_body):
                _record_blocked_domain(self.ref, decoded_body[:60])
                return "", ""
            if 400 <= e.code < 500 and e.code not in (408, 429):
                return "", ""
            return self.register(email, password, email_code, invite_code, retry - 1)
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError, HTTPException) as e:
            logger.warning(f"[RegisterError] {type(e).__name__}: {str(e)[:120]}, domain: {self.ref}")
            return self.register(email, password, email_code, invite_code, retry - 1)
        except Exception as e:
            logger.warning(f"[RegisterError] {type(e).__name__}: {str(e)[:120]}, domain: {self.ref}")
            return "", ""

    def _plan_fetch_ok(self, cookies: str, authorization: str, retry: int) -> bool:
        if not cookies and not authorization:
            return False
        if not utils.isblank(self.coupon):
            return False
        url = f"{self.ref}{utils.get_subpath(self.api_prefix)}user/plan/fetch"
        headers = renewal.generate_headers(domain=self.ref, cookies=cookies, authorization=authorization)
        content = utils.http_get(url=url, headers=headers, retry=retry)
        if not content:
            return False
        try:
            payload = json.loads(content)
        except Exception:
            return False
        if not isinstance(payload, dict):
            return False
        data = payload.get("data")
        if not isinstance(data, list) or not data:
            return False
        packages = getattr(renewal, "PACKAGE_DURATION_ORDER", None) or getattr(renewal, "PACKAGES", ())
        for plan in data:
            if not isinstance(plan, dict):
                continue
            planid = plan.get("id", -1)
            for package in packages:
                price = plan.get(package, None)
                try:
                    if renewal.isfree(planid=str(planid), package=package, price=price, discount=None):
                        return False
                except Exception:
                    continue
        return True

    def order_plan(
        self,
        email: str,
        password: str,
        cookies: str = "",
        authorization: str = "",
        retry: int = 3,
    ) -> bool:
        jsonify = self.api_prefix == ANOTHER_API_PREFIX
        plan = renewal.get_free_plan(
            domain=self.ref,
            cookies=cookies,
            authorization=authorization,
            retry=retry,
            coupon=self.coupon,
            api_prefix=self.api_prefix,
            jsonify=jsonify,
        )

        if not plan:
            if self._plan_fetch_ok(cookies=cookies, authorization=authorization, retry=retry):
                logger.info(f"not exists free plan, domain: {self.ref}")
                _record_blocked_domain(self.ref, "no_free_plan")
            else:
                logger.warning(f"failed to fetch free plans due to transient error, skip cooldown, domain: {self.ref}")
            return False
        else:
            logger.info(f"found free plan, domain: {self.ref}, plan: {plan}")

        methods = renewal.get_payment_method(
            domain=self.ref,
            cookies=cookies,
            authorization=authorization,
            api_prefix=self.api_prefix,
        )

        method = random.choice(methods) if methods else 1
        params = {
            "email": email,
            "passwd": password,
            "package": plan.package,
            "plan_id": plan.plan_id,
            "method": method,
            "coupon_code": self.coupon,
            "api_prefix": self.api_prefix,
            "jsonify": jsonify,
        }

        success = renewal.flow(
            domain=self.ref,
            params=params,
            reset=False,
            cookies=cookies,
            authorization=authorization,
        )

        if success and (plan.renew or plan.reset):
            logger.info(f"[RegisterSuccess] register successed, domain: {self.ref}")

        return success

    def fetch_unused(self, cookies: str, auth: str = "", rate: float = 3.0) -> list[dict[str, object]]:
        if (not cookies and not auth) or "" == self.fetch.strip():
            return []

        if cookies:
            self.headers["Cookie"] = cookies.strip()
        if auth:
            self.headers["authorization"] = auth.strip()
        try:
            proxies = []
            request = urllib.request.Request(self.fetch, headers=self.headers)
            with utils.safe_urlopen(request, timeout=5, context=utils.CTX) as response:
                if response.getcode() != 200:
                    return proxies
                datas = json.loads(utils.read_response_limited(response, 2 * 1024 * 1024))["data"]
            for item in datas:
                if float(item.get("rate", "1.0")) > rate:
                    proxies.append(item.get("name"))

            return proxies
        except Exception:
            return []

    def get_subscribe(
        self,
        retry: int,
        rr: RegisterRequire = None,
        allow_gmail_alias: bool = False,
        skip_captcha: bool = False,
        invite_code: str = None,
    ) -> tuple[str, str]:
        if self.registed:
            return "", ""

        invite_code = utils.trim(invite_code)
        rr = (
            rr
            if rr is not None
            else self.get_register_require(
                domain=self.ref,
                default=False,
                api_prefix=self.api_prefix,
            )
        )

        whitelist = _normalize_whitelist(rr.whitelist)
        rr.whitelist = whitelist

        # 需要邀请码或者强制验证
        if (
            (rr.invite and not invite_code)
            or (skip_captcha and rr.recaptcha)
            or (whitelist and rr.verify and (not allow_gmail_alias or "gmail.com" not in whitelist))
        ):
            self.available = False
            return "", ""

        # API地址前缀
        new_prefix = rr.api_prefix or self.api_prefix
        if new_prefix != self.api_prefix:
            self.api_prefix = new_prefix
            self._rebuild_endpoints()

        register_all = os.environ.get("REGISTER_ALL_MAILBOXES", "1").strip() not in ("0", "false", "False")

        if not rr.verify:
            email_suffixs = [
                item.strip()
                for item in dict.fromkeys(whitelist if whitelist else EMAILS_DOMAINS)
                if isinstance(item, str) and item.strip()
            ]
            target_count = min(len(email_suffixs), 5) if register_all else 1
            chosen = email_suffixs[:target_count] if register_all else [random.choice(email_suffixs)]
            first_cred = ("", "")
            for email_domain in chosen:
                if not email_domain:
                    continue
                email = f"{utils.random_chars(length=random.randint(6, 10), punctuation=False)}@{email_domain}"
                password = utils.random_chars(length=random.randint(10, 16), punctuation=False)
                self._last_order_ok = False
                self._last_register_sub = ""
                ck, auth = self.register(email=email, password=password, invite_code=invite_code, retry=retry)
                if ck or auth or self._last_register_sub:
                    if not (first_cred[0] or first_cred[1]):
                        first_cred = (ck, auth)
                    if not self._last_order_ok:
                        break  # 无免费套餐则立即止损，不再继续多开
                else:
                    break  # 首次失败（关闭注册/人机验证/网络错误）不盲目继续
            return first_cred
        else:
            only_gmail = True if rr.whitelist and rr.verify else False
            candidates = mailtm.create_candidates(only_gmail=only_gmail)
            mailbox_list = candidates if register_all else candidates[:3]
            first_cred = ("", "")
            for mailbox in mailbox_list:
                try:
                    account = mailbox.get_account()
                    if not account:
                        logger.warning(f"cannot create temp email via {mailbox.api_address}, site: {self.ref}")
                        continue

                    message = None
                    deleted = False
                    stop_event = threading.Event()
                    box_result: list[object] = [None]
                    poll_interval = random.randint(1, 2)

                    def _monitor_worker() -> None:
                        try:
                            box_result[0] = mailbox.monitor_account(
                                account, 40, poll_interval, stop_event=stop_event
                            )
                        except TypeError:
                            box_result[0] = mailbox.monitor_account(account, 40, poll_interval)
                        except Exception:
                            box_result[0] = None

                    starttime = time.time()
                    worker = threading.Thread(target=_monitor_worker, daemon=True)
                    try:
                        worker.start()
                        success = self.sen_email_verify(email=account.address, retry=2)
                        if not success:
                            stop_event.set()
                            continue
                        worker.join(timeout=40)
                        if worker.is_alive():
                            stop_event.set()
                            logger.error(
                                f"receiving mail timeout, site: {self.ref}, address: {mailbox.api_address}, email: {account.address}"
                            )
                        else:
                            message = box_result[0]
                            logger.debug(
                                f"email has been received, domain: {self.ref}\tcost: {int(time.time() - starttime)}s"
                            )
                    finally:
                        stop_event.set()
                        if not message and not deleted:
                            deleted = True
                            try:
                                mailbox.delete_account(account=account)
                            except Exception:
                                pass

                    if not message:
                        continue

                    # 优先从纯文本/清洗后 HTML 中提取 6 位验证码（兼容中文/英文 HTML 邮件模板）
                    raw_mail_text = message.text or message.html or ""
                    mask = (
                        mailbox.extract_mask(raw_mail_text)
                        or mailbox.extract_mask(raw_mail_text, r"(?:验证码|code|OTP|verify)[^\d]{0,24}([0-9]{6})(?!\d)")
                        or mailbox.extract_mask(raw_mail_text, r"[：:\s]+([0-9]{6})(?!\d)")
                        or mailbox.extract_mask(raw_mail_text, r"(?<![#\d])([0-9]{6})(?!\d)")
                    )
                    if not deleted:
                        deleted = True
                        mailbox.delete_account(account=account)
                    if not mask:
                        logger.error(f"cannot fetch mask, url: {self.ref}, message: {raw_mail_text[:300]}")
                        continue

                    self._last_order_ok = False
                    self._last_register_sub = ""
                    ck, auth = self.register(
                        email=account.address,
                        password=account.password or utils.random_chars(random.randint(10, 16), punctuation=False),
                        email_code=mask,
                        invite_code=invite_code,
                        retry=retry,
                    )
                    if ck or auth or self._last_register_sub:
                        if not (first_cred[0] or first_cred[1]):
                            first_cred = (ck, auth)
                        if not register_all or not self._last_order_ok:
                            return first_cred
                except Exception as e:
                    logger.warning(f"temp email flow failed via {mailbox.api_address}, site: {self.ref}, err: {str(e)[:100]}")
                    continue
            return first_cred

    def _fetch_text(self, url: str, retry: int) -> str:
        url = utils.trim(url)
        if not url:
            return ""
        limit = 15 * 1024 * 1024
        if url.startswith(utils.FILEPATH_PROTOCAL):
            file = url[len(utils.FILEPATH_PROTOCAL) :]
            if not os.path.exists(file) or not os.path.isfile(file):
                logger.error(f"[ParseError] file: {file} not found")
                return ""
            try:
                with open(file, "rb") as reader:
                    raw = reader.read(limit)
            except OSError as e:
                logger.error(f"[ParseError] cannot read file: {file}, error: {e}")
                return ""
            for encoding in ("utf-8-sig", "gb18030"):
                try:
                    return raw.decode(encoding)
                except UnicodeDecodeError:
                    continue
            return raw.decode("utf-8", errors="replace")

        client = f"{utils.USER_AGENT}; Clash.Meta; Mihomo; Shadowrocket;"
        headers = {**utils.DEFAULT_HTTP_HEADERS, "User-Agent": client}
        trace = os.environ.get("TRACE_ENABLE", "false").lower() in ["true", "1"]
        attempts = max(1, retry)
        for attempt in range(attempts):
            try:
                from crawl.helpers import decompress_limited, read_response_limited

                request = urllib.request.Request(url=url, headers=headers)
                deadline = time.monotonic() + 120
                with utils.safe_urlopen(request, timeout=120, context=utils.CTX) as response:
                    if response.getcode() != 200:
                        return ""
                    raw = read_response_limited(response, limit, deadline=deadline)
                    encoding = response.getheader("Content-Encoding") or ""
                    decoded, status = decompress_limited(raw, encoding, limit)
                    if status == "invalid":
                        from crawl.helpers import _looks_like_subscription

                        if _looks_like_subscription(raw) != "yes":
                            return ""
                        decoded = raw
                    elif status == "plain":
                        logger.warning(f"brotli decoder unavailable; skipping br response: {utils.mask(url=url)}")
                        return ""
                    return decoded.decode("utf-8", errors="ignore")[:limit].strip()
            except urllib.error.HTTPError as e:
                try:
                    e.close()
                except Exception:
                    pass
                if not (e.code in (408, 429) or 500 <= e.code < 600):
                    return ""
            except urllib.error.URLError as e:
                message = str(e)
                if "SSRF blocked" in message or "unsafe" in message.lower():
                    return ""
            except (socket.timeout, TimeoutError, ConnectionError, ssl.SSLError, OSError, HTTPException):
                pass
            except Exception as e:
                if trace:
                    logger.error(f"request failed, url: {utils.hide(url=url)}, error: {type(e).__name__}")
                return ""
            if attempt + 1 < attempts:
                time.sleep(1)
        return ""

    def parse(
        self,
        cookie: str,
        auth: str,
        retry: int,
        rate: float,
        bin_name: str,
        require_tls: bool = False,
        udp: bool = True,
        ignore_exclude: bool = False,
        special_protocols: bool = False,
        nodes: NodeInput | None = None,
    ) -> list[dict[str, object]]:
        source = nodes if isinstance(nodes, NodeInput) else self.nodes
        collected = []
        chars = utils.random_chars(length=3, punctuation=False)
        artifact = f"{self.name}-{chars}"

        for index, url in enumerate(source.subscribe_list()):
            text = self._fetch_text(url, retry)
            if not text or (
                text.startswith("{") and text.endswith("}") and not re.search(r'"outbounds":', text, flags=re.I)
            ):
                logger.error(f"[ParseError] cannot found any proxies, subscribe: {utils.mask(url=url)}")
                continue
            # B13: 记录每个节点实际来自哪个订阅 URL, 多订阅来源时 item["sub"] 不再全部指向第一个
            for _it in self.decode(
                text=text,
                artifact=f"{artifact}-sub-{index}",
                program=bin_name,
                ignore=ignore_exclude,
                special=special_protocols,
                do_verify=False,  # decode-only; network probing is handled downstream by Mihomo
            ):
                if isinstance(_it, dict):
                    _it["_source_sub"] = url
                collected.append(_it)

        if source.uris:
            collected.extend(
                self.decode(
                    text="\n".join(source.uris),
                    artifact=f"{artifact}-uri",
                    program=bin_name,
                    ignore=ignore_exclude,
                    special=special_protocols,
                    do_verify=False,  # decode-only; network probing is handled downstream by Mihomo
                )
            )

        collected.extend([item for item in source.proxies if isinstance(item, dict)])
        if not collected:
            if source.empty():
                logger.error(f"[ParseError] cannot found any proxies because node input is empty, domain: {self.ref}")
            return []

        mihomo_mode = is_mihomo()
        parsed = [item for item in collected if verify(item, is_mihomo=mihomo_mode)]
        if not parsed:
            logger.info(f"cannot found any proxy, domain: {self.ref}")
            return []

        proxies = []
        unused_nodes = self.fetch_unused(cookie, auth, rate) if cookie or auth else []
        subscribe_url = source.subscribe_list()[0] if source.subscribe_list() else ""
        for item in parsed:
            name = item.get("name", "")
            if utils.isblank(name) or name in unused_nodes:
                continue

            if re.match(r"^JMS-\d+@[a-zA-Z0-9.]+:\d+$", name, flags=re.I):
                server = name.split("@", maxsplit=1)[1]
                hostname = utils.trim(server.split(":", maxsplit=1)[0]).lower()
                if re.match(r"^(\d+\.){3}\d+$", item.get("server", ""), flags=re.I):
                    item["server"] = hostname

            try:
                if self.include and not re.search(self.include, name, re.I):
                    continue
                if self.exclude and re.search(self.exclude, name, re.I):
                    continue
            except Exception:
                logger.error(
                    f"filter proxies error, maybe include or exclude regex exists problems, include: {self.include}\texclude: {self.exclude}"
                )

            try:
                if self.rename:
                    pattern_groups = self.rename.split(RENAME_GROUP_SEPARATOR)
                    for group in pattern_groups:
                        rename_regex = utils.trim(group)
                        if not rename_regex:
                            continue
                        if RENAME_SEPARATOR in rename_regex:
                            words = rename_regex.split(RENAME_SEPARATOR, maxsplit=1)
                            old = words[0].strip()
                            new = words[1].strip()
                            if old:
                                name = re.sub(old, new, name, flags=re.I)
                        else:
                            name = re.sub(rename_regex, "", name, flags=re.I)

                regex = r"(?:https?://)?(?:[a-zA-Z0-9\u4e00-\u9fa5\-]+\.)+[a-zA-Z\u4e00-\u9fa5]{2,}"
                name = re.sub(regex, "", name, flags=re.I)
            except Exception:
                logger.error(
                    f"rename error, name: {name},\trename: {self.rename}\tseparator: {RENAME_SEPARATOR}\tdomain: {self.ref}"
                )

            name = re.sub(
                r"\[[^\[]*\]|[（\(][^（\(]*[\)）]|{[^{]*}|<[^<]*>|【[^【]*】|「[^「]*」|[^a-zA-Z0-9\u4e00-\u9fa5_×\.\-|\s]",
                " ",
                name,
                flags=re.I,
            ).strip()

            name = (
                re.sub(r"\s+|\r|\n|\\r|\\n", " ", name, flags=re.I)
                .replace("_", "-")
                .replace("+", "-")
                .strip(r"""!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~ """)
            )
            name = re.sub(r"((\s+)?-(\s+)?)+", "-", name)
            if not name:
                prefix = f"{self.name[0]}{self.name[-1]}" if self.name else "ST"
                name = f"{prefix}-{''.join(random.sample(string.ascii_uppercase, 3))}"

            if len(name) > 30:
                i, j, k, n = 10, 4, 4, len(name)
                alphabets = [x for x in name[i : n - j] if x in LETTERS]
                if len(alphabets) > k:
                    abbreviation = "".join(random.sample(alphabets, k)).strip()
                else:
                    abbreviation = "".join(alphabets)
                name = f"{name[:i].strip()}-{abbreviation}-{name[-j:].strip()}"

            name = re.sub(r"\s+(\d+)[\s_\-\|]+([A-Za-z])\b", r"-\1\2", name)
            item["name"] = re.sub(r"(-\d+[A-Za-z])+$", "", name).upper()
            item["sub"] = item.pop("_source_sub", "") or subscribe_url
            item["liveness"] = self.check_alive

            if require_tls:
                if "skip-cert-verify" in item:
                    item["skip-cert-verify"] = False
                if "tls" in item:
                    item["tls"] = True

            if udp and "udp" not in item:
                if item.get("type", "") != "snell":
                    item["udp"] = True
                else:
                    # B13: version 为非数字字符串时按 1 处理, 不再抛 ValueError 冒泡出 parse
                    try:
                        _snell_ver = int(item.get("version", 1))
                    except (TypeError, ValueError):
                        _snell_ver = 1
                    if _snell_ver == 3:
                        item["udp"] = True

            proxies.append(item)

        return proxies

    @staticmethod
    def check_protocol(link: str) -> bool:
        text = utils.trim(link).replace("\r", "")
        if re.match(
            r"^(vmess|trojan|ss|ssr|vless|hysteria|hysteria2|hy2|tuic|snell|anytls|socks5)://\S{10,}",
            text,
            flags=re.I,
        ):
            return True
        if re.match(r"^(?:https?|ssh)://\S{10,}", text, flags=re.I):
            return bool(
                re.match(r"^(?:https?|ssh)://[^/\s]*@", text, flags=re.I)
                or re.match(r"^(?:https?|ssh)://[^/\s]+:\d{1,5}(?:[/?#]|$)", text, flags=re.I)
            )
        return False

    @staticmethod
    def decode(
        text: str,
        program: str,
        artifact: str = "",
        ignore: bool = False,
        special: bool = False,
        throw: bool = False,
        use_subconverter: bool = True,
        do_verify: bool = True,
    ) -> list[dict[str, object]]:
        def clean_text(document: str) -> str:
            document = utils.trim(text=document)
            if not document:
                return ""

            url_decode = lambda m: (
                f'"name": "{urllib.parse.unquote(m.group(1))}",'
                if m and m.group(1)
                else f'"name": "{utils.random_chars(6)}",'
            )
            document = re.sub(r'"name":(?:\s+)?"(%[^"\r\n]*)",', url_decode, document, flags=re.I)

            add_quote = lambda m: f"- '{m.group(1)}'" if m and m.group(1) else f"- '{utils.random_chars(6)}'"
            document = re.sub(r'-\s+("?%[^"\r\n]*"?)', add_quote, document, flags=re.I)

            return document

        def load_nodes(document: str) -> list[dict[str, object]]:
            document = quote_unquoted_ipv6(clean_text(document))
            if not document:
                return []

            loaded = None
            try:
                loaded = yaml.load(document, Loader=_AirportSafeLoader)
            except yaml.YAMLError as e:
                if throw:
                    raise e
                logger.error(f"cannot load yaml file, artifact: {artifact}, error: {type(e).__name__}")
                return []
            except Exception as e:
                if throw:
                    raise e
                logger.error(f"cannot load yaml file, artifact: {artifact}, error: {type(e).__name__}")
                return []

            if not isinstance(loaded, dict):
                return []
            proxies = loaded.get("proxies", [])
            return proxies if isinstance(proxies, list) else []

        def safe_remove(path: str) -> None:
            # B13: 删除失败/文件已被清理时不再抛 FileNotFoundError
            try:
                if path and os.path.exists(path):
                    os.remove(path)
            except OSError:
                pass

        text, nodes = utils.trim(text=text), []
        if not text:
            return []

        is_b64encode = utils.isb64encode(text)
        is_json = text.startswith("{") and text.endswith("}")
        is_yaml = re.search(r"^proxies:([\s\r\n]+)?$", text, flags=re.MULTILINE) is not None
        if use_subconverter or is_b64encode or is_json or not is_yaml:
            artifact = utils.trim(text=artifact)
            artifact = re.sub(r"[^A-Za-z0-9_-]+", "-", artifact).strip("-")
            if not artifact:
                artifact = utils.random_chars(length=6, punctuation=False)

            v2ray_file = os.path.join(PATH, "subconverter", f"{artifact}.txt")
            clash_file = os.path.join(PATH, "subconverter", f"{artifact}.yaml")

            # base64 encoding if all lines start with valid protocol
            if (
                not is_b64encode
                and not is_json
                and not is_yaml
                and all(AirPort.check_protocol(x) for x in text.split("\n") if x and not x.startswith("#"))
            ):
                text = base64.b64encode(text.encode(encoding="UTF8")).decode(encoding="UTF8")

            try:
                os.makedirs(os.path.dirname(v2ray_file), exist_ok=True)
                with open(v2ray_file, "w+", encoding="UTF8") as f:
                    f.write(text)
                    f.flush()
            except Exception:
                safe_remove(v2ray_file)

                logger.error(f"save file failed, artifact: {artifact}")
                traceback.print_exc()
                return []

            generate_conf = os.path.join(PATH, "subconverter", "generate.ini")
            # R4-18: 去掉无条件随机 sleep (批量解析时每次白等 0~1s); 文件竞态已由 _SUBCONVERTER_LOCK 保护
            with _SUBCONVERTER_LOCK:
                safe_remove(generate_conf)
                success = subconverter.generate_conf(
                    generate_conf,
                    artifact,
                    f"{artifact}.txt",
                    f"{artifact}.yaml",
                    "clash",
                    True,
                    True,
                    ignore,
                )
                if not success:
                    logger.error("cannot generate subconverter config file")
                    safe_remove(v2ray_file)  # B13: 文件不存在时不再抛异常
                    safe_remove(generate_conf)
                    return []

                try:
                    success = subconverter.convert(binname=program, artifact=artifact)
                except Exception as e:
                    logger.error(f"subconverter convert failed, artifact: [{artifact}], error: {e}")
                    success = False
                finally:
                    safe_remove(generate_conf)
            logger.info(f"subconverter completed, artifact: [{artifact}]\tsuccess=[{success}]")

            safe_remove(v2ray_file)
            if not success:
                return []

            document = ""
            try:
                if os.path.getsize(clash_file) > 16 * 1024 * 1024:
                    logger.error(f"converted file too large, artifact: {artifact}")
                else:
                    with open(clash_file, "r", encoding="utf8", errors="ignore") as reader:
                        document = reader.read(16 * 1024 * 1024 + 1)[: 16 * 1024 * 1024]
            except OSError as e:
                # B13: subconverter 未产出文件时按空结果处理, 不再抛 FileNotFoundError
                logger.error(f"cannot read converted file, artifact: {artifact}, message: {e}")
                document = ""
            finally:
                safe_remove(clash_file)
            nodes = load_nodes(document)
        else:
            nodes = load_nodes(text)

        if not nodes:
            return []
        if do_verify:
            mihomo_mode = is_mihomo()
            return [x for x in nodes if verify(x, is_mihomo=mihomo_mode)]
        return nodes

    @staticmethod
    def enable_special_protocols(enabled: bool | None = None) -> bool:
        if enabled is None:
            flag = utils.trim(os.environ.get("ENABLE_SPECIAL_PROTOCOLS", "true")).lower()
            enabled = flag == "" or flag in ["true", "1"]
        return bool(enabled) and is_mihomo()
