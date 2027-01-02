# -*- coding: utf-8 -*-

# @Author  : wzdnzd
# @Time    : 2022-04-05

import base64
import json
import os
import random
import re
import socket
import ssl
import time
import traceback
import urllib
import urllib.error
import urllib.parse
import urllib.request
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime

import utils
from config.models import RenewJob
from logger import logger

HEADER = {
    "user-agent": utils.USER_AGENT,
    "accept": "*/*",
    "accept-language": "zh-CN,zh;q=0.9",
    "content-language": "zh-CN",
    "content-type": "application/x-www-form-urlencoded",
}

PATH = os.path.abspath(os.path.dirname(__file__))

_SENSITIVE_BODY_RE = re.compile(
    r'("(?:auth_data|token|access_token|refresh_token|authorization|password|passwd|secret|api_key|session|subscribe_url)"\s*:\s*")([^"]*)(")',
    re.IGNORECASE,
)
_SENSITIVE_QUERY_RE = re.compile(
    r"([?&](?:token|key|access_token|auth|password|passwd|secret)=)([^&\s\"'<>]+)",
    re.IGNORECASE,
)


def _safe_log_body(body, limit: int = 500) -> str:
    """R4-07: 记录响应体前脱敏 auth_data/token 等敏感字段并截断, 避免把凭据写入日志。"""
    text = str(body or "")
    text = _SENSITIVE_BODY_RE.sub(lambda m: m.group(1) + "***" + m.group(3), text)
    text = _SENSITIVE_QUERY_RE.sub(lambda m: m.group(1) + "***", text)
    if len(text) > limit:
        return text[:limit] + "...(truncated)"
    return text

PACKAGES = [
    "month_price",
    "quarter_price",
    "half_year_price",
    "year_price",
    "two_year_price",
    "three_year_price",
    "onetime_price",
]


@dataclass
class SubscribeInfo:
    plan_id: int
    renew_enable: bool
    reset_enable: bool
    used_rate: float
    expired_days: int
    package: str
    sub_url: str
    reset_day: int


@dataclass
class Plan:
    plan_id: int
    package: str
    renew: bool
    reset: bool
    trafficflow: float


PACKAGE_DURATION_ORDER = (
    "onetime_price",
    "three_year_price",
    "two_year_price",
    "year_price",
    "half_year_price",
    "quarter_price",
    "month_price",
)

RENEWAL_RESPONSE_LIMIT = 8 * 1024 * 1024
RENEWAL_RESPONSE_TIMEOUT = 30


def _read_response_text(response: object) -> str:
    data = utils.read_response_limited(
        response,
        RENEWAL_RESPONSE_LIMIT,
        deadline=time.monotonic() + RENEWAL_RESPONSE_TIMEOUT,
    )
    return data.decode("UTF8", errors="replace")


def _to_float(value: object, default: float | None = 0.0) -> float | None:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if value is None:
        return default
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return default
    if number != number or number in (float("inf"), float("-inf")):
        return default
    return number


def _to_int(value: object, default: int = 0) -> int:
    number = _to_float(value, None)
    if number is None:
        return default
    try:
        return int(number)
    except (TypeError, ValueError, OverflowError):
        return default


def _truthy_flag(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return False


def _is_retryable_network_error(exc: BaseException) -> bool:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return False
    if isinstance(exc, urllib.error.HTTPError):
        return False
    if isinstance(exc, urllib.error.URLError):
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            return False
        if "SSRF blocked" in str(exc):
            return False
        return True
    return isinstance(exc, (socket.timeout, TimeoutError, ConnectionError, ssl.SSLError, OSError))


def get_cookies(
    domain: str, username: str, password: str, retry: int = 3, api_prefix: str = "", jsonify: bool = False
) -> tuple[str, str]:
    if utils.isblank(domain) or utils.isblank(username) or utils.isblank(password):
        return "", ""

    login_url = domain + utils.get_subpath(api_prefix) + "passport/auth/login"
    headers = deepcopy(HEADER)
    headers["origin"] = domain
    headers["referer"] = domain + "/"

    user_info = {
        "email": username,
        "password": password,
    }

    text, authorization = login(login_url, user_info, headers, retry, jsonify)
    return utils.extract_cookie(text), authorization


def generate_headers(
    domain: str, cookies: str, authorization: str, headers: dict[str, str] | None = None
) -> dict[str, str]:
    if not headers:
        headers = {"user-agent": utils.USER_AGENT}

    if domain:
        headers["referer"] = domain
    if cookies:
        headers["cookie"] = cookies
    if authorization:
        headers["authorization"] = authorization

    return headers


def login(
    url: str, params: dict[str, object], headers: dict[str, str], retry: int = 3, jsonify: bool = False
) -> tuple[str, str]:
    if not params:
        logger.error("[RenewalError] cannot login because parameters is empty")
        return "", ""

    try:
        if jsonify:
            headers["Content-Type"] = "application/json"
            data = json.dumps(params).encode(encoding="UTF8")
        else:
            data = urllib.parse.urlencode(params).encode(encoding="UTF8")

        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
            body = _read_response_text(response)
            cookies, authorization = "", ""
            if response.getcode() == 200:
                cookies = utils.set_cookie_headers(response)  # B8: 全部 Set-Cookie 头, 不再只取第一条
                try:
                    data = json.loads(body).get("data", {})
                    authorization = data.get("auth_data", "") if isinstance(data, dict) else ""
                except Exception:
                    logger.error(_safe_log_body(body))
            else:
                logger.info(_safe_log_body(body))
            return cookies, authorization

    except Exception as e:
        if _is_retryable_network_error(e):
            retry -= 1
            if retry > 0:
                return login(url, params, headers, retry, jsonify)

        logger.error("[LoginError] URL: {}".format(utils.extract_domain(url)))
        return "", ""


def order(
    url: str, params: dict[str, object], headers: dict[str, str], retry: int = 3, jsonify: bool = False
) -> str | None:
    try:
        if jsonify:
            headers["Content-Type"] = "application/json"
            data = json.dumps(params).encode(encoding="UTF8")
        else:
            data = urllib.parse.urlencode(params).encode(encoding="UTF8")

        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
            code = response.getcode()
            body = _read_response_text(response)
    except Exception as e:
        # H8: 非幂等下单 POST 禁止自动重试，避免超时/断连后重复下单
        logger.error("[OrderError] URL: {}, error: {}".format(utils.extract_domain(url), utils.redact_text(e)))
        return None

    if code == 200:
        try:
            result = json.loads(body)
            return result.get("data", None) if isinstance(result, dict) else None
        except Exception:
            logger.error(f"[OrderError] invalid response, URL: {utils.extract_domain(url)}, body: {_safe_log_body(body)}")
            return None
    logger.error(_safe_log_body(body))
    return None


def fetch(url: str, headers: dict[str, str], retry: int = 3) -> str:
    try:
        request = urllib.request.Request(url, headers=headers, method="GET")
        with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
            if response.getcode() != 200:
                logger.info(_safe_log_body(_read_response_text(response)))
                return None
            data = json.loads(_read_response_text(response))
        # trade_nos = [x["trade_no"] for x in data if x["type"] == 2]
        for item in data["data"]:
            if item["status"] == 0:
                return item["trade_no"]

        return ""

    except Exception as e:
        if _is_retryable_network_error(e):
            retry -= 1
            if retry > 0:
                return fetch(url, headers, retry)

        logger.error("[FetchError] URL: {}".format(utils.extract_domain(url)))
        return None


def payment(
    url: str, params: dict[str, object], headers: dict[str, str], retry: int = 3, jsonify: bool = False
) -> bool:
    try:
        data = urllib.parse.urlencode(params).encode(encoding="UTF8")
        if jsonify:
            headers["Content-Type"] = "application/json"
            data = json.dumps(params).encode(encoding="UTF8")

        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
            code = response.getcode()
            body = _read_response_text(response)
    except Exception as e:
        # H8: 非幂等支付 POST 禁止自动重试，避免超时/断连后重复扣款
        logger.error("[PaymentError] URL: {}, error: {}".format(utils.extract_domain(url), utils.redact_text(e)))
        return False

    if code == 200:
        try:
            result = json.loads(body)
            return _truthy_flag(result.get("data", False)) if isinstance(result, dict) else False
        except Exception:
            logger.error(f"[PaymentError] invalid response, URL: {utils.extract_domain(url)}, body: {_safe_log_body(body)}")
            return False
    logger.info(_safe_log_body(body))
    return False


def checkout(
    domain: str,
    coupon: str,
    headers: dict[str, str],
    planid: int = -1,
    retry: int = 3,
    link: str = "",
    api_prefix: str = "",
    jsonify: bool = False,
) -> dict[str, object]:
    if utils.isblank(domain) or utils.isblank(coupon):
        return {}

    link = utils.get_subpath(api_prefix) + "user/coupon/check" if utils.isblank(link) else link
    try:
        url = f"{domain}{link}"
        params = {"code": coupon}
        if type(planid) == int and planid >= 0:
            params["plan_id"] = planid

        if jsonify:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(params).encode(encoding="UTF8")
        else:
            payload = urllib.parse.urlencode(params).encode(encoding="UTF8")

        request = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
            data = {}
            if response.getcode() == 200:
                result = json.loads(_read_response_text(response))
                data = result.get("data", {})
            else:
                logger.info(_safe_log_body(_read_response_text(response)))
            return data
    except Exception as e:
        if _is_retryable_network_error(e) and retry > 1:
            return checkout(
                domain=domain,
                coupon=coupon,
                headers=headers,
                planid=planid,
                retry=retry - 1,
                link=link,
                api_prefix=api_prefix,
                jsonify=jsonify,
            )

        logger.error("[CheckError] URL: {}".format(utils.extract_domain(url)))
        return {}


def get_payment_method(
    domain: str, cookies: str, authorization: str = "", retry: int = 3, api_prefix: str = ""
) -> list[dict[str, object]]:
    if not domain or (not cookies and not authorization):
        logger.error(f"query payment method error, cookies and authorization is empty, domain: {domain}")
        return []

    url = domain + utils.get_subpath(api_prefix) + "user/order/getPaymentMethod"
    headers = generate_headers(domain=domain, cookies=cookies, authorization=authorization)

    content = utils.http_get(url=url, headers=headers, retry=retry)
    if not content:
        return []
    try:
        data = json.loads(content).get("data", [])
        if not isinstance(data, list):
            return []
        methods = []
        for item in data:
            if not isinstance(item, dict):
                continue
            method_id = _to_int(item.get("id", -1), -1)
            if method_id >= 0:
                methods.append(method_id)
        return methods
    except Exception:
        logger.error(f"cannot get payment method because response is empty, domain: {domain}")
        return []


def unclosed_ticket(domain: str, headers: dict[str, str], api_prefix: str = "") -> tuple[int, int, str]:
    """Return (tid, timestamp, subject); (-1, -1, '') when no unclosed ticket, (-2, -1, '') on fetch/parse error."""
    if utils.isblank(domain) or not headers:
        logger.info(f"[TicketError] cannot fetch tickets because invalidate arguments, domain: {domain}")
        return -2, -1, ""

    url = domain + utils.get_subpath(api_prefix) + "user/ticket/fetch"
    content = utils.http_get(url=url, headers=headers)
    if not content:
        logger.error(f"[TicketError] failed fetch last ticket (empty response), domain: {domain}")
        return -2, -1, ""
    try:
        tickets = json.loads(content).get("data", [])
        if not isinstance(tickets, list):
            return -2, -1, ""
        tid, timestamp, subject = -1, -1, ""
        for ticket in tickets:
            if not isinstance(ticket, dict):
                continue
            if _to_int(ticket.get("status", 0), 0) == 0:
                tid = _to_int(ticket.get("id", -1), -1)
                timestamp = _to_int(ticket.get("updated_at", -1), -1)
                if timestamp > 1_000_000_000_000:
                    timestamp //= 1000
                subject = str(ticket.get("subject", "") or "")
                break

        return tid, timestamp, subject
    except Exception:
        logger.error(f"[TicketError] failed fetch last ticket, domain: {domain}, content: {_safe_log_body(content)}")
        return -2, -1, ""


def close_ticket(
    domain: str, tid: int, headers: dict[str, str], retry: int = 3, api_prefix: str = "", jsonify: bool = False
) -> bool:
    if utils.isblank(domain) or tid < 0 or not headers or retry <= 0:
        logger.info(f"[TicketError] cannot close ticket because invalidate arguments, domain: {domain}, tid: {tid}")
        return False

    url = domain + utils.get_subpath(api_prefix) + "user/ticket/close"
    params = {"id": tid}

    try:
        data = urllib.parse.urlencode(params).encode(encoding="UTF8")
        if jsonify:
            headers["Content-Type"] = "application/json"
            data = json.dumps(params).encode(encoding="UTF8")

        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
            code = response.getcode()
            content = _read_response_text(response)
    except Exception as e:
        logger.error(f"[TicketError] close ticket request failed, domain: {domain}, error: {utils.redact_text(e)}")
        return False

    if code == 200:
        try:
            return _truthy_flag(json.loads(content).get("data", False))
        except Exception:
            logger.error(f"[TicketError] failed close ticket, domain: {domain}, message: {_safe_log_body(content)}")
    return False


def submit_ticket(
    domain: str,
    cookies: str,
    ticket: dict[str, object],
    authorization: str = "",
    retry: int = 3,
    api_prefix: str = "",
    jsonify: bool = False,
) -> bool:
    if retry <= 0:
        logger.error(f"[TicketError] achieved max retry when submit ticket, domain: {domain}")
        return False

    if utils.isblank(domain) or (utils.isblank(cookies) and utils.isblank(authorization)):
        logger.error(f"[TicketError] submit ticket error, cookies and authorization is empty, domain: {domain}")
        return False

    if not ticket or type(ticket) != dict:
        logger.info(f"[TicketError] skip submit ticket because subject or message is empty, domain: {domain}")
        return False

    subject = ticket.get("subject", "")
    message = ticket.get("message", "")
    level = ticket.get("level", 1)
    level = level if not isinstance(level, bool) and level in (1, 2, 3) else 1

    if utils.isblank(subject) or utils.isblank(message):
        logger.info(f"[TicketError] skip submit ticket because subject or message is empty, domain: {domain}")
        return False

    headers = generate_headers(domain=domain, cookies=cookies, authorization=authorization)

    # check last unclosed ticket
    tid, timestamp, title = unclosed_ticket(domain=domain, headers=headers, api_prefix=api_prefix)
    if tid == -2:
        logger.error(f"[TicketError] abort submit ticket because ticket fetch failed, domain: {domain}")
        return False
    if tid > 0:
        if timestamp > 1_000_000_000_000:
            timestamp //= 1000
        # do not submit ticket if there are unclosed tickets in the last three days
        if timestamp > 0 and time.time() - timestamp < 259200:
            try:
                date = datetime.fromtimestamp(timestamp)
            except (OSError, OverflowError, ValueError):
                date = timestamp
            logger.info(
                f"[TicketInfo] don't submit a ticket because found an unclosed ticket in the last three days, domain: {domain}, tid: {tid}, subject: {title}, time: {date}"
            )
            return False

        logger.info(
            f"[TicketInfo] found a unclosed ticket, domain: {domain}, tid: {tid}, subject: {title}, try close it now"
        )
        success = close_ticket(domain=domain, tid=tid, headers=headers, api_prefix=api_prefix, jsonify=jsonify)
        if not success:
            logger.error(
                f"[TicketError] cannot submit a ticket because found an unclosed ticket but cannot close it, domain: {domain}, tid: {tid}, subject: {title}"
            )
            return False

    url = domain + utils.get_subpath(api_prefix) + "user/ticket/save"
    params = {"subject": subject, "level": level, "message": message}

    try:
        if jsonify:
            headers["Content-Type"] = "application/json"
            data = json.dumps(params).encode(encoding="UTF8")
        else:
            data = urllib.parse.urlencode(params).encode(encoding="UTF8")

        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
            code = response.getcode()
            content = _read_response_text(response)
    except Exception as e:
        # 非幂等工单提交 POST 禁止自动重试，避免超时/断连后重复建单
        logger.error(f"[TicketError] submit ticket request failed, domain: {domain}, error: {utils.redact_text(e)}")
        return False

    if code == 200:
        try:
            return _truthy_flag(json.loads(content).get("data", False))
        except Exception:
            logger.error(f"[TicketError] failed submit ticket, domain: {domain}, message: {_safe_log_body(content)}")
    return False


def get_free_plan(
    domain: str,
    cookies: str,
    authorization: str = "",
    retry: int = 3,
    coupon: str = "",
    api_prefix: str = "",
    jsonify: bool = False,
) -> Plan:
    if not domain or (not cookies and not authorization):
        logger.error(f"fetch free plans error, cookies and authorization is empty, domain: {domain}")
        return None

    api_prefix = utils.get_subpath(api_prefix)
    url = domain + api_prefix + "user/plan/fetch"
    headers = generate_headers(domain=domain, cookies=cookies, authorization=authorization)
    content = utils.http_get(url=url, headers=headers, retry=retry)
    if not content:
        return None

    discount = None
    if not utils.isblank(coupon):
        discount = checkout(
            domain=domain,
            coupon=coupon,
            headers=headers,
            retry=retry,
            api_prefix=api_prefix,
            jsonify=jsonify,
        )

    try:
        plans = []
        data = json.loads(content).get("data", [])
        if not isinstance(data, list):
            return None
        for plan in data:
            if not isinstance(plan, dict):
                continue
            try:
                planid = _to_int(plan.get("id", -1), -1)
                package = ""
                for p in PACKAGE_DURATION_ORDER:
                    price = plan.get(p, None)
                    if not isfree(planid=str(planid), package=p, price=price, discount=discount):
                        continue
                    package = p
                    break

                if not package:
                    continue

                renew_enable = _to_int(plan.get("renew", 0), 0) == 1
                reset_price = plan.get("reset_price", 1)
                reset_enable = False if reset_price is None else (_to_float(reset_price, 1.0) or 0.0) <= 0
                trafficflow = _to_float(plan.get("transfer_enable", 1), 1.0) or 0.0

                plans.append(
                    Plan(
                        plan_id=planid,
                        package=package,
                        renew=renew_enable,
                        reset=reset_enable,
                        trafficflow=trafficflow,
                    )
                )
            except Exception as e:
                logger.warning(f"skip invalid free plan, domain: {domain}, error: {e}")
                continue
        if not plans:
            return None

        # 查找流量最多的免费套餐
        plans.sort(key=lambda x: x.trafficflow, reverse=True)
        return plans[0]
    except Exception:
        logger.error(f"cannot fetch free plans because response is empty, domain: {domain}")
        return None


def isfree(planid: str, package: str, price: float, discount: dict[str, object]) -> bool:
    # 不存在的套餐
    if utils.isblank(planid) or utils.isblank(package) or price is None:
        return False

    price_value = _to_float(price, None)
    if price_value is None:
        return False

    # 套餐价格为0
    if price_value <= 0:
        return True

    # 没有优惠且套餐价格大于0
    if not isinstance(discount, dict) or not discount:
        return False

    # 限定套餐范围 (C6: 面板返回的 limit_plan_ids 通常是整数列表, 统一转成字符串再与 planid 比较)
    planids = discount.get("limit_plan_ids", None)
    if planids and not isinstance(planids, (list, tuple, set)):
        planids = [planids]
    if planids:
        planids = [str(x) for x in planids]
    # 限定周期
    packages = discount.get("limit_period", None)
    if packages and not isinstance(packages, (list, tuple, set)):
        packages = [packages]
    if packages:
        packages = [str(x) for x in packages]

    # 不在优惠范围内
    if (planids and str(planid) not in planids) or (packages and package not in packages):
        return False

    # 优惠类型 1代表实际金额，2代表比例
    coupontype = _to_int(discount.get("type", 1), 1)
    # 优惠额度
    couponvalue = _to_float(discount.get("value", 0), 0.0) or 0.0

    # 如果优惠金额与套餐价相等或者优惠比例为100(%)，返回True
    if coupontype == 1:
        return abs(couponvalue - price_value) < 1e-6
    return abs(couponvalue - 100.0) < 1e-6


def get_subscribe_info(
    domain: str, cookies: str, authorization: str = "", retry: int = 3, api_prefix: str = ""
) -> SubscribeInfo:
    if not domain or (not cookies and not authorization):
        logger.error(f"query subscribe information error, cookies and authorization is empty, domain: {domain}")
        return None

    url = domain + utils.get_subpath(api_prefix) + "user/getSubscribe"
    headers = generate_headers(domain=domain, cookies=cookies, authorization=authorization)

    content = utils.http_get(url=url, headers=headers, retry=retry)
    if not content:
        return None

    try:
        data = json.loads(content).get("data", {})
        if not isinstance(data, dict) or not data:
            return None

        plan_id = _to_int(data.get("plan_id", 1), 1)
        sub_url = str(data.get("subscribe_url") or "").replace("\\", "")
        timestamp = data.get("expired_at", 0)
        # 如果为空, 则默认到2999/12/31 23:59:59
        timestamp_value = _to_float(timestamp, None) if timestamp else None
        if not timestamp_value or timestamp_value <= 0:
            timestamp_value = 32503651199.0
        elif timestamp_value > 1e12:
            timestamp_value = timestamp_value / 1000.0
        try:
            expired_at = datetime.fromtimestamp(timestamp_value)
            today = datetime.fromtimestamp(time.time())
            expired_days = (expired_at - today).days
        except (OSError, OverflowError, ValueError):
            expired_days = -1
        reset_day = _to_int(data.get("reset_day", 365), 365)
        reset_day = 365 if reset_day < 0 else reset_day
        used = (_to_float(data.get("u", 0), 0.0) or 0.0) + (_to_float(data.get("d", 0), 0.0) or 0.0)
        trafficflow = _to_float(data.get("transfer_enable", 1), 1.0) or 0.0
        used_rate = 0.00 if trafficflow <= 0 else round(used / trafficflow, 2)

        plan = data.get("plan", {})
        if not isinstance(plan, dict):
            plan = {}
        renew_enable = _to_int(plan.get("renew", 0), 0) == 1 if plan else False
        reset_price = plan.get("reset_price", 1) if plan else 1
        reset_enable = False if reset_price is None else (_to_float(reset_price, 1.0) or 0.0) <= 0

        package = ""
        if plan:
            for p in PACKAGE_DURATION_ORDER:
                price = plan.get(p, None)
                if price is not None and (_to_float(price, 1.0) or 0.0) <= 0:
                    package = p
                    break

        return SubscribeInfo(
            plan_id=plan_id,
            renew_enable=renew_enable,
            reset_enable=reset_enable,
            used_rate=used_rate,
            expired_days=expired_days,
            package=package,
            sub_url=sub_url,
            reset_day=reset_day,
        )
    except Exception:
        logger.error(f"cannot get subscribe information, domain: {domain}, response: {_safe_log_body(content)}")
        return None


def flow(
    domain: str,
    params: dict[str, object],
    reset: bool = False,
    retry: int = 3,
    cookies: str = "",
    authorization: str = "",
    detail: dict | None = None,
) -> bool:
    domain = domain.strip()
    try:
        parsed_domain = urllib.parse.urlparse(domain)
    except ValueError:
        return False
    if parsed_domain.scheme.lower() not in ("http", "https"):
        return False
    if not parsed_domain.hostname or "." not in parsed_domain.hostname:
        return False
    if parsed_domain.username is not None or parsed_domain.password is not None:
        return False
    if parsed_domain.path not in ("", "/") or parsed_domain.query or parsed_domain.fragment or parsed_domain.params:
        return False
    domain = domain.rstrip("/")

    api_prefix = utils.get_subpath(params.get("api_prefix", ""))
    jsonify = params.get("jsonify", False)

    fetch_url = domain + params.get("fetch", f"{api_prefix}user/order/fetch")
    order_url = domain + params.get("order", f"{api_prefix}user/order/save")
    payment_url = domain + params.get("payment", f"{api_prefix}user/order/checkout")
    method = params.get("method", 1)
    coupon = params.get("coupon_code", "")

    headers = deepcopy(HEADER)
    headers["origin"] = domain
    headers["referer"] = domain + "/"

    if not cookies.strip() and not authorization.strip():
        user_info = {
            "email": params.get("email", ""),
            "password": params.get("passwd", ""),
        }

        login_url = domain + params.get("login", f"{api_prefix}passport/auth/login")
        text, authorization = login(login_url, user_info, headers, retry, jsonify)
        cookies = utils.extract_cookie(text)

    if len(cookies) <= 0 and not authorization:
        return False

    headers = generate_headers(domain=domain, cookies=cookies, authorization=authorization, headers=headers)
    trade_no = fetch(fetch_url, headers, retry)
    if trade_no is None:
        logger.error("failed to fetch pending orders, abort renewal to avoid duplicate order")
        return False

    if trade_no:
        payload = {"trade_no": trade_no, "method": method}
        if coupon:
            payload["coupon_code"] = coupon
        if not payment(payment_url, payload, headers, retry, jsonify):
            return False
        if detail is not None:
            detail["paid_pending"] = True
            detail["trade_no"] = trade_no
        return True
    if reset:
        package = "reset_price"
    else:
        package = params.get("package", "")
        if not package:
            logger.error("not support renewal")
            return False

    plan_id = params.get("plan_id", 1)
    payload = {
        "period": package,
        "plan_id": plan_id,
    }

    if coupon:
        link = params.get("check", f"{api_prefix}user/coupon/check")
        result = checkout(
            domain=domain,
            coupon=coupon,
            headers=headers,
            planid=plan_id,
            retry=retry,
            link=link,
            jsonify=jsonify,
        )
        if not result:
            logger.info("failed to renewal because coupon is invalid")
            return False

        payload["coupon_code"] = coupon

    trade_no = order(order_url, payload, headers, retry, jsonify)
    if not trade_no:
        logger.info("renewal error because cannot order")
        return False

    payload = {"trade_no": trade_no, "method": method}
    success = payment(payment_url, payload, headers, retry, jsonify)
    return success


def _decode_account_field(value: str, field: str, domain: str) -> str:
    if not value:
        return ""
    text = str(value)
    compact = re.sub(r"\s+", "", text)
    should_try_b64 = field == "email" and "@" not in compact
    if field == "password":
        # Avoid silently decoding plain alphanumeric passwords like "Admin1" / "QWRtaW4x".
        should_try_b64 = "=" in compact or "+" in compact or "/" in compact
    if should_try_b64:
        try:
            decoded = base64.b64decode(compact, validate=True).decode("utf-8")
            if decoded and decoded.isprintable() and (field != "email" or "@" in decoded):
                return decoded
        except Exception:
            pass
    logger.warning(f"[RenewalWarning] {field} is not base64, using plaintext, domain: {domain}")
    return text


def add_traffic_flow(domain: str, job: RenewJob, jsonify: bool = False) -> str:
    if not domain or not isinstance(job, RenewJob) or not job.account:
        logger.error("[RenewalError] invalidate arguments")
        return ""
    try:
        email = _decode_account_field(job.account.email, "email", domain)
        password = _decode_account_field(job.account.password, "password", domain)
        if utils.isblank(email) or utils.isblank(password):
            logger.info(f"[RenewalError] email or password cannot be empty, domain: {domain}")
            return ""

        api_prefix = job.api_prefix
        cookies, authorization = get_cookies(
            domain=domain,
            username=email,
            password=password,
            api_prefix=api_prefix,
            jsonify=jsonify,
        )
        subscribe = get_subscribe_info(
            domain=domain,
            cookies=cookies,
            authorization=authorization,
            api_prefix=api_prefix,
        )
        if not subscribe:
            logger.info(f"[RenewalError] cannot fetch subscribe information")
            return ""

        plan_id = job.plan_id if job.plan_id is not None else subscribe.plan_id
        package = job.package or subscribe.package
        coupon_code = job.coupon_code
        method = job.method if job.method is not None else -1
        if method <= 0:
            methods = get_payment_method(
                domain=domain,
                cookies=cookies,
                authorization=authorization,
                api_prefix=api_prefix,
            )
            if not methods:
                method = 1
            else:
                method = random.choice(methods)

        payload = {
            "email": email,
            "passwd": password,
            "package": package,
            "plan_id": plan_id,
            "method": method,
            "coupon_code": coupon_code,
            "api_prefix": api_prefix,
            "jsonify": jsonify,
        }

        renew = job.enable
        reset_detail = {}
        if renew and subscribe.reset_enable and subscribe.used_rate >= 0.8:
            success = flow(
                domain=domain,
                params=payload,
                reset=True,
                cookies=cookies,
                authorization=authorization,
                detail=reset_detail,
            )
            logger.info("reset {}, domain: {}".format("success" if success else "fail", domain))
        else:
            logger.info(
                f"skip reset traffic plan, domain: {domain}\trenew: {renew}\tenable: {subscribe.reset_enable}\tused-rate: {subscribe.used_rate}"
            )

        subscribe.renew_enable = subscribe.renew_enable and not utils.isblank(package)
        if reset_detail.get("paid_pending"):
            # reset flow 已支付遗留待支付订单, 不再创建/支付新续期订单, 避免重复续期/重复扣款
            logger.info(
                f"skip renew traffic plan because pending order already paid by reset flow, domain: {domain}, trade_no: {reset_detail.get('trade_no', '')}"
            )
        elif (
            renew
            and subscribe.renew_enable
            and (subscribe.expired_days <= 5 or (not subscribe.reset_enable and subscribe.used_rate >= 0.8))
        ):
            success = flow(
                domain=domain,
                params=payload,
                reset=False,
                cookies=cookies,
                authorization=authorization,
            )
            logger.info("renew {}, domain: {}".format("success" if success else "fail", domain))
        else:
            logger.info(
                f"skip renew traffic plan, domain: {domain}\trenew: {renew}\tenable: {subscribe.renew_enable}\texpired-days: {subscribe.expired_days}"
            )

        ticket = job.account.ticket
        if ticket:
            # 过期时间 <= 5 或者 流量使用例 >= 0.8 或者 重置日期 <= 1 且不会自动重置时提交工单
            if ticket.enable and (
                (subscribe.expired_days <= 5 or subscribe.used_rate >= 0.8)
                or (not ticket.auto_reset and subscribe.reset_day <= 1)
            ):
                success = submit_ticket(
                    domain=domain,
                    cookies=cookies,
                    ticket=ticket.to_dict(),
                    authorization=authorization,
                    api_prefix=api_prefix,
                    jsonify=jsonify,
                )

                logger.info(f"ticket submit {'successed' if success else 'failed'}, domain: {domain}")

        return subscribe.sub_url
    except Exception:
        traceback.print_exc()
        return ""
