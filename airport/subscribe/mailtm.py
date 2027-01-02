# -*- coding: utf-8 -*-

# @Author  : wzdnzd
# @Time    : 2022-07-15

import html
import json
import random
import re
import threading
import time
import urllib
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Dict

import pool_helpers
import utils
from logger import logger


@dataclass
class Message:
    """simple data class that holds a message information."""

    text: str
    id: str = ""
    sender: Dict = None
    to: Dict = None
    subject: str = ""
    intro: str = ""
    html: str = ""
    data: Dict = None
    failed: bool = False


@dataclass
class Account:
    """representing a temprary mailbox."""

    address: str
    password: str = ""
    id: str = ""


_MAX_MAIL_RESPONSE_BYTES = 2 * 1024 * 1024


def _read_bounded(response, limit: int = _MAX_MAIL_RESPONSE_BYTES) -> bytes:
    try:
        return utils.read_response_limited(response, limit)
    except Exception:
        try:
            return response.read(limit)
        except Exception:
            return b""


def _decode_body(body: bytes) -> str:
    if not body:
        return ""
    try:
        return body.decode("utf-8")
    except Exception:
        pass
    text, status = pool_helpers.decode_response_ex(body, "gzip", max_output=_MAX_MAIL_RESPONSE_BYTES)
    if status in ("ok", "partial"):
        return text
    return body.decode("utf-8", errors="ignore")


class _TemporaryMailMeta(type):
    @property
    def NoRedirect(cls):
        return utils._NoRedirectHandler


class TemporaryMail(object, metaclass=_TemporaryMailMeta):
    """temporary mails collctions: https://www.cnblogs.com/perfectdata/p/15902582.html"""

    def __init__(self) -> None:
        self.api_address = ""
        self._last_fetch_ok = True

    def get_domains_list(self) -> list[str]:
        raise NotImplementedError

    def get_account(self, retry: int = 3) -> Account:
        raise NotImplementedError

    def get_messages(self, account: Account) -> list[Message]:
        raise NotImplementedError

    def monitor_account(
        self,
        account: Account,
        timeout: int = 300,
        sleep: int = 3,
        stop_event: threading.Event | None = None,
    ) -> Message | None:
        """keep waiting for new messages"""
        if not account:
            return None

        def _wait(seconds: float) -> bool:
            delay = max(0.0, seconds)
            if stop_event is not None:
                return stop_event.wait(delay)
            time.sleep(delay)
            return False

        timeout = min(600, max(0, timeout))
        sleep = min(max(1, sleep), 10)
        endtime = time.time() + timeout
        try:
            def key_of(message: Message) -> tuple:
                mid = getattr(message, "id", "") or ""
                if mid:
                    return ("id", mid)
                return ("sig", getattr(message, "subject", ""), (getattr(message, "text", "") or "")[:200])

            if stop_event is not None and stop_event.is_set():
                return None
            messages = self.get_messages(account=account) or []
            initial_messages = messages
            first_ok = bool(getattr(self, "_last_fetch_ok", True))
            while not first_ok and time.time() < endtime:
                if _wait(min(sleep, 1)):
                    return None
                if time.time() >= endtime:
                    break
                messages = self.get_messages(account=account) or []
                first_ok = bool(getattr(self, "_last_fetch_ok", True))
            if not first_ok:
                return None
            baseline = {key_of(message) for message in initial_messages if not getattr(message, "failed", False)}
            new_messages = [
                message
                for message in messages
                if not getattr(message, "failed", False) and key_of(message) not in baseline
            ]
            if new_messages:
                return new_messages[0]

            while time.time() < endtime:
                remaining = endtime - time.time()
                if _wait(min(sleep, remaining)):
                    return None
                messages = self.get_messages(account=account) or []
                new_messages = [
                    message
                    for message in messages
                    if not getattr(message, "failed", False) and key_of(message) not in baseline
                ]
                if new_messages:
                    return new_messages[0]

            return None
        except Exception:
            logger.error(f"cannot get any message from address: {account.address}")
            return None

    def delete_account(self, account: Account) -> bool:
        raise NotImplementedError

    def extract_mask(self, text: str, regex: str = "您的验证码是：([0-9]{6})") -> str:
        if not text or not regex:
            return ""
        cleaned = text
        if "<" in text and ">" in text:
            cleaned = re.sub(r"(?is)<(script|style)\b[^>]*>.*?</\1>", " ", text)
            cleaned = re.sub(r"(?s)<[^>]+>", " ", cleaned)
            cleaned = html.unescape(cleaned)
            cleaned = re.sub(r"\s+", " ", cleaned).strip()
        try:
            masks = re.findall(regex, cleaned, flags=re.I)
            if not masks and cleaned != text:
                masks = re.findall(regex, text, flags=re.I)
            return masks[0] if masks else ""
        except re.error:
            logger.error(f"[MaskExtractError] regex exists problems, regex: {regex}")
            return ""

    def generate_address(self, bits: int = 10) -> str:
        bits = min(max(6, bits), 16)
        username = utils.random_chars(length=bits, punctuation=False).lower()
        email_domains = self.get_domains_list()
        if not email_domains:
            logger.error(f"[MailTMError] cannot found any email domains from remote, domain: {self.api_address}")
            return ""

        domain = random.choice(email_domains)
        address = "{}@{}".format(username, domain)

        return address


class RootSh(TemporaryMail):
    def __init__(self) -> None:
        self.api_address = "https://rootsh.com"
        self.headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            "User-Agent": utils.USER_AGENT,
        }

    def get_domains_list(self) -> list[str]:
        content, count = "", 1
        while not content and count <= 3:
            count += 1
            try:
                request = urllib.request.Request(url=self.api_address, headers=self.headers)
                with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                    content = _read_bounded(response)
                    _ck = utils.extract_cookie(utils.set_cookie_headers(response))
                    if _ck:
                        self.headers["Cookie"] = _ck
                try:
                    content = str(content, encoding="utf8")
                except Exception:
                    content, status = pool_helpers.decode_response_ex(
                        content, "gzip", max_output=_MAX_MAIL_RESPONSE_BYTES
                    )
                    if status not in ("ok", "partial"):
                        content = ""
            except Exception:
                pass

        if not content:
            return []

        return re.findall(r'<li><a\s+href="javascript:;">([a-zA-Z0-9\.\-]+)</a></li>', content)

    def get_account(self, retry: int = 3) -> Account:
        address = self.generate_address(random.randint(6, 12))
        if not address or retry <= 0:
            return None

        url = f"{self.api_address}/applymail"
        params = {"mail": address}
        self.headers.update(
            {
                "Accept": "application/json, text/javascript, */*; q=0.01",
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                "Origin": self.api_address,
                "Referer": f"{self.api_address}/",
            }
        )

        try:
            data = urllib.parse.urlencode(params).encode(encoding="UTF8")
            request = urllib.request.Request(url, data=data, headers=self.headers, method="POST")
            with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                status = response.getcode()
                body = _read_bounded(response)
        except Exception:
            return self.get_account(retry=retry - 1)

        if status != 200:
            logger.error(
                "[MailTMError] cannot create email account, domain: {}\tmessage: {}".format(
                    self.api_address, body.decode("UTF8", errors="ignore")
                )
            )
            return None
        try:
            payload = json.loads(_decode_body(body))
        except Exception as e:
            logger.error(f"[MailTMError] invalid json response, domain: {self.api_address}, error: {e}")
            return None
        success = payload.get("success", "false") if isinstance(payload, dict) else "false"
        if success is True or str(success).lower() == "true":
            return Account(address=address)
        return None

    def get_messages(self, account: Account) -> list[Message]:
        self._last_fetch_ok = False
        if not account:
            self._last_fetch_ok = True
            return []

        url = f"{self.api_address}/getmail"
        self.timestamp = int(time.time())
        params = {
            "mail": account.address,
            "time": 0,
            "_": int(time.time() * 1000),
        }

        messages = []
        try:
            data = urllib.parse.urlencode(params).encode(encoding="UTF8")
            request = urllib.request.Request(url, data=data, headers=self.headers, method="POST")

            with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                if response.getcode() != 200:
                    logger.info(
                        f"[MailTMError] cannot get mail list from domain: {self.api_address}, email: {account.address}"
                    )
                    return []
                data = json.loads(_decode_body(_read_bounded(response)))
                success = data.get("success", "false")
                if success is True or str(success).lower() == "true":
                    emails = data.get("mail", [])
                    failed = False
                    for mail in emails:
                        sender = {mail[1]: f"{mail[0]}<{mail[1]}>"}
                        subject = mail[2]
                        address = account.address.replace("@", "(a)").replace(".", "-_-")

                        # H12: 详情页请求带上会话 Cookie，避免 403
                        url = f"{self.api_address}/win/{urllib.parse.quote(address, safe='')}/{urllib.parse.quote(str(mail[4]), safe='')}"
                        headers = {
                            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
                            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
                            "User-Agent": utils.USER_AGENT,
                        }
                        if self.headers.get("Cookie"):
                            headers["Cookie"] = self.headers["Cookie"]

                        content = utils.http_get(url=url, headers=headers)
                        detail_failed = not content
                        if detail_failed:
                            failed = True
                        messages.append(
                            Message(
                                id=str(mail[4]),
                                sender=sender,
                                to={account.address: account.address},
                                subject=subject,
                                intro=mail[0],
                                text=content,
                                html=content,
                                failed=detail_failed,
                            )
                        )
                    self._last_fetch_ok = not failed
        except Exception:
            messages = []

        return messages

    def delete_account(self, account: Account) -> bool:
        url = f"{self.api_address}/destroymail"
        params = {"_": int(time.time() * 1000)}
        self.headers["Accept"] = "application/json, text/javascript, */*; q=0.01"

        try:
            data = urllib.parse.urlencode(params).encode(encoding="UTF8")
            request = urllib.request.Request(url, data=data, headers=self.headers, method="POST")

            with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                if response.getcode() == 200:
                    success = json.loads(_decode_body(_read_bounded(response))).get("success", "false")
                    return success is True or str(success).lower() == "true"
                logger.info(f"[MailTMError] delete account {account.address} failed")
                return False
        except Exception:
            return False


class SnapMail(TemporaryMail):
    def __init__(self) -> None:
        self.api_address = "https://snapmail.cc"

    def get_domains_list(self) -> list[str]:
        domains = ["snapmail.cc", "lista.cc", "xxxhi.cc"]
        # content = utils.http_get(
        #     url="https://www.snapmail.cc/scripts/controllers/addEmailBox.js", retry=1
        # )
        # if not content:
        #     return domains

        # "scope.emailDomainList = ['snapmail.cc', 'xxxhi.cc', 'lista.cc']"
        # regex = "scope.emailDomainList(?:\s+)?=(?:\s+)?\[(.*)\]"
        # groups = re.findall(regex, content)
        # if not groups:
        #     return domains
        # content = groups[0].replace("'", "")
        # if content:
        #     domains = content.split(",")

        return domains

    def get_account(self, retry: int = 3) -> Account:
        address = self.generate_address(bits=random.randint(6, 12))
        if not address:
            return None

        return Account(address=address)

    def get_messages(self, account: Account) -> list[Message]:
        self._last_fetch_ok = False
        if not account:
            self._last_fetch_ok = True
            return []

        url = f"{self.api_address}/emaillist/{account.address}"
        content = utils.http_get(url=url, retry=1)
        if not content:
            return []
        try:
            messages, emails = [], json.loads(content)
            for email in emails:
                html = email.get("html", "")
                if not html:
                    continue
                senders = email.get("from", [])
                sender = senders[0] if senders else {}
                messages.append(
                    Message(
                        id=email.get("id", ""),
                        sender=sender,
                        to={"address": account.address},
                        subject=email.get("subject", ""),
                        text=html,
                        html=html,
                    )
                )

            self._last_fetch_ok = True
            return messages
        except Exception:
            logger.error(f"[MailTMError] cannot get messages, domain: {self.api_address}, address: {account.address}")
            return []

    def delete_account(self, account: Account) -> bool:
        if not account:
            return False

        # url = f"{self.api_address}/user/box/{account.address}"
        # headers = {
        #     "Accept": "application/json, text/plain, */*",
        #     "Accept-Encoding": "gzip, deflate, br",
        #     "Origin": self.api_address,
        #     "Referer": self.api_address + "/",
        #     "User-Agent": utils.USER_AGENT,
        # }

        # try:
        #     request = urllib.request.Request(url=url, headers=headers, method="DELETE")
        #     response = utils.safe_urlopen(request, timeout=10, context=utils.CTX)
        #     status_code = response.getcode()
        #     return status_code == 204
        # except Exception:
        #     logger.error(
        #         f"[MailTMError] delete account failed, domain: {self.api_address}, address: {account.address}"
        #     )
        #     return False

        logger.info(f"[MailTMError] not support delete account, domain: {self.api_address}, address: {account.address}")
        return False


class LinShiEmail(TemporaryMail):
    def __init__(self) -> None:
        self.api_address = "https://linshiyouxiang.net"

    def get_domains_list(self) -> list[str]:
        content = utils.http_get(url=self.api_address)
        if not content:
            return []

        domians = re.findall(r'data-mailhost="@([a-zA-Z0-9\-_\.]+)"', content)
        # 该邮箱域名无法接收邮箱，移除
        domians = [d for d in domians if d != "idrrate.com"]

        return domians

    def get_account(self, retry: int = 3) -> Account:
        address = self.generate_address(bits=random.randint(6, 12))
        if not address:
            return None

        return Account(address=address)

    def get_messages(self, account: Account) -> list[Message]:
        self._last_fetch_ok = False
        if not account:
            self._last_fetch_ok = True
            return []

        address = account.address.split("@", maxsplit=1)[0]
        url = f"{self.api_address}/api/v1/mailbox/{address}"
        content = utils.http_get(url=url, retry=1)
        if not content:
            return []
        try:
            emails = json.loads(content)
            messages = []
            failed = False
            for email in emails:
                mail_id = email.get("id", "")
                sender = email.get("from", "")
                if not mail_id:
                    continue
                url = f"{self.api_address}/mailbox/{address}/{urllib.parse.quote(str(mail_id), safe='')}"
                content = utils.http_get(url=url)
                detail_failed = not content
                if detail_failed:
                    failed = True
                messages.append(
                    Message(
                        id=mail_id,
                        sender={sender: sender},
                        to={account.address: account.address},
                        subject=email.get("subject", ""),
                        text=content,
                        html=content,
                        failed=detail_failed,
                    )
                )
            self._last_fetch_ok = not failed
            return messages
        except Exception:
            return []

    def delete_account(self, account: Account) -> bool:
        logger.info(f"[MailTMError] not support delete account, domain: {self.api_address}")
        return False


class MailTM(TemporaryMail):
    """a python wrapper for mail.tm web api, which is documented here: https://api.mail.tm/"""

    _create_lock = threading.Lock()
    _last_create_ts = 0.0

    def __init__(self) -> None:
        self.api_address = "https://api.mail.tm"
        self.auth_headers = {}

    def get_domains_list(self) -> list[str]:
        headers = {"Accept": "application/ld+json"}
        try:
            content = utils.http_get(url=f"{self.api_address}/domains?page=1", headers=headers)
            if not content:
                return []

            response = json.loads(content)
            return [d for d in (x.get("domain", "") for x in response.get("hydra:member", [])) if d]
        except Exception:
            return []

    def _make_account_request(self, endpoint: str, address: str, password: str, retry: int = 3) -> Dict:
        if retry <= 0:
            return {}

        account = {"address": address, "password": password}
        headers = {"Accept": "application/ld+json", "Content-Type": "application/json"}

        data = bytes(json.dumps(account), encoding="UTF8")
        status, body = 0, b""
        try:
            if endpoint == "accounts":
                with MailTM._create_lock:
                    wait = 0.4 - (time.time() - MailTM._last_create_ts)
                    MailTM._last_create_ts = max(time.time(), MailTM._last_create_ts + 0.4)
                if wait > 0:
                    time.sleep(wait)
                request = urllib.request.Request(
                    url=f"{self.api_address}/{endpoint}",
                    data=data,
                    headers=headers,
                    method="POST",
                )
                with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                    status = response.getcode()
                    if status in (200, 201):
                        body = _read_bounded(response)
            else:
                request = urllib.request.Request(
                    url=f"{self.api_address}/{endpoint}",
                    data=data,
                    headers=headers,
                    method="POST",
                )
                with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                    status = response.getcode()
                    if status in (200, 201):
                        body = _read_bounded(response)
        except urllib.error.HTTPError as e:
            try:
                e.close()
            except Exception:
                pass
            if e.code == 429:
                time.sleep(1.5)
                return self._make_account_request(endpoint=endpoint, address=address, password=password, retry=retry - 1)
            return {}
        except Exception:
            return self._make_account_request(endpoint=endpoint, address=address, password=password, retry=retry - 1)

        if status not in (200, 201):
            return {}
        try:
            return json.loads(body)
        except Exception as e:
            logger.error(f"[MailTMError] invalid json response, domain: {self.api_address}, error: {e}")
            return {}

    def _generate_jwt(self, address: str, password: str, retry: int = 3) -> bool:
        jwt = self._make_account_request(endpoint="token", address=address, password=password, retry=retry)
        if not jwt or not isinstance(jwt, dict) or not jwt.get("token"):
            logger.error(f"[JWTError] generate jwt token failed, domain: {self.api_address}")
            return False

        self.auth_headers = {
            "Accept": "application/ld+json",
            "Content-Type": "application/json",
            "Authorization": "Bearer {}".format(jwt["token"]),
        }
        return True

    def get_account(self, retry: int = 3) -> Account:
        """create and return a new account."""
        address = self.generate_address(random.randint(6, 12))
        if not address:
            return None

        password = utils.random_chars(length=random.randint(8, 16), punctuation=True)
        response = self._make_account_request(endpoint="accounts", address=address, password=password, retry=retry)
        if not isinstance(response, dict) or not response or "id" not in response or "address" not in response:
            logger.error(f"[MailTMError] failed to create temporary email, domain: {self.api_address}")
            return None

        account = Account(address=response["address"], password=password, id=response["id"])
        self.auth_headers = {}
        if not self._generate_jwt(address=address, password=password, retry=retry):
            logger.error(f"[MailTMError] cannot generate jwt for account, domain: {self.api_address}")
            return None

        return account

    def get_messages(self, account: Account) -> list[Message]:
        """download a list of messages currently in the account."""
        self._last_fetch_ok = False
        if not account:
            self._last_fetch_ok = True
            return []
        if not self.auth_headers:
            return []

        content = utils.http_get(
            url="{}/messages?page={}".format(self.api_address, 1),
            headers=self.auth_headers,
            retry=2,
        )

        messages = []
        if not content:
            return messages

        try:
            dataset = json.loads(content).get("hydra:member", [])
            failed = False
            for message_data in dataset:
                mid = str(message_data["id"])
                content = utils.http_get(
                    url=f"{self.api_address}/messages/{urllib.parse.quote(mid, safe='')}",
                    headers=self.auth_headers,
                )
                detail_failed = not content
                if detail_failed:
                    failed = True
                    data = {}
                else:
                    try:
                        data = json.loads(content)
                    except Exception:
                        detail_failed = True
                        failed = True
                        data = {}
                text = data.get("text", "") if isinstance(data, dict) else ""
                html = data.get("html", "") if isinstance(data, dict) else ""
                messages.append(
                    Message(
                        id=message_data["id"],
                        sender=message_data["from"],
                        to=message_data["to"],
                        subject=message_data["subject"],
                        intro=message_data["intro"],
                        text=text,
                        html=html,
                        data=message_data,
                        failed=detail_failed,
                    )
                )
            self._last_fetch_ok = not failed
        except Exception as e:
            logger.error(f"failed to list messages, email: {account.address}, error: {e}")
        return messages

    def delete_account(self, account: Account) -> bool:
        """try to delete the account. returns True if it succeeds."""
        if account is None or not self.auth_headers:
            return False

        try:
            request = urllib.request.Request(
                url=f"{self.api_address}/accounts/{account.id}",
                headers=self.auth_headers,
                method="DELETE",
            )
            with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                status_code = response.getcode()
            return status_code == 204
        except Exception:
            logger.info(f"[MailTMError] delete account failed, domain: {self.api_address}, address: {account.address}")
            return False


class MOAKT(TemporaryMail):

    def __init__(self) -> None:
        self.api_address = "https://www.moakt.com/zh"
        self.headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept-Encoding": "gzip, deflate, br",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            "Origin": self.api_address,
            "Referer": self.api_address,
            "User-Agent": utils.USER_AGENT,
        }

    def get_domains_list(self) -> list[str]:
        content = utils.http_get(url=self.api_address)
        if not content:
            return []

        return re.findall(r'<option\s+value=".*">@([a-zA-Z0-9\.\-_]+)<\/option>', content)

    def _make_account_request(self, username: str, domain: str, retry: int = 3) -> Account:
        if retry <= 0:
            return None

        payload = {
            "domain": domain,
            "username": username,
            "preferred_domain": domain,
            "setemail": "创建",
        }

        data = bytes(json.dumps(payload), encoding="UTF8")
        try:
            post_headers = dict(self.headers)
            post_headers["Content-Type"] = "application/json"
            request = urllib.request.Request(
                url=f"{self.api_address}/inbox",
                data=data,
                headers=post_headers,
                method="POST",
            )
            # 不跟随重定向, 但走 SSRF 钉扎的 safe_urlopen
            with utils.safe_urlopen(request, timeout=10, context=utils.CTX, follow_redirects=False) as response:
                if not response or response.getcode() not in [200, 302]:
                    return None
                _ck = utils.extract_cookie(utils.set_cookie_headers(response))
                if _ck:
                    self.headers["Cookie"] = _ck
            return Account(address=f"{username}@{domain}")
        except Exception:
            return self._make_account_request(username=username, domain=domain, retry=retry - 1)

    def get_account(self, retry: int = 3) -> Account:
        address = self.generate_address(bits=random.randint(6, 12))
        if not address or retry <= 0:
            return None

        username, domain = address.split("@", maxsplit=1)
        return self._make_account_request(username=username, domain=domain, retry=retry)

    def get_messages(self, account: Account) -> list[Message]:
        self._last_fetch_ok = False
        if not account:
            self._last_fetch_ok = True
            return []

        messages = []
        content = utils.http_get(url=f"{self.api_address}/inbox", headers=self.headers)
        if not content:
            return messages

        mails = re.findall(r'<a\s+href="/zh(/email/[a-z0-9\-]+)">', content)
        if not mails:
            self._last_fetch_ok = True
            return messages

        failed = False
        for mail in mails:
            url = f"{self.api_address}{mail}/content/"
            content = utils.http_get(url=url, headers=self.headers)
            detail_failed = not content
            if detail_failed:
                failed = True
            messages.append(Message(id=mail, text=content, html=content, failed=detail_failed))
        self._last_fetch_ok = not failed
        return messages

    def delete_account(self, account: Account) -> bool:
        if not account:
            return False

        utils.http_get(url=f"{self.api_address}/inbox/logout", headers=self.headers)
        return True


def _is_valid_message_id(value: str) -> bool:
    text = (value or "").strip()
    if not text:
        return False
    normalized = text.replace("-", "+").replace("_", "/")
    normalized += "=" * (-len(normalized) % 4)
    return utils.isb64encode(normalized, padding=True)


class Emailnator(TemporaryMail):
    def __init__(self, onlygmail: bool = False) -> None:
        self.api_address = "https://www.emailnator.com"
        self.only_gmail = onlygmail
        self.headers = {
            "Accept": "application/json, text/plain, */*",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            "User-Agent": utils.USER_AGENT,
            "Content-Type": "application/json",
            "Origin": "https://www.emailnator.com",
            "Referer": "https://www.emailnator.com/",
        }

    def get_domains_list(self) -> list[str]:
        # unable to obtain the supported email domain through web api
        return ["gmail.com", "googlemail.com", "smartnator.com", "psnator.com", "tmpmailtor.com", "mydefipet.live"]

    def _get_xsrf_token(self, retry: int = 3) -> tuple[str, str]:
        cookies, xsrf_token, count = "", "", 1
        has_session = False
        while (not xsrf_token or not has_session) and count <= retry:
            count += 1
            try:
                request = urllib.request.Request(url=self.api_address, headers=self.headers)
                with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                    cookie_text = utils.set_cookie_headers(response)
                pairs = re.findall(r"(?:^|[;\n])\s*([A-Za-z0-9_\-]+)=([^;\n]*)", cookie_text)
                cookie_map = {}
                for name, value in pairs:
                    if name in ("XSRF-TOKEN", "gmailnator_session") and value:
                        cookie_map[name] = value.strip()
                has_session = "gmailnator_session" in cookie_map
                xsrf_token = urllib.parse.unquote(
                    cookie_map.get("XSRF-TOKEN", ""), encoding="utf8", errors="replace"
                )
                cookies = ";".join(f"{name}={value}" for name, value in cookie_map.items())
            except Exception:
                pass

        return cookies, xsrf_token

    def get_account(self, retry: int = 3) -> Account:
        if retry <= 0:
            return None
        cookie, xsrf_token = self._get_xsrf_token(retry=retry)
        if not cookie or not xsrf_token or "gmailnator_session=" not in cookie:
            logger.error(
                f"[EmailnatorError] cannot create account because cannot get cookies or xsrf_token or archieved max retry, domain: {self.api_address}"
            )
            return None

        self.headers["Cookie"] = cookie
        self.headers["X-XSRF-TOKEN"] = xsrf_token

        url = f"{self.api_address}/generate-email"
        params = ["plusGmail", "dotGmail"] if self.only_gmail else ["domain", "plusGmail", "dotGmail", "googleMail"]

        try:
            data = bytes(json.dumps({"email": params}), "UTF8")
            request = urllib.request.Request(url, data=data, headers=self.headers, method="POST")
            with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                status = response.getcode()
                body = _read_bounded(response)
        except Exception:
            return self.get_account(retry=retry - 1)

        if status != 200:
            logger.error(
                "[EmailnatorError] cannot create email account, domain: {}\tmessage: {}".format(
                    self.api_address, body.decode("UTF8", errors="ignore")
                )
            )
            return None
        try:
            content = body.decode("utf8")
        except Exception:
            content, dec_status = pool_helpers.decode_response_ex(
                body, "gzip", max_output=_MAX_MAIL_RESPONSE_BYTES
            )
            if dec_status not in ("ok", "partial"):
                logger.error(f"[EmailnatorError] invalid response body, domain: {self.api_address}, error: {dec_status}")
                return None
        try:
            payload = json.loads(content)
        except Exception as e:
            logger.error(f"[EmailnatorError] invalid json response, domain: {self.api_address}, error: {e}")
            return None
        emails = payload.get("email", []) if isinstance(payload, dict) else []
        return Account(emails[0]) if emails else None

    def get_messages(self, account: Account) -> list[Message]:
        self._last_fetch_ok = False
        if not account:
            self._last_fetch_ok = True
            return []
        try:
            content, messages = self._get_messages(address=account.address), []
            if not content:
                return messages

            dataset = json.loads(content).get("messageData", [])
            failed = False
            for data in dataset:
                messageid = data.get("messageID", "")
                # AD
                if not _is_valid_message_id(messageid):
                    continue

                content = self._get_messages(address=account.address, messageid=messageid)
                detail_failed = not content
                if detail_failed:
                    failed = True
                messages.append(
                    Message(
                        subject=data.get("subject", ""),
                        id=messageid,
                        sender={"address": data.get("from", "")},
                        html=content,
                        text=content,
                        failed=detail_failed,
                    )
                )
            self._last_fetch_ok = not failed
            return messages
        except Exception:
            return []

    def _get_messages(self, address: str, messageid: str = "", retry: int = 3) -> str:
        if not address or retry <= 0:
            logger.error(
                f"[EmailnatorError] cannot list messages because address is empty or archieved max retry, domain: {self.api_address}"
            )
            return ""

        url = f"{self.api_address}/message-list"
        params = {"email": address}
        if not utils.isblank(messageid):
            params["messageID"] = messageid

        try:
            data = bytes(json.dumps(params), "UTF8")
            request = urllib.request.Request(url, data=data, headers=self.headers, method="POST")
            with utils.safe_urlopen(request, timeout=10, context=utils.CTX) as response:
                content = ""
                if response.getcode() == 200:
                    content = _read_bounded(response)
                    try:
                        content = str(content, encoding="utf8")
                    except UnicodeDecodeError:
                        content, dec_status = pool_helpers.decode_response_ex(
                            content, "gzip", max_output=_MAX_MAIL_RESPONSE_BYTES
                        )
                        if dec_status not in ("ok", "partial"):
                            content = ""

            return content
        except Exception:
            return self._get_messages(address=address, messageid=messageid, retry=retry - 1)

    def delete_account(self, account: Account) -> bool:
        logger.info(f"[EmailnatorError] not support delete account, domain: {self.api_address}")
        return True


class TempMailPlus(TemporaryMail):
    """tempmail.plus public API — no signup, no rate-limit, multi-domain."""

    DOMAINS = ["mailto.plus", "fexbox.org", "any.pink", "merepost.com"]

    def __init__(self) -> None:
        self.api_address = "https://tempmail.plus"

    def get_domains_list(self) -> list[str]:
        return list(self.DOMAINS)

    def get_account(self, retry: int = 3) -> Account:
        address = self.generate_address(random.randint(7, 12))
        if not address:
            return None
        password = utils.random_chars(random.randint(10, 14), punctuation=False)
        return Account(id=address, address=address, password=password)

    def get_messages(self, account: Account) -> list[Message]:
        self._last_fetch_ok = False
        if not account or not account.address:
            self._last_fetch_ok = True
            return []
        url = f"{self.api_address}/api/mails?email={urllib.parse.quote(account.address)}"
        try:
            raw = utils.http_get(url=url, timeout=10, retry=1)
            if not raw:
                return []
            data = json.loads(raw)
            items = data.get("mail_list") or []
            messages = []
            failed = False
            for it in items:
                mail_id = it.get("mail_id")
                if not mail_id:
                    continue
                detail_url = f"{self.api_address}/api/mails/{urllib.parse.quote(str(mail_id), safe='')}?email={urllib.parse.quote(account.address)}"
                d_raw = utils.http_get(url=detail_url, timeout=10, retry=1)
                detail_failed = not d_raw
                if detail_failed:
                    failed = True
                    detail = it
                else:
                    try:
                        detail = json.loads(d_raw)
                        if not isinstance(detail, dict):
                            detail_failed = True
                            failed = True
                            detail = it
                    except Exception:
                        detail_failed = True
                        failed = True
                        detail = it
                text = str(detail.get("text") or detail.get("html") or it.get("subject") or "")
                messages.append(
                    Message(
                        id=str(mail_id),
                        text=text,
                        subject=str(detail.get("subject") or it.get("subject") or ""),
                        failed=detail_failed,
                    )
                )
            self._last_fetch_ok = not failed
            return messages
        except Exception:
            return []

    def delete_account(self, account: Account) -> bool:
        return True


class MailDrop(TemporaryMail):
    """api.maildrop.cc GraphQL API — no signup, no rate-limit."""

    def __init__(self) -> None:
        self.api_address = "https://api.maildrop.cc/graphql"

    def get_domains_list(self) -> list[str]:
        return ["maildrop.cc"]

    def _graphql(self, query: str) -> dict:
        payload = json.dumps({"query": query}).encode("utf8")
        headers = {"Content-Type": "application/json", "User-Agent": utils.USER_AGENT}
        req = urllib.request.Request(self.api_address, data=payload, headers=headers, method="POST")
        with utils.safe_urlopen(req, timeout=10, context=utils.CTX) as resp:
            return json.loads(_decode_body(_read_bounded(resp)))

    def get_account(self, retry: int = 3) -> Account:
        user = utils.random_chars(random.randint(8, 12), punctuation=False).lower()
        address = f"{user}@maildrop.cc"
        password = utils.random_chars(random.randint(10, 14), punctuation=False)
        return Account(id=user, address=address, password=password)

    def get_messages(self, account: Account) -> list[Message]:
        self._last_fetch_ok = False
        if not account or not account.id:
            self._last_fetch_ok = True
            return []
        try:
            mailbox = re.sub(r"[^a-z0-9._-]", "", account.id.lower())
            inbox = self._graphql(f'{{inbox(mailbox:"{mailbox}"){{id headerfrom subject}}}}')
            if not isinstance(inbox, dict) or inbox.get("errors") or inbox.get("data") is None:
                return []
            items = ((inbox.get("data") or {}).get("inbox")) or []
            messages = []
            failed = False
            for it in items:
                mid = str(it.get("id") or "")
                if not mid:
                    continue
                detail = self._graphql(
                    f'{{message(mailbox:{json.dumps(mailbox)},id:{json.dumps(mid)}){{id headerfrom subject data html}}}}'
                )
                if not isinstance(detail, dict) or detail.get("errors"):
                    detail_failed = True
                    failed = True
                    msg = {}
                else:
                    msg = (detail.get("data") or {}).get("message") or {}
                    detail_failed = not msg
                    if detail_failed:
                        failed = True
                text = str(msg.get("data") or msg.get("html") or it.get("subject") or "")
                messages.append(
                    Message(
                        id=mid,
                        text=text,
                        subject=str(msg.get("subject") or it.get("subject") or ""),
                        failed=detail_failed,
                    )
                )
            self._last_fetch_ok = not failed
            return messages
        except Exception:
            return []

    def delete_account(self, account: Account) -> bool:
        return True


class GuerrillaMail(TemporaryMail):
    """api.guerrillamail.com JSON API — skips welcome mail (id=1)."""

    def __init__(self) -> None:
        self.api_address = "https://api.guerrillamail.com/ajax.php"
        self.sid_token = ""

    def get_domains_list(self) -> list[str]:
        return ["guerrillamailblock.com"]

    def get_account(self, retry: int = 3) -> Account:
        if retry <= 0:
            return None
        try:
            raw = utils.http_get(url=f"{self.api_address}?f=get_email_address", timeout=10, retry=max(1, retry))
            if not raw:
                return None
            data = json.loads(raw)
            addr = str(data.get("email_addr") or "").strip()
            sid = str(data.get("sid_token") or "").strip()
            if not addr or not sid:
                return None
            self.sid_token = sid
            password = utils.random_chars(random.randint(10, 14), punctuation=False)
            return Account(id=sid, address=addr, password=password)
        except Exception:
            return None

    def get_messages(self, account: Account) -> list[Message]:
        self._last_fetch_ok = False
        if not account:
            self._last_fetch_ok = True
            return []
        sid = account.id or self.sid_token
        if not sid:
            return []
        try:
            raw = utils.http_get(
                url=f"{self.api_address}?f=get_email_list&offset=0&sid_token={urllib.parse.quote(sid)}",
                timeout=10,
                retry=1,
            )
            if not raw:
                return []
            items = (json.loads(raw).get("list")) or []
            messages = []
            failed = False
            for it in items:
                mid = str(it.get("mail_id") or "")
                mfrom = str(it.get("mail_from") or "").lower()
                if mid == "1" or "guerrillamail.com" in mfrom:
                    continue
                body = str(it.get("mail_body") or it.get("mail_excerpt") or it.get("mail_subject") or "")
                detail_failed = False
                if mid:
                    f_raw = utils.http_get(
                        url=f"{self.api_address}?f=fetch_email&email_id={urllib.parse.quote(mid)}&sid_token={urllib.parse.quote(sid)}",
                        timeout=10,
                        retry=1,
                    )
                    if f_raw:
                        body = str(json.loads(f_raw).get("mail_body") or body)
                    else:
                        detail_failed = True
                        failed = True
                messages.append(
                    Message(
                        id=mid,
                        text=body,
                        subject=str(it.get("mail_subject") or ""),
                        failed=detail_failed,
                    )
                )
            self._last_fetch_ok = not failed
            return messages
        except Exception:
            return []

    def delete_account(self, account: Account) -> bool:
        return True


def create_instance(only_gmail: bool = False) -> TemporaryMail:
    if only_gmail:
        return Emailnator(onlygmail=True)

    return random.choice([TempMailPlus(), MailDrop(), GuerrillaMail(), MailTM(), MOAKT()])


def create_candidates(only_gmail: bool = False) -> list[TemporaryMail]:
    if only_gmail:
        return [Emailnator(onlygmail=True)]
    # 免建账号、无 429 的 TempMailPlus/MailDrop 优先，轮换多样化域名避免单域名被拉黑
    head = [TempMailPlus(), MailDrop(), GuerrillaMail()]
    random.shuffle(head)
    return head + [MailTM(), MOAKT()]
