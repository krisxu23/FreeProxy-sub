# -*- coding: utf-8 -*-

# @Author  : wzdnzd
# @Time    : 2022-07-15

import json
import os
import ssl
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.client import HTTPResponse

import utils
from config.models import StorageConfig, StorageItem
from logger import logger
from urlvalidator import isurl

LOCAL_STORAGE = "local"
SSL_CTX = ssl.create_default_context()


def _json_flag(data: object, key: str = "success") -> bool:
    """B10: 把响应 JSON 中的标志位转成严格的布尔值 (缺失/非真值一律 False, 字符串 "false"/"0" 不当作真)。"""
    if not isinstance(data, dict):
        return False
    value = data.get(key, False)
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return value is True or (isinstance(value, (int, float)) and value == 1)


class PushTo(object):
    def __init__(self, token: str = "", base: str = "", domain: str = "") -> None:
        base, domain = utils.trim(base), utils.trim(domain)
        if base and not domain:
            domain = base
        elif not base and domain:
            base = domain

        self.name = ""
        self.method = "PUT"
        self.domain = domain
        self.api_address = base
        self.token = "" if not token or not isinstance(token, str) else token

    def _local_path(self, folder: str, filename: str) -> str:
        if not filename or "\x00" in filename or "\x00" in (folder or ""):
            return ""
        if os.path.isabs(filename) or (folder and os.path.isabs(folder)):
            return ""
        basedir = os.path.realpath(os.path.abspath(os.environ.get("LOCAL_BASEDIR", "") or "."))
        try:
            savepath = os.path.realpath(os.path.join(basedir, folder or "", filename))
            if savepath == basedir or os.path.commonpath([basedir, savepath]) != basedir:
                return ""
            return savepath
        except (OSError, ValueError):
            return ""

    def _storage(self, content: str, filename: str, folder: str = "") -> bool:
        if not content or not filename:
            return False

        savepath = self._local_path(folder=folder, filename=filename)
        if not savepath:
            logger.error(f"[PushError] rejected unsafe local storage path: folder={folder!r}, filename={filename!r}")
            return False
        try:
            os.makedirs(os.path.dirname(savepath), exist_ok=True)
            tmp = f"{savepath}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
            try:
                with open(tmp, "w", encoding="utf8") as f:
                    f.write(content)
                    f.flush()
                os.replace(tmp, savepath)
            finally:
                if os.path.exists(tmp):
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
            return True
        except OSError as e:
            logger.error(f"[PushError] local storage write failed: {savepath}, error: {e}")
            return False

    def push_file(self, filepath: str, item: StorageItem, group: str = "", retry: int = 5) -> bool:
        if not os.path.exists(filepath) or not os.path.isfile(filepath):
            logger.error(f"[PushFileError] file {filepath} not found")
            return False

        content = " "
        with open(filepath, "r", encoding="utf8") as f:
            content = f.read()

        return self.push_to(content=content, item=item, group=group, retry=retry)

    def _read_response_body(self, response: HTTPResponse) -> bytes:
        try:
            return utils.read_response_limited(
                response,
                8 * 1024 * 1024,
                deadline=time.monotonic() + 30,
            )
        except Exception:
            return b""

    def push_to(self, content: str, item: StorageItem, group: str = "", retry: int = 5, **kwargs: object) -> bool:
        if not self.validate(item=item):
            logger.error(f"[PushError] push config is invalidate, domain: {self.name}")
            return False

        if item.local:
            if not self._storage(content=content, filename=item.local):
                logger.error(f"[PushError] local storage failed, domain: {self.name}, file: {item.local}")

        attempt = max(0, int(kwargs.pop("_attempt", 0) or 0))
        try:
            url, data, headers = self._generate_payload(content=content, item=item)
            payload = kwargs.get("payload", None)
            if payload and isinstance(payload, dict):
                data = json.dumps(payload).encode("UTF8")
        except Exception as e:
            logger.error(f"[PushError] generate payload failed, domain: {self.name}, error: {utils.redact_text(e)}")
            return False

        try:
            request = urllib.request.Request(url=url, data=data, headers=headers, method=self.method)
            with utils.safe_urlopen(request, timeout=60, context=SSL_CTX) as response:
                raw_body = self._read_response_body(response)
                if self._is_success(response, body=raw_body):
                    logger.info(f"[PushSuccess] push subscribes information to {self.name} successed, group=[{group}]")
                    return True

                # B10: 非成功响应同样进入重试路径; 响应体用 UTF-8 replace 解码 (unicode_escape 对非 ASCII 会抛错)
                try:
                    message = raw_body.decode("utf-8", errors="replace")
                except Exception:
                    message = "cannot read error message from response"
                code = getattr(response, "getcode", lambda: None)()
            safe_msg = utils.redact_text(message[:500])
            logger.info(f"[PushError]: group=[{group}], name: {self.name}, code: {code}, message: \n{safe_msg}")
            self._error_handler(group=group, message=safe_msg)
            if code is not None and 400 <= code < 500 and code not in (408, 429):
                return False
            retry -= 1
            if retry > 0:
                time.sleep(min(2 ** attempt, 8))
                return self.push_to(content, item, group, retry, _attempt=attempt + 1, **kwargs)
            return False

        except Exception as e:
            non_retryable_http = False
            try:
                if isinstance(e, urllib.error.HTTPError):
                    code = getattr(e, "code", None)
                    if code is not None and 400 <= code < 500 and code not in (408, 429):
                        non_retryable_http = True
                    try:
                        message = utils.read_response_limited(
                            e,
                            8 * 1024 * 1024,
                            deadline=time.monotonic() + 30,
                        ).decode("utf-8", errors="replace")
                    except Exception:
                        message = "cannot read error messgae from response"
                    finally:
                        try:
                            e.close()
                        except Exception:
                            pass
                    logger.error(
                        f"[PushError] request failed, code: {code}, url: {utils.mask(url)}, message: {utils.redact_text(message[:200])}"
                    )
            except Exception as inner:
                logger.error(f"[PushError] failed to process exception: {type(inner).__name__}")

            self._error_handler(group=group, message=utils.redact_text(str(e)))
            if non_retryable_http:
                return False

            retry -= 1
            if retry > 0:
                time.sleep(min(2 ** attempt, 8))
                return self.push_to(content, item, group, retry, _attempt=attempt + 1, **kwargs)

            return False

    def _is_success(self, response: HTTPResponse, body: bytes | None = None) -> bool:
        return response and response.getcode() == 200

    def _generate_payload(self, content: str, item: StorageItem) -> tuple[str, str, dict]:
        raise NotImplementedError

    def _error_handler(self, group: str = "", message: str = "") -> None:
        if message:
            logger.error(f"[PushError]: group=[{group}], name: {self.name}, error message: \n{message}")
        elif sys.exc_info()[0] is not None:
            logger.error(f"[PushError]: group=[{group}], name: {self.name}, error: {type(sys.exc_info()[1]).__name__ if sys.exc_info()[1] else 'unknown'}")
        else:
            logger.error(f"[PushError]: group=[{group}], name: {self.name}")

    def validate(self, item: StorageItem) -> bool:
        raise NotImplementedError

    def filter_push(self, items: dict[str, StorageItem]) -> dict[str, StorageItem]:
        raise NotImplementedError

    def raw_url(self, item: StorageItem) -> str:
        raise NotImplementedError


class PushToPasteGG(PushTo):
    """https://paste.gg"""

    def __init__(self, token: str, base: str = "", domain: str = "") -> None:
        base = utils.trim(base).removesuffix("/") or "https://api.paste.gg"
        if not isurl(base):
            raise ValueError(f"[PushError] invalid base address for pastegg: {base}")

        domain = utils.trim(domain).removesuffix("/") or "https://paste.gg"
        if not isurl(domain):
            raise ValueError(f"[PushError] invalid domain address for pastegg: {domain}")

        super().__init__(token=token, base=base, domain=domain)

        self.name = "pastegg"
        self.method = "PATCH"
        self.domain = domain
        self.api_address = f"{base}/v1/pastes"

    def validate(self, item: StorageItem) -> bool:
        if not isinstance(item, StorageItem):
            return False

        folder_id = item.folder_id
        file_id = item.file_id

        return "" != self.token.strip() and "" != folder_id.strip() and "" != file_id.strip()

    def _generate_payload(self, content: str, item: StorageItem) -> tuple[str, str, dict]:
        folder_id = item.folder_id
        file_id = item.file_id

        headers = {
            "Authorization": f"Key {self.token}",
            "Content-Type": "application/json",
            "User-Agent": utils.USER_AGENT,
        }
        data = json.dumps({"content": {"format": "text", "value": content}}).encode("UTF8")
        url = f"{self.api_address}/{urllib.parse.quote(str(folder_id), safe='')}/files/{urllib.parse.quote(str(file_id), safe='')}"

        return url, data, headers

    def _is_success(self, response: HTTPResponse, body: bytes | None = None) -> bool:
        return response and response.getcode() == 204

    def _error_handler(self, group: str = "", message: str = "") -> None:
        if message:
            logger.error(f"[PushError]: group=[{group}], name: {self.name}, error message: \n{message}")
        elif sys.exc_info()[0] is not None:
            logger.error(f"[PushError]: group=[{group}], name: {self.name}, error: {type(sys.exc_info()[1]).__name__ if sys.exc_info()[1] else 'unknown'}")
        else:
            logger.error(f"[PushError]: group=[{group}], name: {self.name}")

    def filter_push(self, items: dict[str, StorageItem]) -> dict[str, StorageItem]:
        records = {}
        for k, v in items.items():
            if self.token and v.folder_id and v.file_id and v.username:
                records[k] = v

        return records

    def raw_url(self, item: StorageItem) -> str:
        if not isinstance(item, StorageItem):
            return ""

        file_id = item.file_id
        folder_id = item.folder_id
        username = item.username

        if not file_id or not folder_id or not username:
            return ""

        return (
            f"{self.domain}/p/{urllib.parse.quote(str(username), safe='')}"
            f"/{urllib.parse.quote(str(folder_id), safe='')}"
            f"/files/{urllib.parse.quote(str(file_id), safe='')}/raw"
        )


class PushToDevbin(PushToPasteGG):
    """https://devbin.dev"""

    def __init__(self, token: str, base: str = "") -> None:
        base = utils.trim(base).removesuffix("/") or "https://devbin.dev"
        if not isurl(base):
            raise ValueError(f"[PushError] invalid base address for devbin: {base}")

        super().__init__(token=token, base=base)

        self.name = "devbin"
        self.domain = base
        self.api_address = f"{base}/api/v3/paste"

    def validate(self, item: StorageItem) -> bool:
        if not isinstance(item, StorageItem):
            return False

        file_id = item.file_id
        return "" != self.token.strip() and "" != file_id.strip()

    def filter_push(self, items: dict[str, StorageItem]) -> dict[str, StorageItem]:
        records = {}
        for k, v in items.items():
            if v.file_id and self.token:
                records[k] = v

        return records

    def _generate_payload(self, content: str, item: StorageItem) -> tuple[str, str, dict]:
        file_id = item.file_id

        headers = {
            "Authorization": self.token,
            "Content-Type": "application/json",
            "Accept": "*/*",
        }
        data = json.dumps({"content": content, "syntaxName": "auto"}).encode("UTF8")
        url = f"{self.api_address}/{urllib.parse.quote(str(file_id), safe='')}"

        return url, data, headers

    def _is_success(self, response: HTTPResponse, body: bytes | None = None) -> bool:
        return response and response.getcode() == 201

    def raw_url(self, item: StorageItem) -> str:
        if not isinstance(item, StorageItem) or not item.file_id:
            return ""

        file_id = item.file_id
        return f"{self.domain}/Raw/{urllib.parse.quote(str(file_id), safe='')}"


class PushToPastefy(PushToDevbin):
    """https://pastefy.app"""

    def __init__(self, token: str, base: str = "") -> None:
        base = utils.trim(base).removesuffix("/") or "https://pastefy.app"
        if not isurl(base):
            raise ValueError(f"[PushError] invalid base address for pastefy: {base}")

        super().__init__(token=token, base=base)

        self.name = "pastefy"
        self.method = "PUT"
        self.domain = base
        self.api_address = f"{base}/api/v2/paste"

    def _generate_payload(self, content: str, item: StorageItem) -> tuple[str, str, dict]:
        file_id = item.file_id

        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": utils.USER_AGENT,
        }
        data = json.dumps({"content": content}).encode("UTF8")
        url = f"{self.api_address}/{urllib.parse.quote(str(file_id), safe='')}"

        return url, data, headers

    def _is_success(self, response: HTTPResponse, body: bytes | None = None) -> bool:
        if not response or response.getcode() != 200:
            return False

        try:
            raw = self._read_response_body(response) if body is None else body
            return _json_flag(json.loads(raw))  # B10: 缺字段/字符串 "false" 不再误判成功
        except Exception:
            return False

    def _error_handler(self, group: str = "", message: str = "") -> None:
        if message:
            logger.error(f"[PushError]: group=[{group}], name: {self.name}, error message: \n{message}")
        elif sys.exc_info()[0] is not None:
            logger.error(f"[PushError]: group=[{group}], name: {self.name}, error: {type(sys.exc_info()[1]).__name__ if sys.exc_info()[1] else 'unknown'}")
        else:
            logger.error(f"[PushError]: group=[{group}], name: {self.name}")

    def raw_url(self, item: StorageItem) -> str:
        if not isinstance(item, StorageItem):
            return ""

        file_id = utils.trim(item.file_id)
        if not file_id:
            return ""

        return f"{self.domain}/{urllib.parse.quote(str(file_id), safe='')}/raw"


class PushToImperial(PushToPasteGG):
    """https://imperialb.in"""

    def __init__(self, token: str, base: str = "", domain: str = "") -> None:
        base = utils.trim(base).removesuffix("/") or "https://api.imperialb.in"
        if not isurl(base):
            raise ValueError(f"[PushError] invalid base address for imperial: {base}")

        domain = utils.trim(domain).removesuffix("/") or "https://imperialb.in"
        if not isurl(domain):
            raise ValueError(f"[PushError] invalid domain address for imperial: {domain}")

        super().__init__(token=token, base=base, domain=domain)

        self.name = "imperial"
        self.method = "PATCH"
        self.domain = domain
        self.api_address = f"{base}/v1/document"

    def raw_url(self, item: StorageItem) -> str:
        if not self.validate(item):
            return ""

        file_id = item.file_id
        return f"{self.domain}/r/{urllib.parse.quote(str(file_id), safe='')}"

    def validate(self, item: StorageItem) -> bool:
        if not isinstance(item, StorageItem):
            return False

        file_id = item.file_id
        return "" != self.token.strip() and "" != file_id.strip()

    def filter_push(self, items: dict[str, StorageItem]) -> dict[str, StorageItem]:
        records = {}
        for k, v in items.items():
            if v.file_id and self.token:
                records[k] = v

        return records

    def _generate_payload(self, content: str, item: StorageItem) -> tuple[str, str, dict]:
        file_id = item.file_id

        headers = {
            "Authorization": self.token,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": utils.USER_AGENT,
        }

        data = json.dumps({"id": file_id, "content": content}).encode("UTF8")
        return self.api_address, data, headers

    def _is_success(self, response: HTTPResponse, body: bytes | None = None) -> bool:
        if not response or response.getcode() != 200:
            return False

        try:
            raw = self._read_response_body(response) if body is None else body
            return _json_flag(json.loads(raw))  # B10: 缺字段/字符串 "false" 不再误判成功
        except Exception:
            return False


class PushToLocal(PushTo):
    def __init__(self) -> None:
        super().__init__(token="")
        self.name = "local"

    def validate(self, item: StorageItem) -> bool:
        return isinstance(item, StorageItem) and bool(item.file_id)

    def push_to(self, content: str, item: StorageItem, group: str = "", retry: int = 5) -> bool:
        folder = item.folder_id
        filename = item.file_id
        success = self._storage(content=content, filename=filename, folder=folder)
        message = "successed" if success else "failed"
        logger.info(f"[PushInfo] push subscribes information to {self.name} {message}, group=[{group}]")
        return success

    def filter_push(self, items: dict[str, StorageItem]) -> dict[str, StorageItem]:
        return {k: v for k, v in items.items() if isinstance(v, StorageItem) and v.file_id}

    def raw_url(self, item: StorageItem) -> str:
        if not isinstance(item, StorageItem):
            return ""

        file_id = item.file_id
        folder_id = item.folder_id
        filepath = self._local_path(folder=folder_id, filename=file_id)
        if not filepath:
            return ""
        return f"{utils.FILEPATH_PROTOCAL}{filepath}"


class PushToGist(PushTo):
    def __init__(self, token: str) -> None:
        super().__init__(token=token)

        self.name = "gist"
        self.api_address = "https://api.github.com/gists"
        self.domain = "https://gist.githubusercontent.com"
        self.method = "PATCH"

    def validate(self, item: StorageItem) -> bool:
        if not isinstance(item, StorageItem):
            return False

        gist_id = item.gist_id
        filename = item.filename

        return "" != self.token.strip() and "" != gist_id.strip() and "" != filename.strip()

    def _generate_payload(self, content: str, item: StorageItem) -> tuple[str, str, dict]:
        gist_id = item.gist_id
        filename = item.filename

        url = f"{self.api_address}/{urllib.parse.quote(str(gist_id), safe='')}"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": utils.USER_AGENT,
        }

        data = json.dumps({"files": {filename: {"content": content, "filename": filename}}}).encode("UTF8")
        return url, data, headers

    def _is_success(self, response: HTTPResponse, body: bytes | None = None) -> bool:
        return response and response.getcode() == 200

    def filter_push(self, items: dict[str, StorageItem]) -> dict[str, StorageItem]:
        if not self.token or not isinstance(items, dict):
            return {}

        return {k: v for k, v in items.items() if k and isinstance(v, StorageItem) and v.gist_id and v.filename}

    def raw_url(self, item: StorageItem) -> str:
        if not isinstance(item, StorageItem):
            return ""

        username = utils.trim(item.username)
        gist_id = utils.trim(item.gist_id)
        revision = utils.trim(item.revision)
        filename = utils.trim(item.filename)

        if not username or not gist_id or not filename:
            return ""

        prefix = f"{self.domain}/{username}/{gist_id}"
        quoted_filename = urllib.parse.quote(filename, safe="")
        if revision:
            return f"{prefix}/raw/{revision}/{quoted_filename}"

        return f"{prefix}/raw/{quoted_filename}"


class PushToQBin(PushToPastefy):
    """https://qbin.me"""

    def __init__(self, token: str, base: str = "") -> None:
        base = utils.trim(base).removesuffix("/") or "https://qbin.me"
        if not isurl(base):
            raise ValueError(f"[PushError] invalid base address for qbin: {base}")

        super().__init__(token=token, base=base)

        self.name = "qbin"
        self.method = "POST"
        self.domain = base
        self.api_address = f"{base}/save"

    def validate(self, item: StorageItem) -> bool:
        if not isinstance(item, StorageItem):
            return False

        file_id = item.file_id
        return "" != self.token.strip() and "" != utils.trim(file_id)

    def _generate_payload(self, content: str, item: StorageItem) -> tuple[str, str, dict]:
        file_id = item.file_id
        password = item.password
        expire = item.expire

        headers = {
            "Cookie": f"token={self.token}",
            "Content-Type": "text/plain; charset=UTF-8",
            "User-Agent": utils.USER_AGENT,
        }

        if isinstance(expire, int) and expire > 0:
            headers["x-expire"] = str(expire)

        url = f"{self.api_address}/{urllib.parse.quote(str(file_id), safe='')}"
        if password:
            url = f"{url}/{urllib.parse.quote(str(password), safe='')}"

        return url, content.encode("UTF-8"), headers

    def _is_success(self, response: HTTPResponse, body: bytes | None = None) -> bool:
        if not response or response.getcode() != 200:
            return False

        try:
            raw = self._read_response_body(response) if body is None else body
            result = json.loads(raw)
            return result.get("status", 403) == 200
        except Exception:
            return False

    def filter_push(self, items: dict[str, StorageItem]) -> dict[str, StorageItem]:
        records = {}
        for k, v in items.items():
            if v.file_id and self.token:
                records[k] = v

        return records

    def raw_url(self, item: StorageItem) -> str:
        if not isinstance(item, StorageItem):
            return ""

        file_id = utils.trim(item.file_id)
        password = utils.trim(item.password)

        if not file_id:
            return ""

        url = f"{self.domain}/r/{urllib.parse.quote(str(file_id), safe='')}"
        if password:
            url = f"{url}/{urllib.parse.quote(password, safe='')}"

        return url


SUPPORTED_ENGINES = set(["gist", "imperial", "pastefy", "pastegg", "qbin", "devbin"] + [LOCAL_STORAGE])


def get_instance(storage: StorageConfig) -> PushTo:
    if not isinstance(storage, StorageConfig):
        raise ValueError("[PushError] invalid storage config")

    engine = utils.trim(storage.engine).lower()
    if engine not in SUPPORTED_ENGINES:
        raise ValueError(f"[PushError] unknown storge type: {engine}")

    token = utils.trim(storage.token) or utils.trim(os.environ.get("PUSH_TOKEN", ""))
    if engine != LOCAL_STORAGE and not token:
        raise ValueError("[PushError] not found 'PUSH_TOKEN' in environment variables, please check it and try again")

    if engine == "gist":
        return PushToGist(token=token)

    base, domain = utils.trim(storage.base), utils.trim(storage.domain)
    if engine == "imperial":
        return PushToImperial(token=token, base=base, domain=domain)
    elif engine == "pastefy":
        return PushToPastefy(token=token, base=base or domain)
    elif engine == "pastegg":
        return PushToPasteGG(token=token, base=base, domain=domain)
    elif engine == "qbin":
        return PushToQBin(token=token, base=base or domain)
    elif engine == "devbin":
        return PushToDevbin(token=token, base=base or domain)

    return PushToLocal()
