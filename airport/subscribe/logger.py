# -*- coding: utf-8 -*-

# @Author  : wzdnzd
# @Time    : 2022-08-15

import logging
import logging.handlers
import os
import sys

import threading

DEFAULT_LOG_LEVEL = logging.DEBUG if os.getenv("LOG_LEVEL_DEBUG", "").lower() in ["true", "1"] else logging.INFO
DEFAULT_LOG_FMT = "%(asctime)s %(filename)s [line:%(lineno)d] %(levelname)s: %(message)s"
DEFAULT_LOG_DATETIME_FORMAT = "%Y-%m-%d %H:%M:%S"
DEFAULT_LOG_FILENAME = "workflow.log"

PATH = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))


class _LazyRotatingFileHandler(logging.Handler):
    def __init__(self, filename: str, max_bytes: int = 5 * 1024 * 1024, backup_count: int = 3) -> None:
        super().__init__()
        self.filename = filename
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self._handler: logging.Handler | None = None
        self._failed = False
        self._init_lock = threading.Lock()

    def _ensure(self) -> logging.Handler | None:
        if self._handler is not None or self._failed:
            return self._handler
        with self._init_lock:
            if self._handler is not None or self._failed:
                return self._handler
            try:
                handler = logging.handlers.RotatingFileHandler(
                    filename=self.filename,
                    maxBytes=self.max_bytes,
                    backupCount=self.backup_count,
                    encoding="utf8",
                )
                handler.setFormatter(self.formatter)
                self._handler = handler
            except OSError:
                self._failed = True
            return self._handler

    def emit(self, record: logging.LogRecord) -> None:
        handler = self._ensure()
        if handler is not None:
            handler.handle(record)

    def close(self) -> None:
        if self._handler is not None:
            self._handler.close()
        super().close()


class Logger:
    def __init__(self) -> None:
        self._logger = logging.getLogger("freeproxy")
        self._logger.setLevel(DEFAULT_LOG_LEVEL)
        self._logger.propagate = False
        self.formatter = logging.Formatter(fmt=DEFAULT_LOG_FMT, datefmt=DEFAULT_LOG_DATETIME_FORMAT)
        if not self._logger.handlers:
            self._logger.addHandler(self._get_console_handler())
            self._logger.addHandler(self._get_file_handler(filename=os.path.join(PATH, DEFAULT_LOG_FILENAME)))

    def _get_file_handler(self, filename: str) -> logging.Handler:
        """返回一个延迟打开的文件日志handler (带轮转)"""
        file_handler = _LazyRotatingFileHandler(filename=filename)
        file_handler.setFormatter(self.formatter)
        return file_handler

    def _get_console_handler(self) -> logging.StreamHandler:
        """返回一个输出到终端日志handler"""
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(self.formatter)
        return console_handler

    @property
    def logger(self) -> logging.Logger:
        return self._logger


logger = Logger().logger
