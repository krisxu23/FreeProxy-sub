# -*- coding: utf-8 -*-

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Generic, TypeVar

from crawl.models import ChannelResult, CrawlContext
from logger import logger

TConfig = TypeVar("TConfig")

CHANNELS: dict[str, Channel[Any]] = {}


class Channel(ABC, Generic[TConfig]):
    name: str = ""

    @abstractmethod
    def crawl(self, config: TConfig, ctx: CrawlContext) -> ChannelResult:
        raise NotImplementedError


def register_channel(channel: Channel[Any]) -> Channel[Any]:
    if channel.name in CHANNELS and CHANNELS[channel.name] is not channel:
        logger.warning(f"[CrawlError] channel already registered, overwriting: {channel.name}")
    CHANNELS[channel.name] = channel
    return channel
