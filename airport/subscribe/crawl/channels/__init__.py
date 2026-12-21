# -*- coding: utf-8 -*-

from importlib import import_module

from crawl.base import CHANNELS

import_module(f"{__name__}.page")

__all__ = ["CHANNELS"]
