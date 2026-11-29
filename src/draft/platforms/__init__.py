from __future__ import annotations

from ..config import Target
from .base import Platform, Source

__all__ = ["Platform", "Source", "platform_for"]


def platform_for(target: Target) -> Platform:
    if target.platform == "elastic":
        from .elastic import Elastic
        return Elastic(target)
    if target.platform == "defender_xdr":
        from .defender import DefenderXDR
        return DefenderXDR(target)
    raise ValueError(f"unsupported platform {target.platform}")
