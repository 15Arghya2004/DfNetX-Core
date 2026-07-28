"""
dfnetx_core/knowledge/__init__.py

DfNetX Knowledge Base (SKB) — Package Init.

Exposes SKBService as the primary entry point for all knowledge queries.
"""
from dfnetx_core.knowledge.skb_service import SKBService

__all__ = ["SKBService"]
__version__ = "1.0.0"
