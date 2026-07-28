"""
asset_context.py
────────────────
Asset Context Manager — loads asset metadata from SQLite database and assets.yaml.
Supports tag classification criticalities and integrates directly into dynamic risk scoring.
"""

import os
import logging
from typing import Optional, List

try:
    import yaml
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False

logger = logging.getLogger("dfnetx.scoring.asset")

_DEFAULT_ASSET_FALLBACK = {
    "hostname":         "unknown",
    "criticality":      0.3,
    "network_exposure": 0.3,
    "data_sensitivity": 0.3,
    "environment":      "unknown",
    "owner":            "unassigned",
    "tags":             [],
}

_CRITICALITY_TEXT_TO_FLOAT = {
    "informational": 0.1,
    "low": 0.3,
    "medium": 0.5,
    "high": 0.8,
    "critical": 1.0
}

_TAG_CRITICALITY_MAP = {
    "domain-controller": 1.0,
    "active-directory": 1.0,
    "tier-0": 1.0,
    "pii": 0.9,
    "database": 0.9,
    "db": 0.8,
    "prod": 0.8,
    "production": 0.8,
    "internet-facing": 0.8,
    "web": 0.7,
    "nginx": 0.7,
    "windows": 0.5,
    "workstation": 0.5,
    "sysmon": 0.5,
    "laptop": 0.3,
    "developer": 0.3,
    "lab": 0.2,
    "security-tool": 0.6
}

_DEFAULT_ASSETS_YAML = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets.yaml")


class AssetContextManager:
    """
    Loads asset metadata from assets.yaml and SQLite database to provide context enrichment
    for the Risk Calculator.
    """

    def __init__(self, assets_path=None, asset_register=None, user_register=None):
        self._assets_path = assets_path or _DEFAULT_ASSETS_YAML
        self._asset_register = {}
        self._default_asset  = _DEFAULT_ASSET_FALLBACK.copy()

        # Allow constructor injection (unit tests, legacy compatibility)
        if asset_register is not None:
            self._asset_register = {
                ip: {**_DEFAULT_ASSET_FALLBACK, **details}
                for ip, details in asset_register.items()
            }
        else:
            self._load_from_yaml()

        self._user_register = user_register or {
            "root":          "system",
            "administrator": "system",
            "domain_admin":  "admin",
            "db_admin":      "admin",
        }

    # ── Public ────────────────────────────────────────────────────────────────

    def reload(self):
        """Hot-reload assets.yaml without engine restart."""
        self._load_from_yaml()
        logger.info("[AssetContext] Asset register reloaded from %s (%d entries)",
                    self._assets_path, len(self._asset_register))

    def build_context(self, event, crisis_state=None):
        """Returns enrichment context dict for the Risk Calculator."""
        dest_ip  = event.get("destination", {}).get("ip") or event.get("dest_ip")
        src_ip   = event.get("source", {}).get("ip") or event.get("src_ip")
        hostname = (event.get("host", {}) or {}).get("hostname", "")
        user_name = (event.get("user", {}) or {}).get("name", "guest")

        asset_details = (
            self.get_asset(dest_ip)
            or self.get_asset(src_ip)
            or self.get_asset(hostname)
            or self._enrich_tag_criticality(self._default_asset.copy())
        )

        user_priv = self._user_register.get(user_name.lower(), "user")

        return {
            "crisis_mode":  crisis_state or {"enabled": False, "scope": None},
            "asset_context": asset_details,
            "user_context":  {
                "username":       user_name,
                "privilege_level": user_priv,
            },
        }

    def get_asset(self, ip_or_hostname):
        """Direct lookup resolving DB -> YAML register -> defaults."""
        if not ip_or_hostname:
            return None
            
        # 1. Database Lookup
        db_asset = self._query_db_asset(ip_or_hostname)
        if db_asset:
            return self._enrich_tag_criticality(db_asset)

        # 2. YAML Register Lookup
        yaml_asset = None
        if ip_or_hostname in self._asset_register:
            yaml_asset = self._asset_register[ip_or_hostname].copy()
        else:
            yaml_asset = self._lookup_by_hostname(ip_or_hostname)

        if yaml_asset:
            return self._enrich_tag_criticality(yaml_asset.copy())

        # 3. Default asset fallback
        return self._enrich_tag_criticality(self._default_asset.copy())

    # ── Private ───────────────────────────────────────────────────────────────

    def _query_db_asset(self, ip_or_hostname: str) -> Optional[dict]:
        """Queries the SQLite database assets table for asset details."""
        try:
            from dfnetx_core.storage.event_store import get_event_store
            db = get_event_store()
            if not db:
                return None
            
            conn = db._connect()
            row = conn.execute(
                "SELECT * FROM assets WHERE ip_address = ? OR hostname = ?",
                (ip_or_hostname, ip_or_hostname)
            ).fetchone()
            conn.close()
            
            if row:
                d = dict(row)
                
                # Convert tags from comma-separated string to list
                tags_str = d.get("tags") or ""
                tags_list = [t.strip() for t in tags_str.split(",") if t.strip()]
                
                # Map text-based criticality to float representation
                crit_text = (d.get("criticality") or "medium").lower()
                crit_float = _CRITICALITY_TEXT_TO_FLOAT.get(crit_text, 0.5)
                
                return {
                    "hostname": d.get("hostname") or "unknown",
                    "criticality": crit_float,
                    "network_exposure": 0.3,
                    "data_sensitivity": crit_float,
                    "environment": "unknown",
                    "owner": d.get("owner") or "unassigned",
                    "tags": tags_list
                }
        except Exception as e:
            logger.warning("[AssetContext] DB asset lookup error: %s", e)
        return None

    def _enrich_tag_criticality(self, asset: dict) -> dict:
        """Dynamically boosts criticality based on classifications inside tags."""
        tags = asset.get("tags") or []
        crit = float(asset.get("criticality", 0.3))
        
        tag_scores = []
        for tag in tags:
            tag_lower = tag.lower()
            if tag_lower in _TAG_CRITICALITY_MAP:
                tag_scores.append(_TAG_CRITICALITY_MAP[tag_lower])
                
        if tag_scores:
            max_tag_crit = max(tag_scores)
            asset["criticality"] = max(crit, max_tag_crit)
            
        return asset

    def _load_from_yaml(self):
        if not _HAS_YAML:
            logger.warning("[AssetContext] PyYAML not available — using empty register")
            return
        if not os.path.exists(self._assets_path):
            logger.warning("[AssetContext] assets.yaml not found at %s — using defaults",
                           self._assets_path)
            return
        try:
            with open(self._assets_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)

            self._default_asset = {
                **_DEFAULT_ASSET_FALLBACK,
                **(data.get("default_asset") or {}),
            }

            raw_assets = data.get("assets") or {}
            self._asset_register = {}
            for ip, details in raw_assets.items():
                self._asset_register[str(ip)] = {
                    **self._default_asset,
                    **(details or {}),
                }

            logger.info("[AssetContext] Loaded %d assets from %s",
                        len(self._asset_register), self._assets_path)
        except Exception as exc:
            logger.error("[AssetContext] Failed to load assets.yaml: %s", exc)

    def _lookup_by_hostname(self, hostname):
        """Secondary lookup by hostname field (case-insensitive)."""
        if not hostname:
            return None
        hostname_lower = hostname.lower()
        for asset in self._asset_register.values():
            if asset.get("hostname", "").lower() == hostname_lower:
                return asset
        return None


# Alias for backward compatibility with DfNetXThreatEngine import
ContextBuilder = AssetContextManager
