"""connectors/custom_json.py — Custom JSON Feed ingestion connector."""
import logging
import re
from typing import Any, Dict, List, Optional

from dfnetx_core.connector_framework.base_connector import BaseConnector
from dfnetx_core.config.settings import get_settings

logger = logging.getLogger("dfnetx.connector.custom_json")

class CustomJSONConnector(BaseConnector):
    name = "custom_json"
    enabled = False

    IOC_TYPE_IPS = {"ip", "ipv4", "ipv6"}
    IOC_TYPE_DOMAINS = {"domain", "dns", "hostname"}
    IOC_TYPE_URLS = {"url", "uri", "link"}
    IOC_TYPE_HASHES = {"hash", "md5", "sha1", "sha256"}
    HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
    URL_PATTERN = re.compile(r"^https?://", re.IGNORECASE)
    IP_PATTERN = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")

    def enrich(self, value: str) -> dict:
        settings = get_settings()
        feed_url = getattr(settings, "CUSTOM_FEED_URL", None)
        if not feed_url or not value:
            return {}

        stats = {
            "feed_url": feed_url,
            "entries_received": 0,
            "entries_normalized": 0,
            "entries_skipped_unsupported": 0,
            "entries_skipped_malformed": 0,
            "entries_matched": 0,
        }

        try:
            import requests

            resp = requests.get(feed_url, timeout=10)
            if resp.status_code != 200:
                logger.error("Custom JSON feed download failed: %s %s", resp.status_code, resp.text[:200])
                return {}

            logger.info("Custom JSON feed downloaded successfully from %s", feed_url)

            try:
                feed_data = resp.json()
            except ValueError as exc:
                logger.error("Custom JSON feed parse error from %s: %s", feed_url, exc)
                return {}

            if not isinstance(feed_data, list):
                logger.error("Custom JSON feed format invalid: expected list, got %s", type(feed_data).__name__)
                return {}

            stats["entries_received"] = len(feed_data)
            matches: List[Dict[str, Any]] = []
            seen_keys = set()
            normalized_entries = []

            for entry in feed_data:
                normalized = self._normalize_entry(entry)
                if normalized is None:
                    stats["entries_skipped_unsupported"] += 1
                    continue

                stats["entries_normalized"] += 1
                normalized_entries.append(normalized)

                if self._matches(normalized, value):
                    key = f"{normalized['ioc_type']}:{normalized['value']}"
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    matches.append(normalized)

            stats["entries_matched"] = len(matches)
            logger.info(
                "Custom JSON feed stats: received=%s normalized=%s skipped_unsupported=%s skipped_malformed=%s matched=%s",
                stats["entries_received"],
                stats["entries_normalized"],
                stats["entries_skipped_unsupported"],
                stats["entries_skipped_malformed"],
                stats["entries_matched"],
            )

            if matches:
                return {"matches": matches, "source": "custom_json", "stats": stats}
        except requests.RequestException as exc:
            logger.error("Custom JSON feed network error for %s: %s", feed_url, exc)
        except Exception as exc:
            logger.error("Custom JSON feed error for %s: %s", value, exc)

        return {}

    def _normalize_entry(self, entry: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(entry, dict):
            logger.debug("Skipping malformed custom JSON entry: not a dict")
            return None

        indicator = None
        ioc_type = None
        confidence = entry.get("confidence") or entry.get("threat_score") or entry.get("score")
        metadata = {
            "threat": entry.get("threat") or entry.get("description") or entry.get("comment"),
            "type": entry.get("type") or entry.get("ioc_type") or entry.get("kind"),
        }

        if entry.get("indicator"):
            indicator = str(entry.get("indicator")).strip()
            ioc_type = self._resolve_type(metadata["type"], indicator)

        if not indicator:
            for field in ["ip", "domain", "url", "md5", "sha1", "sha256", "value"]:
                if entry.get(field):
                    indicator = str(entry.get(field)).strip()
                    if field in self.IOC_TYPE_IPS:
                        ioc_type = "ip"
                    elif field in self.IOC_TYPE_DOMAINS:
                        ioc_type = "domain"
                    elif field in self.IOC_TYPE_URLS:
                        ioc_type = "url"
                    elif field in self.IOC_TYPE_HASHES:
                        ioc_type = "file_hash"
                    elif field == "value":
                        ioc_type = self._resolve_type(metadata["type"], indicator)
                    break

        if not indicator or not ioc_type:
            logger.debug("Skipping unsupported custom JSON entry: %s", entry)
            return None

        normalized_value = indicator.strip()
        if not normalized_value:
            logger.debug("Skipping malformed custom JSON entry with empty indicator: %s", entry)
            return None

        if ioc_type == "file_hash":
            normalized_value = normalized_value.lower()

        return {
            "ioc_type": ioc_type,
            "value": normalized_value,
            "confidence": confidence,
            "metadata": metadata,
            "raw": entry,
        }

    def _resolve_type(self, type_hint: Any, indicator: str) -> Optional[str]:
        if isinstance(type_hint, str):
            normalized = type_hint.strip().lower()
            if normalized in self.IOC_TYPE_IPS:
                return "ip"
            if normalized in self.IOC_TYPE_DOMAINS:
                return "domain"
            if normalized in self.IOC_TYPE_URLS:
                return "url"
            if normalized in self.IOC_TYPE_HASHES:
                return "file_hash"

        if self.URL_PATTERN.match(indicator):
            return "url"
        if self.IP_PATTERN.match(indicator):
            return "ip"
        if indicator and len(indicator) in self.HASH_LENGTHS and all(c in "0123456789abcdefABCDEF" for c in indicator):
            return "file_hash"

        return None

    def _matches(self, normalized: Dict[str, Any], value: str) -> bool:
        query = str(value).strip().lower()
        candidate = str(normalized["value"]).strip().lower()
        if query == candidate:
            return True

        # Accept URL match if the query is a URL and the candidate is the same URL.
        if self.URL_PATTERN.match(query) and self.URL_PATTERN.match(candidate):
            return query == candidate

        return False

    def ingest(self, payload: dict) -> dict:
        """Normalize a custom JSON payload to DfNetX SCEF format."""
        return {
            "source": {"ip": payload.get("src_ip", payload.get("source_ip", ""))},
            "destination": {"ip": payload.get("dst_ip", payload.get("dest_ip", ""))},
            "timestamp": payload.get("timestamp", ""),
            "event_type": payload.get("type", "custom"),
            "raw": payload,
        }
