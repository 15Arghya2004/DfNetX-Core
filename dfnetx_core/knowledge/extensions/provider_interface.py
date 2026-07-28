"""
dfnetx_core/knowledge/extensions/provider_interface.py

Extension interface definitions for future SKB data providers.

DESIGN-ONLY — No implementations.

These abstract base classes define the contract for future providers
that may be integrated with the DfNetX Knowledge Base:

  - CVEProvider              : CVE vulnerability database feeds
  - SigmaRulesProvider       : Sigma detection rules ingestion
  - YARARulesProvider        : YARA malware rules ingestion
  - ThreatActorProvider      : Threat actor profiles and TTPs
  - MalwareFamilyProvider    : Malware family profiles and behaviors
  - IOCIntelligenceProvider  : IOC feeds (IPs, domains, hashes)
  - AssetProfileProvider     : Asset inventory and criticality
  - VulnerabilityIntelProvider: Vulnerability intelligence feeds

Each provider MUST implement:
  - load()          : Initialize / fetch data
  - enrich(entry)   : Enrich an SKB attack entry with provider data
  - get_metadata()  : Return provider name, version, last_updated

No concrete implementations are built here.
"""
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional


class SKBProviderInterface(ABC):
    """
    Abstract base class for all DfNetX Knowledge Base data providers.

    Future providers extend this interface to inject external intelligence
    (CVE feeds, Sigma rules, YARA, threat actors, malware families, IOCs,
    asset profiles, vulnerability intelligence) into the SKB.
    """

    @abstractmethod
    def load(self) -> None:
        """
        Initialize the provider: load data from external source, file, or API.
        Called once at startup. Must be idempotent.
        """

    @abstractmethod
    def enrich(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """
        Enrich a single SKB attack entry dict with provider-specific data.

        Parameters
        ----------
        entry : dict — an SKB attack entry

        Returns
        -------
        dict — the same entry with provider data injected under the
               provider's namespace key in `future_extension_metadata`.
        """

    @abstractmethod
    def get_metadata(self) -> Dict[str, Any]:
        """
        Return provider metadata:
          { "name": str, "version": str, "last_updated": str, "status": str }
        """


# ─── Future Provider Stubs (design only) ─────────────────────────────────────

class CVEProvider(SKBProviderInterface):
    """
    [FUTURE] Ingests CVE vulnerability data and enriches SKB entries
    with CVE IDs, CVSS scores, affected software, and patch references.
    """
    def load(self) -> None:
        raise NotImplementedError("CVEProvider not yet implemented")

    def enrich(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError("CVEProvider not yet implemented")

    def get_metadata(self) -> Dict[str, Any]:
        return {"name": "CVEProvider", "version": "0.0.0", "status": "not_implemented"}


class SigmaRulesProvider(SKBProviderInterface):
    """
    [FUTURE] Loads Sigma detection rules and maps them to SKB attack entries
    via MITRE technique IDs.
    """
    def load(self) -> None:
        raise NotImplementedError("SigmaRulesProvider not yet implemented")

    def enrich(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError("SigmaRulesProvider not yet implemented")

    def get_metadata(self) -> Dict[str, Any]:
        return {"name": "SigmaRulesProvider", "version": "0.0.0", "status": "not_implemented"}


class YARARulesProvider(SKBProviderInterface):
    """
    [FUTURE] Loads YARA malware detection rules associated with attack techniques.
    """
    def load(self) -> None:
        raise NotImplementedError("YARARulesProvider not yet implemented")

    def enrich(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError("YARARulesProvider not yet implemented")

    def get_metadata(self) -> Dict[str, Any]:
        return {"name": "YARARulesProvider", "version": "0.0.0", "status": "not_implemented"}


class ThreatActorProvider(SKBProviderInterface):
    """
    [FUTURE] Provides threat actor profiles, aliases, TTPs, targets,
    and attribution confidence for SKB entries.
    """
    def load(self) -> None:
        raise NotImplementedError("ThreatActorProvider not yet implemented")

    def enrich(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError("ThreatActorProvider not yet implemented")

    def get_metadata(self) -> Dict[str, Any]:
        return {"name": "ThreatActorProvider", "version": "0.0.0", "status": "not_implemented"}


class MalwareFamilyProvider(SKBProviderInterface):
    """
    [FUTURE] Provides malware family profiles including behaviors,
    C2 protocols, file IOCs, and sandbox analysis reports.
    """
    def load(self) -> None:
        raise NotImplementedError("MalwareFamilyProvider not yet implemented")

    def enrich(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError("MalwareFamilyProvider not yet implemented")

    def get_metadata(self) -> Dict[str, Any]:
        return {"name": "MalwareFamilyProvider", "version": "0.0.0", "status": "not_implemented"}


class IOCIntelligenceProvider(SKBProviderInterface):
    """
    [FUTURE] Ingests IOC intelligence feeds (IP blocklists, domain blacklists,
    file hashes) and links them to SKB attack entries.
    """
    def load(self) -> None:
        raise NotImplementedError("IOCIntelligenceProvider not yet implemented")

    def enrich(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError("IOCIntelligenceProvider not yet implemented")

    def get_metadata(self) -> Dict[str, Any]:
        return {"name": "IOCIntelligenceProvider", "version": "0.0.0", "status": "not_implemented"}


class AssetProfileProvider(SKBProviderInterface):
    """
    [FUTURE] Integrates asset inventory and criticality profiles.
    Enriches attack impact assessments based on targeted asset sensitivity.
    """
    def load(self) -> None:
        raise NotImplementedError("AssetProfileProvider not yet implemented")

    def enrich(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError("AssetProfileProvider not yet implemented")

    def get_metadata(self) -> Dict[str, Any]:
        return {"name": "AssetProfileProvider", "version": "0.0.0", "status": "not_implemented"}


class VulnerabilityIntelProvider(SKBProviderInterface):
    """
    [FUTURE] Integrates vulnerability intelligence feeds (Tenable, Qualys, NVD)
    to link active vulnerabilities to relevant attack techniques.
    """
    def load(self) -> None:
        raise NotImplementedError("VulnerabilityIntelProvider not yet implemented")

    def enrich(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError("VulnerabilityIntelProvider not yet implemented")

    def get_metadata(self) -> Dict[str, Any]:
        return {"name": "VulnerabilityIntelProvider", "version": "0.0.0", "status": "not_implemented"}
