"""
dfnetx_core/enrichment/mitre_mapper.py
Enriches detections with MITRE ATT&CK context.
"""
import json
import os
import logging

logger = logging.getLogger("dfnetx.mitre")

class MitreMapper:
    def __init__(self, map_path: str = None):
        if not map_path:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            map_path = os.path.join(base_dir, "prediction_engine", "data", "mitre_technique_map.json")
            
        self.map_path = map_path
        self.technique_map = {}
        
        # Comprehensive fallback technique registry to ensure no rule techniques resolve to "Unknown"
        self.common_techniques = {
            "T1001": {"name": "Data Obfuscation", "tactic": "Defense Evasion", "description": "Adversaries may obfuscate command and control communications to hide their activity."},
            "T1003": {"name": "OS Credential Dumping", "tactic": "Credential Access", "description": "Adversaries may dump credentials to obtain account login information."},
            "T1005": {"name": "Data from Local System", "tactic": "Collection", "description": "Adversaries may search local system sources to find data of interest."},
            "T1021": {"name": "Remote Services", "tactic": "Lateral Movement", "description": "Adversaries may use valid credentials to log into a service on another system."},
            "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration", "description": "Adversaries may steal data by sending it over an existing command and control channel."},
            "T1046": {"name": "Network Service Discovery", "tactic": "Discovery", "description": "Adversaries may attempt to discover remote services active on local network networks."},
            "T1047": {"name": "Windows Management Instrumentation", "tactic": "Execution", "description": "Adversaries may abuse WMI to execute local or remote commands and scripts."},
            "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration", "description": "Adversaries may exfiltrate data using protocol channels different from C2."},
            "T1053": {"name": "Scheduled Task/Job", "tactic": "Persistence", "description": "Adversaries may schedule tasks or jobs to execute malicious code automatically."},
            "T1055": {"name": "Process Injection", "tactic": "Privilege Escalation", "description": "Adversaries may inject code into active processes to evade domain defense mechanisms."},
            "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution", "description": "Adversaries may abuse command and script interpreters to run malicious commands."},
            "T1068": {"name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation", "description": "Adversaries may exploit software vulnerabilities to escalate privileges."},
            "T1070": {"name": "Indicator Removal", "tactic": "Defense Evasion", "description": "Adversaries may delete logs or artifacts to hide evidence of compromise."},
            "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control", "description": "Adversaries may communicate using application layer protocols to avoid detection."},
            "T1074": {"name": "Data Staged", "tactic": "Collection", "description": "Adversaries may stage collected data in central directories before exfiltration."},
            "T1078": {"name": "Valid Accounts", "tactic": "Defense Evasion", "description": "Adversaries may abuse valid credentials of existing accounts to log in."},
            "T1090": {"name": "Proxy", "tactic": "Command and Control", "description": "Adversaries may route command traffic through a proxy to obscure origins."},
            "T1110": {"name": "Brute Force", "tactic": "Credential Access", "description": "Adversaries may use brute force attacks to recover login passwords."},
            "T1189": {"name": "Drive-by Compromise", "tactic": "Initial Access", "description": "Adversaries may exploit web browsers or plugins during user access."},
            "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access", "description": "Adversaries may exploit public network software interfaces to gain entry."},
            "T1204": {"name": "User Execution", "tactic": "Execution", "description": "Adversaries may rely on users to click links or run files to start execution."},
            "T1486": {"name": "Data Encrypted for Impact", "tactic": "Impact", "description": "Adversaries may encrypt files to restrict access and disrupt operations."},
            "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "Persistence", "description": "Adversaries may establish logon helper entries to maintain persistence."},
            "T1558": {"name": "Use Alternate Authentication Material", "tactic": "Credential Access", "description": "Adversaries may abuse authentication tokens to access secure systems."},
            "T1566": {"name": "Phishing", "tactic": "Initial Access", "description": "Adversaries may send phishing emails to gain initial access."},
            "T1595": {"name": "Active Scanning", "tactic": "Reconnaissance", "description": "Adversaries may scan public subnets to identify vulnerable hosts."},
            "T1587": {"name": "Develop Capabilities", "tactic": "Resource Development", "description": "Adversaries may compile software or scripts to support attack operations."}
        }
        self._load_map()

    def _load_map(self):
        try:
            if os.path.exists(self.map_path):
                with open(self.map_path, "r") as f:
                    self.technique_map = json.load(f)
            else:
                logger.warning(f"MITRE map not found at {self.map_path}, using defaults.")
                self.technique_map = {}
            
            # Dynamically import additional mappings from the knowledge base directory
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            library_dir = os.path.join(base_dir, "knowledge", "attack_library", "entries")
            if os.path.exists(library_dir):
                for filename in os.listdir(library_dir):
                    if filename.endswith(".json"):
                        filepath = os.path.join(library_dir, filename)
                        try:
                            with open(filepath, "r") as f:
                                entries = json.load(f)
                                if isinstance(entries, list):
                                    for entry in entries:
                                        tid = entry.get("mitre_technique")
                                        if tid:
                                            self.technique_map[tid] = {
                                                "name": entry.get("attack_name", "Unknown"),
                                                "tactic": entry.get("mitre_tactic", "Unknown"),
                                                "description": entry.get("description", "No description available.")
                                            }
                        except Exception as e:
                            logger.error(f"Failed to load attack library entry file {filename}: {e}")
        except Exception as e:
            logger.error(f"Failed to load MITRE map: {e}")

    def enrich(self, technique_id: str) -> dict:
        """Returns MITRE context for a given technique ID."""
        if technique_id in self.technique_map:
            return self.technique_map[technique_id]
        if technique_id in self.common_techniques:
            return self.common_techniques[technique_id]
        return {"name": "Unknown", "tactic": "Unknown", "description": "No description available."}

