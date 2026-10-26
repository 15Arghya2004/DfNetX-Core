"""
dfnetx_core/rule_define_studio/studio.py
Rule CRUD operations for the Rule Define Studio.
"""
import os
import re
import json
import uuid
import logging
from datetime import datetime, timezone
from dfnetx_core.config.settings import get_settings
from dfnetx_core.threat_engine.rdf_runtime.rdf_validator import RDFValidator
from dfnetx_core.security.paths import safe_child_path

logger = logging.getLogger("dfnetx.rule_studio")

# Rule ids become file names, so they are restricted to a safe charset with no
# path separators and no leading dot (no "..", no hidden files).
RULE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$")


def validate_rule_id(rule_id) -> str:
    """Return rule_id if it is safe to use as a file name, else raise ValueError."""
    if not isinstance(rule_id, str) or not RULE_ID_PATTERN.fullmatch(rule_id):
        raise ValueError(
            "Invalid rule id: use 1-64 characters from [A-Za-z0-9._-], not starting with '.'"
        )
    return rule_id


class RuleStudio:
    def __init__(self):
        settings = get_settings()
        self.rules_dir = settings.custom_rules_dir
        self.archive_dir = os.path.join(settings.DATA_DIR, "custom-rules", "archived")
        os.makedirs(self.archive_dir, exist_ok=True)
        self.validator = RDFValidator()

    def _get_rule_path(self, rule_id: str) -> str:
        validate_rule_id(rule_id)
        return safe_child_path(self.rules_dir, f"{rule_id}.json")

    def validate_rule(self, rule_dict: dict) -> list:
        """Return list of validation errors, or empty list if valid."""
        if not isinstance(rule_dict, dict):
            return ["Rule must be a JSON object"]
        try:
            # RDFValidator.validate_dict returns a (ok, error_message) tuple.
            ok, err = self.validator.validate_dict(rule_dict)
        except Exception as e:
            return [str(e)]
        if ok:
            return []
        return [err or "Rule failed schema validation"]

    @staticmethod
    def _version_str(value, default: str = "1") -> str:
        if value is None or value == "":
            return default
        return str(value)

    def _prepare(self, rule_dict: dict, rule_id: str, timestamp_field: str, version: str) -> dict:
        """Stamp id/timestamp/version in the rule's own format (metadata-based or flat)."""
        now = datetime.now(timezone.utc).isoformat()
        metadata = rule_dict.get("metadata")
        if isinstance(metadata, dict):
            metadata["id"] = rule_id
            metadata[timestamp_field] = now
            metadata["version"] = version
        else:
            rule_dict["rule_id"] = rule_id
            rule_dict[timestamp_field] = now
            rule_dict["version"] = version
        return rule_dict

    def create_rule(self, rule_dict: dict) -> dict:
        if not isinstance(rule_dict, dict):
            raise ValueError("Rule must be a JSON object")
        metadata = rule_dict.get("metadata")
        if metadata is not None and not isinstance(metadata, dict):
            raise ValueError("Rule metadata must be a JSON object")

        if isinstance(metadata, dict):
            rule_id = metadata.get("id")
            version = self._version_str(metadata.get("version"))
        else:
            rule_id = rule_dict.get("rule_id")
            version = self._version_str(rule_dict.get("version"))
        if not rule_id:
            # The RDF schema requires rule_id to be a UUIDv4.
            rule_id = str(uuid.uuid4())
        validate_rule_id(rule_id)

        self._prepare(rule_dict, rule_id, "created_at", version)

        # Validate the document exactly as it will be persisted and loaded.
        errors = self.validate_rule(rule_dict)
        if errors:
            raise ValueError(f"Rule validation failed: {errors}")

        path = self._get_rule_path(rule_id)
        if os.path.exists(path):
            raise ValueError(f"Rule {rule_id} already exists. Use update.")

        with open(path, "w") as f:
            json.dump(rule_dict, f, indent=4)
        
        logger.info(f"Created rule: {rule_id}")
        return rule_dict

    def update_rule(self, rule_id: str, rule_dict: dict) -> dict:
        path = self._get_rule_path(rule_id)
        if not os.path.exists(path):
            raise ValueError(f"Rule {rule_id} not found.")
        if not isinstance(rule_dict, dict):
            raise ValueError("Rule must be a JSON object")
        if "metadata" in rule_dict and not isinstance(rule_dict["metadata"], dict):
            raise ValueError("Rule metadata must be a JSON object")

        with open(path, "r") as f:
            old_rule = json.load(f)
        old_meta = old_rule.get("metadata") if isinstance(old_rule.get("metadata"), dict) else {}
        try:
            old_version = int(float(old_meta.get("version", old_rule.get("version", 1))))
        except (TypeError, ValueError):
            old_version = 1

        self._prepare(rule_dict, rule_id, "updated_at", str(old_version + 1))

        errors = self.validate_rule(rule_dict)
        if errors:
            raise ValueError(f"Rule validation failed: {errors}")

        with open(path, "w") as f:
            json.dump(rule_dict, f, indent=4)

        logger.info(f"Updated rule: {rule_id} (v{old_version + 1})")
        return rule_dict

    def get_rule(self, rule_id: str) -> dict:
        path = self._get_rule_path(rule_id)
        if not os.path.exists(path):
            return None
        with open(path, "r") as f:
            return json.load(f)

    def list_rules(self) -> list:
        rules = []
        for filename in os.listdir(self.rules_dir):
            if filename.endswith(".json"):
                with open(os.path.join(self.rules_dir, filename), "r") as f:
                    try:
                        rules.append(json.load(f))
                    except Exception as e:
                        logger.error(f"Failed to load {filename}: {e}")
        return rules

    def delete_rule(self, rule_id: str):
        path = self._get_rule_path(rule_id)
        if os.path.exists(path):
            archive_path = safe_child_path(self.archive_dir, f"{rule_id}.json")
            os.rename(path, archive_path)
            logger.info(f"Deleted (archived) rule: {rule_id}")
            return True
        return False
