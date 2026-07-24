# Suricata IDS Integration for DfNetX V10

This directory contains production-grade threat signatures and configuration sets for the containerized Suricata IDS deployment.

## Contents
1. **`suricata.yaml`**: Custom main configuration file for Suricata. Configures `HOME_NET` to match Docker internal nets, enables `eve-log` format with verbose JSON payloads, and enables af-packet capture.
2. **Rules Configuration & Mapping files**:
   * `classification.config`: Custom classification rules defining alert priority levels.
   * `threshold.config`: Rules thresholding and rate limits (limits scanner/brute force fatigue).
   * `reference.config`: Maps external reference types (e.g. CVE, MITRE ATT&CK) to URLs.
3. **Signatures (`rules/`)**:
   * `rules/dfnetx.rules`: Unified rules entrypoint containing all signatures.
   * `rules/local.rules`: Baseline local icmp ping checks.
   * `rules/web.rules`: Injection, XSS, Command Execution, and Directory Traversal rules targeting DVWA.
   * `rules/reconnaissance.rules`: Scanning and bruteforcing detection rules.
   * `rules/attack.rules`: RCE detection.
   * `rules/malware.rules`: Active C2 backdoor callbacks detection on ports `4444` and `31337`.
4. **Validation and Tests**:
   * `validators.py`: Python syntax validator checking rule and YAML formats.
   * `test_suricata.py`: Unit test suite verifying matches against real exploit traffic strings.

## Rules Verification
Run the configuration validator and rule logic tests:
```bash
python suricata/validators.py
python -m unittest suricata/test_suricata.py
```
