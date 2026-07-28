"""
suricata/validators.py
Suricata Rule Syntax and YAML Configuration Validator.
"""
import os
import re
import yaml

def validate_suricata_rule(rule_str: str) -> list:
    errors = []
    rule_str = rule_str.strip()
    if not rule_str or rule_str.startswith("#"):
        return []

    # Check parenthesis matching
    if not (rule_str.endswith(")") and "(" in rule_str):
        errors.append("Rule options must be enclosed in parentheses (...) and rule must end with ')'")
        return errors

    header, options = rule_str.split("(", 1)
    options = options.rsplit(")", 1)[0].strip()

    # Validate header
    header_tokens = [t for t in header.strip().split() if t]
    if len(header_tokens) < 7:
        errors.append(f"Header must contain 7 tokens (action, proto, src_ip, src_port, direction, dst_ip, dst_port). Found: {header_tokens}")
    else:
        action, proto, src, src_p, direction, dst, dst_p = header_tokens[:7]
        if action not in ["alert", "log", "pass", "drop", "reject"]:
            errors.append(f"Invalid rule action: {action}")
        if proto not in ["tcp", "udp", "icmp", "ip", "http", "ftp", "tls", "dns"]:
            errors.append(f"Uncommon or invalid protocol: {proto}")
        if direction not in ["->", "<>"]:
            errors.append(f"Invalid direction operator: {direction}")

    # Validate options
    opt_list = [o.strip() for o in options.split(";") if o.strip()]
    has_sid = False
    has_msg = False
    for opt in opt_list:
        if ":" in opt:
            key, val = opt.split(":", 1)
            key = key.strip()
            if key == "sid":
                has_sid = True
                try:
                    int(val.strip())
                except ValueError:
                    errors.append(f"SID must be an integer: {val}")
            if key == "msg":
                has_msg = True
        else:
            pass

    if not has_sid:
        errors.append("Rule is missing required option: sid")
    if not has_msg:
        errors.append("Rule is missing required option: msg")

    return errors

def validate_rule_file(filepath: str) -> dict:
    if not os.path.exists(filepath):
        return {"status": "error", "message": f"File {filepath} not found."}
    
    file_errors = {}
    with open(filepath, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            errors = validate_suricata_rule(line)
            if errors:
                file_errors[idx] = {"rule": line, "errors": errors}

    if file_errors:
        return {"status": "invalid", "errors": file_errors}
    return {"status": "valid"}

def validate_suricata_yaml(filepath: str) -> dict:
    if not os.path.exists(filepath):
        return {"status": "error", "message": f"YAML {filepath} not found."}
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            yaml.safe_load(f)
        return {"status": "valid"}
    except Exception as e:
        return {"status": "invalid", "message": str(e)}

if __name__ == "__main__":
    import sys
    base_dir = os.path.dirname(os.path.abspath(__file__))
    rules_dir = os.path.join(base_dir, "rules")
    yaml_file = os.path.join(base_dir, "suricata.yaml")

    print("--- Running Suricata Configurations Validation ---")
    
    yaml_res = validate_suricata_yaml(yaml_file)
    print(f"suricata.yaml validation: {yaml_res['status'].upper()}")
    if yaml_res['status'] != "valid":
        print(f"  Error: {yaml_res.get('message')}")
        sys.exit(1)

    has_errors = False
    for filename in sorted(os.listdir(rules_dir)):
        if filename.endswith(".rules"):
            filepath = os.path.join(rules_dir, filename)
            rules_res = validate_rule_file(filepath)
            print(f"{filename} validation: {rules_res['status'].upper()}")
            if rules_res['status'] != "valid":
                has_errors = True
                for line, details in rules_res.get("errors", {}).items():
                    print(f"  [{filename}] Line {line}: {details['errors']}")
                    
    if has_errors:
        sys.exit(1)
        
    print("All configurations are syntactically valid!")

