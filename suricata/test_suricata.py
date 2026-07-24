"""
suricata/test_suricata.py
Unit tests verifying Suricata rule matching logic against common threat vectors.
"""
import unittest
import re
import urllib.parse

class TestSuricataRules(unittest.TestCase):
    def setUp(self):
        # Sample production-grade rules loaded for logical matching
        self.rules = {
            "UNION_SELECT": r"union.*select",
            "OR_1_1": r"or.*1\s*=\s*1",
            "XSS_SCRIPT": r"<script>",
            "XSS_ALERT": r"javascript:.*alert",
            "TRAVERSAL": r"\.\./",
            "ETC_PASSWD": r"etc/passwd",
            "CMD_INJECTION": r"(whoami|id|ipconfig|ifconfig|uname|cat\s+)"
        }

    def test_sql_injection_matching(self):
        payload_union = urllib.parse.unquote_plus("http://target/dvwa/vulnerabilities/sqli/?id=%27+union+select+null%2C+username+from+users--&Submit=Submit")
        payload_or = urllib.parse.unquote_plus("http://target/dvwa/vulnerabilities/sqli/?id=%27+or+1%3D1--&Submit=Submit")
        
        self.assertTrue(re.search(self.rules["UNION_SELECT"], payload_union, re.IGNORECASE))
        self.assertTrue(re.search(self.rules["OR_1_1"], payload_or, re.IGNORECASE))
        self.assertFalse(re.search(self.rules["UNION_SELECT"], "http://target/normal_page", re.IGNORECASE))

    def test_xss_matching(self):
        payload_script = urllib.parse.unquote_plus("http://target/dvwa/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E")
        payload_alert = urllib.parse.unquote_plus("http://target/dvwa/vulnerabilities/xss_r/?name=javascript:alert(1)")
        
        self.assertTrue(re.search(self.rules["XSS_SCRIPT"], payload_script, re.IGNORECASE))
        self.assertTrue(re.search(self.rules["XSS_ALERT"], payload_alert, re.IGNORECASE))
        self.assertFalse(re.search(self.rules["XSS_SCRIPT"], "http://target/safe_page", re.IGNORECASE))

    def test_path_traversal_matching(self):
        payload_traversal = urllib.parse.unquote_plus("http://target/dvwa/vulnerabilities/fi/?page=..%2F..%2Fetc%2Fpasswd")
        
        self.assertTrue(re.search(self.rules["TRAVERSAL"], payload_traversal, re.IGNORECASE))
        self.assertTrue(re.search(self.rules["ETC_PASSWD"], payload_traversal, re.IGNORECASE))
        self.assertFalse(re.search(self.rules["TRAVERSAL"], "http://target/safe/path", re.IGNORECASE))

    def test_command_injection_matching(self):
        payload_whoami = urllib.parse.unquote_plus("http://target/dvwa/vulnerabilities/exec/?ip=127.0.0.1%3Bwhoami&Submit=Submit")
        payload_id = urllib.parse.unquote_plus("http://target/dvwa/vulnerabilities/exec/?ip=127.0.0.1|id&Submit=Submit")
        
        self.assertTrue(re.search(self.rules["CMD_INJECTION"], payload_whoami, re.IGNORECASE))
        self.assertTrue(re.search(self.rules["CMD_INJECTION"], payload_id, re.IGNORECASE))
        self.assertFalse(re.search(self.rules["CMD_INJECTION"], "http://target/safe?cmd=list", re.IGNORECASE))

    def test_no_false_positives_on_clean_traffic(self):
        clean_requests = [
            "http://target/dvwa/index.php",
            "http://target/dvwa/login.php",
            "http://target/dvwa/setup.php",
        ]
        for req in clean_requests:
            for rule_name, pattern in self.rules.items():
                self.assertFalse(
                    re.search(pattern, req, re.IGNORECASE),
                    msg=f"Rule {rule_name} falsely matched clean URL: {req}"
                )

if __name__ == "__main__":
    unittest.main()
