# Suricata SID mapping

The in-house rules in `suricata/rules/*.rules` originally used SIDs 2100000-2109007.
Those numbers fall inside ranges that the Emerging Threats SID allocation assigns to
ET/Suricata (2100000-2103999 is ET's "forked GPL Snort signatures" range), which risks
collisions with, and confusion about the provenance of, upstream signatures.
Source: https://community.emergingthreats.net/t/signature-id-allocation-ranges/491

The rules were renumbered into the local-use range 1000000-1999999 with a fixed,
deterministic mapping:

    new_sid = old_sid - 1100000        (21xxxxx -> 10xxxxx)

`rev` values were left unchanged. Only the `sid` option was edited; rule logic and
messages are identical to the previous version.

Downstream impact: alerts produced after this change carry the new `signature_id`.
Stored alerts, dashboards or suppression entries that keyed on an old SID must be
translated with the table below. No Python code, test, rule-repository JSON or
collector mapping in this repository referenced the old SIDs at the time of the change.

Related references that were deliberately left unchanged:

- `verify.py` builds a synthetic alert with `signature_id: 2101411` ("ET SCAN SNMP ...").
  That is not one of the in-house SIDs (the in-house range never reached 2101411); it
  imitates an upstream signature in test traffic.
- `suricata/threshold.config` thresholds `sig_id 2000003` and `2000004`. Neither SID
  exists in `suricata/rules/`; both sit in the ET Open range. They are outside the
  scope of this renumbering and should be reviewed separately.

| Old SID | New SID | File | msg |
|---:|---:|---|---|
| 2100000 | 1000000 | `01_local.rules` | LOCAL ICMP Echo Request |
| 2100001 | 1000001 | `01_local.rules` | LOCAL Ping Sweep Detected |
| 2100002 | 1000002 | `01_local.rules` | LOCAL Suspicious TCP Flag Combination (FPU) |
| 2100003 | 1000003 | `01_local.rules` | LOCAL Basic Validation Check IP Options |
| 2101000 | 1001000 | `02_web.rules` | WEB-ATTACK SQL Injection Attempt (UNION SELECT) |
| 2101001 | 1001001 | `02_web.rules` | WEB-ATTACK SQL Injection Attempt (OR 1=1) |
| 2101002 | 1001002 | `02_web.rules` | WEB-ATTACK SQL Injection Attempt (information_schema) |
| 2101003 | 1001003 | `02_web.rules` | WEB-ATTACK SQL Injection Attempt (Time-Based SLEEP) |
| 2101004 | 1001004 | `02_web.rules` | WEB-ATTACK SQL Injection Attempt (LOAD_FILE) |
| 2101005 | 1001005 | `02_web.rules` | WEB-ATTACK SQL Injection Attempt (MSSQL xp_cmdshell) |
| 2101006 | 1001006 | `02_web.rules` | WEB-ATTACK SQL Injection Attempt (EXEC) |
| 2101007 | 1001007 | `02_web.rules` | WEB-ATTACK XSS Attempt (Script Tag) |
| 2101008 | 1001008 | `02_web.rules` | WEB-ATTACK XSS Attempt (javascript: scheme) |
| 2101009 | 1001009 | `02_web.rules` | WEB-ATTACK XSS Attempt (document.cookie) |
| 2101010 | 1001010 | `02_web.rules` | WEB-ATTACK XSS Attempt (onerror Event) |
| 2101011 | 1001011 | `02_web.rules` | WEB-ATTACK XSS Attempt (iframe) |
| 2101012 | 1001012 | `02_web.rules` | WEB-ATTACK Directory Traversal (../) |
| 2101013 | 1001013 | `02_web.rules` | WEB-ATTACK Sensitive File Access (/etc/passwd) |
| 2101014 | 1001014 | `02_web.rules` | WEB-ATTACK Sensitive File Access (boot.ini) |
| 2101015 | 1001015 | `02_web.rules` | WEB-ATTACK Remote File Inclusion (RFI) HTTP Attempt |
| 2101016 | 1001016 | `02_web.rules` | WEB-ATTACK Command Injection Attempt (whoami/id/uname) |
| 2101017 | 1001017 | `02_web.rules` | WEB-ATTACK Command Injection Attempt (Shell Invocation) |
| 2101018 | 1001018 | `02_web.rules` | WEB-ATTACK Command Injection Attempt (Download Command) |
| 2101019 | 1001019 | `02_web.rules` | WEB-ATTACK SQL Injection Attempt (Time-Based BENCHMARK) |
| 2101020 | 1001020 | `02_web.rules` | WEB-ATTACK SQL Injection Attempt (INTO OUTFILE) |
| 2101021 | 1001021 | `02_web.rules` | WEB-ATTACK XSS Attempt (onload Event) |
| 2101022 | 1001022 | `02_web.rules` | WEB-ATTACK XSS Attempt (svg) |
| 2101023 | 1001023 | `02_web.rules` | WEB-ATTACK Directory Traversal (..\) |
| 2101024 | 1001024 | `02_web.rules` | WEB-ATTACK Sensitive File Access (win.ini) |
| 2101025 | 1001025 | `02_web.rules` | WEB-ATTACK Remote File Inclusion (RFI) HTTPS Attempt |
| 2102000 | 1002000 | `03_recon.rules` | RECON Nmap User-Agent Scan Detected |
| 2102001 | 1002001 | `03_recon.rules` | RECON Masscan User-Agent Scan Detected |
| 2102002 | 1002002 | `03_recon.rules` | RECON Nikto Vulnerability Scan Detected |
| 2102003 | 1002003 | `03_recon.rules` | RECON Directory Bruteforce Tool Detected (Gobuster/Ferox/Dirsearch) |
| 2102004 | 1002004 | `03_recon.rules` | RECON TCP FIN Scan Detected |
| 2102005 | 1002005 | `03_recon.rules` | RECON TCP NULL Scan Detected |
| 2102006 | 1002006 | `03_recon.rules` | RECON TCP XMAS Scan Detected |
| 2102007 | 1002007 | `03_recon.rules` | RECON TCP SYN Scan Detected |
| 2102008 | 1002008 | `03_recon.rules` | RECON UDP Port Scan Detected |
| 2102009 | 1002009 | `03_recon.rules` | RECON ICMP Host Sweep Detected |
| 2103000 | 1003000 | `04_exploit.rules` | EXPLOIT Bash Shellshock Attempt (CVE-2014-6271) |
| 2103001 | 1003001 | `04_exploit.rules` | EXPLOIT Log4j JNDI Exploit Attempt (CVE-2021-44228) |
| 2103002 | 1003002 | `04_exploit.rules` | EXPLOIT Log4j JNDI Exploit Attempt (Body) |
| 2103003 | 1003003 | `04_exploit.rules` | EXPLOIT Outbound Reverse Shell Connection Established (sh) |
| 2103004 | 1003004 | `04_exploit.rules` | EXPLOIT Outbound Reverse Shell Connection Established (cmd.exe) |
| 2103005 | 1003005 | `04_exploit.rules` | EXPLOIT HTTP Command execution attempt (RCE) |
| 2103006 | 1003006 | `04_exploit.rules` | EXPLOIT Outbound Reverse Shell Connection Established (bash) |
| 2104000 | 1004000 | `05_malware.rules` | MALWARE Cobalt Strike HTTP Beacon Activity |
| 2104001 | 1004001 | `05_malware.rules` | MALWARE Metasploit/Meterpreter Reverse TCP Session Initiation |
| 2104002 | 1004002 | `05_malware.rules` | MALWARE PowerShell Empire C2 HTTP Callback |
| 2104003 | 1004003 | `05_malware.rules` | MALWARE Sliver C2 Beacon Activity |
| 2104004 | 1004004 | `05_malware.rules` | MALWARE Connection Attempt to Known C2 Port |
| 2105000 | 1005000 | `06_bruteforce.rules` | BRUTEFORCE SSH Authentication Attempt |
| 2105001 | 1005001 | `06_bruteforce.rules` | BRUTEFORCE FTP Login Attempt |
| 2105002 | 1005002 | `06_bruteforce.rules` | BRUTEFORCE HTTP Login Attempt |
| 2105003 | 1005003 | `06_bruteforce.rules` | BRUTEFORCE DVWA Login Attempt |
| 2105004 | 1005004 | `06_bruteforce.rules` | BRUTEFORCE RDP Connection Attempt |
| 2105005 | 1005005 | `06_bruteforce.rules` | BRUTEFORCE SMTP Auth Attempt |
| 2105006 | 1005006 | `06_bruteforce.rules` | BRUTEFORCE POP3 Login Attempt |
| 2105007 | 1005007 | `06_bruteforce.rules` | BRUTEFORCE IMAP Login Attempt |
| 2106000 | 1006000 | `07_dns.rules` | DNS Suspiciously Long Domain Query (Tunneling Indicator) |
| 2106001 | 1006001 | `07_dns.rules` | DNS Query for TXT Record (Suspicious Payload Staging) |
| 2106002 | 1006002 | `07_dns.rules` | DNS Query with Extremely Long Label |
| 2106003 | 1006003 | `07_dns.rules` | DNS DGA Domain Pattern Detected |
| 2106004 | 1006004 | `07_dns.rules` | DNS Query to Suspicious TLD (.xyz / .top) |
| 2106005 | 1006005 | `07_dns.rules` | DNS Fast Flux Indicator (Short TTL) |
| 2107000 | 1007000 | `08_tls.rules` | TLS Obsolete Protocol Version Active (TLS 1.0) |
| 2107001 | 1007001 | `08_tls.rules` | TLS Deprecated Cipher Suite Usage (RC4) |
| 2107002 | 1007002 | `08_tls.rules` | TLS Self-Signed SSL Certificate Detected (localhost) |
| 2107003 | 1007003 | `08_tls.rules` | TLS Suspicious SNI Indicator (.onion / Tor) |
| 2107004 | 1007004 | `08_tls.rules` | TLS Malware JA3 Fingerprint Match |
| 2107005 | 1007005 | `08_tls.rules` | TLS Malware JA4 Fingerprint Match |
| 2107006 | 1007006 | `08_tls.rules` | TLS Invalid Certificate Authority Issuer name |
| 2107007 | 1007007 | `08_tls.rules` | TLS Obsolete Protocol Version Active (TLS 1.1) |
| 2107008 | 1007008 | `08_tls.rules` | TLS Deprecated Cipher Suite Usage (DES) |
| 2108000 | 1008000 | `09_protocol.rules` | PROTOCOL SMB Administrative Share Connection (IPC$) |
| 2108001 | 1008001 | `09_protocol.rules` | PROTOCOL LDAP Cleartext Bind Attempt |
| 2108002 | 1008002 | `09_protocol.rules` | PROTOCOL Kerberos AS-REQ pre-authentication disabled |
| 2108003 | 1008003 | `09_protocol.rules` | PROTOCOL FTP Command Shell Upload Attempt (.sh) |
| 2108004 | 1008004 | `09_protocol.rules` | PROTOCOL Telnet Cleartext Session Established |
| 2108005 | 1008005 | `09_protocol.rules` | PROTOCOL RDP Session on Non-Standard Port |
| 2108006 | 1008006 | `09_protocol.rules` | PROTOCOL WinRM Over Unencrypted HTTP Connection |
| 2108007 | 1008007 | `09_protocol.rules` | PROTOCOL MQTT Publish Packet Detected |
| 2108008 | 1008008 | `09_protocol.rules` | PROTOCOL SSH Abuse Indicators (Rapid Sessions) |
| 2108009 | 1008009 | `09_protocol.rules` | PROTOCOL HTTP Anomalous Request (Missing Host) |
| 2108010 | 1008010 | `09_protocol.rules` | PROTOCOL SMB Administrative Share Connection (C$) |
| 2108011 | 1008011 | `09_protocol.rules` | PROTOCOL SMB Administrative Share Connection (ADMIN$) |
| 2108012 | 1008012 | `09_protocol.rules` | PROTOCOL FTP Command Shell Upload Attempt (.php) |
| 2109000 | 1009000 | `10_c2.rules` | C2 DNS Beaconing Indicators |
| 2109001 | 1009001 | `10_c2.rules` | C2 HTTP Beaconing Activity (admin/gate.php) |
| 2109002 | 1009002 | `10_c2.rules` | C2 HTTPS Beaconing Indicators (TLS Metadata) |
| 2109003 | 1009003 | `10_c2.rules` | C2 Reverse TCP Callback Payload Detected |
| 2109004 | 1009004 | `10_c2.rules` | C2 Active Port Connection Attempt |
| 2109005 | 1009005 | `10_c2.rules` | C2 Periodic Beaconing Connection detected |
| 2109006 | 1009006 | `10_c2.rules` | C2 Encoded User-Agent Header Attempt |
| 2109007 | 1009007 | `10_c2.rules` | C2 Suspicious Parameter Callback Patterns |
