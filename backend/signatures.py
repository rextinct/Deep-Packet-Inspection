"""
Signature definitions across the 6 categories specified in Section V.3.a:
1. SQL Injection (High)
2. Cross-Site Scripting / XSS (Medium)
3. Directory Traversal (High)
4. FTP Brute-Force and Credential Probing (Medium)
5. Payload-Visible Reconnaissance (Low)
6. Shellcode / Remote Code Execution & Plaintext C2 Beaconing (Critical)
"""

from dataclasses import dataclass
from typing import List


@dataclass(frozen=True)
class SignatureRule:
    sig_id: str
    name: str
    category: str
    base_severity: str  # Low, Medium, High, Critical
    cvss_score: float
    pattern: str        # Bounded regex / literal pattern in normalized stream form
    protocol: str       # HTTP, FTP, DNS, TELNET, ANY


SEVERITY_ORDER = {
    "None": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}

ORDER_TO_SEVERITY = {v: k for k, v in SEVERITY_ORDER.items()}


DEFAULT_SIGNATURES: List[SignatureRule] = [
    # --- 1. SQL Injection (High: 7.0 - 8.9) ---
    SignatureRule("SIG-SQLI-001", "SQLi UNION SELECT", "SQL Injection", "High", 8.6, r"union\s{0,4}select", "HTTP"),
    SignatureRule("SIG-SQLI-002", "SQLi OR 1=1 Tautology", "SQL Injection", "High", 8.2, r"or\s{0,4}1=1", "HTTP"),
    SignatureRule("SIG-SQLI-003", "SQLi DROP TABLE", "SQL Injection", "High", 8.8, r"drop\s{0,4}table", "HTTP"),
    SignatureRule("SIG-SQLI-004", "SQLi INFORMATION_SCHEMA Probe", "SQL Injection", "High", 7.8, r"information_schema", "HTTP"),
    SignatureRule("SIG-SQLI-005", "SQLi Time-Based SLEEP", "SQL Injection", "High", 8.1, r"sleep\([0-9]{1,3}\)", "HTTP"),
    SignatureRule("SIG-SQLI-006", "SQLi BENCHMARK Execution", "SQL Injection", "High", 8.1, r"benchmark\([0-9]{1,8},", "HTTP"),
    SignatureRule("SIG-SQLI-007", "SQLi EXEC xp_cmdshell", "SQL Injection", "High", 8.9, r"xp_cmdshell", "HTTP"),
    SignatureRule("SIG-SQLI-008", "SQLi Boolean AND 1=1", "SQL Injection", "High", 7.5, r"and\s{0,4}1=1", "HTTP"),

    # --- 2. Cross-Site Scripting / XSS (Medium: 4.0 - 6.9) ---
    SignatureRule("SIG-XSS-001", "XSS <script> Tag", "Cross-Site Scripting (XSS)", "Medium", 6.1, r"<script[^>]{0,40}>", "HTTP"),
    SignatureRule("SIG-XSS-002", "XSS javascript: URI", "Cross-Site Scripting (XSS)", "Medium", 6.1, r"javascript:", "HTTP"),
    SignatureRule("SIG-XSS-003", "XSS onerror Event Handler", "Cross-Site Scripting (XSS)", "Medium", 5.8, r"onerror\s{0,2}=", "HTTP"),
    SignatureRule("SIG-XSS-004", "XSS onload Event Handler", "Cross-Site Scripting (XSS)", "Medium", 5.8, r"onload\s{0,2}=", "HTTP"),
    SignatureRule("SIG-XSS-005", "XSS document.cookie Access", "Cross-Site Scripting (XSS)", "Medium", 6.5, r"document\.cookie", "HTTP"),
    SignatureRule("SIG-XSS-006", "XSS <iframe Injection", "Cross-Site Scripting (XSS)", "Medium", 6.2, r"<iframe[^>]{0,40}>", "HTTP"),
    SignatureRule("SIG-XSS-007", "XSS alert() Proof-of-Concept", "Cross-Site Scripting (XSS)", "Medium", 5.4, r"alert\([^)]{0,30}\)", "HTTP"),

    # --- 3. Directory Traversal (High: 7.0 - 8.9) ---
    SignatureRule("SIG-TRAV-001", "Dot-Dot-Slash Traversal", "Directory Traversal", "High", 7.5, r"\.\./\.\./", "HTTP"),
    SignatureRule("SIG-TRAV-002", "Windows Backslash Traversal", "Directory Traversal", "High", 7.5, r"\.\.\\\.\.\\", "HTTP"),
    SignatureRule("SIG-TRAV-003", "Unix /etc/passwd Access", "Directory Traversal", "High", 8.2, r"/etc/passwd", "ANY"),
    SignatureRule("SIG-TRAV-004", "Unix /etc/shadow Access", "Directory Traversal", "High", 8.6, r"/etc/shadow", "ANY"),
    SignatureRule("SIG-TRAV-005", "Windows win.ini Access", "Directory Traversal", "High", 7.4, r"windows/win\.ini", "HTTP"),
    SignatureRule("SIG-TRAV-006", "Boot.ini System File Probe", "Directory Traversal", "High", 7.4, r"boot\.ini", "HTTP"),

    # --- 4. FTP Brute-Force & Credential Probing (Medium: 4.0 - 6.9) ---
    SignatureRule("SIG-FTP-001", "FTP Anonymous Login Probe", "FTP Brute-Force & Credential Probing", "Medium", 5.3, r"user anonymous", "FTP"),
    SignatureRule("SIG-FTP-002", "FTP Root Login Attempt", "FTP Brute-Force & Credential Probing", "Medium", 6.5, r"user root", "FTP"),
    SignatureRule("SIG-FTP-003", "FTP Admin Login Attempt", "FTP Brute-Force & Credential Probing", "Medium", 6.2, r"user admin", "FTP"),
    SignatureRule("SIG-FTP-004", "FTP Authentication Failure Burst (530)", "FTP Brute-Force & Credential Probing", "Medium", 5.9, r"530 login incorrect", "FTP"),
    SignatureRule("SIG-FTP-005", "FTP SITE EXEC Command", "FTP Brute-Force & Credential Probing", "Medium", 6.8, r"site exec", "FTP"),

    # --- 5. Payload-Visible Reconnaissance (Low: 0.1 - 3.9) ---
    SignatureRule("SIG-RECON-001", "SQLMap User-Agent Scanner", "Payload-Visible Reconnaissance", "Low", 3.5, r"user-agent: sqlmap", "HTTP"),
    SignatureRule("SIG-RECON-002", "Nikto Web Scanner User-Agent", "Payload-Visible Reconnaissance", "Low", 3.5, r"user-agent: nikto", "HTTP"),
    SignatureRule("SIG-RECON-003", "Nmap Scripting Engine Agent", "Payload-Visible Reconnaissance", "Low", 3.2, r"nmap scripting engine", "HTTP"),
    SignatureRule("SIG-RECON-004", "Gobuster / DirBuster Probe", "Payload-Visible Reconnaissance", "Low", 3.1, r"user-agent: gobuster", "HTTP"),
    SignatureRule("SIG-RECON-005", "WPScan WordPress Scanner", "Payload-Visible Reconnaissance", "Low", 3.3, r"user-agent: wpscan", "HTTP"),
    SignatureRule("SIG-RECON-006", "HTTP TRACE / TRACK Method Probe", "Payload-Visible Reconnaissance", "Low", 2.8, r"trace / http/1\.", "HTTP"),
    SignatureRule("SIG-RECON-007", "Exposed .git/config Probe", "Payload-Visible Reconnaissance", "Low", 3.8, r"get /\.git/config", "HTTP"),

    # --- 6. Shellcode / RCE & Plaintext C2 Beaconing (Critical: 9.0 - 10.0) ---
    SignatureRule("SIG-RCE-001", "Bash Reverse Shell (/dev/tcp)", "Shellcode / Remote Code Execution", "Critical", 9.8, r"/dev/tcp/[0-9]{1,3}\.", "ANY"),
    SignatureRule("SIG-RCE-002", "Netcat Reverse Shell (-e /bin/sh)", "Shellcode / Remote Code Execution", "Critical", 9.8, r"nc -e /bin/(ba)?sh", "ANY"),
    SignatureRule("SIG-RCE-003", "x86 NOP Sled Shellcode", "Shellcode / Remote Code Execution", "Critical", 9.4, r"\x90\x90\x90\x90\x90\x90\x90\x90", "ANY"),
    SignatureRule("SIG-RCE-004", "Command Injection ; /bin/sh", "Shellcode / Remote Code Execution", "Critical", 9.6, r";\s{0,2}/bin/(ba)?sh", "HTTP"),
    SignatureRule("SIG-RCE-005", "PowerShell EncodedCommand Payload", "Shellcode / Remote Code Execution", "Critical", 9.5, r"powershell(\.exe)? -enc", "ANY"),
    SignatureRule("SIG-RCE-006", "Log4Shell JNDI LDAP Injection", "Shellcode / Remote Code Execution", "Critical", 10.0, r"\$\{jndi:ldap://", "HTTP"),
    SignatureRule("SIG-C2-001", "Plaintext C2 Beacon Check-In", "Plaintext C2 Beaconing", "Critical", 9.2, r"beacon_id=[a-z0-9]{4,16}&cmd=", "HTTP"),
    SignatureRule("SIG-C2-002", "IRC Botnet PRIVMSG C2 Command", "Plaintext C2 Beaconing", "Critical", 9.1, r"privmsg #[a-z0-9_]{2,16} :!exec", "ANY"),
    SignatureRule("SIG-C2-003", "DNS Tunneling High-Entropy Exfil", "Plaintext C2 Beaconing", "Critical", 9.0, r"exfil\.[a-z0-9\-]{12,40}\.", "DNS"),
]
