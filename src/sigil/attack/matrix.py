"""Static MITRE ATT&CK Enterprise matrix data.

Regenerate from mitreattack-python if needed -- this avoids the heavy
STIX2 runtime dependency.

Contains the 14 Enterprise tactics and a representative subset of ~100
techniques mapped to their parent tactics.  Every technique referenced
by the bundled sample Sigma rules is included so that coverage analysis
works out of the box.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Tactics (ordered per the ATT&CK matrix left-to-right)
# ---------------------------------------------------------------------------

TACTICS: list[str] = [
    "reconnaissance",
    "resource_development",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
]

# ---------------------------------------------------------------------------
# Enterprise technique / sub-technique matrix
# ---------------------------------------------------------------------------
# Each entry maps a technique ID to its human-readable name and the list
# of tactics it belongs to.  Sub-techniques inherit their parent tactic(s)
# unless the ATT&CK matrix specifies otherwise.
# ---------------------------------------------------------------------------

ENTERPRISE_MATRIX: dict[str, dict] = {
    # ── Reconnaissance ─────────────────────────────────────────────────
    "T1595": {
        "name": "Active Scanning",
        "tactics": ["reconnaissance"],
    },
    "T1592": {
        "name": "Gather Victim Host Information",
        "tactics": ["reconnaissance"],
    },
    "T1589": {
        "name": "Gather Victim Identity Information",
        "tactics": ["reconnaissance"],
    },
    "T1590": {
        "name": "Gather Victim Network Information",
        "tactics": ["reconnaissance"],
    },
    "T1598": {
        "name": "Phishing for Information",
        "tactics": ["reconnaissance"],
    },

    # ── Resource Development ───────────────────────────────────────────
    "T1583": {
        "name": "Acquire Infrastructure",
        "tactics": ["resource_development"],
    },
    "T1584": {
        "name": "Compromise Infrastructure",
        "tactics": ["resource_development"],
    },
    "T1587": {
        "name": "Develop Capabilities",
        "tactics": ["resource_development"],
    },
    "T1588": {
        "name": "Obtain Capabilities",
        "tactics": ["resource_development"],
    },
    "T1585": {
        "name": "Establish Accounts",
        "tactics": ["resource_development"],
    },

    # ── Initial Access ─────────────────────────────────────────────────
    "T1190": {
        "name": "Exploit Public-Facing Application",
        "tactics": ["initial_access"],
    },
    "T1566": {
        "name": "Phishing",
        "tactics": ["initial_access"],
    },
    "T1566.001": {
        "name": "Spearphishing Attachment",
        "tactics": ["initial_access"],
    },
    "T1566.002": {
        "name": "Spearphishing Link",
        "tactics": ["initial_access"],
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactics": [
            "initial_access", "defense_evasion",
            "persistence", "privilege_escalation",
        ],
    },
    "T1078.003": {
        "name": "Local Accounts",
        "tactics": [
            "initial_access", "defense_evasion",
            "persistence", "privilege_escalation",
        ],
    },
    # *** Referenced by sample rule: aws_iam_root_console_login.yml ***
    "T1078.004": {
        "name": "Cloud Accounts",
        "tactics": [
            "initial_access", "defense_evasion",
            "persistence", "privilege_escalation",
        ],
    },
    "T1199": {
        "name": "Trusted Relationship",
        "tactics": ["initial_access"],
    },
    "T1133": {
        "name": "External Remote Services",
        "tactics": ["initial_access", "persistence"],
    },

    # ── Execution ──────────────────────────────────────────────────────
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactics": ["execution"],
    },
    # *** Referenced by sample rules: powershell_download_cradle, valid_rule ***
    "T1059.001": {
        "name": "PowerShell",
        "tactics": ["execution"],
    },
    "T1059.003": {
        "name": "Windows Command Shell",
        "tactics": ["execution"],
    },
    # *** Referenced by sample rule: proc_creation_lnx_reverse_shell.yml ***
    "T1059.004": {
        "name": "Unix Shell",
        "tactics": ["execution"],
    },
    "T1059.006": {
        "name": "Python",
        "tactics": ["execution"],
    },
    "T1059.007": {
        "name": "JavaScript",
        "tactics": ["execution"],
    },
    "T1203": {
        "name": "Exploitation for Client Execution",
        "tactics": ["execution"],
    },
    "T1204": {
        "name": "User Execution",
        "tactics": ["execution"],
    },
    "T1204.002": {
        "name": "Malicious File",
        "tactics": ["execution"],
    },
    "T1047": {
        "name": "Windows Management Instrumentation",
        "tactics": ["execution"],
    },
    "T1053": {
        "name": "Scheduled Task/Job",
        "tactics": ["execution", "persistence", "privilege_escalation"],
    },
    # *** Referenced by sample rule: proc_creation_win_scheduled_task.yml ***
    "T1053.005": {
        "name": "Scheduled Task",
        "tactics": ["execution", "persistence", "privilege_escalation"],
    },
    "T1569": {
        "name": "System Services",
        "tactics": ["execution"],
    },
    "T1569.002": {
        "name": "Service Execution",
        "tactics": ["execution"],
    },

    # ── Persistence ────────────────────────────────────────────────────
    "T1547": {
        "name": "Boot or Logon Autostart Execution",
        "tactics": ["persistence", "privilege_escalation"],
    },
    # *** Referenced by sample rules: registry_set_persistence_run_key ***
    "T1547.001": {
        "name": "Registry Run Keys / Startup Folder",
        "tactics": ["persistence", "privilege_escalation"],
    },
    "T1136": {
        "name": "Create Account",
        "tactics": ["persistence"],
    },
    "T1136.001": {
        "name": "Local Account",
        "tactics": ["persistence"],
    },
    "T1543": {
        "name": "Create or Modify System Process",
        "tactics": ["persistence", "privilege_escalation"],
    },
    "T1543.003": {
        "name": "Windows Service",
        "tactics": ["persistence", "privilege_escalation"],
    },
    "T1546": {
        "name": "Event Triggered Execution",
        "tactics": ["persistence", "privilege_escalation"],
    },
    "T1574": {
        "name": "Hijack Execution Flow",
        "tactics": ["persistence", "privilege_escalation", "defense_evasion"],
    },
    # ── Privilege Escalation ───────────────────────────────────────────
    "T1548": {
        "name": "Abuse Elevation Control Mechanism",
        "tactics": ["privilege_escalation", "defense_evasion"],
    },
    "T1548.002": {
        "name": "Bypass User Account Control",
        "tactics": ["privilege_escalation", "defense_evasion"],
    },
    "T1134": {
        "name": "Access Token Manipulation",
        "tactics": ["privilege_escalation", "defense_evasion"],
    },
    "T1068": {
        "name": "Exploitation for Privilege Escalation",
        "tactics": ["privilege_escalation"],
    },

    # ── Defense Evasion ────────────────────────────────────────────────
    "T1140": {
        "name": "Deobfuscate/Decode Files or Information",
        "tactics": ["defense_evasion"],
    },
    "T1070": {
        "name": "Indicator Removal",
        "tactics": ["defense_evasion"],
    },
    "T1070.001": {
        "name": "Clear Windows Event Logs",
        "tactics": ["defense_evasion"],
    },
    "T1036": {
        "name": "Masquerading",
        "tactics": ["defense_evasion"],
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactics": ["defense_evasion"],
    },
    "T1562": {
        "name": "Impair Defenses",
        "tactics": ["defense_evasion"],
    },
    "T1562.001": {
        "name": "Disable or Modify Tools",
        "tactics": ["defense_evasion"],
    },
    "T1055": {
        "name": "Process Injection",
        "tactics": ["defense_evasion", "privilege_escalation"],
    },
    "T1218": {
        "name": "System Binary Proxy Execution",
        "tactics": ["defense_evasion"],
    },
    "T1218.011": {
        "name": "Rundll32",
        "tactics": ["defense_evasion"],
    },
    "T1112": {
        "name": "Modify Registry",
        "tactics": ["defense_evasion"],
    },

    # ── Credential Access ──────────────────────────────────────────────
    "T1003": {
        "name": "OS Credential Dumping",
        "tactics": ["credential_access"],
    },
    # *** Referenced by sample rules: mimikatz_execution, lsass_access ***
    "T1003.001": {
        "name": "LSASS Memory",
        "tactics": ["credential_access"],
    },
    "T1003.002": {
        "name": "Security Account Manager",
        "tactics": ["credential_access"],
    },
    "T1003.003": {
        "name": "NTDS",
        "tactics": ["credential_access"],
    },
    "T1110": {
        "name": "Brute Force",
        "tactics": ["credential_access"],
    },
    "T1110.003": {
        "name": "Password Spraying",
        "tactics": ["credential_access"],
    },
    "T1555": {
        "name": "Credentials from Password Stores",
        "tactics": ["credential_access"],
    },
    "T1552": {
        "name": "Unsecured Credentials",
        "tactics": ["credential_access"],
    },
    "T1558": {
        "name": "Steal or Forge Kerberos Tickets",
        "tactics": ["credential_access"],
    },
    "T1558.003": {
        "name": "Kerberoasting",
        "tactics": ["credential_access"],
    },

    # ── Discovery ──────────────────────────────────────────────────────
    "T1087": {
        "name": "Account Discovery",
        "tactics": ["discovery"],
    },
    "T1087.002": {
        "name": "Domain Account",
        "tactics": ["discovery"],
    },
    "T1083": {
        "name": "File and Directory Discovery",
        "tactics": ["discovery"],
    },
    "T1057": {
        "name": "Process Discovery",
        "tactics": ["discovery"],
    },
    "T1018": {
        "name": "Remote System Discovery",
        "tactics": ["discovery"],
    },
    "T1082": {
        "name": "System Information Discovery",
        "tactics": ["discovery"],
    },
    "T1016": {
        "name": "System Network Configuration Discovery",
        "tactics": ["discovery"],
    },
    "T1049": {
        "name": "System Network Connections Discovery",
        "tactics": ["discovery"],
    },
    "T1069": {
        "name": "Permission Groups Discovery",
        "tactics": ["discovery"],
    },

    # ── Lateral Movement ───────────────────────────────────────────────
    "T1021": {
        "name": "Remote Services",
        "tactics": ["lateral_movement"],
    },
    "T1021.001": {
        "name": "Remote Desktop Protocol",
        "tactics": ["lateral_movement"],
    },
    "T1021.002": {
        "name": "SMB/Windows Admin Shares",
        "tactics": ["lateral_movement"],
    },
    "T1021.006": {
        "name": "Windows Remote Management",
        "tactics": ["lateral_movement"],
    },
    "T1570": {
        "name": "Lateral Tool Transfer",
        "tactics": ["lateral_movement"],
    },

    # ── Collection ─────────────────────────────────────────────────────
    "T1560": {
        "name": "Archive Collected Data",
        "tactics": ["collection"],
    },
    "T1005": {
        "name": "Data from Local System",
        "tactics": ["collection"],
    },
    "T1114": {
        "name": "Email Collection",
        "tactics": ["collection"],
    },
    "T1074": {
        "name": "Data Staged",
        "tactics": ["collection"],
    },
    "T1113": {
        "name": "Screen Capture",
        "tactics": ["collection"],
    },

    # ── Command and Control ────────────────────────────────────────────
    "T1071": {
        "name": "Application Layer Protocol",
        "tactics": ["command_and_control"],
    },
    # *** Referenced by sample rule: net_connection_win_suspicious_outbound.yml ***
    "T1071.001": {
        "name": "Web Protocols",
        "tactics": ["command_and_control"],
    },
    "T1071.004": {
        "name": "DNS",
        "tactics": ["command_and_control"],
    },
    "T1132": {
        "name": "Data Encoding",
        "tactics": ["command_and_control"],
    },
    "T1573": {
        "name": "Encrypted Channel",
        "tactics": ["command_and_control"],
    },
    # *** Referenced by sample rule: proc_creation_win_powershell_download_cradle.yml ***
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactics": ["command_and_control"],
    },
    "T1572": {
        "name": "Protocol Tunneling",
        "tactics": ["command_and_control"],
    },
    "T1090": {
        "name": "Proxy",
        "tactics": ["command_and_control"],
    },
    "T1219": {
        "name": "Remote Access Software",
        "tactics": ["command_and_control"],
    },

    # ── Exfiltration ───────────────────────────────────────────────────
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "tactics": ["exfiltration"],
    },
    "T1048": {
        "name": "Exfiltration Over Alternative Protocol",
        "tactics": ["exfiltration"],
    },
    "T1567": {
        "name": "Exfiltration Over Web Service",
        "tactics": ["exfiltration"],
    },
    "T1029": {
        "name": "Scheduled Transfer",
        "tactics": ["exfiltration"],
    },

    # ── Impact ─────────────────────────────────────────────────────────
    "T1486": {
        "name": "Data Encrypted for Impact",
        "tactics": ["impact"],
    },
    "T1489": {
        "name": "Service Stop",
        "tactics": ["impact"],
    },
    "T1490": {
        "name": "Inhibit System Recovery",
        "tactics": ["impact"],
    },
    "T1529": {
        "name": "System Shutdown/Reboot",
        "tactics": ["impact"],
    },
    "T1531": {
        "name": "Account Access Removal",
        "tactics": ["impact"],
    },
    "T1485": {
        "name": "Data Destruction",
        "tactics": ["impact"],
    },
    "T1499": {
        "name": "Endpoint Denial of Service",
        "tactics": ["impact"],
    },
}
