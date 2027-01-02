"""
Crazy Alchemy - TrapNet Active Deception & HoneyToken Canary Engine
Provides active network and host deception defense:
1. Multi-protocol fake service listeners (HTTP, FTP, Telnet, Redis, MySQL, SSH, RDP, SMB).
2. Interactive protocol emulation that lures intruders and captures credentials/payloads.
3. HoneyToken Canary file tripwires that detect infostealers and ransomware in real time.
4. One-click defensive deception presets and categorized template catalog.
5. Automated firewall IP banning, forensics capture, and threat classification.
"""

import os
import sys
import time
import socket
import select
import sqlite3
import logging
import threading
import struct
import base64
import json
import hashlib
import tempfile
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Callable, Set, Any, Tuple
from backend.miragenet import MirageNetEngine
from backend.network_safeguards import is_non_routable_or_critical_ip

logger = logging.getLogger('crazyalchemy.win.honeypot')

# Default deception trap ports mapping: port -> service banner / label
DEFAULT_TRAP_PORTS: Dict[int, str] = {
    22: "OpenSSH_8.9p1 Ubuntu-3ubuntu0.4",
    23: "Telnet Service Ready",
    445: "SMBv2 Microsoft-DS",
    1433: "Microsoft SQL Server",
    3306: "5.7.42-MySQL-Community-Server",
    3389: "Remote Desktop Protocol (RDP)",
    5900: "RFB 003.008 (VNC Server)"
}

SAFE_WHITELIST_IPS: Set[str] = {
    "127.0.0.1",
    "::1",
    "0.0.0.0"
}

# ==============================================================================
# 🎯 COMPREHENSIVE DECOY SERVICE CATALOG
# 26 Decoy Services categorized across 6 operational sectors
# ==============================================================================
DECOY_CATALOG: Dict[str, List[Dict[str, Any]]] = {
    "remote_access": [
        {
            "id": "ssh",
            "name": "OpenSSH Secure Shell (Linux Gateway)",
            "default_port": 22,
            "category": "Remote Administration",
            "protocol": "raw",
            "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n",
            "risk_level": "Critical",
            "icon": "🔑",
            "description": "Catches automated SSH brute-force worms, Mirai botnets, and unauthorized credential stuffers.",
            "recommended": True
        },
        {
            "id": "telnet",
            "name": "Cisco / Linux Telnet Management Gateway",
            "default_port": 23,
            "category": "Remote Administration",
            "protocol": "telnet",
            "banner": "\r\nUser Access Verification\r\n\r\nUsername: ",
            "risk_level": "High",
            "icon": "📟",
            "description": "Emulates an interactive router terminal prompt; captures attempted usernames and passwords before dropping.",
            "recommended": True
        },
        {
            "id": "rdp",
            "name": "Windows Remote Desktop Protocol (RDP)",
            "default_port": 3389,
            "category": "Remote Administration",
            "protocol": "raw",
            "banner": "\x03\x00\x00\x13\x0e\xd0\x00\x00\x124\x00\x02\x01\x08\x00\x00\x00\x00\x00",
            "risk_level": "Critical",
            "icon": "🖥️",
            "description": "Catches ransomware operators and internet-wide port scanners hunting for exposed Windows RDP servers.",
            "recommended": True
        },
        {
            "id": "vnc",
            "name": "VNC Remote Desktop Framebuffer",
            "default_port": 5900,
            "category": "Remote Administration",
            "protocol": "raw",
            "banner": "RFB 003.008\n",
            "risk_level": "High",
            "icon": "🖵",
            "description": "Deceives remote control scanners searching for unauthenticated or default-password virtual desktop servers.",
            "recommended": True
        },
        {
            "id": "winrm",
            "name": "Windows Remote Management (WinRM HTTP)",
            "default_port": 5985,
            "category": "Remote Administration",
            "protocol": "http",
            "banner": "Microsoft-HTTPAPI/2.0",
            "risk_level": "Critical",
            "icon": "⚡",
            "description": "Catches lateral movement attempts using PowerShell Remoting and WinRM management endpoints.",
            "recommended": False
        }
    ],
    "databases": [
        {
            "id": "mysql",
            "name": "MySQL Community Server Database",
            "default_port": 3306,
            "category": "Enterprise Databases",
            "protocol": "mysql",
            "banner": "5.7.42-MySQL-Community-Server",
            "risk_level": "Critical",
            "icon": "🐬",
            "description": "Sends standard MySQL 5.7 protocol handshake; captures automated SQL injection probes and database crawlers.",
            "recommended": True
        },
        {
            "id": "mssql",
            "name": "Microsoft SQL Server TDS Listener",
            "default_port": 1433,
            "category": "Enterprise Databases",
            "protocol": "raw",
            "banner": "\x04\x01\x00\x25\x00\x00\x01\x00\x00\x00\x15\x00\x06\x01\x00\x1b\x00\x01\x02\x00\x1c\x00\x0c\x03\x00\x28\x00\x04\xff\x08\x00\x01\x55\x00\x00\x02",
            "risk_level": "Critical",
            "icon": "🗄️",
            "description": "Lures MSSQL brute-force worms and corporate database ransomware trying default SA credentials.",
            "recommended": True
        },
        {
            "id": "postgres",
            "name": "PostgreSQL Database Engine",
            "default_port": 5432,
            "category": "Enterprise Databases",
            "protocol": "raw",
            "banner": "E\x00\x00\x00\x54SFATAL\x00C28000\x00Mpassword authentication failed\x00\x00",
            "risk_level": "High",
            "icon": "🐘",
            "description": "Detects automated PostgreSQL database discovery and credential stuffing scripts.",
            "recommended": False
        },
        {
            "id": "redis",
            "name": "Redis In-Memory Key-Value Cache",
            "default_port": 6379,
            "category": "Enterprise Databases",
            "protocol": "redis",
            "banner": "-NOAUTH Authentication required.\r\n",
            "risk_level": "Critical",
            "icon": "🔴",
            "description": "Interactive Redis honeypot that catches crypto-miners and ransomware trying to execute unauthenticated Redis writes.",
            "recommended": True
        },
        {
            "id": "mongodb",
            "name": "MongoDB Document Database",
            "default_port": 27017,
            "category": "Enterprise Databases",
            "protocol": "raw",
            "banner": "{\"ok\": 0.0, \"errmsg\": \"Unauthorized access detected\", \"code\": 13}\r\n",
            "risk_level": "High",
            "icon": "🍃",
            "description": "Catches automated ransomware bots scanning for unauthenticated NoSQL databases to ransom data.",
            "recommended": False
        }
    ],
    "web_cloud": [
        {
            "id": "http_admin",
            "name": "Corporate Router & Gateway Admin Portal",
            "default_port": 80,
            "category": "Web & Cloud Consoles",
            "protocol": "http",
            "banner": "Apache/2.4.58 (Win64) OpenSSL/1.1.1w",
            "risk_level": "Critical",
            "icon": "🌐",
            "description": "Interactive HTTP honeypot: serves fake router login challenge; captures HTTP methods, URIs, User-Agents, and Basic Auth.",
            "recommended": True
        },
        {
            "id": "http_alt",
            "name": "Apache Tomcat / Proxy Alt Web Console",
            "default_port": 8080,
            "category": "Web & Cloud Consoles",
            "protocol": "http",
            "banner": "Apache-Coyote/1.1",
            "risk_level": "High",
            "icon": "🐱",
            "description": "Traps web vulnerability scanners (Nikto, ZAP, Nmap) inspecting alternative HTTP application ports.",
            "recommended": True
        },
        {
            "id": "docker_api",
            "name": "Docker Engine REST API Daemon",
            "default_port": 2375,
            "category": "Web & Cloud Consoles",
            "protocol": "http",
            "banner": "Docker/24.0.7 (linux)",
            "risk_level": "Critical",
            "icon": "🐳",
            "description": "Traps container escape exploits and unauthorized crypto-mining botnets searching for open Docker APIs.",
            "recommended": False
        },
        {
            "id": "actuator",
            "name": "Spring Boot Actuator Microservice",
            "default_port": 8088,
            "category": "Web & Cloud Consoles",
            "protocol": "http",
            "banner": "SpringBoot/3.2.1",
            "risk_level": "High",
            "icon": "🌱",
            "description": "Captures Spring4Shell, Log4j, and actuator environment variable extraction exploits.",
            "recommended": False
        },
        {
            "id": "jenkins",
            "name": "Jenkins CI/CD Automation Server",
            "default_port": 8081,
            "category": "Web & Cloud Consoles",
            "protocol": "http",
            "banner": "Jenkins/2.426.1",
            "risk_level": "High",
            "icon": "⚙️",
            "description": "Catches supply chain attackers and automated tools probing for exposed CI/CD build automation nodes.",
            "recommended": False
        }
    ],
    "file_sharing": [
        {
            "id": "smb",
            "name": "Microsoft SMB File Sharing (SMBv2/v3)",
            "default_port": 445,
            "category": "File Shares & Storage",
            "protocol": "raw",
            "banner": "\x00\x00\x00\x45\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8",
            "risk_level": "Critical",
            "icon": "📁",
            "description": "Primary trap for EternalBlue, WannaCry, and ransomware worms spreading laterally across Windows network shares.",
            "recommended": True
        },
        {
            "id": "ftp",
            "name": "ProFTPD / Microsoft FTP Service",
            "default_port": 21,
            "category": "File Shares & Storage",
            "protocol": "ftp",
            "banner": "220 Microsoft FTP Service Ready.\r\n",
            "risk_level": "High",
            "icon": "📦",
            "description": "Interactive FTP honeypot: prompts for USER and PASS, records the attacker's attempted credentials, then returns 530.",
            "recommended": True
        },
        {
            "id": "nfs",
            "name": "Network File System (NFS Export)",
            "default_port": 2049,
            "category": "File Shares & Storage",
            "protocol": "raw",
            "banner": "\x80\x00\x00\x28\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa3",
            "risk_level": "Medium",
            "icon": "💾",
            "description": "Traps automated scans looking for unprotected NFS network storage shares and mounted directories.",
            "recommended": False
        }
    ],
    "iot_industrial": [
        {
            "id": "rtsp",
            "name": "Hikvision RTSP Surveillance IP Camera",
            "default_port": 554,
            "category": "IoT & Network Hardware",
            "protocol": "raw",
            "banner": "RTSP/1.0 401 Unauthorized\r\nServer: Hikvision-Webs\r\nWWW-Authenticate: Digest realm=\"IP Camera\"\r\n\r\n",
            "risk_level": "High",
            "icon": "📹",
            "description": "Emulates an IP surveillance video camera; detects botnets hunting for live video streams and default camera logins.",
            "recommended": True
        },
        {
            "id": "mqtt",
            "name": "MQTT IoT Telemetry Message Broker",
            "default_port": 1883,
            "category": "IoT & Network Hardware",
            "protocol": "raw",
            "banner": "\x20\x02\x00\x05",
            "risk_level": "Medium",
            "icon": "📡",
            "description": "Traps unauthorized IoT subscribers, telemetry sniffers, and smart home sensor hijacking attempts.",
            "recommended": False
        },
        {
            "id": "modbus",
            "name": "Modbus SCADA Industrial PLC Controller",
            "default_port": 502,
            "category": "IoT & Network Hardware",
            "protocol": "raw",
            "banner": "\x00\x00\x00\x00\x00\x03\x01\x81\x01",
            "risk_level": "Critical",
            "icon": "🏭",
            "description": "Deceives industrial espionage scanners probing for critical infrastructure programmable logic controllers (PLCs).",
            "recommended": False
        },
        {
            "id": "snmp",
            "name": "SNMP Agent Community Listener",
            "default_port": 161,
            "category": "IoT & Network Hardware",
            "protocol": "raw",
            "banner": "\x30\x29\x02\x01\x00\x04\x06\x70\x75\x62\x6c\x69\x63",
            "risk_level": "Medium",
            "icon": "📊",
            "description": "Detects network discovery scanners searching for default 'public' community strings to harvest system metrics.",
            "recommended": False
        }
    ],
    "mail_directory": [
        {
            "id": "smtp",
            "name": "SMTP Corporate Mail Gateway",
            "default_port": 25,
            "category": "Mail & Directory Services",
            "protocol": "smtp",
            "banner": "220 mail.corp-internal.net ESMTP Postfix Service ready\r\n",
            "risk_level": "High",
            "icon": "📧",
            "description": "Interactive SMTP honeypot: captures spam bots, phishing relays, and automated HELO/EHLO mail probes.",
            "recommended": False
        },
        {
            "id": "ldap",
            "name": "Active Directory LDAP Directory Service",
            "default_port": 389,
            "category": "Mail & Directory Services",
            "protocol": "raw",
            "banner": "\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x31\x04\x00\x04\x00",
            "risk_level": "Critical",
            "icon": "🏢",
            "description": "Catches internal network reconnaissance probing for Active Directory domain controllers and user enumerators.",
            "recommended": False
        }
    ]
}

# ==============================================================================
# 🎯 ONE-CLICK DEFENSIVE DECEPTION PRESETS
# Ready-made configurations for non-technical users
# ==============================================================================
DECEPTION_PRESETS: Dict[str, Dict[str, Any]] = {
    "home_workstation": {
        "title": "Home & SOHO Workstation Baseline",
        "icon": "🛡️",
        "description": "Recommended for home PCs and laptops. Arms decoys for Windows file sharing, remote desktop, and terminal bots.",
        "ports": {
            445: ("SMBv2 Microsoft-DS", "raw"),
            3389: ("Remote Desktop Protocol (RDP)", "raw"),
            22: ("OpenSSH_8.9p1 Ubuntu", "raw"),
            23: ("Telnet Service Ready", "telnet"),
            5900: ("RFB 003.008 (VNC Server)", "raw")
        }
    },
    "enterprise_ad": {
        "title": "Enterprise Active Directory Fortress",
        "icon": "🏢",
        "description": "Defends corporate workstations and servers against lateral movement, database scraping, and domain reconnaissance.",
        "ports": {
            445: ("SMBv2 Microsoft-DS", "raw"),
            1433: ("Microsoft SQL Server", "raw"),
            3389: ("Remote Desktop Protocol (RDP)", "raw"),
            5985: ("WinRM Microsoft-HTTPAPI/2.0", "http"),
            389: ("Active Directory LDAP", "raw"),
            22: ("OpenSSH_8.9p1 Ubuntu", "raw")
        }
    },
    "web_cloud": {
        "title": "Web & Cloud Infrastructure Deception",
        "icon": "🌐",
        "description": "Traps web vulnerability scanners, database crawlers, and API scrapers probing cloud servers.",
        "ports": {
            80: ("Corporate Router Admin Portal", "http"),
            8080: ("Apache Tomcat Alt-Web", "http"),
            3306: ("MySQL Community Server", "mysql"),
            6379: ("Redis Cache In-Memory", "redis"),
            27017: ("MongoDB Document Store", "raw"),
            2375: ("Docker Engine REST API", "http")
        }
    },
    "iot_scada": {
        "title": "Industrial SCADA & IoT Deception Mesh",
        "icon": "🏭",
        "description": "Detects Mirai malware botnets, camera surveillance hijackers, and industrial Modbus PLC probes.",
        "ports": {
            554: ("Hikvision RTSP IP Camera", "raw"),
            1883: ("MQTT IoT Telemetry Broker", "raw"),
            502: ("Modbus SCADA Industrial PLC", "raw"),
            161: ("SNMP Agent Community Listener", "raw"),
            23: ("Cisco Telnet Gateway", "telnet")
        }
    },
    "maximum_spiderweb": {
        "title": "Maximum Deception Spiderweb (All Traps Active)",
        "icon": "🥷",
        "description": "Transforms your workstation into an inescapable minefield. Deploys 12+ high-value decoy listeners simultaneously.",
        "ports": {
            21: ("FTP Service Ready", "ftp"),
            22: ("OpenSSH_8.9p1 Ubuntu", "raw"),
            23: ("Telnet Service Ready", "telnet"),
            80: ("Corporate Router Admin Portal", "http"),
            445: ("SMBv2 Microsoft-DS", "raw"),
            1433: ("Microsoft SQL Server", "raw"),
            3306: ("MySQL Community Server", "mysql"),
            3389: ("Remote Desktop Protocol (RDP)", "raw"),
            5900: ("RFB 003.008 (VNC Server)", "raw"),
            6379: ("Redis Cache In-Memory", "redis"),
            8080: ("Apache Tomcat Alt-Web", "http"),
            8088: ("SpringBoot Actuator", "http")
        }
    }
}


def _connect_honeypot_db(db_path: Path) -> sqlite3.Connection:
    """Opens SQLite connection with concurrency timeout and WAL mode enabled."""
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    except Exception:
        pass
    return conn


def is_port_in_use(port: int) -> bool:
    """Checks if a TCP port is currently occupied on local interfaces."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.25)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_bind:
            if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                s_bind.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s_bind.bind(("0.0.0.0", port))
            return False
    except OSError:
        return True
    except Exception:
        return False


# ==============================================================================
# 🪤 HONEYTOKEN CANARY SYSTEM (OUR OWN INNOVATION)
# Real-time bait credential files with file system tripwires
# ==============================================================================
@dataclass
class HoneyToken:
    token_id: str
    token_name: str
    lure_type: str
    file_path: str
    deployed_at: float
    tripped_at: Optional[float] = None
    status: str = "ACTIVE"  # "ACTIVE", "TRIPPED", "DISARMED"
    sha256_hash: str = ""
    file_size: int = 0
    details: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class HoneyTokenManager:
    """
    Manages HoneyToken canary files placed in bait locations to expose
    infostealers, ransomware lateral movement, and unauthorized insider access.
    """

    TEMPLATES = [
        {
            "id": "passwords_vault",
            "name": "Corporate Password Vault",
            "filename": "passwords_production_backup.xlsx",
            "lure_type": "Credential Vault",
            "description": "Fake encrypted spreadsheet containing honey administrative credentials. Lures infostealers like RedLine and Vidar.",
            "content": (
                "System,URL,Username,Password,Notes\n"
                "Corporate AWS Root,https://aws.amazon.com/console,corp_admin,Tr0ub4dor&3_Honey!,Master Infrastructure Key\n"
                "Primary Domain Controller,ldap://dc01.corp.internal,Administrator,Winter2026_Secure#P@ss,Active Directory Master\n"
                "Production SQL Cluster,mssql://sql01.corp.internal:1433,sa,HoneySqlMaster#992,Customer Billing DB\n"
                "Executive VPN Portal,https://vpn.corp.internal,c_exec_user,AutumnBreeze2026$,Restricted Global Gateway\n"
            ).encode("utf-8")
        },
        {
            "id": "cloud_keys",
            "name": "AWS Production Cloud Access Keys",
            "filename": "aws_master_keys.json",
            "lure_type": "Cloud Credentials",
            "description": "Simulated AWS IAM root access keys. Instantly exposes scripts searching for AWS tokens.",
            "content": (
                "{\n"
                '  "AWSAccessKeyId": "AKIAIOSFODNN7EXAMPLE",\n'
                '  "AWSSecretKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",\n'
                '  "Region": "us-east-1",\n'
                '  "Environment": "Production-Master",\n'
                '  "CanaryTag": "TRAPNET-CANARY-TOKEN-77182"\n'
                "}\n"
            ).encode("utf-8")
        },
        {
            "id": "vpn_credentials",
            "name": "Corporate VPN Access Profile",
            "filename": "corporate_vpn_credentials.env",
            "lure_type": "Network Access Lure",
            "description": "Fake OpenVPN / WireGuard connection parameters. Lures network lateral movement actors.",
            "content": (
                "# Crazy Alchemy Corporate VPN Configuration\n"
                "VPN_GATEWAY=vpn.corp-secure-network.internal\n"
                "VPN_PORT=1194\n"
                "VPN_USER=remote_security_admin\n"
                "VPN_AUTH_TOKEN=HONEY_TOKEN_7b8a1c92d3e4f506a7b8c9d0e1f2\n"
                "CERT_STATUS=ENCRYPTED_VALID\n"
            ).encode("utf-8")
        },
        {
            "id": "database_vault",
            "name": "Database Connection Strings Vault",
            "filename": "database_connection_vault.ini",
            "lure_type": "Database Credentials",
            "description": "Fake database connection strings for MSSQL, Oracle, and MySQL. Catches database harvesters.",
            "content": (
                "[ProductionDB]\n"
                "Server=db01.corp.internal\n"
                "Database=EnterpriseClients\n"
                "User=db_admin\n"
                "Password=V1tor1us_Honey_DB_2026!\n"
                "Provider=SQLNCLI11\n"
            ).encode("utf-8")
        },
        {
            "id": "financial_doc",
            "name": "Executive Financial Audit Report",
            "filename": "executive_audit_q4_confidential.docx",
            "lure_type": "Confidential Document",
            "description": "High-value corporate memo decoy. Lures data-exfiltration and corporate espionage actors.",
            "content": (
                "CONFIDENTIAL EXECUTIVE SUMMARY - Q4 INTERNAL AUDIT\n"
                "===================================================\n"
                "This document contains proprietary corporate audit findings and account balances.\n"
                "Canary Document Reference: TRAPNET-DOC-CANARY-99014\n"
            ).encode("utf-8")
        }
    ]

    def __init__(self, db_path: Path, alert_callback: Optional[Callable[[Dict], None]] = None):
        self.db_path = db_path
        self.alert_callback = alert_callback
        self._running = False
        self._stop_event = threading.Event()
        self._watch_thread: Optional[threading.Thread] = None
        self._lock = threading.RLock()
        self._canary_stat_cache: Dict[str, Tuple[int, int, float]] = {}  # path -> (mtime_ns, size, last_full_hash_ts)

        # Default bait directory
        from backend.paths import get_runtime_data_dir
        base = get_runtime_data_dir() / "HoneyTokens"
        base.mkdir(parents=True, exist_ok=True)
        self.default_bait_dir = base

        self._init_db()

    def _init_db(self):
        try:
            conn = _connect_honeypot_db(self.db_path)
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS honey_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    token_id TEXT UNIQUE NOT NULL,
                    token_name TEXT NOT NULL,
                    lure_type TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    deployed_at REAL NOT NULL,
                    tripped_at REAL,
                    status TEXT NOT NULL,
                    sha256_hash TEXT,
                    file_size INTEGER,
                    details TEXT
                )
            """)
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"Failed to init honey_tokens table: {e}")

    def deploy_canary(self, template_id: str, target_dir: Optional[Path] = None) -> Optional[HoneyToken]:
        """Deploys a single canary lure file and registers its tripwire."""
        template = next((t for t in self.TEMPLATES if t["id"] == template_id), None)
        if not template:
            return None

        out_dir = target_dir or self.default_bait_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        file_path = out_dir / template["filename"]

        with self._lock:
            try:
                content = template["content"]
                file_path.write_bytes(content)
                sha256 = hashlib.sha256(content).hexdigest()
                size = len(content)

                token = HoneyToken(
                    token_id=f"token_{template_id}_{int(time.time())}",
                    token_name=template["name"],
                    lure_type=template["lure_type"],
                    file_path=str(file_path),
                    deployed_at=time.time(),
                    status="ACTIVE",
                    sha256_hash=sha256,
                    file_size=size,
                    details=template["description"]
                )

                conn = _connect_honeypot_db(self.db_path)
                cur = conn.cursor()
                cur.execute("DELETE FROM honey_tokens WHERE token_name = ? OR file_path = ?", (token.token_name, token.file_path))
                cur.execute("""
                    INSERT INTO honey_tokens
                    (token_id, token_name, lure_type, file_path, deployed_at, tripped_at, status, sha256_hash, file_size, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    token.token_id, token.token_name, token.lure_type, token.file_path,
                    token.deployed_at, None, token.status, token.sha256_hash, token.file_size, token.details
                ))
                conn.commit()
                conn.close()

                logger.info(f"HoneyToken Canary deployed: {file_path}")
                return token
            except Exception as e:
                logger.error(f"Failed to deploy canary {template_id}: {e}")
                return None

    def deploy_all_canaries(self, target_dir: Optional[Path] = None) -> List[HoneyToken]:
        """Deploys all available canary lures in one click."""
        with self._lock:
            deployed = []
            for t in self.TEMPLATES:
                tok = self.deploy_canary(t["id"], target_dir=target_dir)
                if tok:
                    deployed.append(tok)
            return deployed

    def remove_canary(self, identifier: str) -> bool:
        """Safely removes a deployed canary file and deletes its tripwire from database."""
        with self._lock:
            tokens = self.get_canaries()
            target = None
            for tok in tokens:
                if tok.get("token_id") == identifier or tok.get("token_name") == identifier:
                    target = tok
                    break

            if not target:
                template = next((t for t in self.TEMPLATES if t["id"] == identifier or t["name"] == identifier), None)
                if template:
                    for tok in tokens:
                        if tok.get("token_name") == template["name"]:
                            target = tok
                            break

            if target:
                file_path = target.get("file_path")
                if file_path:
                    p = Path(file_path)
                    try:
                        if p.exists():
                            p.unlink()
                    except Exception as e:
                        logger.debug(f"Could not delete canary file {p}: {e}")

                try:
                    conn = _connect_honeypot_db(self.db_path)
                    cur = conn.cursor()
                    cur.execute("DELETE FROM honey_tokens WHERE token_id = ? OR token_name = ?", (target["token_id"], target["token_name"]))
                    conn.commit()
                    conn.close()
                    logger.info(f"HoneyToken Canary removed: {target.get('token_name')}")
                    return True
                except Exception as e:
                    logger.error(f"Failed to delete canary from DB: {e}")
                    return False
            else:
                # Fallback: remove template file if on disk
                template = next((t for t in self.TEMPLATES if t["id"] == identifier or t["name"] == identifier), None)
                if template:
                    fpath = self.default_bait_dir / template["filename"]
                    if fpath.exists():
                        try:
                            fpath.unlink()
                        except Exception:
                            pass
                    try:
                        conn = _connect_honeypot_db(self.db_path)
                        cur = conn.cursor()
                        cur.execute("DELETE FROM honey_tokens WHERE token_name = ?", (template["name"],))
                        conn.commit()
                        conn.close()
                        return True
                    except Exception:
                        pass
                return False

    def disarm_all_canaries(self, clear_db: bool = True) -> int:
        """Safely removes all deployed canary files and disarms their tripwires."""
        with self._lock:
            tokens = self.get_canaries()
            removed_count = 0
            for tok in tokens:
                p = Path(tok["file_path"])
                if p.exists():
                    try:
                        p.unlink()
                        removed_count += 1
                    except Exception as e:
                        logger.debug(f"Could not delete canary file {p}: {e}")

            for t in self.TEMPLATES:
                tp = self.default_bait_dir / t["filename"]
                if tp.exists():
                    try:
                        tp.unlink()
                    except Exception:
                        pass

            try:
                conn = _connect_honeypot_db(self.db_path)
                cur = conn.cursor()
                if clear_db:
                    cur.execute("DELETE FROM honey_tokens")
                else:
                    cur.execute("UPDATE honey_tokens SET status = 'DISARMED'")
                conn.commit()
                conn.close()
            except Exception:
                pass

            logger.info(f"Disarmed and removed {removed_count} HoneyToken canaries.")
            return removed_count

    def get_canaries(self) -> List[Dict]:
        """Retrieves list of all registered HoneyToken canaries."""
        with self._lock:
            try:
                conn = _connect_honeypot_db(self.db_path)
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                rows = cur.execute("SELECT * FROM honey_tokens ORDER BY deployed_at DESC").fetchall()
                canaries = [dict(r) for r in rows]
                conn.close()
                return canaries
            except Exception as e:
                logger.error(f"Failed to fetch canaries: {e}")
                return []

    def check_canaries(self) -> List[Dict]:
        """
        Polls canary files to verify integrity.
        If a file was modified, truncated, deleted, or its hash changed, trips the wire!
        """
        tripped = []
        with self._lock:
            tokens = self.get_canaries()
        active_tokens = [t for t in tokens if t.get("status") == "ACTIVE"]
        if not active_tokens:
            return tripped

        now_m = time.monotonic()
        for tok in active_tokens:
            p = Path(tok["file_path"])
            fp_str = str(p)
            is_tripped = False
            trip_reason = ""

            if not p.exists():
                is_tripped = True
                trip_reason = "Canary bait file was deleted or moved by an unauthorized actor/ransomware!"
            else:
                try:
                    max_canary_bytes = 4 * 1024 * 1024
                    st = p.stat()
                    file_size = int(st.st_size)
                    mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9)))
                    if file_size > max_canary_bytes:
                        is_tripped = True
                        trip_reason = (
                            f"Canary bait file size ({file_size} bytes) exceeds maximum integrity cap "
                            f"(potential tampering or inflation attack)!"
                        )
                    elif file_size != tok["file_size"]:
                        is_tripped = True
                        trip_reason = "Canary bait file content was modified or encrypted (potential ransomware attack)!"
                    else:
                        # Skip full SHA-256 re-read when (mtime_ns, size) unchanged; force full hash every 60s
                        prev_sc = self._canary_stat_cache.get(fp_str)
                        if prev_sc and prev_sc[0] == mtime_ns and prev_sc[1] == file_size and (now_m - prev_sc[2]) < 60.0:
                            continue
                        hasher = hashlib.sha256()
                        with open(p, "rb") as f_can:
                            while True:
                                chunk = f_can.read(65536)
                                if not chunk:
                                    break
                                hasher.update(chunk)
                        cur_hash = hasher.hexdigest()
                        if cur_hash != tok["sha256_hash"]:
                            is_tripped = True
                            trip_reason = "Canary bait file content was modified or encrypted (potential ransomware attack)!"
                        else:
                            self._canary_stat_cache[fp_str] = (mtime_ns, file_size, now_m)
                except Exception as e:
                    is_tripped = True
                    trip_reason = f"Canary bait file access error (locked or quarantined): {e}"

            if is_tripped:
                tok["status"] = "TRIPPED"
                tok["tripped_at"] = time.time()
                tok["details"] = trip_reason
                tripped.append(tok)
                self._canary_stat_cache.pop(fp_str, None)
                self._mark_tripped(tok["token_id"], trip_reason)

        for tok in tripped:
            logger.critical(f"HONEYTOKEN CANARY TRIPPED! File: {tok['file_path']} Reason: {tok['details']}")
            if self.alert_callback:
                try:
                    self.alert_callback(tok)
                except Exception:
                    pass

        return tripped

    def _mark_tripped(self, token_id: str, reason: str):
        with self._lock:
            try:
                conn = _connect_honeypot_db(self.db_path)
                cur = conn.cursor()
                cur.execute("""
                    UPDATE honey_tokens
                    SET status = 'TRIPPED', tripped_at = ?, details = ?
                    WHERE token_id = ?
                """, (time.time(), reason, token_id))
                conn.commit()
                conn.close()
            except Exception as e:
                logger.error(f"Failed to update tripped canary {token_id}: {e}")

    def start_watchdog(self):
        """Starts background tripwire polling loop."""
        with self._lock:
            if self._running:
                return
            self._running = True
            self._stop_event.clear()

        def _worker():
            while self._running:
                try:
                    self.check_canaries()
                except Exception as e:
                    logger.debug(f"Canary check loop error: {e}")
                if self._stop_event.wait(3.0):
                    break

        self._watch_thread = threading.Thread(target=_worker, daemon=True, name="honeytoken-watchdog")
        self._watch_thread.start()

    def stop_watchdog(self):
        with self._lock:
            self._running = False
            self._stop_event.set()


# ==============================================================================
# 🚨 TRAP EVENT & INTRUDER DATA MODEL
# ==============================================================================
@dataclass
class TrapEvent:
    source_ip: str
    source_port: int
    trap_port: int
    trap_service: str
    protocol: str
    timestamp: float
    raw_payload_hex: str
    payload_preview: str
    auto_blocked: bool
    details: str = ""
    attack_type: str = "Reconnaissance"
    captured_credentials: str = ""
    user_agent: str = ""
    request_uri: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ==============================================================================
# 🛡️ TRAPNET DECEPTION HONEYPOT MANAGER
# ==============================================================================
class HoneypotManager:
    """
    Manages deception listening sockets, interactive protocol emulators,
    and automated intruder countermeasures.
    """

    def __init__(self,
                 trap_ports: Optional[Dict[int, str]] = None,
                 block_callback: Optional[Callable[[str], bool]] = None,
                 alert_callback: Optional[Callable[[TrapEvent], None]] = None,
                 db_path: Optional[Path] = None,
                 ban_mode: str = "alert_only",
                 auto_whitelist_lan: bool = True,
                 exclude_loopback: bool = True):
        self.trap_ports = trap_ports or dict(DEFAULT_TRAP_PORTS)
        # Protocol emulation mode per port: "raw", "http", "ftp", "telnet", "redis", "mysql"
        self.trap_protocols: Dict[int, str] = {}
        for p in self.trap_ports:
            self.trap_protocols[p] = self._infer_protocol(p)

        self.block_callback = block_callback
        self.alert_callback = alert_callback
        self.ban_mode = ban_mode
        self.auto_whitelist_lan = auto_whitelist_lan
        self.exclude_loopback = exclude_loopback

        # Novel Pillar 4: MirageNet™ Active Counter-Intelligence Deception
        self.miragenet = MirageNetEngine()

        self._running = False
        self._threads: List[threading.Thread] = []
        self._sockets: List[socket.socket] = []
        self._port_sockets: Dict[int, List[socket.socket]] = {}
        self._active_trapped_ports: Set[int] = set()
        self._starting_ports: Set[int] = set()
        self._armed_firewall_ports: Set[int] = set()
        self._client_sem = threading.Semaphore(32)
        self._lock = threading.Lock()
        self._scan_pause_depth = 0
        self._was_running_before_pause = False
        self._stats_cache: Optional[Dict[str, Any]] = None
        self._stats_cache_ts: float = 0.0
        self._stats_epoch: int = 0

        # Database initialization
        if db_path is None:
            from backend.paths import get_runtime_data_dir
            base = get_runtime_data_dir()
            self.db_path = base / "honeypot_events.db"
        else:
            self.db_path = db_path
            try:
                self.db_path.parent.mkdir(parents=True, exist_ok=True)
            except Exception:
                pass

        self._init_db()

        # Initialize HoneyToken Canary Tripwire Manager
        self.honey_token_mgr = HoneyTokenManager(
            db_path=self.db_path,
            alert_callback=self._on_canary_tripped
        )

    def _infer_protocol(self, port: int) -> str:
        """Infers the appropriate interactive protocol emulator for a given port."""
        if port in (80, 8080, 8081, 8088, 2375, 5985):
            return "http"
        if port == 21:
            return "ftp"
        if port == 23:
            return "telnet"
        if port == 6379:
            return "redis"
        if port == 3306:
            return "mysql"
        if port == 25:
            return "smtp"
        return "raw"

    def _init_db(self):
        try:
            conn = _connect_honeypot_db(self.db_path)
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS trap_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip TEXT NOT NULL,
                    source_port INTEGER NOT NULL,
                    trap_port INTEGER NOT NULL,
                    trap_service TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    raw_payload_hex TEXT,
                    payload_preview TEXT,
                    auto_blocked INTEGER NOT NULL,
                    details TEXT,
                    attack_type TEXT,
                    captured_credentials TEXT,
                    user_agent TEXT,
                    request_uri TEXT
                )
            """)

            # Ensure columns exist if migrating from older schema
            cur.execute("PRAGMA table_info(trap_events)")
            cols = [col[1] for col in cur.fetchall()]
            if "attack_type" not in cols:
                cur.execute("ALTER TABLE trap_events ADD COLUMN attack_type TEXT DEFAULT 'Reconnaissance'")
            if "captured_credentials" not in cols:
                cur.execute("ALTER TABLE trap_events ADD COLUMN captured_credentials TEXT DEFAULT ''")
            if "user_agent" not in cols:
                cur.execute("ALTER TABLE trap_events ADD COLUMN user_agent TEXT DEFAULT ''")
            if "request_uri" not in cols:
                cur.execute("ALTER TABLE trap_events ADD COLUMN request_uri TEXT DEFAULT ''")

            cur.execute("CREATE INDEX IF NOT EXISTS idx_source_ip ON trap_events(source_ip)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON trap_events(timestamp)")
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"Failed to initialize honeypot database: {e}")

    def _on_canary_tripped(self, canary_dict: Dict):
        """Dispatches an alert when a HoneyToken canary is tripped."""
        event = TrapEvent(
            source_ip="LOCAL_PROCESS_TRIPWIRE",
            source_port=0,
            trap_port=0,
            trap_service=canary_dict.get("token_name", "HoneyToken Canary"),
            protocol="FILE_SYSTEM",
            timestamp=time.time(),
            raw_payload_hex="",
            payload_preview=f"Canary file breached: {canary_dict.get('file_path')}",
            auto_blocked=False,
            details=canary_dict.get("details", "Canary file touched"),
            attack_type="Infostealer / Ransomware Canary Breach"
        )
        self._record_event(event)
        try:
            from backend.enterprise_audit import get_enterprise_audit
            fpath = str(canary_dict.get("file_path", "") or "")
            if fpath:
                get_enterprise_audit().record_file_access(
                    pid=int(canary_dict.get("pid") or 0),
                    process_name=str(canary_dict.get("process_name") or "Unknown Process"),
                    file_path=fpath,
                    access_source="honeytoken",
                    details=str(canary_dict.get("details", "HoneyToken Canary tripped") or ""),
                    force_sensitivity="CRITICAL",
                    force_category="HoneyToken Canary Bait",
                )
        except Exception:
            pass
        if self.alert_callback:
            try:
                self.alert_callback(event)
            except Exception as cb_err:
                logger.debug(f"HoneyToken alert_callback notice: {cb_err}")

    def is_running(self) -> bool:
        return self._running

    def _get_local_host_ips(self) -> Set[str]:
        """Returns all IP addresses currently assigned to local interfaces on this host."""
        ips = set(SAFE_WHITELIST_IPS)
        try:
            import psutil
            for addrs in psutil.net_if_addrs().values():
                for addr in addrs:
                    if addr.address:
                        ips.add(addr.address.split("%")[0])
        except Exception:
            pass
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None):
                if info[4] and info[4][0]:
                    ips.add(info[4][0].split("%")[0])
        except Exception:
            pass
        return ips

    def _is_local_host_ip(self, ip: str) -> bool:
        """True if IP belongs to loopback or any local interface on this machine."""
        if not ip:
            return False
        clean_ip = ip.split("%")[0].strip()
        if clean_ip in SAFE_WHITELIST_IPS or clean_ip.startswith("127."):
            return True
        return clean_ip in self._get_local_host_ips()

    def _get_bind_addresses(self) -> List[str]:
        """
        Determines bind addresses for decoy listeners.
        When exclude_loopback is True, binds active non-loopback IPv4 interface addresses
        so local rootkit/port scanners probing 127.0.0.1 do not see TrapNet decoys.
        Falls back to 0.0.0.0 if no non-loopback IPv4 address is active.
        """
        if not self.exclude_loopback:
            return ["0.0.0.0"]

        bind_ips: List[str] = []
        try:
            import psutil
            stats = psutil.net_if_stats()
            for iface, addrs in psutil.net_if_addrs().items():
                if iface in stats and not stats[iface].isup:
                    continue
                for addr in addrs:
                    if addr.family == socket.AF_INET and addr.address:
                        ip = addr.address
                        if not ip.startswith("127.") and not ip.startswith("169.254.") and ip != "0.0.0.0":
                            if ip not in bind_ips:
                                bind_ips.append(ip)
        except Exception:
            pass

        if not bind_ips:
            try:
                for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                    ip = info[4][0]
                    if ip and not ip.startswith("127.") and not ip.startswith("169.254.") and ip != "0.0.0.0":
                        if ip not in bind_ips:
                            bind_ips.append(ip)
            except Exception:
                pass

        return bind_ips if bind_ips else ["0.0.0.0"]

    def set_exclude_loopback(self, exclude: bool):
        """Updates loopback exclusion mode and restarts active decoy listeners if running."""
        exclude = bool(exclude)
        if self.exclude_loopback == exclude:
            return
        self.exclude_loopback = exclude
        if self._running:
            self.stop()
            self.start()

    def pause_for_scan(self) -> bool:
        """Temporarily pauses TrapNet listeners during local security/rootkit scans."""
        should_stop = False
        with self._lock:
            if self._scan_pause_depth == 0:
                self._was_running_before_pause = self._running
                should_stop = self._running
            self._scan_pause_depth += 1

        if should_stop:
            self.stop()
            logger.info("TrapNet temporarily paused for security/rootkit scan.")
            return True
        return False

    def resume_after_scan(self) -> bool:
        """Resumes TrapNet listeners if they were paused for a security/rootkit scan."""
        should_start = False
        with self._lock:
            if self._scan_pause_depth > 0:
                self._scan_pause_depth -= 1
            if self._scan_pause_depth == 0 and self._was_running_before_pause:
                self._was_running_before_pause = False
                should_start = not self._running

        if should_start:
            self.start()
            logger.info("TrapNet resumed after security/rootkit scan.")
            return True
        return False

    def _spawn_listener(self, port: int, service_name: str, proto: str, ready_event: Optional[threading.Event] = None):
        """Spawns a background listener thread for a single decoy port."""
        t = threading.Thread(
            target=self._listener_worker,
            args=(port, service_name, proto, ready_event),
            daemon=True,
            name=f"trapnet-{port}"
        )
        with self._lock:
            self._threads = [th for th in self._threads if th.is_alive()]
            self._threads.append(t)
        t.start()

    def start(self):
        """Starts all configured deception listeners and canary tripwires."""
        ports_to_start: List[Tuple[int, str, str]] = []
        with self._lock:
            self._running = True
            candidates = [
                (port, service_name, self.trap_protocols.get(port, self._infer_protocol(port)))
                for port, service_name in list(self.trap_ports.items())
                if port not in self._active_trapped_ports and port not in self._starting_ports
            ]

        # Skip ports already bound by live applications/games so TrapNet never fights legitimate traffic
        for port, service_name, proto in candidates:
            if is_port_in_use(port):
                logger.info(f"Skipping TrapNet port {port} ({service_name}): already in use by local application.")
                continue
            ports_to_start.append((port, service_name, proto))

        with self._lock:
            for port, _, _ in ports_to_start:
                self._starting_ports.add(port)

        for port, service_name, proto in ports_to_start:
            self._spawn_listener(port, service_name, proto)

        # Start HoneyToken tripwire watchdog
        if hasattr(self, 'honey_token_mgr') and self.honey_token_mgr:
            self.honey_token_mgr.start_watchdog()

        if ports_to_start:
            logger.info(f"TrapNet Deception Honeypot activated with {len(ports_to_start)} deception port(s).")

    def _arm_firewall_rule(self, port: int):
        """Ensure Windows Firewall lets packets reach the deception port."""
        if sys.platform == "win32":
            rule_name = f"VitoriusFW_TrapNet_Allow_{port}_TCP"
            try:
                import subprocess
                res = subprocess.run([
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={rule_name}', 'dir=in', 'action=allow',
                    'protocol=TCP', f'localport={port}', 'profile=any'
                ], capture_output=True, creationflags=0x08000000, timeout=5)
                if res.returncode == 0:
                    with self._lock:
                        self._armed_firewall_ports.add(int(port))
            except Exception as e:
                logger.debug(f"Could not add firewall allow rule for trap port {port}: {e}")

    def _disarm_firewall_rule(self, port: int):
        """Removes Windows Firewall rule for the deception port."""
        with self._lock:
            self._armed_firewall_ports.discard(int(port))
        if sys.platform == "win32":
            rule_name = f"VitoriusFW_TrapNet_Allow_{port}_TCP"
            try:
                import subprocess
                subprocess.run([
                    'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                    f'name={rule_name}'
                ], capture_output=True, creationflags=0x08000000, timeout=5)
            except Exception as e:
                logger.debug(f"Could not remove firewall allow rule for trap port {port}: {e}")

    def stop(self):
        """Stops all deception listeners and cleans up sockets and rules while preserving configured ports."""
        with self._lock:
            self._running = False
            threads_to_join = list(self._threads)
            self._threads.clear()
            ports_to_disarm = list(self._active_trapped_ports | self._starting_ports | self._armed_firewall_ports)
            self._armed_firewall_ports.clear()
            socks_to_close = list(self._sockets)
            self._sockets.clear()
            self._port_sockets.clear()
            self._active_trapped_ports.clear()
            self._starting_ports.clear()

        for s in socks_to_close:
            try:
                s.close()
            except Exception:
                pass

        for port in ports_to_disarm:
            self._disarm_firewall_rule(port)

        for t in threads_to_join:
            try:
                t.join(timeout=1.5)
            except Exception:
                pass

        if hasattr(self, 'honey_token_mgr') and self.honey_token_mgr:
            self.honey_token_mgr.stop_watchdog()

        logger.info("TrapNet Deception Honeypot stopped.")

    def _close_port_sockets(self, port: int):
        """Stops active sockets and firewall rule for a single port; updates _running if none left."""
        with self._lock:
            self._active_trapped_ports.discard(port)
            self._starting_ports.discard(port)
            to_remove = list(self._port_sockets.pop(port, []))
            for s in self._sockets:
                try:
                    if s.getsockname()[1] == port and s not in to_remove:
                        to_remove.append(s)
                except Exception:
                    pass
            for s in to_remove:
                if s in self._sockets:
                    self._sockets.remove(s)
            if not self._active_trapped_ports and not self._starting_ports:
                self._running = False

        for s in to_remove:
            try:
                s.close()
            except Exception:
                pass
        self._disarm_firewall_rule(port)

    def add_trap_port(self, port: int, service_name: str, protocol: Optional[str] = None) -> bool:
        """Dynamically arms, binds, and starts a deception trap listener. Returns True only if bound."""
        if not isinstance(port, int) or not (1 <= port <= 65535):
            return False
        if is_port_in_use(port):
            logger.info(f"Refusing to arm TrapNet port {port}: port already occupied by another process.")
            return False

        ready_event = threading.Event()
        with self._lock:
            if port in self._active_trapped_ports or port in self._starting_ports:
                return False
            was_configured = port in self.trap_ports
            prev_service = self.trap_ports.get(port)
            prev_proto = self.trap_protocols.get(port)
            self.trap_ports[port] = service_name
            proto = protocol or self._infer_protocol(port)
            self.trap_protocols[port] = proto
            self._running = True
            self._starting_ports.add(port)

        self._spawn_listener(port, service_name, proto, ready_event=ready_event)
        ready_event.wait(timeout=2.5)

        with self._lock:
            if port in self._active_trapped_ports:
                return True
            self._starting_ports.discard(port)
            if not self._active_trapped_ports and not self._starting_ports:
                self._running = False
            if was_configured:
                if prev_service is not None:
                    self.trap_ports[port] = prev_service
                if prev_proto is not None:
                    self.trap_protocols[port] = prev_proto
            else:
                self.trap_ports.pop(port, None)
                self.trap_protocols.pop(port, None)
            return False

    def arm_trap_port(self, port: int) -> bool:
        """Starts an already-configured offline deception trap listener."""
        with self._lock:
            service_name = self.trap_ports.get(port)
            proto = self.trap_protocols.get(port, self._infer_protocol(port))
        if not service_name:
            return False
        return self.add_trap_port(port, service_name, protocol=proto)

    def stop_trap_port(self, port: int) -> bool:
        """Stops an active decoy listener while keeping it configured in trap_ports."""
        with self._lock:
            known = port in self.trap_ports or port in self._active_trapped_ports or port in self._starting_ports
        if not known:
            return False
        self._close_port_sockets(port)
        logger.info(f"TrapNet stopped listener on port {port} (remains configured offline)")
        return True

    def remove_trap_port(self, port: int) -> bool:
        """Dynamically disarms, closes, and removes a deception listener configuration."""
        with self._lock:
            self.trap_ports.pop(port, None)
            self.trap_protocols.pop(port, None)
        self._close_port_sockets(port)
        logger.info(f"TrapNet disarmed port {port}")
        return True

    def apply_preset(self, preset_key: str) -> Dict[str, Any]:
        """
        Applies a pre-configured defensive deception profile.
        Safely detects port conflicts and verifies actual socket binds before arming.
        """
        preset = DECEPTION_PRESETS.get(preset_key)
        if not preset:
            return {"success": False, "error": f"Unknown preset: {preset_key}"}

        armed_ports = []
        conflicts = []

        for port, (label, proto) in preset["ports"].items():
            # Check if port is already active or starting in our own trapnet
            with self._lock:
                already_armed = port in self._active_trapped_ports
                currently_starting = port in self._starting_ports
            if already_armed:
                armed_ports.append(port)
                continue
            if currently_starting:
                conflicts.append(port)
                continue

            # Check if an external legitimate service is listening
            if is_port_in_use(port):
                conflicts.append(port)
                continue

            if self.add_trap_port(port, label, protocol=proto):
                armed_ports.append(port)
            else:
                conflicts.append(port)

        if hasattr(self, 'honey_token_mgr') and self.honey_token_mgr and armed_ports:
            self.honey_token_mgr.start_watchdog()

        return {
            "success": len(armed_ports) > 0,
            "error": "" if armed_ports else f"All ports in preset '{preset['title']}' conflicted or failed to bind",
            "preset": preset["title"],
            "armed_count": len(armed_ports),
            "armed_ports": armed_ports,
            "conflicts": conflicts
        }

    def disarm_preset(self, preset_key: str) -> Dict[str, Any]:
        """Disarms all decoy ports associated with a defensive deception preset."""
        preset = DECEPTION_PRESETS.get(preset_key)
        if not preset:
            return {"success": False, "error": f"Unknown preset: {preset_key}"}

        disarmed_ports = []
        with self._lock:
            configured = set(self.trap_ports.keys()) | set(self._active_trapped_ports)
        for port in preset["ports"].keys():
            if port in configured:
                if self.remove_trap_port(port):
                    disarmed_ports.append(port)

        return {
            "success": True,
            "preset": preset["title"],
            "disarmed_count": len(disarmed_ports),
            "disarmed_ports": disarmed_ports
        }

    def get_active_traps_detail(self) -> List[Dict[str, Any]]:
        """Returns details for all configured and active trap ports."""
        traps = []
        stats = self.get_trap_stats()
        counts_by_port = {item["port"]: item["count"] for item in stats.get("port_breakdown", [])}

        with self._lock:
            trap_snapshot = list(self.trap_ports.items())
            active_snapshot = set(self._active_trapped_ports)
            proto_snapshot = dict(self.trap_protocols)

        for port, label in trap_snapshot:
            is_active = port in active_snapshot
            proto = proto_snapshot.get(port, self._infer_protocol(port))

            # Match category and risk from catalog
            cat = "Custom Decoy"
            risk = "Medium"
            icon = "🍯"
            for c_list in DECOY_CATALOG.values():
                for item in c_list:
                    if item["default_port"] == port:
                        cat = item["category"]
                        risk = item["risk_level"]
                        icon = item.get("icon", "🍯")
                        break

            traps.append({
                "port": port,
                "label": label,
                "protocol": proto.upper(),
                "category": cat,
                "risk_level": risk,
                "icon": icon,
                "is_active": is_active,
                "hits_count": counts_by_port.get(port, 0)
            })

        return sorted(traps, key=lambda x: (not x["is_active"], x["port"]))

    def _listener_worker(self, port: int, service_name: str, protocol: str = "raw", ready_event: Optional[threading.Event] = None):
        bind_addrs = self._get_bind_addresses()
        bound_socks: List[socket.socket] = []
        should_abort = True

        try:
            for bind_ip in bind_addrs:
                server_sock = None
                try:
                    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    # Use SO_EXCLUSIVEADDRUSE on Windows to prevent socket port hijacking
                    if hasattr(socket, 'SO_EXCLUSIVEADDRUSE') and sys.platform == "win32":
                        try:
                            server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                        except Exception:
                            server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    else:
                        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

                    server_sock.settimeout(1.0)
                    server_sock.bind((bind_ip, port))
                    server_sock.listen(5)
                    bound_socks.append(server_sock)
                except OSError as e:
                    logger.warning(f"Could not bind trap port {port} on {bind_ip} ({service_name}) - occupied: {e}")
                    if server_sock:
                        try:
                            server_sock.close()
                        except Exception:
                            pass

            if not bound_socks:
                with self._lock:
                    self._starting_ports.discard(port)
                    if not self._active_trapped_ports and not self._starting_ports:
                        self._running = False
                return

            with self._lock:
                self._starting_ports.discard(port)
                if not self._running:
                    should_abort = True
                else:
                    should_abort = False
                    self._sockets.extend(bound_socks)
                    self._port_sockets[port] = list(bound_socks)
                    self._active_trapped_ports.add(port)
        finally:
            if ready_event is not None:
                ready_event.set()

        if should_abort:
            for s in bound_socks:
                try:
                    s.close()
                except Exception:
                    pass
            return

        # Ensure Windows Firewall passes inbound packets ONLY if still running & trap still active
        with self._lock:
            still_armed = self._running and port in self._active_trapped_ports
        if not still_armed:
            with self._lock:
                self._active_trapped_ports.discard(port)
                self._port_sockets.pop(port, None)
                self._sockets = [sk for sk in self._sockets if sk not in bound_socks]
            for s in bound_socks:
                try:
                    s.close()
                except Exception:
                    pass
            return
        self._arm_firewall_rule(port)
        with self._lock:
            still_armed = self._running and port in self._active_trapped_ports
        if not still_armed:
            self._disarm_firewall_rule(port)
            with self._lock:
                self._active_trapped_ports.discard(port)
                self._port_sockets.pop(port, None)
                self._sockets = [sk for sk in self._sockets if sk not in bound_socks]
            for s in bound_socks:
                try:
                    s.close()
                except Exception:
                    pass
            return
        logger.info(f"TrapNet armed on port {port} ({service_name}) [Mode: {protocol}, Bind: {', '.join(bind_addrs)}]")

        try:
            while self._running:
                with self._lock:
                    if port not in self._active_trapped_ports:
                        break
                    active_socks = [s for s in bound_socks if s.fileno() != -1]
                if not active_socks:
                    break

                try:
                    readable, _, _ = select.select(active_socks, [], [], 1.0)
                except (OSError, ValueError):
                    break

                for srv in readable:
                    try:
                        client_sock, (client_ip, client_port) = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        continue

                    # Handle intruder in bounded worker thread pool with protocol emulation
                    if not self._client_sem.acquire(blocking=False):
                        try:
                            client_sock.close()
                        except Exception:
                            pass
                        continue

                    def _run_intruder(
                        cs=client_sock,
                        cip=client_ip,
                        cp=client_port,
                        tp=port,
                        sn=service_name,
                        pr=protocol,
                    ):
                        try:
                            self._handle_intruder(cs, cip, cp, tp, sn, pr)
                        finally:
                            self._client_sem.release()

                    threading.Thread(target=_run_intruder, daemon=True, name=f"trap-client-{port}").start()
        finally:
            for s in bound_socks:
                try:
                    s.close()
                except Exception:
                    pass
            with self._lock:
                self._starting_ports.discard(port)
                self._active_trapped_ports.discard(port)

    # ==========================================================================
    # 🥷 INTERACTIVE PROTOCOL EMULATION HANDLERS (INNOVATION)
    # ==========================================================================
    def _handle_intruder(self, client_sock: socket.socket, client_ip: str, client_port: int,
                          trap_port: int, service_name: str, protocol: str = "raw"):
        # Immediately close probes from localhost or our own host NICs BEFORE sending any
        # deceptive banner so local rootkit/port scanners don't fingerprint fake services.
        if self._is_local_host_ip(client_ip):
            try:
                linger_fmt = 'hh' if sys.platform == "win32" else 'ii'
                client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(linger_fmt, 1, 0))
                client_sock.close()
            except Exception:
                pass
            return

        raw_hex = ""
        preview = ""
        captured_creds = ""
        user_agent = ""
        request_uri = ""
        attack_type = "Reconnaissance Scan"

        try:
            client_sock.settimeout(3.0)

            if protocol == "http":
                # Interactive HTTP Protocol Emulator
                req_data = client_sock.recv(4096)
                if req_data:
                    raw_hex = req_data[:96].hex()
                    preview = req_data[:96].decode("utf-8", errors="replace")

                    # Parse HTTP request line across full received payload
                    full_req = req_data.decode("utf-8", errors="replace")
                    lines = full_req.split("\r\n")
                    if lines:
                        request_uri = lines[0].strip()

                    # Extract User-Agent and Authorization
                    for line in lines:
                        if line.lower().startswith("user-agent:"):
                            user_agent = line.split(":", 1)[1].strip()
                        elif line.lower().startswith("authorization:"):
                            auth_part = line.split(":", 1)[1].strip()
                            if auth_part.lower().startswith("basic "):
                                try:
                                    b64 = auth_part.split(" ", 1)[1].strip()
                                    decoded = base64.b64decode(b64).decode("utf-8", errors="replace")
                                    captured_creds = f"HTTP Basic Auth: {decoded}"
                                except Exception:
                                    captured_creds = auth_part

                    attack_type = "Web Admin / API Reconnaissance"

                    # Route scanner probes & deep reconnaissance paths through MirageNet QuantumTarpit
                    req_path = "/"
                    if request_uri:
                        uri_parts = request_uri.split()
                        if len(uri_parts) >= 2:
                            req_path = uri_parts[1]
                    ua_lower = user_agent.lower()
                    is_scanner = any(
                        tok in ua_lower for tok in ("nikto", "sqlmap", "gobuster", "nmap", "dirbuster", "ffuf", "nuclei")
                    ) or any(
                        p in req_path.lower() for p in ("/.env", "/.git", "/admin", "/wp-admin", "/actuator", "/node_", "/config", "/backup")
                    )

                    if not captured_creds and is_scanner and hasattr(self, "miragenet") and self.miragenet.is_enabled():
                        status_code, tarpit_headers, body = self.miragenet.generate_quantum_tarpit_response(req_path)
                        hdr_lines = "".join(f"{k}: {v}\r\n" for k, v in tarpit_headers.items())
                        resp_head = (
                            f"HTTP/1.1 {status_code} OK\r\n"
                            f"{hdr_lines}"
                            f"Content-Length: {len(body)}\r\n"
                            f"Connection: close\r\n\r\n"
                        ).encode("utf-8")
                        client_sock.sendall(resp_head + body)
                        attack_type = "QuantumTarpit Scanner Trap"
                    else:
                        # Send realistic 401 Unauthorized Challenge with exact Content-Length
                        http_body = (
                            "<html><head><title>401 Authorization Required</title></head>"
                            "<body><h1>401 Authorization Required</h1><p>Access denied by policy.</p></body></html>"
                        ).encode("utf-8")
                        resp = (
                            "HTTP/1.1 401 Unauthorized\r\n"
                            "Server: Apache/2.4.58 (Win64) OpenSSL/1.1.1w\r\n"
                            'WWW-Authenticate: Basic realm="Restricted Corporate Gateway"\r\n'
                            "Content-Type: text/html; charset=UTF-8\r\n"
                            f"Content-Length: {len(http_body)}\r\n"
                            "Connection: close\r\n\r\n"
                        ).encode("utf-8") + http_body
                        client_sock.sendall(resp)

            elif protocol == "ftp":
                # Interactive FTP Protocol Emulator
                client_sock.sendall(b"220 Microsoft FTP Service Ready.\r\n")
                user_cmd = client_sock.recv(512).decode("utf-8", errors="replace")
                u_str = ""
                p_str = ""
                if "USER" in user_cmd.upper():
                    u_str = user_cmd.strip()
                    client_sock.sendall(b"331 Password required for user.\r\n")
                    pass_cmd = client_sock.recv(512).decode("utf-8", errors="replace")
                    if "PASS" in pass_cmd.upper():
                        p_str = pass_cmd.strip()
                    client_sock.sendall(b"530 User cannot log in.\r\n")

                captured_creds = f"{u_str} | {p_str}".strip(" |")
                preview = f"FTP Probe: {captured_creds}"
                raw_hex = (u_str + p_str).encode("utf-8")[:64].hex()
                attack_type = "FTP Credential Brute-Force"

            elif protocol == "telnet":
                # Interactive Telnet + MirageNet TuringHoneypot Decoy Shell
                client_sock.sendall(b"\r\nUser Access Verification\r\n\r\nUsername: ")
                user_data = client_sock.recv(256).decode("utf-8", errors="replace").strip()
                client_sock.sendall(b"Password: ")
                pass_data = client_sock.recv(256).decode("utf-8", errors="replace").strip()

                captured_creds = f"Username: {user_data} | Password: {pass_data}"
                preview = captured_creds
                raw_hex = (user_data + pass_data).encode("utf-8")[:64].hex()
                attack_type = "Telnet IoT / Shell Brute-Force"

                if (user_data or pass_data) and hasattr(self, "miragenet") and self.miragenet.is_enabled():
                    from backend.miragenet import ShellSessionLog
                    start_ts = time.time()
                    session = ShellSessionLog(
                        session_id=f"telnet_{int(start_ts)}_{client_port}",
                        remote_ip=client_ip,
                        remote_port=client_port,
                        captured_credentials=[captured_creds],
                        connected_at=start_ts,
                    )
                    prompt = f"\r\n{(user_data or 'root')}@gw-prod-01:~# ".encode("utf-8")
                    try:
                        client_sock.settimeout(1.5)
                        client_sock.sendall(prompt)
                        for _ in range(3):
                            cmd_raw = client_sock.recv(512)
                            if not cmd_raw:
                                break
                            cmd_str = cmd_raw.decode("utf-8", errors="replace").strip()
                            if not cmd_str or cmd_str.lower() in ("exit", "logout", "quit"):
                                break
                            out = self.miragenet.execute_virtual_command(session, cmd_str)
                            client_sock.sendall(out.encode("utf-8", errors="replace") + prompt)
                    except Exception:
                        pass
                    session.duration_sec = max(0.1, time.time() - start_ts)
                    self.miragenet.record_shell_session(session)
                    if session.commands_executed:
                        attack_type = "Telnet TuringHoneypot Intrusion"
                        preview = f"{captured_creds} | Cmds: {', '.join(session.commands_executed[:3])}"
                else:
                    client_sock.sendall(b"\r\n% Login invalid\r\n\r\n")

            elif protocol == "redis":
                # Interactive Redis Protocol Emulator
                req_data = client_sock.recv(1024)
                if req_data:
                    raw_hex = req_data[:64].hex()
                    preview = req_data[:64].decode("utf-8", errors="replace").strip()
                    if "AUTH" in preview.upper():
                        captured_creds = preview
                    client_sock.sendall(b"-NOAUTH Authentication required.\r\n")
                attack_type = "Redis Database / Crypto-Miner Probe"

            elif protocol == "smtp":
                # Interactive SMTP Banner & Auth Probe Emulator
                client_sock.sendall(b"220 mail.corp.local ESMTP Postfix\r\n")
                ehlo_cmd = client_sock.recv(512).decode("utf-8", errors="replace").strip()
                if ehlo_cmd:
                    raw_hex = ehlo_cmd.encode("utf-8")[:64].hex()
                    preview = f"SMTP Probe: {ehlo_cmd[:64]}"
                    client_sock.sendall(b"250-mail.corp.local\r\n250 AUTH LOGIN PLAIN\r\n")
                    auth_cmd = client_sock.recv(512).decode("utf-8", errors="replace").strip()
                    if auth_cmd:
                        captured_creds = auth_cmd[:128]
                        preview = f"SMTP Auth: {captured_creds}"
                        client_sock.sendall(b"535 5.7.8 Authentication failed\r\n")
                attack_type = "SMTP Relay / Credential Probe"

            elif protocol == "mysql":
                # Send MySQL 5.7 Server Greeting Handshake Packet with exact payload length header
                mysql_payload = (
                    b"\x0a5.7.42\x00\x01\x00\x00\x00"
                    b"DQ2'R:TK\x00\xff\xf7\x08\x02\x00\x7f\x80\x15"
                    + b"\x00" * 10
                    + b"aB3cD4eF5gH6\x00mysql_native_password\x00"
                )
                greeting = len(mysql_payload).to_bytes(3, "little") + b"\x00" + mysql_payload
                client_sock.sendall(greeting)
                handshake_resp = client_sock.recv(1024)
                if handshake_resp:
                    raw_hex = handshake_resp[:64].hex()
                    preview = handshake_resp[:64].decode("utf-8", errors="replace")
                attack_type = "MySQL Database Scraper Probe"

            else:
                # Raw Banner & Payload Sniffer (use protocol catalog banner when available)
                with self._lock:
                    banner = self.trap_ports.get(trap_port, "Service Ready\r\n")
                cat_entry = None
                if "DECOY_CATALOG" in globals():
                    for _items in DECOY_CATALOG.values():
                        for _it in _items:
                            if isinstance(_it, dict) and int(_it.get("default_port") or _it.get("port") or 0) == trap_port:
                                cat_entry = _it
                                break
                        if cat_entry is not None:
                            break
                if isinstance(cat_entry, dict) and cat_entry.get("banner"):
                    banner = cat_entry["banner"]
                elif (protocol == "ssh" or trap_port == 22) and isinstance(banner, str) and not banner.startswith("SSH-"):
                    banner = f"SSH-2.0-{banner}\r\n"
                if isinstance(banner, bytes):
                    send_bytes = banner
                else:
                    send_bytes = str(banner).encode("utf-8", errors="replace")
                try:
                    client_sock.sendall(send_bytes)
                except Exception:
                    pass
                data = client_sock.recv(1024)
                if data:
                    raw_hex = data[:64].hex()
                    preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:64])

                # Classify specific raw ports
                if trap_port == 445:
                    attack_type = "SMB Worm / EternalBlue Recon"
                elif trap_port == 3389:
                    attack_type = "RDP Terminal Services Recon"
                elif trap_port == 22:
                    attack_type = "SSH Secure Shell Probe"
                elif trap_port == 5900:
                    attack_type = "VNC Framebuffer Recon"
                elif trap_port == 1433:
                    attack_type = "MSSQL Corporate Database Probe"

        except Exception as e:
            logger.debug(f"Protocol emulation notice on port {trap_port}: {e}")
        finally:
            try:
                client_sock.shutdown(socket.SHUT_WR)
            except Exception:
                pass
            try:
                client_sock.close()
            except Exception:
                pass

        # Ignore local whitelisted connections
        if client_ip in SAFE_WHITELIST_IPS:
            return

        # Auto-whitelist local subnet / gateway if requested: skip firewall ban, but still log lateral-movement telemetry
        from backend.network_safeguards import is_gaming_profile_active, is_protected_gaming_ip
        is_lan_peer = bool(self.auto_whitelist_lan and self._is_lan_gateway(client_ip))
        auto_blocked = False
        if is_lan_peer or is_protected_gaming_ip(client_ip):
            logger.info(f"Skipping firewall auto-ban for LAN/protected peer: {client_ip} (telemetry logged)")
        elif is_gaming_profile_active():
            logger.info(f"Skipping TrapNet firewall auto-ban during Gaming profile for: {client_ip}")
        elif self.block_callback and self.ban_mode != "alert_only":
            try:
                auto_blocked = self.block_callback(client_ip)
            except Exception as e:
                logger.error(f"Error calling block callback for {client_ip}: {e}")

        event = TrapEvent(
            source_ip=client_ip,
            source_port=client_port,
            trap_port=trap_port,
            trap_service=service_name,
            protocol="TCP",
            timestamp=time.time(),
            raw_payload_hex=raw_hex,
            payload_preview=preview,
            auto_blocked=auto_blocked,
            details=f"Inbound reconnaissance detected on decoy port {trap_port} ({service_name})",
            attack_type=attack_type,
            captured_credentials=captured_creds,
            user_agent=user_agent,
            request_uri=request_uri
        )

        self._record_event(event)

        logger.critical(
            f"DECEPTION TRAP TRIGGERED! Intruder {client_ip}:{client_port} -> Port {trap_port} "
            f"({service_name}). Attack: {attack_type}. Banned: {auto_blocked}"
        )

        if self.alert_callback:
            try:
                self.alert_callback(event)
            except Exception as e:
                logger.error(f"Alert callback error: {e}")

    def _is_lan_gateway(self, ip: str) -> bool:
        """Returns True for RFC1918 LAN peers, gateways, CGNAT tunnels, and critical DNS servers."""
        return is_non_routable_or_critical_ip(ip, include_private=True)

    def _record_event(self, event: TrapEvent):
        try:
            conn = _connect_honeypot_db(self.db_path)
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO trap_events
                (source_ip, source_port, trap_port, trap_service, protocol, timestamp,
                 raw_payload_hex, payload_preview, auto_blocked, details, attack_type,
                 captured_credentials, user_agent, request_uri)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event.source_ip,
                event.source_port,
                event.trap_port,
                event.trap_service,
                event.protocol,
                event.timestamp,
                event.raw_payload_hex,
                event.payload_preview,
                1 if event.auto_blocked else 0,
                event.details,
                event.attack_type,
                event.captured_credentials,
                event.user_agent,
                event.request_uri
            ))
            conn.commit()
            conn.close()
            self._invalidate_stats_cache()
        except Exception as e:
            logger.error(f"Failed to record trap event to database: {e}")

    def _invalidate_stats_cache(self) -> None:
        with self._lock:
            self._stats_cache = None
            self._stats_cache_ts = 0.0
            self._stats_epoch += 1

    def get_trap_stats(self) -> Dict:
        """Returns statistical overview of trapped intruders and honeytokens."""
        now = time.monotonic()
        with self._lock:
            active_ports = list(self._active_trapped_ports)
            if self._stats_cache is not None and (now - self._stats_cache_ts) < 8.0:
                cached = dict(self._stats_cache)
                cached["active_trap_ports"] = active_ports
                return cached
            epoch = self._stats_epoch
        try:
            conn = _connect_honeypot_db(self.db_path)
            cur = conn.cursor()
            day_ago = time.time() - 86400
            agg = cur.execute("""
                SELECT
                    COUNT(*),
                    COUNT(DISTINCT CASE WHEN source_ip != 'LOCAL_PROCESS_TRIPWIRE' THEN source_ip END),
                    COALESCE(SUM(CASE WHEN timestamp >= ? THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN auto_blocked = 1 THEN 1 ELSE 0 END), 0)
                FROM trap_events
            """, (day_ago,)).fetchone()
            total_traps, unique_ips, traps_24h, auto_blocked_count = (int(x or 0) for x in agg)

            port_breakdown = cur.execute("""
                SELECT trap_port, MAX(trap_service), COUNT(*) as cnt
                FROM trap_events GROUP BY trap_port ORDER BY cnt DESC LIMIT 6
            """).fetchall()

            attack_breakdown = cur.execute("""
                SELECT COALESCE(attack_type, 'Reconnaissance') AS atype, COUNT(*) as cnt
                FROM trap_events GROUP BY atype ORDER BY cnt DESC LIMIT 5
            """).fetchall()

            canaries_deployed = 0
            canaries_tripped = 0
            try:
                c_agg = cur.execute("""
                    SELECT
                        COALESCE(SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN status = 'TRIPPED' THEN 1 ELSE 0 END), 0)
                    FROM honey_tokens
                """).fetchone()
                canaries_deployed, canaries_tripped = int(c_agg[0] or 0), int(c_agg[1] or 0)
            except Exception:
                pass

            conn.close()

            res = {
                "total_traps": total_traps,
                "unique_ips": unique_ips,
                "traps_24h": traps_24h,
                "auto_blocked_count": auto_blocked_count,
                "active_trap_ports": active_ports,
                "port_breakdown": [{"port": r[0], "service": r[1], "count": r[2]} for r in port_breakdown],
                "attack_breakdown": [{"attack_type": r[0], "count": r[1]} for r in attack_breakdown],
                "canaries_deployed": canaries_deployed,
                "canaries_tripped": canaries_tripped
            }
            with self._lock:
                if self._stats_epoch == epoch:
                    self._stats_cache = dict(res)
                    self._stats_cache_ts = time.monotonic()
            return res
        except Exception as e:
            logger.error(f"Failed to query trap stats: {e}")
            return {
                "total_traps": 0,
                "unique_ips": 0,
                "traps_24h": 0,
                "auto_blocked_count": 0,
                "active_trap_ports": active_ports,
                "port_breakdown": [],
                "attack_breakdown": [],
                "canaries_deployed": 0,
                "canaries_tripped": 0
            }

    def get_recent_events(self, limit: int = 50) -> List[Dict]:
        """Returns recent trap events ordered chronologically descending."""
        try:
            conn = _connect_honeypot_db(self.db_path)
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            rows = cur.execute("""
                SELECT * FROM trap_events ORDER BY id DESC LIMIT ?
            """, (limit,)).fetchall()
            events = [dict(r) for r in rows]
            conn.close()
            return events
        except Exception as e:
            logger.error(f"Failed to fetch recent trap events: {e}")
            return []

    def export_forensics_report(self, export_format: str = "json") -> str:
        """Exports all intercepted intruder forensic telemetry to JSON or CSV."""
        events = self.get_recent_events(limit=500)
        canaries = self.honey_token_mgr.get_canaries() if hasattr(self, 'honey_token_mgr') else []
        stats = self.get_trap_stats()

        if export_format.lower() == "csv":
            import io
            import csv
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["ID", "Timestamp", "Source_IP", "Source_Port", "Trap_Port", "Service", "Attack_Type", "Captured_Credentials", "Auto_Blocked"])
            def _csv_safe(v: Any) -> Any:
                if isinstance(v, str) and v and v[0] in ("=", "+", "-", "@", "\t", "\r"):
                    return "'" + v
                return v

            for e in events:
                t_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.get("timestamp", 0)))
                writer.writerow([
                    e.get("id"), t_str, _csv_safe(e.get("source_ip")), e.get("source_port"),
                    e.get("trap_port"), _csv_safe(e.get("trap_service")), _csv_safe(e.get("attack_type")),
                    _csv_safe(e.get("captured_credentials")), "BANNED" if e.get("auto_blocked") else "LOGGED"
                ])
            return output.getvalue()
        else:
            report = {
                "report_title": "Crazy Alchemy TrapNet Deception Forensics Report",
                "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "statistics": stats,
                "active_decoy_ports": self.get_active_traps_detail(),
                "honeytoken_canaries": canaries,
                "intercepted_events": events
            }
            return json.dumps(report, indent=2)

    def clear_events(self):
        """Clears logged intruder events."""
        try:
            conn = _connect_honeypot_db(self.db_path)
            cur = conn.cursor()
            cur.execute("DELETE FROM trap_events")
            conn.commit()
            conn.close()
            self._invalidate_stats_cache()
        except Exception as e:
            logger.error(f"Failed to clear trap events: {e}")
