from __future__ import annotations

import ipaddress
import socket
from pathlib import Path
from typing import List, Dict, Any
from urllib.parse import urlparse, parse_qs


SQL_ERROR_PATTERNS = [
    "sql syntax",
    "warning: mysql",
    "mysql_fetch",
    "mysqli_fetch",
    "you have an error in your sql syntax",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "pg_query()",
    "postgresql query failed",
    "sqlite error",
    "sqlite3.operationalerror",
    "ora-00933",
    "ora-01756",
    "odbc sql server driver",
    "microsoft ole db provider for sql server",
    "supplied argument is not a valid mysql",
    "native client",
    "syntax error",
    "database error",
]


def load_payloads(file_path: str = "payloads.txt") -> List[str]:
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Payload file not found: {file_path}")

    payloads: List[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        cleaned = line.strip()
        if cleaned and not cleaned.startswith("#"):
            payloads.append(cleaned)

    if not payloads:
        raise ValueError("No payloads found in payloads.txt")

    return payloads


def is_private_or_local_target(url: str) -> bool:
    """
    Allow only localhost and private IP targets for safe educational use.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname:
        return False

    if hostname in {"localhost"}:
        return True

    try:
        ip = ipaddress.ip_address(hostname)
        return ip.is_private or ip.is_loopback
    except ValueError:
        # Not an IP, resolve hostname
        try:
            resolved_ip = socket.gethostbyname(hostname)
            ip = ipaddress.ip_address(resolved_ip)
            return ip.is_private or ip.is_loopback
        except Exception:
            return False


def extract_query_params(url: str) -> Dict[str, Any]:
    parsed = urlparse(url)
    query_params = parse_qs(parsed.query, keep_blank_values=True)

    # Flatten single values for easy use
    flattened = {}
    for key, value in query_params.items():
        flattened[key] = value[0] if value else ""

    return flattened


def contains_sql_error(response_text: str) -> str | None:
    lowered = response_text.lower()
    for pattern in SQL_ERROR_PATTERNS:
        if pattern in lowered:
            return pattern
    return None


def normalize_length_difference(baseline_text: str, injected_text: str) -> int:
    return abs(len(injected_text) - len(baseline_text))