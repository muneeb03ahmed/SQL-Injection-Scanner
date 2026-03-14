from __future__ import annotations

import argparse
import sys
import time
from typing import Dict, List
from urllib.parse import urlencode, urlparse, urlunparse

import requests

from logger import setup_logger
from utils import (
    contains_sql_error,
    extract_query_params,
    is_private_or_local_target,
    load_payloads,
    normalize_length_difference,
)

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
except Exception:
    class Dummy:
        RED = GREEN = YELLOW = CYAN = RESET_ALL = ""
    Fore = Style = Dummy()


DEFAULT_TIMEOUT = 10
DEFAULT_DELAY = 0.8


class SQLInjectionScanner:
    def __init__(
        self,
        url: str,
        delay: float = DEFAULT_DELAY,
        timeout: int = DEFAULT_TIMEOUT,
        user_agent: str = "EducationalSQLiScanner/1.0",
    ) -> None:
        self.url = url
        self.delay = delay
        self.timeout = timeout
        self.logger = setup_logger()
        self.payloads = load_payloads()

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})

    def _print_info(self, message: str) -> None:
        print(Fore.CYAN + message)

    def _print_success(self, message: str) -> None:
        print(Fore.GREEN + message)

    def _print_warning(self, message: str) -> None:
        print(Fore.YELLOW + message)

    def _print_error(self, message: str) -> None:
        print(Fore.RED + message)

    def validate_target(self) -> None:
        if not is_private_or_local_target(self.url):
            raise ValueError(
                "Blocked target. This educational scanner only allows localhost "
                "or private/internal IP targets."
            )

    def build_url_with_params(self, params: Dict[str, str]) -> str:
        parsed = urlparse(self.url)
        new_query = urlencode(params, doseq=True)
        return urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                new_query,
                parsed.fragment,
            )
        )

    def get_baseline(self) -> requests.Response:
        return self.session.get(self.url, timeout=self.timeout)

    def scan(self) -> List[dict]:
        self.validate_target()

        self._print_info(f"[+] Starting scan on: {self.url}")
        self.logger.info("Starting scan on target: %s", self.url)

        params = extract_query_params(self.url)
        if not params:
            raise ValueError(
                "No query parameters found in URL. Example required: "
                "http://127.0.0.1/app/item.php?id=1"
            )

        self._print_info(f"[+] Found parameters: {', '.join(params.keys())}")
        self.logger.info("Parameters found: %s", ", ".join(params.keys()))

        baseline_response = self.get_baseline()
        baseline_text = baseline_response.text
        baseline_status = baseline_response.status_code

        findings: List[dict] = []

        for param_name, original_value in params.items():
            self._print_info(f"[*] Testing parameter: {param_name}")
            self.logger.info("Testing parameter: %s", param_name)

            for payload in self.payloads:
                test_params = dict(params)
                test_params[param_name] = f"{original_value}{payload}"

                test_url = self.build_url_with_params(test_params)

                try:
                    response = self.session.get(test_url, timeout=self.timeout)
                    error_match = contains_sql_error(response.text)
                    length_diff = normalize_length_difference(
                        baseline_text, response.text
                    )

                    possible_issue = False
                    reason_parts = []

                    if error_match:
                        possible_issue = True
                        reason_parts.append(f"SQL error pattern: {error_match}")

                    if response.status_code >= 500 and baseline_status < 500:
                        possible_issue = True
                        reason_parts.append(
                            f"HTTP status changed from {baseline_status} to {response.status_code}"
                        )

                    if length_diff > 150:
                        reason_parts.append(f"Large response length delta: {length_diff}")

                    if possible_issue:
                        finding = {
                            "parameter": param_name,
                            "payload": payload,
                            "test_url": test_url,
                            "status_code": response.status_code,
                            "reason": " | ".join(reason_parts),
                        }
                        findings.append(finding)

                        self._print_error("[!] Possible SQL Injection detected")
                        self._print_warning(f"    Parameter : {param_name}")
                        self._print_warning(f"    Payload   : {payload}")
                        self._print_warning(f"    Reason    : {finding['reason']}")
                        self._print_warning(f"    URL       : {test_url}")

                        self.logger.warning(
                            "Possible SQLi | parameter=%s | payload=%s | reason=%s | url=%s",
                            param_name,
                            payload,
                            finding["reason"],
                            test_url,
                        )

                except requests.RequestException as exc:
                    self._print_warning(f"[!] Request failed for payload {payload}: {exc}")
                    self.logger.error(
                        "Request failed | parameter=%s | payload=%s | error=%s",
                        param_name,
                        payload,
                        str(exc),
                    )

                time.sleep(self.delay)

        if findings:
            self._print_success(f"[+] Scan complete. Findings: {len(findings)}")
            self.logger.info("Scan complete. Findings count: %d", len(findings))
        else:
            self._print_success("[+] Scan complete. No obvious SQL error-based issues found.")
            self.logger.info("Scan complete. No obvious SQL error-based issues found.")

        return findings


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Educational SQL Injection Scanner for authorized local/private targets."
    )
    parser.add_argument(
        "--url",
        required=True,
        help="Target URL with query parameter, e.g. http://127.0.0.1/dvwa/vulnerabilities/sqli/?id=1",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=DEFAULT_DELAY,
        help="Delay between requests in seconds (default: 0.8)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help="HTTP timeout in seconds (default: 10)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        scanner = SQLInjectionScanner(
            url=args.url,
            delay=args.delay,
            timeout=args.timeout,
        )
        scanner.scan()
        return 0

    except KeyboardInterrupt:
        print(Fore.YELLOW + "\n[!] Scan interrupted by user.")
        return 1

    except Exception as exc:
        print(Fore.RED + f"[!] Error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())