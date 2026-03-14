# SQL Injection Scanner

A safe educational SQL Injection Scanner built in Python for authorized local/private targets only.

## Features

- Tests URL query parameters with common SQL injection payloads
- Detects common SQL/database error patterns in responses
- Logs findings to `report.txt`
- Works on Windows and Linux
- Built for DVWA, local labs, Docker labs, XAMPP, Laragon, and internal test environments

## Safety Restriction

This scanner only runs against:

- localhost
- 127.0.0.1
- private IP ranges:
  - 10.0.0.0/8
  - 172.16.0.0/12
  - 192.168.0.0/16

Do not use it against public or unauthorized systems.

## Project Structure

```text
sql_injection_scanner/
│
├── scanner.py
├── payloads.txt
├── utils.py
├── logger.py
├── report.txt
└── README.md