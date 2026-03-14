# SQL Injection Scanner

A lightweight **Python-based SQL Injection Vulnerability Scanner** designed to detect potential SQL injection vulnerabilities in web applications. The scanner injects common SQL payloads into URL parameters and analyzes server responses to identify abnormal behavior or database error messages.

This project was developed for **educational purposes and security testing in controlled environments**.

---

## Features

- Automated SQL injection payload testing
- URL parameter extraction
- HTTP response analysis
- SQL error detection
- Console vulnerability reporting
- Scan result logging
- Works on **Windows and Linux**

---

## Project Structure

```
SQL-Injection-Scanner
│
├── scanner.py               # Main scanning engine
├── vulnerable_server.py     # Local vulnerable test server
├── utils.py                 # Helper functions
├── logger.py                # Logging module
├── payloads.txt             # SQL injection payload list
├── report.txt               # Scan result log
└── README.md                # Project documentation
```

---

## Technologies Used

| Technology | Purpose |
|-----------|---------|
| Python | Core programming language |
| Flask | Vulnerable testing server |
| Requests | Sending HTTP requests |
| Colorama | Terminal colored output |
| Logging | Recording scan results |

---

## Installation

Clone the repository:

```bash
git clone https://github.com/yourusername/SQL-Injection-Scanner.git
```

Navigate to the project directory:

```bash
cd SQL-Injection-Scanner
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate the environment:

**Windows**

```bash
.venv\Scripts\activate
```

**Linux / macOS**

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install requests flask colorama
```

---

## Running the Vulnerable Test Server

Start the vulnerable server:

```bash
python vulnerable_server.py
```

Server will run on:

```
http://127.0.0.1:5000
```

Example test URL:

```
http://127.0.0.1:5000/test.php?id=1
```

---

## Running the SQL Injection Scanner

Open a new terminal and run:

```bash
python scanner.py --url "http://127.0.0.1:5000/test.php?id=1"
```

Example output:

```
[+] Starting scan on: http://127.0.0.1:5000/test.php?id=1
[*] Testing parameter: id

[!] Possible SQL Injection detected
Parameter : id
Payload   : ' OR 1=1 --
Reason    : SQL error pattern: sql syntax
```

---

## Example SQL Injection Payloads

The scanner tests payloads such as:

```
' OR '1'='1
' OR 1=1 --
' UNION SELECT NULL --
' AND 1=2 --
```

These payloads are stored in:

```
payloads.txt
```

---

## Scanner Workflow

| Step | Action |
|-----|------|
| 1 | Receive target URL |
| 2 | Extract parameters |
| 3 | Send baseline request |
| 4 | Inject SQL payloads |
| 5 | Analyze server responses |
| 6 | Detect SQL error patterns |
| 7 | Report potential vulnerabilities |

---

## Security Notice

This tool is intended **only for educational purposes and authorized security testing**.

Do **NOT** use this scanner on systems without permission.

Unauthorized vulnerability scanning may violate laws and regulations.

---

## Limitations

Current version supports:

- GET parameter testing
- Error-based SQL injection detection

Not yet implemented:

- POST request scanning
- Blind SQL injection detection
- Website crawling
- Multi-thread scanning

---

## Future Improvements

Possible future enhancements:

- Automatic parameter discovery
- POST request injection testing
- Website crawler
- HTML vulnerability reports
- Multi-thread scanning
- Advanced SQL injection detection techniques

---

## Author

Muneeb Ahmed  
Internship Project – SYNTECXHUB

---

## References

- OWASP Top 10 Web Application Security Risks  
- OWASP SQL Injection Prevention Cheat Sheet  
- Python Requests Documentation  
- Flask Documentation
