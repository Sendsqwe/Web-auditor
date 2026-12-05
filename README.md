# Web Security Auditor (`web_auditor.py`)

A lightweight, modular Python CLI tool for auditing HTTP security headers, cookie flags, technology disclosure, and common sensitive file exposures, with automated Markdown report generation.

## Features

- **Technology Fingerprinting:** Extracts `Server` and `X-Powered-By` headers to detect version disclosure.
- **Security Headers Audit (OWASP):** Checks for `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy`.
- **Cookie Security Audit:** Inspects `Secure` and `HttpOnly` flags on cookies returned by the target.
- **Sensitive Files & Recon Check:** Probes `/robots.txt`, `/.git/HEAD`, `/.env`, and `/sitemap.xml` with `allow_redirects=False` and HTML/content checks to avoid Soft-404 false positives.
- **Markdown Reporting:** Exports structured audit findings (summary, headers table, cookies, files, and remediation checklist) to a `.md` file.

## Requirements

- Python 3.8+
- `requests`

```bash
pip install requests
```

## Usage

Run a console audit against an authorized target:

```bash
python3 web_auditor.py -u http://127.0.0.1:8000
```

Run an audit and export the report to Markdown:

```bash
python3 web_auditor.py -u http://127.0.0.1:8000 -o report.md
```

### CLI Arguments

| Flag | Description | Required |
| :--- | :--- | :---: |
| `-u`, `--url` | Target URL (protocol defaults to `http://` if omitted) | Yes |
| `-o`, `--output` | Output path for the generated Markdown report | No |

## Disclaimer

This tool is intended strictly for educational purposes and authorized security assessments. Only test systems you own or have explicit written permission to audit.

## Author

Created by **Sendsqwe**
