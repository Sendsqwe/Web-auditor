import argparse
from datetime import datetime
import requests

SECURITY_HEADERS = {
    "Content-Security-Policy": "Risk of XSS and third-party script injection",
    "Strict-Transport-Security": "Risk of traffic interception (HTTPS downgrade)",
    "X-Frame-Options": "Risk of Clickjacking",
    "X-Content-Type-Options": "Risk of MIME-sniffing",
    "Referrer-Policy": "Internal URL leakage via Referer header",
}


class web_auditor:
    def __init__(self, url):
        cl_url = url.strip().rstrip("/")
        if not cl_url.startswith(("http://", "https://")):  # clean url and add http
            cl_url = f"http://{cl_url}"
        self.url = cl_url
        self.response = None
        self.status_code = None
        self.tech = dict()
        self.headers_results = dict()
        self.cookies_results = dict()
        self.files_results = []
        self.recommendations = []

    def fetch_base(self):
        try:
            self.response = requests.get(self.url, timeout=5)
            self.status_code = self.response.status_code
            self.tech = {
                "Server": self.response.headers.get("Server"),
                "X-Powered-By": self.response.headers.get("X-Powered-By"),
            }
            print(self.status_code)
            print(self.tech)
            return True
        except requests.RequestException:
            print("Request error")
            return False

    def audit_headers(self):
        for sh, rec in SECURITY_HEADERS.items():
            res_head = self.response.headers.get(sh)
            if res_head:
                print(f"[+] OK: {sh} , {res_head}")
                self.headers_results[sh] = {"status": "[+] OK", "detail": res_head}
            else:
                print(f"[-] MISSING: {sh} = {rec}")
                self.headers_results[sh] = {"status": "[-] MISSING", "detail": rec}
                self.recommendations.append(f"Add header {sh} , {rec}")

    def audit_cookies(self):
        if not self.response.cookies:
            print("[*] Cookies: not set")
        else:
            for c in self.response.cookies:
                problem_c = []
                if not c.secure:
                    problem_c.append("MISSING Secure")
                    self.recommendations.append(
                        f"Enable Secure flag for cookie '{c.name}'"
                    )
                    print(f"[-] MISSING Secure on {c.name}")
                if not c.has_nonstandard_attr("HttpOnly"):
                    problem_c.append("MISSING HttpOnly")
                    self.recommendations.append(
                        f"Enable HttpOnly flag for cookie '{c.name}'"
                    )
                    print(f"[-] MISSING HttpOnly on {c.name}")
                if not c.get_nonstandard_attr("SameSite") or c.get_nonstandard_attr("SameSite").lower() not in ("strict", "lax"):
                    problem_c.append("MISSING/WEAK SameSite")
                    self.recommendations.append(
                        f"Set SameSite=Lax or Strict for cookie '{c.name}'"
                    )
                    print(f"[-] MISSING/WEAK SameSite on {c.name}")
                if len(problem_c) > 0:
                    self.cookies_results[c.name] = problem_c
                else:
                    self.cookies_results[c.name] = "OK"

    def audit_files(self):
        path_list = ["/robots.txt", "/.git/HEAD", "/.env", "/sitemap.xml"]
        for path in path_list:
            try:
                respons0 = requests.get(
                    f"{self.url}{path}", timeout=5, allow_redirects=False
                )
                if respons0.status_code == 200:
                    if path == "/robots.txt":
                        for line in respons0.text.splitlines():
                            if "disallow" in line.lower():
                                self.files_results.append(f"[+] /robots.txt -> {line}")
                                print(line)
                    elif path == "/.git/HEAD":
                        if "ref:" in respons0.text:
                            print("[!] CRITICAL: .git/HEAD exposed")
                            self.files_results.append(
                                "[!] CRITICAL: /.git/HEAD exposed"
                            )
                            self.recommendations.append(
                                "Restrict public access to /.git/HEAD and remove .git from web root"
                            )
                    elif path == "/.env":
                        if not "<html" in respons0.text.lower():
                            if "=" in respons0.text:
                                print("[!] CRITICAL: .env exposed")
                                self.files_results.append("[!] CRITICAL: /.env exposed")
                                self.recommendations.append(
                                    "Restrict access to /.env and rotate all exposed secrets/passwords"
                                )
                    elif path == "/sitemap.xml":
                        if not "<html" in respons0.text.lower():
                            print("[+] Sitemap found")
                            self.files_results.append("[+] Sitemap found: /sitemap.xml")
            except requests.RequestException:
                pass

    def run(self):
        if not self.fetch_base():
            return False
        self.audit_headers()
        self.audit_cookies()
        self.audit_files()
        return True

    def save_markdown(self, output_path):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("# Web Security Audit Report\n\n")
            f.write(f"- **Target URL:** `{self.url}`\n")
            f.write(f"- **Date:** {now}\n")
            f.write(f"- **Status Code:** `{self.status_code}`\n\n")

            f.write("## Technologies\n\n")
            for key, value in self.tech.items():
                f.write(f"- **{key}:** `{value if value else 'Not disclosed'}`\n")
            f.write("\n")

            f.write("## Security Headers\n\n")
            f.write("| Header | Status | Details / Risk |\n")
            f.write("| :--- | :---: | :--- |\n")
            for header, info in self.headers_results.items():
                detail = str(info["detail"]).replace("|", "\\|")
                f.write(f"| `{header}` | {info['status']} | {detail} |\n")
            f.write("\n")

            f.write("## Cookies\n\n")
            if not self.cookies_results:
                f.write("- No cookies set.\n\n")
            else:
                for name, status in self.cookies_results.items():
                    if isinstance(status, list):
                        f.write(f"- `{name}`: {', '.join(status)}\n")
                    else:
                        f.write(f"- `{name}`: {status}\n")
                f.write("\n")

            f.write("## Sensitive Files\n\n")
            if not self.files_results:
                f.write("- No sensitive files detected.\n\n")
            else:
                for item in self.files_results:
                    f.write(f"- {item}\n")
                f.write("\n")

            f.write("## Recommendations\n\n")
            if not self.recommendations:
                f.write("- No critical issues found.\n")
            else:
                for rec in self.recommendations:
                    f.write(f"- {rec}\n")
        print(f"[+] Report saved to: {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Web Security Headers & Recon Auditor")
    parser.add_argument(
        "-u", "--url", required=True, help="Target URL (e.g. http://127.0.0.1:8000)"
    )
    parser.add_argument(
        "-o", "--output", help="Path to save Markdown report (e.g. report.md)"
    )
    args = parser.parse_args()

    auditor = web_auditor(args.url)
    if auditor.run() and args.output:
        auditor.save_markdown(args.output)
