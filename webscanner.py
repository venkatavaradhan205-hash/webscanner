#!/usr/bin/env python3
"""
Venkatavaradhan Web Scan - Defensive HTTP Security & Exposure Scanner
Use only on systems and applications you own or have explicit permission to test.
"""

import argparse
import os
import sys
from urllib.parse import urljoin, urlparse

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    print("[!] Missing dependencies. Install with: pip install requests beautifulsoup4")
    sys.exit(1)

GREEN = "\033[92m"
RESET = "\033[0m"

BANNER = rf"""{GREEN}
╦  ╦┌─┐┌┐┌┬┌─┌─┐┌┬┐┌─┐┬  ┬┌─┐┬─┐┌─┐┌┬┐┬ ┬┌─┐┌┐┌  ╦ ╦┌─┐┌┐    ╔═╗┌─┐┌─┐┌┐┌
╚╗╔╝├┤ │││├┴┐├─┤ │ ├─┤└┐┌┘├─┤├┬┘├─┤ ││├─┤├─┤│││  ║║║├┤ ├┴┐   ╚═╗│  ├─┤│││
 ╚╝ └─┘┘└┘┴ ┴┴ ┴ ┴ ┴ ┴ └┘ ┴ ┴┴└─┴ ┴─┴┘┴ ┴┴ ┴┘└┘  ╚╩╝└─┘└─┘   ╚═╝└─┘┴ ┴┘└┘
                 [ Venkatavaradhan Web Scan // v1.0 ]
{RESET}"""

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Referrer-Policy",
    "Permissions-Policy",
]

COMMON_PATHS = [
    "robots.txt",
    "sitemap.xml",
    ".git/HEAD",
    ".env",
    "admin",
    "login",
    "backup.zip",
    "phpinfo.php",
]


def normalize_url(target: str) -> str:
    target = target.strip()
    parsed = urlparse(target)
    if not parsed.scheme:
        return f"http://{target}"
    return target


def check_headers(session: requests.Session, base_url: str) -> None:
    print("\n[*] Checking HTTP & Security Headers...")
    try:
        resp = session.get(base_url, timeout=10, allow_redirects=True)
    except requests.RequestException as exc:
        print(f"[!] Request failed: {exc}")
        return

    print(f"[+] Final URL : {resp.url}")
    print(f"[+] Status    : {resp.status_code}")

    server = resp.headers.get("Server")
    powered_by = resp.headers.get("X-Powered-By")
    if server:
        print(f"[i] Server banner disclosed : {server}")
    if powered_by:
        print(f"[i] X-Powered-By disclosed  : {powered_by}")

    for header in SECURITY_HEADERS:
        if header in resp.headers:
            print(f"[+] Present : {header} -> {resp.headers[header]}")
        else:
            print(f"[-] Missing : {header}")

    if resp.url.startswith("http://"):
        print("[!] Target served over plain HTTP (no TLS).")


def check_common_paths(session: requests.Session, base_url: str) -> None:
    print("\n[*] Checking Common Paths & Sensitive Files...")
    for path in COMMON_PATHS:
        target = urljoin(base_url.rstrip("/") + "/", path)
        try:
            resp = session.get(target, timeout=8, allow_redirects=False)
            if resp.status_code in (200, 301, 302, 401, 403):
                flag = "!" if path in {".git/HEAD", ".env", "backup.zip", "phpinfo.php"} else "+"
                print(f"[{flag}] {resp.status_code} -> {target} ({len(resp.content)} bytes)")
        except requests.RequestException:
            continue


def inspect_forms(session: requests.Session, base_url: str) -> None:
    print("\n[*] Inspecting HTML Forms...")
    try:
        resp = session.get(base_url, timeout=10)
    except requests.RequestException as exc:
        print(f"[!] Could not fetch page for form analysis: {exc}")
        return

    soup = BeautifulSoup(resp.text, "html.parser")
    forms = soup.find_all("form")
    print(f"[i] Forms found: {len(forms)}")

    for idx, form in enumerate(forms, start=1):
        method = (form.get("method") or "GET").upper()
        action = form.get("action") or "(current page)"
        inputs = [
            inp.get("name")
            for inp in form.find_all(["input", "textarea", "select"])
            if inp.get("name")
        ]
        has_csrf = any("csrf" in name.lower() or "token" in name.lower() for name in inputs)
        print(f"    Form #{idx}: method={method} action={action} fields={inputs}")
        if method == "POST" and not has_csrf:
            print("    [!] POST form lacks an obvious CSRF token field name.")


def main() -> None:
    os.system("")
    print(BANNER)

    parser = argparse.ArgumentParser(description="Venkatavaradhan Web Scan")
    parser.add_argument("-u", "--url", help="Target URL (e.g., https://example.com)")
    parser.add_argument("--no-paths", action="store_true", help="Skip common path checks")
    parser.add_argument("--no-forms", action="store_true", help="Skip HTML form inspection")
    args = parser.parse_args()

    raw_url = args.url
    while not raw_url or not raw_url.strip():
        try:
            raw_url = input("[?] Enter target URL: ")
        except (KeyboardInterrupt, EOFError):
            print("\n[!] Scan cancelled.")
            sys.exit(0)

    target_url = normalize_url(raw_url)
    session = requests.Session()
    session.headers.update({"User-Agent": "VenkatavaradhanWebScan/1.0"})

    check_headers(session, target_url)
    if not args.no_paths:
        check_common_paths(session, target_url)
    if not args.no_forms:
        inspect_forms(session, target_url)

    print("\n[*] Scan complete.")


if __name__ == "__main__":
    main()
