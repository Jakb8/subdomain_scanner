#!/usr/bin/env python3
"""
Subdomain Scanner
-----------------
Usage:
    python subdomain_scanner.py -d example.com -w wordlist.txt
    python subdomain_scanner.py -d example.com --threads 50

Requires:
    pip install requests dnspython colorama
"""

import argparse
import socket
import threading
import queue
import sys
import time
from datetime import datetime

try:
    import requests
    import dns.resolver
    from colorama import Fore, Style, init
    init(autoreset=True)
except ImportError:
    print("Missing dependencies. Run: pip install requests dnspython colorama")
    sys.exit(1)


# ── Default built-in wordlist (extend or replace with a file) ──────────────
DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "admin", "api", "dev", "staging", "test", "beta", "portal", "app", "blog",
    "shop", "store", "cdn", "static", "assets", "media", "images", "img",
    "vpn", "remote", "mx", "news", "m", "mobile", "secure", "login", "auth",
    "sso", "support", "help", "docs", "wiki", "forum", "community", "chat",
    "dashboard", "panel", "cpanel", "whm", "hosting", "server", "web",
    "demo", "sandbox", "old", "new", "v1", "v2", "api2", "internal",
    "intranet", "git", "gitlab", "github", "jenkins", "ci", "jira", "redmine",
    "monitor", "status", "analytics", "tracking", "reports", "data", "db",
    "database", "sql", "mysql", "postgres", "oracle", "redis", "elastic",
    "grafana", "kibana", "prometheus", "influx", "backup", "archive",
]


class SubdomainScanner:
    def __init__(self, domain, wordlist, threads=20, timeout=3, check_http=True):
        self.domain = domain.strip().lower()
        self.wordlist = wordlist
        self.threads = threads
        self.timeout = timeout
        self.check_http = check_http
        self.results = []
        self.lock = threading.Lock()
        self.q = queue.Queue()
        self.scanned = 0
        self.total = len(wordlist)

    def resolve_dns(self, subdomain):
        """Try to resolve a subdomain via DNS."""
        full = f"{subdomain}.{self.domain}"
        try:
            answers = dns.resolver.resolve(full, "A", lifetime=self.timeout)
            ips = [str(r) for r in answers]
            return full, ips
        except Exception:
            return None, None

    def check_http_status(self, full_domain):
        """Try HTTP and HTTPS on the resolved domain."""
        results = {}
        for scheme in ("https", "http"):
            url = f"{scheme}://{full_domain}"
            try:
                r = requests.get(
                    url, timeout=self.timeout,
                    allow_redirects=True,
                    headers={"User-Agent": "SubdomainScanner/1.0"}
                )
                results[scheme] = r.status_code
            except Exception:
                results[scheme] = None
        return results

    def worker(self):
        while True:
            try:
                subdomain = self.q.get_nowait()
            except queue.Empty:
                break

            full, ips = self.resolve_dns(subdomain)

            if full and ips:
                entry = {"subdomain": full, "ips": ips, "http": {}, "https": {}}
                if self.check_http:
                    statuses = self.check_http_status(full)
                    entry["http"] = statuses.get("http")
                    entry["https"] = statuses.get("https")

                with self.lock:
                    self.results.append(entry)
                    self._print_found(entry)

            with self.lock:
                self.scanned += 1
                self._print_progress()

            self.q.task_done()

    def _print_found(self, entry):
        http_str = ""
        if self.check_http:
            h = entry["http"]
            s = entry["https"]
            http_str = f"  HTTP:{h or '-'} HTTPS:{s or '-'}"
        ip_str = ", ".join(entry["ips"])
        print(
            f"\r{Fore.GREEN}[FOUND]{Style.RESET_ALL} "
            f"{Fore.CYAN}{entry['subdomain']:<40}{Style.RESET_ALL} "
            f"{Fore.YELLOW}{ip_str:<20}{Style.RESET_ALL}"
            f"{http_str}"
        )

    def _print_progress(self):
        pct = int((self.scanned / self.total) * 40)
        bar = "█" * pct + "░" * (40 - pct)
        print(
            f"\r  [{bar}] {self.scanned}/{self.total} "
            f"({int(self.scanned/self.total*100)}%)"
            f"  Found: {len(self.results)}",
            end="", flush=True
        )

    def scan(self):
        print(f"\n{Fore.BLUE}{'═'*60}")
        print(f"  Subdomain Scanner")
        print(f"  Target  : {Fore.CYAN}{self.domain}")
        print(f"  Words   : {self.total}")
        print(f"  Threads : {self.threads}")
        print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{Fore.BLUE}{'═'*60}{Style.RESET_ALL}\n")

        for word in self.wordlist:
            self.q.put(word)

        start = time.time()
        thread_list = []
        for _ in range(min(self.threads, self.total)):
            t = threading.Thread(target=self.worker, daemon=True)
            t.start()
            thread_list.append(t)

        for t in thread_list:
            t.join()

        elapsed = time.time() - start
        print(f"\n\n{Fore.BLUE}{'═'*60}")
        print(f"  Scan complete in {elapsed:.1f}s")
        print(f"  Subdomains found: {Fore.GREEN}{len(self.results)}{Style.RESET_ALL}")
        print(f"{Fore.BLUE}{'═'*60}{Style.RESET_ALL}\n")

        if self.results:
            print(f"{'SUBDOMAIN':<40} {'IP(s)':<22} {'HTTP':<8} {'HTTPS'}")
            print("─" * 80)
            for e in sorted(self.results, key=lambda x: x["subdomain"]):
                ip_str = ", ".join(e["ips"])
                print(
                    f"{Fore.CYAN}{e['subdomain']:<40}{Style.RESET_ALL} "
                    f"{ip_str:<22} "
                    f"{str(e['http']):<8} "
                    f"{str(e['https'])}"
                )

        return self.results


def load_wordlist(path):
    try:
        with open(path, "r") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"[!] Wordlist file not found: {path}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Subdomain Scanner — DNS + HTTP probe",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("-d", "--domain", required=True, help="Target domain (e.g. example.com)")
    parser.add_argument("-w", "--wordlist", default=None, help="Path to wordlist file (one word per line)")
    parser.add_argument("-t", "--threads", type=int, default=20, help="Number of threads (default: 20)")
    parser.add_argument("--timeout", type=float, default=3, help="DNS/HTTP timeout in seconds (default: 3)")
    parser.add_argument("--no-http", action="store_true", help="Skip HTTP/HTTPS probing (faster)")
    parser.add_argument("-o", "--output", default=None, help="Save results to file")
    args = parser.parse_args()

    wordlist = load_wordlist(args.wordlist) if args.wordlist else DEFAULT_WORDLIST

    scanner = SubdomainScanner(
        domain=args.domain,
        wordlist=wordlist,
        threads=args.threads,
        timeout=args.timeout,
        check_http=not args.no_http,
    )
    results = scanner.scan()

    if args.output and results:
        with open(args.output, "w") as f:
            f.write(f"# Subdomain scan results for {args.domain}\n")
            f.write(f"# Date: {datetime.now()}\n\n")
            for e in sorted(results, key=lambda x: x["subdomain"]):
                f.write(f"{e['subdomain']} | {', '.join(e['ips'])} | HTTP:{e['http']} HTTPS:{e['https']}\n")
        print(f"\n[+] Results saved to {args.output}")


if __name__ == "__main__":
    main()
