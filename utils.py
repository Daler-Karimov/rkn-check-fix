import subprocess
import platform
import socket
import sys
import os
import json
import urllib.request
import time

if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stdin.reconfigure(encoding='utf-8', errors='replace')
    except AttributeError:
        pass
    os.system('chcp 65001 >nul 2>&1')

print("======================================================================")
print("Choose language / Выберите язык:")
print("1. English")
print("2. Русский")
sys.stdout.write("Enter choice / Введите цифру (1/2): ")
sys.stdout.flush()
lang_choice = sys.stdin.readline().strip()

LANG = 'ru' if lang_choice == '2' else 'en'
print("======================================================================\n")

def t(ru_text, en_text):
    return ru_text if LANG == 'ru' else en_text

CONTROL_DOMAINS = ['ya.ru', 'google.com', 'habr.com']
BLOCKED_DOMAINS = ['discord.com', 'instagram.com', 'twitter.com', 'protonvpn.com']
STEAM_DOMAINS = ['steampowered.com', 'store.steampowered.com', 'steamcommunity.com', 'api.steampowered.com']
STATIC_VALVE_IPS = ['155.133.248.1', '155.133.249.1', '162.254.193.1', '162.254.197.1']
PING_TARGETS = ['8.8.8.8', '1.1.1.1', 'google.com', '77.88.8.1']
DNS_RESOLVERS = {
    '8.8.8.8': 'Google',
    '1.1.1.1': 'Cloudflare',
    '77.88.8.8': 'Yandex',
    '9.9.9.9': 'Quad9'
}

STUB_MARKERS = (
    "доступ ограничен", "доступ к запрашиваемому ресурсу", "решению роскомнадзора",
    "решением суда", "заблокирован", "blocked by roskomnadzor", "blocked by rkn",
    "rkn.gov.ru/org/register", "единый реестр", "запрещен"
)

DEFAULT_TIMEOUT = 4
MAX_TRACEROUTE_HOPS = 15
SYSTEM_OS = platform.system()

findings = []
console_logs = []
repairs_needed = set()

def register_finding(severity, category, message):
    findings.append((severity, category, message))

def log_write(message=''):
    print(message)
    console_logs.append(str(message))

def log_section(title_ru, title_en):
    title = t(title_ru, title_en)
    log_write(f"\n{'='*70}\n  {title}\n{'='*70}")

def log_subsection(title_ru, title_en):
    title = t(title_ru, title_en)
    log_write(f"\n--- {title} ---")

def log_success(msg):
    log_write(f"  [OK] {msg}")

def log_fail(msg):
    log_write(f"  [!!] {msg}")

def log_warn(msg):
    log_write(f"  [??] {msg}")

def log_info(msg):
    log_write(f"  [..] {msg}")

def run_command(cmd, timeout=DEFAULT_TIMEOUT):
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding='utf-8',
            errors='replace'
        )
        return res.stdout.strip()
    except Exception:
        return None

def test_tcp_port(host, port, timeout=3):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    start_time = time.perf_counter()
    try:
        s.connect((host, port))
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        return elapsed_ms
    except Exception:
        return None
    finally:
        s.close()

def resolve_dns_system(domain, family=socket.AF_INET):
    try:
        infos = socket.getaddrinfo(domain, None, family=family)
        return list(set(info[4][0] for info in infos))
    except Exception:
        return []

def resolve_dns_doh(host, timeout=3):
    ips = set()
    try:
        url = f"https://cloudflare-dns.com/dns-query?name={host}&type=A"
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/dns-json", "User-Agent": "Mozilla/5.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode('utf-8'))
            for ans in data.get("Answer", []):
                if ans.get("type") == 1:
                    ips.add(ans.get("data"))
    except:
        pass
    try:
        url = f"https://dns.google/resolve?name={host}&type=A"
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/dns-json", "User-Agent": "Mozilla/5.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode('utf-8'))
            for ans in data.get("Answer", []):
                if ans.get("type") == 1:
                    ips.add(ans.get("data"))
    except:
        pass
    return list(ips)
