import time
import socket
import ssl
import json
import urllib.request
import urllib.error
import threading
import statistics
import re
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils import (
    t, SYSTEM_OS, CONTROL_DOMAINS, BLOCKED_DOMAINS, STEAM_DOMAINS, STATIC_VALVE_IPS,
    PING_TARGETS, DNS_RESOLVERS, STUB_MARKERS, DEFAULT_TIMEOUT, MAX_TRACEROUTE_HOPS,
    register_finding, log_write, log_section, log_subsection, log_success, log_fail,
    log_warn, log_info, run_command, test_tcp_port, resolve_dns_system, resolve_dns_doh,
    repairs_needed
)

def lookup_client_public_info():
    log_section("0. Информация о клиенте и провайдере", "0. Client Public Network Information")
    info = {}
    try:
        req = urllib.request.Request("https://ipinfo.io/json", headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=3) as r:
            info = json.loads(r.read().decode('utf-8'))
    except:
        try:
            req = urllib.request.Request("https://stat.ripe.net/data/whats-my-ip/data.json", headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=3) as r:
                ip = json.loads(r.read().decode('utf-8'))['data']['ip']
                info['ip'] = ip
            asn_url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}"
            req2 = urllib.request.Request(asn_url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req2, timeout=3) as r:
                data = json.loads(r.read().decode('utf-8'))['data']
                if data.get('asns'):
                    info['org'] = f"AS{data['asns'][0]['asn']} {data['asns'][0]['holder']}"
        except:
            pass

    if info.get('ip'):
        log_success(t(f"Публичный IP: {info.get('ip')}", f"Public IP: {info.get('ip')}"))
        if info.get('org'):
            log_success(t(f"Провайдер (ISP): {info.get('org')}", f"ISP: {info.get('org')}"))
        if info.get('city') or info.get('country'):
            log_success(t(f"Локация: {info.get('city', '')}, {info.get('country', '')}", f"Location: {info.get('city', '')}, {info.get('country', '')}"))
    else:
        log_warn(t("Не удалось определить публичный IP/ISP (офлайн или активен VPN)", "Could not fetch public IP/ISP details (offline or VPN active)"))

def check_tcp_stack():
    log_section("1. Конфигурация TCP стека Windows", "1. Windows TCP Stack Configuration")
    if SYSTEM_OS != 'Windows':
        log_info(t("Тест применим только для Windows", "Check only applicable on Windows"))
        return
    global_output = run_command(['netsh', 'interface', 'tcp', 'show', 'global'], 10)
    if global_output:
        log_write(global_output)
        tuning_line = ""
        for line in global_output.splitlines():
            if 'auto-tuning level' in line.lower() or 'автонастройки окна' in line.lower():
                tuning_line = line.lower()
                break
        if tuning_line:
            if 'disabled' in tuning_line or 'restricted' in tuning_line:
                log_fail(t("TCP Auto-Tuning отключен или ограничен - это режет скорость гигабитного интернета!", 
                           "TCP Auto-Tuning is disabled or restricted - this limits Gigabit speed scaling!"))
                register_finding('critical', 'tcp', t('Отключен/ограничен TCP Auto-Tuning в системе', 'TCP Auto-Tuning is disabled/restricted'))
                repairs_needed.add('tcp_autotuning')
            else:
                log_success(t("TCP Auto-Tuning включен (normal)", "TCP Auto-Tuning is enabled (normal)"))
        lower_output = global_output.lower()
        if 'ecncapability' in lower_output and 'enabled' in lower_output:
            log_warn(t("ECN включен - это может вызывать потери пакетов на некоторых роутерах/провайдерах", 
                       "ECN is enabled - might cause packet loss on some ISPs/routers"))
            register_finding('warning', 'tcp', t('Включен механизм ECN', 'ECN is enabled'))
            repairs_needed.add('ecn')
    heuristics_output = run_command(['netsh', 'interface', 'tcp', 'show', 'heuristics'], 10)
    if heuristics_output:
        log_subsection("TCP Эвристика", "TCP Heuristics")
        log_write(heuristics_output)

def check_adapters_and_metrics():
    log_section("2. Сетевые адаптеры и метрики интерфейсов", "2. Network Adapters and Metrics")
    if SYSTEM_OS != 'Windows':
        log_info(t("Тест применим только для Windows", "Check only applicable on Windows"))
        return
    adapters_out = run_command(['powershell', '-Command', 'Get-NetAdapter | Where-Object {$_.Status -eq "Up"} | Select-Object Name, InterfaceDescription, LinkSpeed, FullDuplex | Format-List'], 15)
    if adapters_out:
        log_write(adapters_out)
        if '100 Mbps' in adapters_out:
            log_warn(t("Обнаружен линк 100 Мбит/с на активном адаптере. Убедитесь, что это не ваш основной гигабитный кабель.", 
                       "100 Mbps link speed detected on an active adapter. Ensure this is not your primary Gigabit connection."))
            register_finding('warning', 'adapter', t('Линк 100 Мбит/с на активном адаптере', '100 Mbps link speed on active adapter'))
    log_subsection("Приоритеты метрик интерфейсов", "Interface Metric Priorities")
    metrics_out = run_command(['powershell', '-Command', 'Get-NetIPInterface | Where-Object {$_.ConnectionState -eq "Connected"} | Select-Object InterfaceAlias, AddressFamily, InterfaceMetric | ConvertTo-Json'], 10)
    if metrics_out:
        try:
            data = json.loads(metrics_out)
            if not isinstance(data, list):
                data = [data]
            log_write(f"{'Interface':<30} | {'Family':<8} | {'Metric':<8}")
            log_write("-" * 52)
            eth_metric = None
            vpn_conflicts = []
            for item in data:
                alias = item.get('InterfaceAlias', '')
                family = 'IPv4' if item.get('AddressFamily') == 2 else 'IPv6'
                metric = item.get('InterfaceMetric', 999)
                log_write(f"{alias:<30} | {family:<8} | {metric:<8}")
                alias_lower = alias.lower()
                if 'ethernet' in alias_lower or 'wi-fi' in alias_lower or 'wireless' in alias_lower or 'беспроводная' in alias_lower:
                    if family == 'IPv4' and ('radmin' not in alias_lower and 'amnezia' not in alias_lower and 'tap' not in alias_lower and 'vpn' not in alias_lower):
                        eth_metric = metric
                if any(x in alias_lower for x in ['radmin', 'vpn', 'tap', 'tun', 'zerotier', 'amnezia', 'wireguard']):
                    if family == 'IPv4':
                        vpn_conflicts.append((alias, metric))
            if eth_metric is not None:
                for vpn_alias, vpn_metric in vpn_conflicts:
                    if vpn_metric < eth_metric:
                        log_fail(t(f"Конфликт метрик! VPN интерфейс '{vpn_alias}' имеет метрику {vpn_metric}, которая МЕНЬШЕ физического Ethernet ({eth_metric}).", 
                                   f"Metric conflict! VPN interface '{vpn_alias}' has metric {vpn_metric}, which is LESS than physical Ethernet ({eth_metric})."))
                        log_write(t("     Это заставляет систему слать интернет-трафик через виртуальную сеть VPN, вызывая задержки.",
                                    "     This forces default internet traffic through the VPN virtual network, causing routing delays."))
                        register_finding('critical', 'metrics', t(f"Конфликт метрик: VPN '{vpn_alias}' ({vpn_metric}) приоритетнее Ethernet ({eth_metric})", 
                                                                                  f"Metric conflict: VPN '{vpn_alias}' ({vpn_metric}) is more prioritized than Ethernet ({eth_metric})"))
                        repairs_needed.add('metrics')
            else:
                log_success(t("Конфликтов приоритета метрик не обнаружено.", "No metric conflicts detected or physical adapter not found."))
        except Exception as e:
            log_warn(f"Error parsing interface metrics: {e}")
    log_subsection("Управление электропитанием", "Power Management")
    power_out = run_command(['powershell', '-Command', 'Get-NetAdapterPowerManagement | Select-Object Name, AllowComputerToTurnOffDevice | Format-List'], 15)
    if power_out:
        log_write(power_out)
        if 'True' in power_out:
            log_warn(t("Включено энергосбережение сетевого адаптера! Это может вызывать задержки при простое.", 
                       "Power saving is enabled on a network adapter! This can cause network delays after periods of inactivity."))
            register_finding('warning', 'power', t('Включено энергосбережение адаптера', 'Adapter power saving is enabled'))

def check_wpad_and_proxy():
    log_section("3. Конфигурация WPAD и системного прокси", "3. WPAD / Proxy Auto-Detect")
    if SYSTEM_OS != 'Windows':
        log_info(t("Тест применим только для Windows", "Check only applicable on Windows"))
        return
    registry_out = run_command(['powershell', '-Command', 'Get-ItemProperty "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" | Select-Object AutoDetect, ProxyEnable, ProxyServer, AutoConfigURL | Format-List'], 10)
    if registry_out:
        log_write(registry_out)
        if 'AutoDetect' in registry_out:
            lines = registry_out.split('\n')
            for line in lines:
                if 'AutoDetect' in line and '1' in line.split(':')[-1]:
                    log_fail(t("Автоопределение прокси (WPAD) ВКЛЮЧЕНО - это часто вызывает 5-секундные задержки в SpeedTest!", 
                               "WPAD Auto-Detect is ENABLED - this often causes 5-second delays in SpeedTest while Windows searches for a proxy config!"))
                    register_finding('critical', 'proxy', t('Включено автоопределение прокси WPAD в реестре', 'WPAD Auto-Detect is enabled in registry'))
                    repairs_needed.add('wpad')
                    break
            else:
                log_success(t("Автоопределение прокси (WPAD) выключено.", "WPAD Auto-Detect is disabled"))
    log_subsection("WinHTTP Глобальный прокси", "WinHTTP Proxy")
    winhttp_out = run_command(['netsh', 'winhttp', 'show', 'proxy'], 10)
    if winhttp_out:
        log_write(winhttp_out)
        if 'Direct access' not in winhttp_out:
            log_warn(t("Обнаружен глобальный прокси-сервер WinHTTP!", "WinHTTP global proxy server detected!"))
            register_finding('warning', 'proxy', t('Настроен глобальный прокси WinHTTP', 'WinHTTP proxy configured'))
            repairs_needed.add('wpad')

def check_dns_health():
    log_section("4. Аудит DNS, DoH и DoT", "4. DNS, DoH and DoT Audit")
    test_domains = CONTROL_DOMAINS + BLOCKED_DOMAINS + ['steamcommunity.com', 'store.steampowered.com']
    log_write(t("Разрешение имен и проверка блокировки UDP 53:", "Name Resolution and UDP Port 53 Block Check:"))
    for domain in test_domains:
        log_subsection(domain, domain)
        start_time = time.perf_counter()
        sys_resolved = resolve_dns_system(domain)
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        doh_resolved = resolve_dns_doh(domain)
        if sys_resolved:
            log_success(t(f"Системный DNS: {sys_resolved[0]} ({elapsed_ms:.0f}мс)", 
                          f"System DNS: {sys_resolved[0]} ({elapsed_ms:.0f}ms)"))
            if elapsed_ms > 500:
                log_warn(t("Резолв DNS занял более 500мс!", "DNS resolution takes more than 500ms!"))
                register_finding('warning', 'dns', f'Slow DNS for {domain}:{elapsed_ms:.0f}ms')
                repairs_needed.add('dns_flush')
        else:
            log_fail(t("Системный DNS: Ошибка разрешения имени!", "System DNS: FAILED to resolve!"))
            register_finding('critical', 'dns', f'System DNS not working for {domain}')
            repairs_needed.add('dns_flush')
        if not sys_resolved and doh_resolved:
            log_fail(t(f"  [БЛОКИРОВКА DNS] Системный DNS не ответил, но DoH успешно разрешил имя!", 
                       f"  [DNS BLOCK] System DNS failed, but DoH succeeded!"))
            register_finding('critical', 'dns_block', f'DNS Blocked for {domain}')
            repairs_needed.add('dns_flush')
        elif sys_resolved and doh_resolved and set(sys_resolved).isdisjoint(set(doh_resolved)):
            log_warn(t("  [ПОДМЕНА DNS] Обнаружены несовпадающие IP! Системный резолв не совпал с DoH. Возможен спуфинг/перехват.", 
                       "  [DNS MISMATCH] DNS poisoning/rewriting detected! Disjoint address sets."))
            log_write(t(f"    Системный: {sys_resolved} vs DoH: {doh_resolved}", 
                        f"    System: {sys_resolved} vs DoH: {doh_resolved}"))
            register_finding('warning', 'dns_poison', f'DNS Mismatch for {domain}')
            repairs_needed.add('dns_flush')
        for resolver_ip, resolver_name in DNS_RESOLVERS.items():
            try:
                cmd = ['nslookup', '-timeout=2', domain, resolver_ip]
                ns_out = subprocess.check_output(cmd, text=True, timeout=3, stderr=subprocess.STDOUT)
                found_ips = re.findall(r'Address:\s*(\d+\.\d+\.\d+\.\d+)', ns_out)
                matched_ip = found_ips[1] if len(found_ips) > 1 else None
                if matched_ip:
                    log_success(f"  {resolver_name} ({resolver_ip}): {matched_ip}")
                else:
                    log_fail(f"  {resolver_name} ({resolver_ip}): No A records in response")
            except Exception:
                log_fail(t(f"  {resolver_name} ({resolver_ip}): Таймаут (UDP Порт 53 перехвачен или заблокирован провайдером)", 
                            f"  {resolver_name} ({resolver_ip}): Timeout/Blocked (UDP Port 53 blocked by ISP)"))
                register_finding('warning', 'dns_block_port', f'UDP 53 block to {resolver_ip}')
    log_subsection("DNS-over-HTTPS (DoH)", "DNS-over-HTTPS (DoH)")
    for name, endpoint in [('Google', 'https://dns.google/resolve'), ('Cloudflare', 'https://cloudflare-dns.com/dns-query')]:
        try:
            req = urllib.request.Request(f"{endpoint}?name=discord.com&type=A", headers={'Accept': 'application/dns-json'})
            t0 = time.perf_counter()
            with urllib.request.urlopen(req, timeout=4) as response:
                ms = (time.perf_counter() - t0) * 1000
                answers = [a['data'] for a in json.loads(response.read()).get('Answer', []) if a.get('type') == 1]
                log_success(f"DoH {name}: {','.join(answers)} ({ms:.0f}ms)")
        except Exception as e:
            log_fail(t(f"DoH {name} недоступен: {e}", f"DoH {name} is unavailable: {e}"))
            register_finding('warning', 'doh', f'DoH {name} unavailable')
    log_subsection("DNS-over-TLS (DoT, port 853)", "DNS-over-TLS (DoT, port 853)")
    for name, server_ip in [('Google', '8.8.8.8'), ('Cloudflare', '1.1.1.1')]:
        try:
            ctx = ssl.create_default_context()
        except AttributeError:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        t0 = time.perf_counter()
        try:
            s = socket.create_connection((server_ip, 853), timeout=3)
            hostname = 'dns.google' if '8.8.8.8' in server_ip else 'one.one.one.one'
            with ctx.wrap_socket(s, server_hostname=hostname) as ssock:
                ms = (time.perf_counter() - t0) * 1000
                log_success(f"DoT {name} ({server_ip}:853): Success ({ms:.0f}ms, {ssock.version()})")
        except Exception as e:
            log_fail(t(f"DoT {name} ({server_ip}:853) недоступен: {e} (Порт 853 заблокирован)", 
                       f"DoT {name} ({server_ip}:853) is unavailable: {e} (Port 853 might be blocked)"))
            register_finding('warning', 'dot', f'DoT {name} unavailable')

def check_icmp_latency():
    log_section("5. Профиль задержек ICMP", "5. ICMP Latency Profile")
    for target in PING_TARGETS:
        log_subsection(target, target)
        cmd = ['ping', '-n', '15', target] if SYSTEM_OS == 'Windows' else ['ping', '-c', '15', target]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=20, encoding='utf-8', errors='replace')
            log_write(res.stdout[-600:] if len(res.stdout) > 600 else res.stdout)
            times = [float(x) for x in re.findall(r'[=<](\d+\.?\d*)\s*(?:мс|ms)', res.stdout)]
            if len(times) >= 3:
                avg = statistics.mean(times)
                jitter = statistics.stdev(times) if len(times) > 1 else 0
                log_info(f"avg={avg:.1f}ms | jitter={jitter:.1f}ms | min={min(times):.0f}ms | max={max(times):.0f}ms")
                if jitter > 20:
                    log_warn(t(f"Высокий джиттер ({jitter:.1f}мс) - нестабильное соединение", 
                               f"High jitter ({jitter:.1f}ms) - unstable connection"))
                    register_finding('warning', 'latency', f'High jitter {jitter:.0f}ms to {target}')
            if '100%' in res.stdout:
                log_fail(t("100% потеря пакетов", "100% packet loss"))
                register_finding('critical', 'latency', f'No ICMP reply from {target}')
        except Exception:
            log_fail("Ping command timeout")

def check_ipv6_blackhole():
    log_section("6. Тест Happy Eyeballs и черных дыр IPv6", "6. Happy Eyeballs & IPv6 Check")
    ipv6_enabled = False
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        ipv6_enabled = True
    except:
        pass
    if not ipv6_enabled:
        log_success(t("IPv6 отключен на системном уровне.", "IPv6 is disabled at system level."))
        return
    log_info(t("Проверка резолва IPv6 AAAA...", "Checking IPv6 AAAA record resolution..."))
    aaaa_ips = resolve_dns_system('google.com', socket.AF_INET6)
    if not aaaa_ips:
        log_info(t("Адреса AAAA не найдены. IPv6-связность отсутствует.", 
                   "No AAAA records resolved for google.com. No IPv6 connectivity detected."))
        return
    log_success(f"google.com AAAA records: {aaaa_ips}")
    ipv4_ips = resolve_dns_system('google.com', socket.AF_INET)
    v4_lat = None
    v6_lat = None
    if ipv4_ips:
        v4_lat = test_tcp_port(ipv4_ips[0], 443, timeout=3)
    if aaaa_ips:
        v6_lat = test_tcp_port(aaaa_ips[0], 443, timeout=3)
    if v4_lat is not None:
        log_success(f"TCP IPv4 Latency: {v4_lat:.1f}ms")
    else:
        log_fail("TCP IPv4 Connection failed!")
    if v6_lat is not None:
        log_success(f"TCP IPv6 Latency: {v6_lat:.1f}ms")
    else:
        log_fail("TCP IPv6 Connection: TIMEOUT (Connection blackholed)!")
        if v4_lat is not None:
            log_fail(t("Обнаружена черная дыра IPv6! Трафик IPv6 включен, но пакеты сбрасываются.", 
                       "IPv6 Blackhole detected! IPv6 is enabled, but outbound packets are dropped."))
            log_write(t("     Это заставляет браузеры ждать таймаута IPv6 (Happy Eyeballs) 3-5 секунд при загрузке страниц!",
                        "     This forces browsers to wait for IPv6 timeouts (Happy Eyeballs delay) 3-5 seconds before loading pages!"))
            register_finding('critical', 'ipv6_blackhole', t('Черная дыра IPv6 вызывает задержки 3-5 секунд', 'IPv6 Blackhole causing 3-5 second delays'))
            repairs_needed.add('ipv6_disable')

def check_cold_start_delay():
    log_section("7. Анализ задержки холодного старта", "7. Cold Start Analysis")
    for host, port in [('google.com', 443), ('ya.ru', 443), ('steamcommunity.com', 443)]:
        log_subsection(f"{host}:{port}", f"{host}:{port}")
        resolved_ips = resolve_dns_system(host)
        if not resolved_ips:
            log_fail("Could not resolve host")
            continue
        ip = resolved_ips[0]
        latencies = []
        for i in range(8):
            ms = test_tcp_port(ip, port)
            if ms:
                latencies.append(ms)
                log_info(f"  #{i+1}: {ms:.1f}ms")
            else:
                log_info(f"  #{i+1}: timeout")
            time.sleep(0.1)
        valid_lats = [x for x in latencies if x]
        if len(valid_lats) >= 3:
            first_ms = valid_lats[0]
            rest_avg = statistics.mean(valid_lats[1:])
            ratio = first_ms / rest_avg if rest_avg > 0 else 0
            log_info(f"First: {first_ms:.1f}ms | Average of remaining: {rest_avg:.1f}ms | Ratio: {ratio:.1f}x")
            if ratio > 3:
                log_fail(t(f"Обнаружен эффект холодного старта (первое соединение в {ratio:.1f} раз медленнее)!", 
                           f"Cold start effect detected ({ratio:.1f}x slower first connection)!"))
                register_finding('critical', 'coldstart', f'Cold start on {host}: {ratio:.1f}x slow')
                repairs_needed.add('dns_flush')
            elif ratio > 1.5:
                log_warn(f"Moderate cold start ({ratio:.1f}x)")
        log_info(t("Ожидание 5 секунд...", "Waiting for 5 seconds..."))
        time.sleep(5)
        after_pause_ms = test_tcp_port(ip, port)
        if after_pause_ms and valid_lats:
            avg_previous = statistics.mean(valid_lats)
            log_info(f"After 5s pause: {after_pause_ms:.1f}ms (previous average: {avg_previous:.1f}ms)")
            if after_pause_ms > avg_previous * 2:
                log_warn(t("Задержка сильно возросла после паузы. Возможно, сброс сессии NAT/DPI.", 
                           "Latency significantly increased after a pause. ISP/DPI is resetting connection state (NAT/DPI timeout)."))
                register_finding('warning', 'session_timeout', f'NAT/DPI session reset after inactivity to {host}')

def profile_http_phases(host, port=443, use_ssl=True):
    try:
        t0 = time.perf_counter()
        ips = socket.gethostbyname_ex(host)[2]
        if not ips: 
            raise Exception("No IP resolved")
        ip = ips[0]
        t1 = time.perf_counter()
        dns_time = (t1 - t0) * 1000
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(4.0)
        s.connect((ip, port))
        t2 = time.perf_counter()
        tcp_time = (t2 - t1) * 1000
        if use_ssl:
            try:
                ctx = ssl._create_unverified_context()
            except AttributeError:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)
            t3 = time.perf_counter()
            tls_time = (t3 - t2) * 1000
        else:
            t3 = t2
            tls_time = 0.0
        req_payload = f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req_payload)
        s.recv(1)
        t4 = time.perf_counter()
        ttfb_time = (t4 - t3) * 1000
        downloaded_bytes = 1
        while True:
            chunk = s.recv(32768)
            if not chunk: 
                break
            downloaded_bytes += len(chunk)
        t5 = time.perf_counter()
        download_time = (t5 - t4) * 1000
        s.close()
        return {
            'dns': dns_time, 'tcp': tcp_time, 'tls': tls_time,
            'ttfb': ttfb_time, 'download': download_time,
            'total': (t5 - t0) * 1000, 'size': downloaded_bytes
        }, None
    except Exception as e:
        return None, str(e)

def run_http_latency_profiler():
    log_section("8. Профилировщик фаз задержки HTTP/HTTPS", "8. HTTP/HTTPS Millisecond Phase Latency Profiler")
    for host in ['ya.ru', 'google.com', 'steamcommunity.com']:
        log_subsection(f"Profiling HTTPS: https://{host}/", f"Profiling HTTPS: https://{host}/")
        profile_res, err = profile_http_phases(host, 443, use_ssl=True)
        if profile_res:
            log_write(f"  [DNS Lookup]     : {profile_res['dns']:6.1f} ms")
            log_write(f"  [TCP Connection] : {profile_res['tcp']:6.1f} ms")
            log_write(f"  [OpenSSL Handshake]  : {profile_res['tls']:6.1f} ms")
            log_write(f"  [Time to 1st Byte]: {profile_res['ttfb']:6.1f} ms")
            log_write(f"  [Content Download]: {profile_res['download']:6.1f} ms (Size: {profile_res['size']/1024:.1f} KB)")
            log_write(f"  [Total Duration] : {profile_res['total']:6.1f} ms")
            if profile_res['dns'] > 300:
                log_warn(t(f"  -> Медленная фаза DNS ({profile_res['dns']:.0f}мс)!", 
                           f"  -> DNS phase is very slow ({profile_res['dns']:.0f}ms)!"))
            if profile_res['tcp'] > 300:
                log_warn(t(f"  -> Медленная фаза TCP ({profile_res['tcp']:.0f}мс)!", 
                           f"  -> TCP Connection phase is slow ({profile_res['tcp']:.0f}ms)!"))
                repairs_needed.add('metrics')
            if profile_res['tls'] > 400:
                log_warn(t(f"  -> Медленная фаза TLS ({profile_res['tls']:.0f}мс)! Возможно влияние DPI.", 
                           f"  -> TLS Handshake phase is slow ({profile_res['tls']:.0f}ms)! DPI might be inspecting packets."))
        else:
            log_fail(f"Profiling error: {err}")

def test_fragmented_tls(remote_host, remote_port=443):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try: 
        server.bind(('127.0.0.1', 0))
    except Exception as e: 
        return False, f"Local port binding failed: {e}"
    local_port = server.getsockname()[1]
    server.listen(1)
    proxy_errors = []
    def run_proxy():
        try:
            server.settimeout(3.0)
            local_conn, _ = server.accept()
            local_conn.settimeout(3.0)
            remote_conn = socket.create_connection((remote_host, remote_port), timeout=3.0)
            remote_conn.settimeout(3.0)
            client_hello = local_conn.recv(16384)
            if client_hello:
                remote_conn.sendall(client_hello[:10])
                time.sleep(0.1)
                remote_conn.sendall(client_hello[10:])
            def forward(src, dst):
                try:
                    while True:
                        data = src.recv(16384)
                        if not data: 
                            break
                        dst.sendall(data)
                except: 
                    pass
                finally:
                    try: src.close()
                    except: pass
                    try: dst.close()
                    except: pass
            t1 = threading.Thread(target=forward, args=(local_conn, remote_conn))
            t2 = threading.Thread(target=forward, args=(remote_conn, local_conn))
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except Exception as e:
            proxy_errors.append(str(e))
        finally:
            try: 
                server.close()
            except: 
                pass
    th = threading.Thread(target=run_proxy)
    th.start()
    time.sleep(0.1)
    start_time = time.perf_counter()
    try:
        sock = socket.create_connection(('127.0.0.1', local_port), timeout=3.0)
        try:
            ctx = ssl._create_unverified_context()
        except AttributeError:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(sock, server_hostname=remote_host) as ssock:
            ver = ssock.version()
            duration_ms = (time.perf_counter() - start_time) * 1000
            return True, f"Success ({duration_ms:.0f}ms, {ver})"
    except Exception as e:
        return False, str(e)
    finally:
        th.join(timeout=2.0)

def test_host_case_bypass(host):
    try:
        ip = socket.gethostbyname(host)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        s.connect((ip, 80))
        req = f"GET / HTTP/1.1\r\nhOsT: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req)
        resp = s.recv(2000).decode('utf-8', errors='ignore')
        s.close()
        is_blocked = False
        for marker in STUB_MARKERS:
            if marker in resp.lower():
                is_blocked = True
                break
        if "HTTP/1." in resp and not is_blocked:
            return True, t(f"Обход успешен! Статус: {resp.splitlines()[0]}", f"Bypass succeeded! Status: {resp.splitlines()[0]}")
        elif is_blocked:
            return False, t("Заблокировано (страница-заглушка провайдера)", "Blocked (ISP stub page detected)")
        else:
            return False, t("Ошибка (некорректный HTTP ответ)", "Failed (No standard HTTP response)")
    except Exception as e:
        return False, f"Connection failed: {e}"

def test_http_split_bypass(host):
    try:
        ip = socket.gethostbyname(host)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        s.connect((ip, 80))
        s.sendall(b"G")
        time.sleep(0.08)
        req_rest = f"ET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req_rest)
        resp = s.recv(2000).decode('utf-8', errors='ignore')
        s.close()
        is_blocked = False
        for marker in STUB_MARKERS:
            if marker in resp.lower():
                is_blocked = True
                break
        if "HTTP/1." in resp and not is_blocked:
            return True, t(f"Обход успешен! Статус: {resp.splitlines()[0]}", f"Bypass succeeded! Status: {resp.splitlines()[0]}")
        elif is_blocked:
            return False, t("Заблокировано (страница-заглушка провайдера)", "Blocked (ISP stub page detected)")
        else:
            return False, t("Ошибка (некорректный HTTP ответ)", "Failed (No standard HTTP response)")
    except Exception as e:
        return False, f"Connection failed: {e}"

def test_tcp_1620_post(host):
    try:
        ip = socket.gethostbyname(host)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(4.0)
        s.connect((ip, 80))
        body_size = 32 * 1024
        req_hdr = f"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: {body_size}\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req_hdr)
        bytes_sent = 0
        chunk = os.urandom(4096)
        while bytes_sent < body_size:
            s.sendall(chunk)
            bytes_sent += len(chunk)
            time.sleep(0.04)
        resp = s.recv(2000).decode('utf-8', errors='ignore')
        s.close()
        is_blocked = False
        for marker in STUB_MARKERS:
            if marker in resp.lower():
                is_blocked = True
                break
        if "HTTP/1." in resp and not is_blocked:
            return True, t(f"Успешно! Отправлено {body_size/1024:.0f}КБ. Статус: {resp.splitlines()[0]}", 
                            f"Succeeded! Sent {body_size/1024:.0f}KB payload without drops. Status: {resp.splitlines()[0]}")
        elif is_blocked:
            return False, t("Заблокировано после отправки payload", "Blocked (ISP stub page detected after payload)")
        else:
            return False, t("Некорректный HTTP ответ", "Failed (No standard HTTP response)")
    except Exception as e:
        return False, t(f"Сброс соединения после отправки {bytes_sent/1024:.0f}КБ ({e})", 
                        f"Connection dropped after sending {bytes_sent/1024:.0f}KB ({e})")

def test_l4_25_fragmentation(host):
    try:
        ip = socket.gethostbyname(host)
        raw = socket.create_connection((ip, 443), timeout=4.0)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            ctx = ssl._create_unverified_context()
        except AttributeError:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=host)
        req = f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode()
        chunk_size = 2
        for i in range(0, len(req), chunk_size):
            s.sendall(req[i:i+chunk_size])
            time.sleep(0.02)
        s.settimeout(3.0)
        resp = s.recv(1024)
        s.close()
        return True, t(f"Ответ получен ({len(resp)} байт)", f"Response received ({len(resp)} bytes)")
    except Exception as e:
        return False, str(e)

def test_tcp_1620_https_post(host):
    try:
        ip = socket.gethostbyname(host)
        raw = socket.create_connection((ip, 443), timeout=4.0)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            ctx = ssl._create_unverified_context()
        except AttributeError:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=host)
        body_size = 64 * 1024
        req_hdr = f"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: {body_size}\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req_hdr)
        bytes_sent = 0
        chunk = os.urandom(4096)
        while bytes_sent < body_size:
            s.sendall(chunk)
            bytes_sent += len(chunk)
            time.sleep(0.02)
        s.settimeout(3.0)
        resp = s.recv(1024)
        s.close()
        return True, t(f"Данные ({body_size/1024:.0f}КБ) успешно отправлены", f"Data ({body_size/1024:.0f}KB) successfully sent")
    except Exception as e:
        return False, str(e)

def check_dpi_and_bypasses():
    log_section("9. Глубокий анализ DPI и тесты обхода блокировок", "9. DPI/TSPU Deep Analysis & Bypass Tests")
    for domain in BLOCKED_DOMAINS + ['steamcommunity.com', 'store.steampowered.com']:
        log_subsection(t(f"Анализ {domain}", f"Analyzing {domain}"), t(f"Анализ {domain}", f"Analyzing {domain}"))
        resolved_ips = resolve_dns_system(domain)
        if not resolved_ips:
            log_fail(t("Ошибка резолва DNS для домена", "DNS failed to resolve domain"))
            continue
        ip = resolved_ips[0]
        tcp_ms = test_tcp_port(ip, 443)
        if tcp_ms is None:
            log_fail(t("TCP соединение на порт 443 заблокировано провайдером!", "TCP connection to port 443 blocked by ISP!"))
            register_finding('critical', 'dpi_ip', t(f'TCP порт 443 заблокирован до {domain}', f'TCP port 443 is blocked to {domain}'))
        else:
            log_success(t(f"TCP порт 443 открыт: {tcp_ms:.0f}мс", f"TCP port 443 is open: {tcp_ms:.0f}ms"))
            normal_tls = False
            try:
                ctx = ssl.create_default_context()
            except AttributeError:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            try:
                t0 = time.perf_counter()
                sock = socket.create_connection((ip, 443), timeout=3.0)
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    elapsed_ms = (time.perf_counter() - t0) * 1000
                    log_success(t(f"Стандартное TLS соединение: Успешно ({elapsed_ms:.0f}мс, {ssock.version()})", 
                                  f"Normal TLS Handshake: Success ({elapsed_ms:.0f}ms, {ssock.version()})"))
                    normal_tls = True
            except ssl.SSLCertVerificationError as e:
                log_fail(t(f"Ошибка проверки сертификата: {e}. Возможен MITM / перехват трафика!", 
                           f"Cert verification error: {e}. Possible MITM / SSL interception!"))
                register_finding('critical', 'dpi_mitm', f'MITM SSL cert spoofing detected on {domain}')
            except (socket.timeout, ConnectionResetError, OSError) as e:
                log_fail(t(f"Стандартное TLS соединение: СБРОС СЕЙШЕНА (RESET/DROP) ({e})", 
                           f"Normal TLS Handshake: DROP / RESET ({e})"))
            if not normal_tls:
                log_info(t("Тестирование обхода с фрагментацией ClientHello...", "Testing TLS ClientHello fragmentation bypass..."))
                bypass_ok, msg = test_fragmented_tls(domain)
                if bypass_ok:
                    log_success(t(f"Фрагментированный TLS: УСПЕШНО! {msg}", f"Fragmented TLS Handshake: SUCCESS! {msg}"))
                    register_finding('critical', 'dpi_sni', t(f'Обнаружена SNI блокировка {domain} (Обходится GoodbyeDPI/zapret)', 
                                                                              f'SNI blocking on {domain} (Bypassable with TLS fragmentation)'))
                else:
                    log_fail(t(f"Фрагментированный TLS: Ошибка ({msg})", f"Fragmented TLS Handshake: Failed ({msg})"))
                    register_finding('critical', 'dpi_hard', t(f'Жесткая блокировка {domain} (простая фрагментация не сработала)', 
                                                                              f'Blocking on {domain} (Simple fragmentation failed)'))
        tcp_80_ms = test_tcp_port(ip, 80)
        if tcp_80_ms is not None:
            log_success(t(f"TCP порт 80 открыт: {tcp_80_ms:.0f}мс", f"TCP port 80 is open: {tcp_80_ms:.0f}ms"))
            is_baseline_blocked = False
            baseline_msg = ""
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3.0)
                sock.connect((ip, 80))
                req_str = f"GET / HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode()
                sock.sendall(req_str)
                resp = sock.recv(2000).decode('utf-8', errors='ignore')
                sock.close()
                for marker in STUB_MARKERS:
                    if marker in resp.lower():
                        is_baseline_blocked = True
                        baseline_msg = t("страница-заглушка провайдера", "ISP stub page detected")
                        break
                if "HTTP/1." not in resp and not is_baseline_blocked:
                    is_baseline_blocked = True
                    baseline_msg = t("нет стандартного HTTP ответа", "invalid HTTP response")
            except Exception as e:
                is_baseline_blocked = True
                baseline_msg = str(e)
            if not is_baseline_blocked:
                log_success(t("HTTP порт 80 работает без блокировок. Проверки обхода пропущены.", 
                               "HTTP port 80 is not blocked. Bypass tests skipped."))
            else:
                log_fail(t(f"HTTP порт 80 заблокирован: {baseline_msg}", f"HTTP port 80 is blocked: {baseline_msg}"))
                case_ok, case_msg = test_host_case_bypass(domain)
                if case_ok:
                    log_success(t(f"HTTP Host Case Bypass: Успешно! {case_msg}", f"HTTP Host Case Bypass: SUCCESS! {case_msg}"))
                    register_finding('warning', 'dpi_bypass_http_case', f'HTTP Host case bypass works for {domain}')
                else:
                    log_fail(f"HTTP Host Case Bypass: {case_msg}")
                split_ok, split_msg = test_http_split_bypass(domain)
                if split_ok:
                    log_success(t(f"HTTP Packet Split Bypass: Успешно! {split_msg}", f"HTTP Packet Split Bypass: SUCCESS! {split_msg}"))
                    register_finding('warning', 'dpi_bypass_http_split', f'HTTP split bypass works for {domain}')
                else:
                    log_fail(f"HTTP Packet Split Bypass: {split_msg}")
                post_ok, post_msg = test_tcp_1620_post(domain)
                if post_ok:
                    log_success(t(f"TCP 16-20 POST payload: Пройдено! {post_msg}", f"TCP 16-20 POST payload: Passed! {post_msg}"))
                else:
                    log_fail(f"TCP 16-20 POST payload: {post_msg}")
        if tcp_ms is not None:
            log_info(t("Проверка L4-25 (отправка запроса по 2 байта с задержкой)...", "Checking L4-25 (sending request in 2-byte chunks with delay)..."))
            l4_ok, l4_msg = test_l4_25_fragmentation(domain)
            if l4_ok:
                log_success(t(f"Тест L4-25: Пройден ({l4_msg})", f"L4-25 Test: Passed ({l4_msg})"))
            else:
                log_fail(t(f"Тест L4-25: ПРОВАЛЕН ({l4_msg}). Активная фильтрация фрагментированных TCP пакетов.", 
                           f"L4-25 Test: FAILED ({l4_msg}). Active segment level drops detected."))
                register_finding('warning', 'l4_25_filtering', f'L4-25 chunk blocking on {domain}')
            log_info(t("Проверка HTTPS TCP 16-20 POST (загрузка 64КБ по TLS)...", "Checking HTTPS TCP 16-20 POST (uploading 64KB over TLS)..."))
            h_post_ok, h_post_msg = test_tcp_1620_https_post(domain)
            if h_post_ok:
                log_success(t(f"HTTPS TCP 16-20 POST тест: Пройден ({h_post_msg})", f"HTTPS TCP 16-20 POST test: Passed ({h_post_msg})"))
            else:
                log_fail(t(f"HTTPS TCP 16-20 POST тест: ПРОВАЛЕН ({h_post_msg}). Канал режется при передаче данных.", 
                           f"HTTPS TCP 16-20 POST test: FAILED ({h_post_msg}). Stream dropped during payload transfer."))
                register_finding('critical', 'https_post_throttling', f'HTTPS POST payload transfer drops on {domain}')

def check_steam_connection_managers():
    log_section("10. Проверка серверов авторизации Steam (CM) и API", "10. Steam Connection Managers & APIs")
    cm_ips = []
    try:
        url = 'https://api.steampowered.com/ISteamDirectory/GetCMListForConnect/v1/?cellid=206'
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=5) as rsp:
            data = json.loads(rsp.read().decode('utf-8'))
            cm_list = data.get('response', {}).get('cm_servers_list', [])
            log_write(t(f"Получено {len(cm_list)} серверов авторизации Steam через Web API", 
                        f"Scraped {len(cm_list)} CM servers from Steam API"))
            for cm in cm_list[:6]:
                cm_ips.append(cm)
                log_success(f"  Dynamic CM: {cm}")
    except Exception as e:
        log_warn(t(f"Не удалось получить список серверов через API Steam (возможно, API заблокирован): {e}", 
                   f"Failed to fetch Connection Managers list from Steam API (API might be blocked): {e}"))
    if not cm_ips:
        log_write(t("Использование статического списка CM серверов Valve...", "Using static fallback Valve Connection Managers..."))
        for ip in STATIC_VALVE_IPS:
            cm_ips.append(f"{ip}:27017")
            cm_ips.append(f"{ip}:443")
    log_subsection("Проверка CM серверов по протоколу TCP", "Testing connection to CMs over TCP")
    for cm in cm_ips[:6]:
        parts = cm.split(':')
        ip = parts[0]
        port = int(parts[1]) if len(parts) > 1 else 27017
        ms = test_tcp_port(ip, port, timeout=3)
        if ms is not None:
            log_success(f"TCP {ip}:{port} — Success ({ms:.0f}ms)")
        else:
            log_fail(f"TCP {ip}:{port} — UNREACHABLE!")
            register_finding('critical', 'steam_cm_tcp', f'Steam CM TCP {ip}:{port} is unreachable')
    log_subsection("Проверка CM серверов по протоколу UDP", "Testing connection to CMs over UDP")
    for cm in cm_ips[:4]:
        parts = cm.split(':')
        ip = parts[0]
        port = int(parts[1]) if len(parts) > 1 else 27017
        udp_ports = [27015, port]
        for uport in list(set(udp_ports)):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(1.5)
                s.sendto(b'\xFF\xFF\xFF\xFF\x54Source Engine Query\x00', (ip, uport))
                try:
                    data, addr = s.recvfrom(1024)
                    log_success(f"UDP {ip}:{uport} — Reply received ({len(data)} bytes)")
                except socket.timeout:
                    log_fail(f"UDP {ip}:{uport} — TIMEOUT!")
                    register_finding('warning', 'steam_cm_udp', f'Steam UDP {ip}:{uport} timeout')
                s.close()
            except Exception as e:
                log_fail(f"UDP {ip}:{uport} — Error: {e}")
    log_subsection("Steam Web API Check", "Steam Web API Check")
    try:
        t0 = time.perf_counter()
        req = urllib.request.Request('https://api.steampowered.com/ISteamWebAPIUtil/GetServerInfo/v1/', headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=5) as r:
            log_success(f"Steam Web API is reachable ({(time.perf_counter()-t0)*1000:.0f}ms)")
    except Exception as e:
        log_fail(f"Steam Web API is unreachable: {e}")
        register_finding('critical', 'steam_api', 'Steam Web API is unreachable')

def discover_optimal_mtu():
    log_section("11. Определение оптимального размера MTU", "11. Optimal MTU Discovery")
    lo = 1200
    hi = 1500
    best = 1200
    target_ip = '8.8.8.8'
    while lo <= hi:
        mid = (lo + hi) // 2
        if SYSTEM_OS == 'Windows':
            cmd = ['ping', '-n', '1', '-l', str(mid), '-f', '-w', '1500', target_ip]
        else:
            cmd = ['ping', '-M', 'do', '-s', str(mid - 28), '-c', '1', '-W', '2', target_ip]
        ping_out = run_command(cmd, timeout=2) or ''
        if 'TTL=' in ping_out or 'ttl=' in ping_out:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
        time.sleep(0.05)
    optimal_mtu = best + 28
    log_info(t(f"Максимальный размер полезной нагрузки без фрагментации: {best} байт", 
               f"Maximum non-fragmented payload size: {best} bytes"))
    log_success(f"Optimal MTU size: {optimal_mtu}")
    if optimal_mtu < 1500:
        log_warn(t(f"MTU {optimal_mtu} ниже стандартного 1500 (признак VPN, PPPoE туннеля или ограничений роутера)", 
                    f"MTU {optimal_mtu} is lower than standard 1500 (indicates VPN, PPPoE encapsulation, or router constraints)"))
        register_finding('warning', 'mtu', f'MTU={optimal_mtu}')
        repairs_needed.add('mtu')
    else:
        log_success("MTU = 1500 (Standard)")

def ping_hop_for_mtr(ip, count=4):
    cmd = ['ping', '-n', str(count), '-w', '1000', ip] if SYSTEM_OS == 'Windows' else ['ping', '-c', str(count), '-W', '1', ip]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, encoding='utf-8', errors='replace')
        times = [float(x) for x in re.findall(r'[=<](\d+\.?\d*)\s*(?:мс|ms)', res.stdout)]
        lost_percent = 100.0
        loss_match = re.search(r'(\d+)%\s*(?:loss|потерь)', res.stdout)
        if loss_match:
            lost_percent = float(loss_match.group(1))
        elif len(times) > 0:
            lost_percent = ((count - len(times)) / count) * 100
        avg_ms = statistics.mean(times) if times else 0.0
        jitter_ms = statistics.stdev(times) if len(times) > 1 else 0.0
        return lost_percent, avg_ms, jitter_ms
    except Exception:
        return 100.0, 0.0, 0.0

def run_mtr_traceroute():
    log_section("12. Легковесный MTR (Анализ потерь на хопах)", "12. Lightweight MTR (Traceroute and Hop Loss Analysis)")
    target_ip = '8.8.8.8'
    log_write(t(f"Определение трассировки до {target_ip}...", f"Tracing route to {target_ip}..."))
    tracert_cmd = ['tracert', '-d', '-h', str(MAX_TRACEROUTE_HOPS), '-w', '1500', target_ip] if SYSTEM_OS == 'Windows' else ['traceroute', '-n', '-m', str(MAX_TRACEROUTE_HOPS), target_ip]
    tracert_out = run_command(tracert_cmd, timeout=35) or ''
    hops_ips = []
    for line in tracert_out.splitlines():
        match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
        if match:
            ip = match.group(1)
            if ip != target_ip and ip != '127.0.0.1':
                hops_ips.append(ip)
    hops_ips.append(target_ip)
    log_write(t(f"\nPinging каждого из {len(hops_ips)} хопов параллельно...", f"\nPinging each of the {len(hops_ips)} routing hops parallelly..."))
    log_write(f"{'Hop':<4} | {'IP Address':<16} | {'Loss %':<8} | {'Latency (Avg)':<14} | {'Jitter':<8}")
    log_write("-" * 57)
    mtr_results = {}
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(ping_hop_for_mtr, ip): (idx, ip) for idx, ip in enumerate(hops_ips, 1)}
        for fut in as_completed(futures):
            idx, ip = futures[fut]
            try:
                lost, avg, jit = fut.result()
                mtr_results[idx] = (ip, lost, avg, jit)
            except Exception:
                mtr_results[idx] = (ip, 100.0, 0.0, 0.0)
    for idx in sorted(mtr_results.keys()):
        ip, lost, avg, jit = mtr_results[idx]
        loss_text = f"{lost:.0f}%"
        if lost > 20:
            loss_text = f"[!!] {lost:.0f}%"
        log_write(f"{idx:<4} | {ip:<16} | {loss_text:<8} | {avg:6.1f} ms     | {jit:5.1f} ms")
        if lost > 30 and idx > 1:
            log_warn(t(f"      Обнаружены значительные потери пакетов ({lost:.0f}%) на узле {idx} ({ip})!", 
                       f"      Significant packet loss ({lost:.0f}%) detected on hop {idx} ({ip})!"))
            register_finding('warning', 'mtr_loss', f'Packet loss {lost:.0f}% on hop {idx} ({ip})')

def check_download_speed_curve():
    log_section("13. Анализ скорости скачивания и нарастания канала", "13. Download Bandwidth Ramp Curve")
    download_urls = ['http://proof.ovh.net/files/10Mb.dat', 'http://speedtest.tele2.net/10MB.zip']
    for url in download_urls:
        log_subsection(url, url)
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
            rsp = urllib.request.urlopen(req, timeout=12)
            total_bytes = 0
            start_time = time.perf_counter()
            last_checkpoint = start_time
            checkpoint_bytes = 0
            speeds = []
            while True:
                chunk = rsp.read(16384)
                if not chunk: 
                    break
                total_bytes += len(chunk)
                checkpoint_bytes += len(chunk)
                now = time.perf_counter()
                if now - last_checkpoint >= 1.0:
                    speed_mbps = (checkpoint_bytes * 8) / (1e6 * (now - last_checkpoint))
                    speeds.append(speed_mbps)
                    progressBar = '█' * min(int(speed_mbps / 4), 45)
                    log_info(f"  Sec {int(now-start_time):2d}: {speed_mbps:7.1f} Mbps  {progressBar}")
                    checkpoint_bytes = 0
                    last_checkpoint = now
            elapsed_time = time.perf_counter() - start_time
            overall_speed = (total_bytes * 8) / (1e6 * elapsed_time) if elapsed_time > 0 else 0
            log_success(t(f"Итог: {total_bytes/1e6:.1f} MB скачано за {elapsed_time:.1f}с. Средняя скорость: {overall_speed:.1f} Mbps", 
                          f"Summary: {total_bytes/1e6:.1f} MB downloaded in {elapsed_time:.1f}s. Avg speed: {overall_speed:.1f} Mbps"))
            if speeds and len(speeds) >= 2:
                initial_speed = speeds[0]
                if initial_speed < overall_speed * 0.2:
                    log_fail(t(f"Медленный разгон канала! 1-я секунда: {initial_speed:.1f} Mbps при средней {overall_speed:.1f} Mbps (медленнее в {overall_speed/max(initial_speed,0.1):.1f} раз)!", 
                               f"Slow ramp-up! First second: {initial_speed:.1f} Mbps vs average {overall_speed:.1f} Mbps (slower by {overall_speed/max(initial_speed,0.1):.1f}x)!"))
                    log_write(t("     Это указывает на возможное искусственное ограничение скорости (шейпинг) или проблемы с окном TCP Autotuning.",
                                "     This indicates possible initial throttling or TCP autotuning window limits."))
                    register_finding('critical', 'bandwidth', t('Медленный разгон канала скачивания (шейпинг / ограничения окна TCP)', 'Slow bandwidth ramp-up (Throttling / TCP Window limits)'))
                    repairs_needed.add('tcp_autotuning')
            break
        except Exception as e:
            log_warn(f"Download failed: {e}")

def check_bufferbloat():
    log_section("14. Проверка Bufferbloat (Задержка под нагрузкой)", "14. Bufferbloat (Latency under load)")
    log_info(t("Замер пинга в простое...", "Measuring TCP latency in idle state..."))
    idle_lats = []
    for _ in range(8):
        ms = test_tcp_port('8.8.8.8', 443, timeout=2)
        if ms: 
            idle_lats.append(ms)
        time.sleep(0.2)
    if len(idle_lats) < 3:
        log_fail("Could not establish base latency.")
        return
    idle_avg = statistics.mean(idle_lats)
    log_success(f"Idle latency: avg = {idle_avg:.1f}ms")
    log_info(t("Запуск фоновой загрузки для теста Bufferbloat...", "Launching background file download for Bufferbloat check..."))
    active_load = threading.Event()
    active_load.set()
    def run_background_download():
        try:
            r = urllib.request.urlopen('http://proof.ovh.net/files/10Mb.dat', timeout=10)
            while active_load.is_set():
                if not r.read(65536): 
                    break
        except: 
            pass
    bg_thread = threading.Thread(target=run_background_download, daemon=True)
    bg_thread.start()
    time.sleep(1.0)
    load_lats = []
    for _ in range(8):
        ms = test_tcp_port('8.8.8.8', 443, timeout=2)
        if ms: 
            load_lats.append(ms)
        time.sleep(0.3)
    active_load.clear()
    bg_thread.join(timeout=2.0)
    if len(load_lats) < 3:
        log_warn("Insufficient load measurements. Bufferbloat test incomplete.")
        return
    load_avg = statistics.mean(load_lats)
    latency_delta = load_avg - idle_avg
    log_success(f"Latency under load: avg = {load_avg:.1f}ms (Increase: +{latency_delta:.0f}ms)")
    if latency_delta > 50:
        log_fail(t(f"ОБНАРУЖЕН BUFFERBLOAT! Пинг вырос на +{latency_delta:.0f}мс под нагрузкой. Игры будут сильно лагать при скачивании.", 
                   f"BUFFERBLOAT DETECTED! Latency increased by +{latency_delta:.0f}ms under load. Games will lag heavily during downloads."))
        register_finding('critical', 'bufferbloat', f'Bufferbloat: +{latency_delta:.0f}ms under load')
    elif latency_delta > 20:
        log_warn(f"Moderate Bufferbloat: +{latency_delta:.0f}ms")

def detect_running_vpns_and_bypasses():
    log_section("15. Запущенные VPN и средства обхода блокировок", "15. Running VPNs & Bypass Tools")
    if SYSTEM_OS != 'Windows':
        log_info(t("Тест применим только для Windows", "Check only applicable on Windows"))
        return
    task_out = run_command(['tasklist', '/FO', 'CSV'], 5)
    if task_out:
        active_processes = [line.split(',')[0].strip('"').lower() for line in task_out.split('\n') if ',' in line]
        monitored_vpns = {
            'goodbyedpi.exe': 'GoodbyeDPI (Active DPI Bypass)',
            'winws.exe': 'zapret (winws) (Active DPI Bypass)',
            'amneziavpn.exe': 'Amnezia VPN (Active VPN)',
            'wireguard.exe': 'WireGuard VPN (Active VPN)',
            'openvpn.exe': 'OpenVPN (Active VPN)',
            'v2ray.exe': 'V2Ray / Xray / Sing-box (Active Proxy)',
            'xray.exe': 'Xray (Active Proxy)',
            'sing-box.exe': 'Sing-box (Active Proxy)',
            'shadowsocks.exe': 'Shadowsocks (Active Proxy)'
        }
        detected_tools = []
        for exe, display_name in monitored_vpns.items():
            if exe in active_processes:
                detected_tools.append(display_name)
        if detected_tools:
            for tool in detected_tools:
                log_success(t(f"Обнаружен процесс: {tool}", f"Detected process: {tool}"))
        else:
            log_warn(t("Активных процессов GoodbyeDPI, zapret или VPN клиентов не найдено.", 
                       "No active GoodbyeDPI, zapret, or VPN client processes detected in the system."))
