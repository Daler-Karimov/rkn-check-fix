import os
import sys
import subprocess
from utils import (
    t, SYSTEM_OS, register_finding, log_write, log_section, log_success, log_fail,
    log_warn, log_info, findings, repairs_needed
)

def generate_report_and_repair_script():
    log_section("16. ИТОГОВЫЙ АНАЛИЗ И РЕКОМЕНДАЦИИ", "16. FINAL ANALYSIS AND RECOMMENDATIONS")
    if not findings:
        log_success(t("Проблем не обнаружено! Ваши сетевые настройки в полном порядке.", 
                      "No issues detected! Your network configurations are in perfect shape."))
        return
        
    criticals = [(c, m) for s, c, m in findings if s == 'critical']
    warnings = [(c, m) for s, c, m in findings if s == 'warning']
    
    if criticals:
        log_write(t("\n  🔴 КРИТИЧЕСКИЕ НЕПОЛАДКИ:", "\n  🔴 CRITICAL ISSUES:"))
        for cat, msg in criticals: 
            log_write(f"  [!] [{cat.upper()}] {msg}")
            
    if warnings:
        log_write(t("\n  🟡 ПРЕДУПРЕЖДЕНИЯ:", "\n  🟡 WARNINGS:"))
        for cat, msg in warnings: 
            log_write(f"  [?] [{cat.upper()}] {msg}")
        
    affected_categories = set(c for _, c, _ in findings)
    log_write("\n" + "-" * 50 + t("\nРЕКОМЕНДАЦИИ ПО УСТРАНЕНИЮ:\n", "\nRECOMMENDATIONS:\n"))
    
    recs_db = {
        'proxy': t('  > WPAD: Отключите автоопределение прокси (Proxy Auto-Detect) в настройках Windows для устранения 5-секундного зависания SpeedTest.\n'
                   '    Параметры > Сеть и Интернет > Прокси > Снимите галочку "Определять параметры автоматически" в положение ОТКЛ.',
                   '  > WPAD: Disable Automatic Proxy Detection in Settings to fix the initial 5-second delay.\n'
                   '    Settings > Network & Internet > Proxy > Toggle "Automatically detect settings" to OFF.'),
        'tcp':   t('  > TCP: Включите стандартный уровень автонастройки TCP (TCP Auto-Tuning = normal).\n'
                   '    Это снимет ограничение скорости загрузки на гигабитных каналах.',
                   '  > TCP: Enable normal TCP Auto-Tuning level.\n'
                   '    This removes gigabit speed scaling caps.'),
        'metrics': t('  > Метрики: Настройте метрики приоритета VPN (Radmin) адаптеров так, чтобы физический Ethernet имел наивысший приоритет.\n'
                     '    Это предотвратит перенаправление общего трафика внутрь сети Radmin VPN.',
                     '  > Metrics: Adjust metrics of VPN adapters (Radmin) so physical Ethernet takes priority.\n'
                     '    This stops random traffic routing locks inside virtual VPN networks.'),
        'ipv6_blackhole': t('  > IPv6: Отключите протокол IPv6 в свойствах вашего сетевого подключения.\n'
                            '    Ваш провайдер не предоставляет реального IPv6 маршрута, что вынуждает систему ждать таймаутов (Happy Eyeballs delay).',
                            '  > IPv6: Disable IPv6 on your Ethernet network adapter properties.\n'
                            '    Your ISP does not routing IPv6, but Windows waits for AAAA timeouts (3-5s delay).'),
        'dns_block': t('  > DNS: Ваш провайдер фильтрует/подменяет DNS на стандартном порту UDP 53. Настройте DNS-over-HTTPS (DoH).',
                       '  > DNS: Your ISP blocks third-party DNS on UDP port 53. Configure DNS-over-HTTPS (DoH).'),
        'dns_poison': t('  > DNS: Обнаружена прозрачная подмена DNS-записей провайдером. Используйте шифрованный DNS (DoH/DoT).',
                        '  > DNS: Transparent DNS poisoning detected. Configure encrypted DNS (DoH) or VPN.'),
        'dpi_sni': t('  > DPI SNI: Обнаружена блокировка Discord/сайтов по SNI. Используйте GoodbyeDPI, zapret или обходные решения.',
                     '  > DPI SNI: Blocking of Discord/Twitter is bypassed via TLS fragmentation. Use GoodbyeDPI/zapret.'),
        'steam_cm_tcp': t('  > Steam: Серверы Steam Connection Managers недоступны. Рекомендуется настроить GoodbyeDPI или VPN.',
                          '  > Steam: Steam Connection Managers are unreachable. Configure GoodbyeDPI or use UDP VPN.'),
        'mtu':   t('  > MTU: Задайте оптимальный размер MTU (1472 payload) в вашей операционной системе.',
                   '  > MTU: Apply optimal MTU size for your physical Ethernet connection (1458-1472).')
    }
    
    for category in affected_categories:
        if category in recs_db:
            log_write(recs_db[category])
            
    if SYSTEM_OS == 'Windows' and repairs_needed:
        ps_blocks = []
        ps_blocks.append("# Windows Network Repair Script (Dynamic Custom Compilation)")
        ps_blocks.append("$OutputEncoding = [System.Text.Encoding]::UTF8")
        ps_blocks.append("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8")
        ps_blocks.append("")
        ps_blocks.append('Write-Host "=== Starting Windows Network Configuration Repair ===" -ForegroundColor Green')
        ps_blocks.append("")

        if 'wpad' in repairs_needed:
            ps_blocks.append('# Fix Proxy / WPAD Settings')
            ps_blocks.append('Write-Host "Disabling WPAD (Proxy Auto-Detect) in registry..." -ForegroundColor Yellow')
            ps_blocks.append('Set-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" -Name "AutoDetect" -Value 0 -ErrorAction SilentlyContinue')
            ps_blocks.append('Set-ItemProperty -Path "HKU:\\.DEFAULT\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" -Name "AutoDetect" -Value 0 -ErrorAction SilentlyContinue')
            ps_blocks.append('netsh winhttp reset proxy')
            ps_blocks.append('')

        if 'tcp_autotuning' in repairs_needed:
            ps_blocks.append('# Enable normal TCP scaling')
            ps_blocks.append('Write-Host "Configuring TCP Auto-Tuning parameters..." -ForegroundColor Yellow')
            ps_blocks.append('netsh int tcp set global autotuninglevel=normal')
            ps_blocks.append('')

        if 'ecn' in repairs_needed:
            ps_blocks.append('# Disable problematic ECN settings')
            ps_blocks.append('Write-Host "Disabling TCP ECN..." -ForegroundColor Yellow')
            ps_blocks.append('netsh int tcp set global ecncapability=disabled')
            ps_blocks.append('')

        if 'metrics' in repairs_needed:
            ps_blocks.append('# Adjust VPN adapter priorities')
            ps_blocks.append('Write-Host "Resolving interface metric conflicts (adjusting Radmin/Amnezia metrics)..." -ForegroundColor Yellow')
            ps_blocks.append('Get-NetIPInterface | Where-Object {$_.InterfaceAlias -like "*Radmin*"} | ForEach-Object {')
            ps_blocks.append('    Set-NetIPInterface -InterfaceAlias $_.InterfaceAlias -InterfaceMetric 100 -ErrorAction SilentlyContinue')
            ps_blocks.append('}')
            ps_blocks.append('Get-NetIPInterface | Where-Object {$_.InterfaceAlias -like "*Amnezia*"} | ForEach-Object {')
            ps_blocks.append('    Set-NetIPInterface -InterfaceAlias $_.InterfaceAlias -InterfaceMetric 90 -ErrorAction SilentlyContinue')
            ps_blocks.append('}')
            ps_blocks.append('')

        if 'mtu' in repairs_needed:
            ps_blocks.append('# Optimize MTU to avoid fragmentation drops')
            ps_blocks.append('Write-Host "Configuring optimal MTU (1472) for physical adapters..." -ForegroundColor Yellow')
            ps_blocks.append('Get-NetAdapter | Where-Object {$_.Status -eq "Up"} | ForEach-Object {')
            ps_blocks.append('    Set-NetIPInterface -InterfaceAlias $_.Name -NlMtuBytes 1472 -ErrorAction SilentlyContinue')
            ps_blocks.append('}')
            ps_blocks.append('')

        if 'dns_flush' in repairs_needed:
            ps_blocks.append('# Clear DNS caches')
            ps_blocks.append('Write-Host "Flushing DNS resolver cache..." -ForegroundColor Yellow')
            ps_blocks.append('Clear-DnsClientCache')
            ps_blocks.append('ipconfig /flushdns')
            ps_blocks.append('')

        if 'ipv6_disable' in repairs_needed:
            ps_blocks.append('# Disable IPv6 binding to bypass AAAA blackholes')
            ps_blocks.append('Write-Host "Disabling IPv6 on active adapters to prevent blackhole delays..." -ForegroundColor Yellow')
            ps_blocks.append('Get-NetAdapter | Where-Object {$_.Status -eq "Up"} | ForEach-Object {')
            ps_blocks.append('    Disable-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue')
            ps_blocks.append('}')
            ps_blocks.append('')

        ps_blocks.append('Write-Host "=== All repairs applied successfully! Please restart your computer. ===" -ForegroundColor Green')
        ps_content = '\n'.join(ps_blocks)
        
        repair_filepath = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'repair_network.ps1')
        try:
            with open(repair_filepath, 'w', encoding='utf-8-sig') as f:
                f.write(ps_content)
            log_write("\n" + "#" * 70)
            log_write(t(f"💾 Создан скрипт автоматического исправления: {repair_filepath}", 
                        f"💾 Created automated repair script: {repair_filepath}"))
            log_write(t("👉 Этот скрипт запустит только те исправления, которые нужны вашей системе.", 
                        "👉 This script will run only the specific fixes needed for your system."))
            log_write("#" * 70)
        except Exception as e:
            log_warn(f"Could not write repair script to disk: {e}")
