import datetime
import os
import sys
import socket
import subprocess
from utils import t, SYSTEM_OS, console_logs, repairs_needed, log_write, log_fail
from probes import (
    lookup_client_public_info, check_tcp_stack, check_adapters_and_metrics,
    check_wpad_and_proxy, check_dns_health, check_icmp_latency, check_ipv6_blackhole,
    check_cold_start_delay, run_http_latency_profiler, check_dpi_and_bypasses,
    check_steam_connection_managers, discover_optimal_mtu, run_mtr_traceroute,
    check_download_speed_curve, check_bufferbloat, detect_running_vpns_and_bypasses
)
from reporter import generate_report_and_repair_script

def main():
    timestamp = datetime.datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
    log_write("="*70)
    log_write(t("  КОМПЛЕКСНАЯ ДИАГНОСТИКА СЕТЕВЫХ НАСТРОЕК v3.1", "  COMPREHENSIVE NETWORK DIAGNOSTICS v3.1"))
    log_write(f"  {SYSTEM_OS} | {socket.gethostname()} | {timestamp}")
    log_write("="*70)
    
    diagnostic_steps = [
        (t("Информация о клиенте и провайдере", "Client Public Information"), lookup_client_public_info),
        (t("Конфигурация стека TCP Windows", "TCP Stack Configuration"), check_tcp_stack),
        (t("Адаптеры и метрики интерфейсов", "Adapters & Interface Metrics"), check_adapters_and_metrics),
        (t("WPAD и настройки прокси", "WPAD & Proxy Configuration"), check_wpad_and_proxy),
        (t("Аудит DNS и DoH/DoT каналов", "DNS & DoH & DoT Audit"), check_dns_health),
        (t("Профиль задержек ICMP", "ICMP Latency Profile"), check_icmp_latency),
        (t("Happy Eyeballs и IPv6", "Happy Eyeballs & IPv6 Check"), check_ipv6_blackhole),
        (t("Анализ холодного старта", "Cold Start Analysis"), check_cold_start_delay),
        (t("Профилирование фаз HTTP/HTTPS", "HTTP/HTTPS Phase Latency Profiler"), run_http_latency_profiler),
        (t("Глубокий анализ DPI и тесты обхода", "DPI Deep Analysis & TLS Bypass"), check_dpi_and_bypasses),
        (t("Серверы авторизации Steam (CM)", "Steam Connection Managers"), check_steam_connection_managers),
        (t("Определение размера MTU", "Optimal MTU Check"), discover_optimal_mtu),
        (t("Трассировка и MTR хоп-анализ", "Traceroute & MTR Hop Analysis"), run_mtr_traceroute),
        (t("Анализ скорости скачивания", "Download Speed Curve"), check_download_speed_curve),
        (t("Проверка пинга под нагрузкой", "Bufferbloat Latency Check"), check_bufferbloat),
        (t("Проверка VPN и средств обхода", "Bypass Tools & VPNs Check"), detect_running_vpns_and_bypasses),
        (t("Финальный анализ и сводка", "Final Analysis & Summary"), generate_report_and_repair_script)
    ]
    
    for i, (name, test_func) in enumerate(diagnostic_steps, 1):
        try:
            log_write(f"\n>>> {t('Тест', 'Test')} {i}/{len(diagnostic_steps)}: {name}...")
            test_func()
        except KeyboardInterrupt:
            log_write(t("\nДиагностика прервана пользователем.", "\nDiagnostics aborted by user."))
            break
        except Exception as e:
            log_fail(f"Unexpected error in test '{name}': {e}")
            
    log_filename = os.path.join(os.path.dirname(os.path.abspath(__file__)), f'diag_{timestamp}.txt')
    try:
        with open(log_filename, 'w', encoding='utf-8') as f:
            f.write('\n'.join(console_logs))
        log_write(t(f"\n📄 Лог диагностики успешно сохранен: {log_filename}", 
                    f"\n📄 Diagnostic logs saved to: {log_filename}"))
    except:
        pass
    log_write(t("\nДиагностика завершена.", "\nDiagnostics finished."))
    
    if SYSTEM_OS == 'Windows' and repairs_needed:
        repair_filepath = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'repair_network.ps1')
        sys.stdout.write("\n" + t("Хотите запустить скрипт автоматического исправления прямо сейчас? (Д/Н): ", 
                                 "Do you want to run the automated repair script now? (Y/N): "))
        sys.stdout.flush()
        answer = sys.stdin.readline().strip().lower()
        if answer in ['y', 'yes', 'д', 'да', '1']:
            log_write(t("Запуск скрипта исправления с правами Администратора...", "Launching repair script with Administrator privileges..."))
            try:
                subprocess.run(["powershell", "-Command", f"Start-Process powershell -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"{repair_filepath}\"' -Verb RunAs"])
                log_write(t("Запущено! Подтвердите запрос контроля учетных записей (UAC) на экране.", 
                            "Launched! Please approve the User Account Control (UAC) elevation prompt on your screen."))
            except Exception as e:
                log_write(t(f"Не удалось запустить скрипт исправления: {e}", f"Failed to launch repair script: {e}"))
        else:
            log_write(t("Скрипт исправления не запущен. Вы можете запустить его вручную в любое время.", 
                        "Repair script not executed. You can run it manually at any time."))
    else:
        input("\nPress Enter to exit...")

if __name__ == "__main__":
    main()