"""Учебный анализатор событий безопасности: лог-файл + CISA KEV + отчёты.

Запуск: python monitor.py
Демо без интернета: python monitor.py --demo-api
"""

import argparse
import csv
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

import matplotlib
matplotlib.use("Agg")  # Можно создавать PNG без графического окна
import matplotlib.pyplot as plt

BASE_DIR = Path(__file__).resolve().parent
THRESHOLD = 3
CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")


def read_logs(filename):
    """Читает строки вида 'IP status [CVE]' и пропускает ошибки формата."""
    events = []
    skipped = 0

    with filename.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            parts = line.split()
            if not parts or parts[0].startswith("#"):
                continue

            valid = len(parts) in (2, 3) and parts[1] in ("success", "failed")
            if valid:
                try:
                    ipaddress.ip_address(parts[0])
                except ValueError:
                    valid = False
            if valid and len(parts) == 3 and not CVE_PATTERN.fullmatch(parts[2]):
                valid = False

            if not valid:
                skipped += 1
                print(f"Пропускаем некорректную строку {line_number}: {line.strip()}")
                continue

            events.append({
                "ip": parts[0],
                "status": parts[1],
                "cve": parts[2] if len(parts) == 3 else None,
            })

    return events, skipped


def load_kev(demo=False):
    """Получает каталог CISA KEV из сети или из тестового файла."""
    if demo:
        source = BASE_DIR / "fixtures" / "kev_demo.json"
        with source.open("r", encoding="utf-8") as file:
            catalog = json.load(file)
        source_name = "Локальный пример (НЕ живой API)"
        status = "demo"
    else:
        catalog = None
        source_name = ""
        status = "unavailable"
        for url in (CISA_URL, MIRROR_URL):
            try:
                request = Request(url, headers={"User-Agent": "PythonSecurityHomework/1.0"})
                with urlopen(request, timeout=12) as response:
                    catalog = json.load(response)
                source_name = url
                status = "ok"
                break
            except (OSError, ValueError, json.JSONDecodeError) as error:
                print(f"Не удалось получить каталог из {url}: {type(error).__name__}")

        if catalog is None:
            return {}, {"status": "unavailable", "source": None, "version": None}

    try:
        known = {item["cveID"]: item for item in catalog["vulnerabilities"]}
    except (KeyError, TypeError) as error:
        raise ValueError("Неверный формат каталога KEV") from error

    return known, {
        "status": status,
        "source": source_name,
        "version": catalog.get("catalogVersion", "не указана"),
    }


def analyze(events, skipped, known, api_info):
    """Подсчитывает входы, отмечает подозрительные IP и CVE из KEV."""
    failures = Counter(e["ip"] for e in events if e["status"] == "failed")
    successes = Counter(e["ip"] for e in events if e["status"] == "success")
    all_ips = sorted(set(failures) | set(successes))
    alerts = []

    for ip in all_ips:
        count = failures[ip]
        if count >= THRESHOLD:
            alerts.append({
                "type": "failed_logins",
                "target": ip,
                "severity": "high" if count >= 5 else "medium",
                "description": f"Неудачных попыток входа: {count} (порог: {THRESHOLD})",
                "recommendation": "Проверить журнал событий и при необходимости ограничить доступ к IP.",
            })

    cves = sorted({e["cve"] for e in events if e["cve"]})
    cve_results = []
    for cve in cves:
        if api_info["status"] == "unavailable":
            checked = None  # Не выдаём непроверенное CVE за безопасное
        else:
            checked = cve in known
        cve_results.append({
            "cve": cve,
            "in_cisa_kev": checked,
            "name": known.get(cve, {}).get("vulnerabilityName", ""),
        })
        if checked:
            alerts.append({
                "type": "known_exploited_cve",
                "target": cve,
                "severity": "high",
                "description": "CVE присутствует в каталоге эксплуатируемых уязвимостей CISA KEV",
                "recommendation": "Проверить, есть ли уязвимое ПО, и установить обновление при необходимости.",
            })

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "events_total": len(events),
        "skipped_lines": skipped,
        "failed_total": sum(failures.values()),
        "success_total": sum(successes.values()),
        "threshold_failed_logins": THRESHOLD,
        "failed_by_ip": dict(failures),
        "suspicious_ips": [ip for ip in all_ips if failures[ip] >= THRESHOLD],
        "api": api_info,
        "cve_checks": cve_results,
        "alerts": alerts,
        "reaction": "Предупреждения в консоли и alerts.txt, без автоматической блокировки.",
    }
    return report, all_ips, failures, successes


def save_results(report, ips, failures, successes, output_dir):
    """Создаёт JSON, CSV, предупреждения TXT и график PNG."""
    output_dir.mkdir(parents=True, exist_ok=True)

    with (output_dir / "report.json").open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    with (output_dir / "report.csv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["ip", "failed", "success", "suspicious"])
        for ip in ips:
            writer.writerow([ip, failures[ip], successes[ip], "yes" if failures[ip] >= THRESHOLD else "no"])

    messages = []
    for alert in report["alerts"]:
        messages.append(f"[{alert['severity'].upper()}] {alert['target']}: {alert['description']}")
        messages.append(f"  Рекомендация: {alert['recommendation']}")
    if not messages:
        messages.append("По заданным правилам предупреждений нет.")
    with (output_dir / "alerts.txt").open("w", encoding="utf-8") as file:
        file.write("\n".join(messages) + "\n")

    # График сохраняем даже при пустом логе
    plt.figure(figsize=(9, 4.5))
    if ips:
        plt.bar(ips, [failures[ip] for ip in ips], label="Failed logins")
        plt.axhline(THRESHOLD, linestyle="--", color="red", label=f"Threshold = {THRESHOLD}")
        plt.xticks(rotation=20, ha="right")
    else:
        plt.text(0.5, 0.5, "No events", ha="center", va="center")
        plt.xticks([])
    plt.title("Failed login attempts by IP")
    plt.ylabel("Number of attempts")
    plt.legend() if ips else None
    plt.tight_layout()
    plt.savefig(output_dir / "chart.png", dpi=150)
    plt.close()
    return messages


def main():
    parser = argparse.ArgumentParser(description="Учебный анализатор событий безопасности")
    parser.add_argument("--demo-api", action="store_true", help="Локальный тестовый каталог вместо API")
    parser.add_argument("--log", type=Path, default=BASE_DIR / "server.log", help="Путь к файлу логов")
    parser.add_argument("--output", type=Path, default=BASE_DIR / "results", help="Папка для отчётов")
    args = parser.parse_args()

    if not args.log.is_file():
        parser.error(f"Файл логов не найден: {args.log}")

    events, skipped = read_logs(args.log)
    # Каталог нужен только при наличии CVE в файле
    has_cves = any(event["cve"] for event in events)
    if has_cves:
        try:
            known, api_info = load_kev(demo=args.demo_api)
        except (OSError, ValueError) as error:
            print(f"Ошибка чтения каталога: {error}")
            known, api_info = {}, {"status": "unavailable", "source": None, "version": None}
    else:
        known, api_info = {}, {"status": "not_needed", "source": None, "version": None}

    report, ips, failures, successes = analyze(events, skipped, known, api_info)
    messages = save_results(report, ips, failures, successes, args.output)

    print(f"\nВсего событий: {report['events_total']}")
    print(f"Неудачных входов: {report['failed_total']}")
    print(f"Подозрительные IP: {', '.join(report['suspicious_ips']) or 'нет'}")
    print(f"Проверка CISA KEV: {api_info['status']}")
    print("\n".join(messages))
    print(f"\nФайлы отчёта: {args.output.resolve()}")


if __name__ == "__main__":
    main()
