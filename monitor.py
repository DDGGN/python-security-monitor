"""Учебный мониторинг: Suricata EVE JSON, Vulners, уведомления и отчёты."""

import argparse
import ipaddress
import json
import os
from pathlib import Path

import pandas as pd
import requests
import matplotlib
matplotlib.use("Agg")  # Сохранение PNG без графического окна
import matplotlib.pyplot as plt

BASE_DIR = Path(__file__).resolve().parent
DNS_LIMIT = 5       # DNS-запросов от одного IP за календарную минуту
CVSS_LIMIT = 7.0    # Учебный порог выявления серьёзных уязвимостей
VULNERS_URL = "https://vulners.com/api/v3/search/id/"


def read_suricata(path):
    """Читает Suricata EVE JSON (один JSON-объект в строке)."""
    events = []
    skipped = ignored = 0
    with path.open(encoding="utf-8") as file:
        for number, line in enumerate(file, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                event_type = event["event_type"]
                if event_type not in ("dns", "alert"):
                    ignored += 1
                    continue
                ip = str(ipaddress.ip_address(event["src_ip"]))
                timestamp = pd.Timestamp(event["timestamp"])
                if pd.isna(timestamp) or timestamp.tzinfo is None:
                    raise ValueError("Требуется дата с часовым поясом")
                details = event[event_type]
                if event_type == "dns":
                    # Suricata 7: query/answer; Suricata 8: request/response.
                    if details["type"] not in ("query", "request"):
                        ignored += 1
                        continue
                    severity = 0
                    signature = ""
                else:
                    severity = int(details["severity"])
                    if severity not in (1, 2, 3):
                        raise ValueError("Неизвестная серьёзность")
                    signature = str(details["signature"])
                events.append({
                    "timestamp": timestamp.tz_convert("UTC"),
                    "ip": ip, "type": event_type,
                    "severity": severity, "signature": signature,
                })
            except (ValueError, TypeError, KeyError, OverflowError):
                skipped += 1
                print(f"Некорректная строка лога: {number}")
    columns = ["timestamp", "ip", "type", "severity", "signature"]
    return pd.DataFrame(events, columns=columns), skipped, ignored


def analyze_traffic(events):
    """Группирует DNS-запросы по IP и минутам, учитывает алерты Suricata."""
    dns = events[events["type"] == "dns"].copy()
    if dns.empty:
        peaks = pd.Series(dtype="int64")
    else:
        dns["minute"] = dns["timestamp"].dt.floor("min")
        counts = dns.groupby(["ip", "minute"]).size()
        peaks = counts.groupby(level=0).max()

    stats = []
    alerts = []
    for ip in sorted(events["ip"].unique()):
        ip_events = events[events["ip"] == ip]
        dns_peak = int(peaks.get(ip, 0))
        serious = ip_events[
            (ip_events["type"] == "alert") & (ip_events["severity"] <= 2)
        ]
        stats.append({
            "ip": ip,
            "dns_requests": int((ip_events["type"] == "dns").sum()),
            "max_dns_per_minute": dns_peak,
            "suricata_alerts": int((ip_events["type"] == "alert").sum()),
            "serious_alerts": len(serious),
            "suspicious": dns_peak >= DNS_LIMIT or not serious.empty,
        })
        if dns_peak >= DNS_LIMIT:
            alerts.append({
                "type": "frequent_dns", "target": ip,
                "message": f"До {dns_peak} DNS-запросов за минуту (порог {DNS_LIMIT})",
                "reaction": "Проверить DNS-активность; имитация блокировки IP",
            })
        if not serious.empty:
            signatures = ", ".join(sorted(serious["signature"].unique()))
            alerts.append({
                "type": "suricata_alert", "target": ip,
                "message": f"Серьёзные события Suricata: {len(serious)} ({signatures})",
                "reaction": "Проверить предупреждения Suricata и источник трафика",
            })
    return stats, alerts


def get_cvss(document):
    """Берёт CVSS v3 при наличии, иначе общее поле CVSS Vulners."""
    for field in ("cvss3", "cvss"):
        metric = document.get(field)
        if not isinstance(metric, dict):
            continue
        # В NVD балл может находиться во вложенном объекте cvssV3.
        if field == "cvss3":
            metric = metric.get("cvssV3", metric)
        if not isinstance(metric, dict):
            continue
        version = str(metric.get("version", "")).strip()
        if version.upper() == "NONE":
            # Vulners обозначает отсутствующую оценку значением 0 и версией NONE.
            continue
        try:
            score = float(metric.get("baseScore", metric.get("score")))
        except (TypeError, ValueError):
            continue
        if 0 <= score <= 10:
            return score, version or ("3.x" if field == "cvss3" else "cvss")
    return None, None


def load_vulners(cves, demo=False):
    """В режиме demo читает тестовый ответ; иначе запрашивает API Vulners."""
    if demo:
        with (BASE_DIR / "fixtures" / "vulners_demo.json").open(encoding="utf-8") as file:
            payload = json.load(file)
        status = "demo"
    else:
        key = os.getenv("VULNERS_API_KEY")
        if not key:
            return {}, "not_configured"
        try:
            response = requests.post(
                VULNERS_URL,
                headers={"X-Api-Key": key},
                json={"id": cves + ["NVD:" + cve for cve in cves],
                      "fields": ["id", "cvss", "cvss3"]},
                timeout=15,
            )
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError):
            # Не выводим URL запроса, тело ответа или секреты.
            print("Не удалось получить данные Vulners.")
            return {}, "unavailable"
        status = "live"

    # API v3 возвращает result + data; ключи могут иметь префикс NVD: или CVELIST:.
    try:
        if payload["result"] != "OK":
            raise ValueError("Ошибка API")
        data = payload["data"]
        documents = data.get("documents", data)
        if not isinstance(documents, dict):
            raise ValueError("Некорректный формат")
        if any(not isinstance(doc, dict) for doc in documents.values()):
            raise ValueError("Некорректный документ")
    except (ValueError, TypeError, KeyError, AttributeError):
        return {}, "invalid_response"
    return documents, status


def analyze_vulnerabilities(cves, documents, status):
    checks = []
    alerts = []
    for cve in cves:
        document = {}
        source_id = None
        score, version = None, None
        # На бесплатной лицензии обычный CVE может вернуться как CVELIST:CVE-...
        # NVD запрашиваем явно, поскольку эта коллекция обычно содержит CVSS.
        for candidate in ("NVD:" + cve, cve, "CVELIST:" + cve):
            item = documents.get(candidate, {})
            if not item:
                continue
            if not document:
                document, source_id = item, candidate
            score, version = get_cvss(item)
            if score is not None:
                document, source_id = item, candidate
                break
        if status not in ("demo", "live"):
            state = "not_checked"
        elif not document:
            state = "not_found"
        elif score is None:
            state = "score_missing"
        elif score >= CVSS_LIMIT:
            state = "high"
            alerts.append({
                "type": "high_cvss", "target": cve,
                "message": f"CVSS {score:g} (порог {CVSS_LIMIT:g})",
                "reaction": "Проверить установленное ПО и при необходимости обновить",
            })
        else:
            state = "below_threshold"
        checks.append({"cve": cve, "source_id": source_id, "cvss": score,
                       "cvss_version": version, "status": state})
    return checks, alerts


def notify(alerts, demo=False, send_telegram=False):
    """Уведомляет в консоли; при явном запросе может отправить текст в Telegram."""
    if not alerts:
        print("По заданным правилам угроз не найдено.")
        return "not_needed"
    messages = []
    for alert in alerts:
        message = f"{alert['target']}: {alert['message']}. {alert['reaction']}."
        print(f"ВНИМАНИЕ: {message}")
        messages.append(message)
    if demo or not send_telegram:
        print("Telegram: имитация отправки уведомления (без сетевого запроса).")
        return "simulated"
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        print("Telegram не настроен; предупреждения выведены в консоль.")
        return "not_configured"
    # Ограничиваем сообщение, чтобы не превышать лимит Telegram.
    text = "Мониторинг безопасности:\n" + "\n".join(messages)
    if len(text) > 3900:
        text = text[:3800] + "\n… Остальные предупреждения в отчёте."
    try:
        response = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": text},
            timeout=15,
        )
        response.raise_for_status()
        if response.json().get("ok") is not True:
            raise ValueError("Отказ Telegram")
    except (requests.RequestException, ValueError, AttributeError):
        # Исключение requests может содержать URL с токеном: не печатаем его.
        print("Telegram: сообщение не отправлено.")
        return "failed"
    print("Telegram: уведомление отправлено.")
    return "sent"


def save_results(report, output):
    """Записывает отчёты и график топ-5 IP по пику DNS-запросов."""
    output.mkdir(parents=True, exist_ok=True)
    with (output / "report.json").open("w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)
        file.write("\n")

    columns = ["ip", "dns_requests", "max_dns_per_minute",
               "suricata_alerts", "serious_alerts", "suspicious"]
    stats = pd.DataFrame(report["ip_stats"], columns=columns)
    stats.to_csv(output / "report.csv", index=False)
    pd.DataFrame(report["vulnerabilities"],
                 columns=["cve", "source_id", "cvss", "cvss_version", "status"]).to_csv(
        output / "vulnerabilities.csv", index=False)
    with (output / "alerts.txt").open("w", encoding="utf-8") as file:
        for alert in report["alerts"]:
            file.write(f"{alert['target']}: {alert['message']} — {alert['reaction']}\n")
        if not report["alerts"]:
            file.write("По заданным правилам угроз не найдено.\n")

    top = stats.sort_values(["max_dns_per_minute", "ip"],
                            ascending=[False, True]).head(5)
    fig, ax = plt.subplots(figsize=(9, 4.8))
    if top.empty:
        ax.text(0.5, 0.5, "Нет данных", ha="center", va="center",
                transform=ax.transAxes)
        ax.set_xticks([])
    else:
        bars = ax.bar(top["ip"], top["max_dns_per_minute"],
                      color=["#bb453c" if value >= DNS_LIMIT else "#3b719b"
                             for value in top["max_dns_per_minute"]])
        ax.bar_label(bars, padding=3)
    ax.axhline(DNS_LIMIT, ls="--", color="#bb453c", label=f"Порог: {DNS_LIMIT}")
    ax.set_ylim(0, max(DNS_LIMIT, int(top["max_dns_per_minute"].max())
                         if not top.empty else 0) + 2)
    ax.set_title("Топ-5 IP: максимум DNS-запросов за минуту", loc="left", pad=14)
    ax.set_ylabel("Количество запросов")
    ax.legend(loc="upper right")
    ax.spines[["top", "right"]].set_visible(False)
    ax.tick_params(axis="x", labelrotation=15)
    fig.tight_layout()
    fig.savefig(output / "chart.png", dpi=150)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Учебный мониторинг угроз")
    parser.add_argument("--demo", action="store_true", help="Тестовый ответ API, без сети")
    parser.add_argument("--telegram", action="store_true", help="Отправить уведомление в Telegram")
    parser.add_argument("--log", type=Path, default=BASE_DIR / "logs" / "eve.json")
    parser.add_argument("--output", type=Path, default=BASE_DIR / "results")
    args = parser.parse_args()
    if not args.log.is_file():
        parser.error("Файл журнала не найден")

    events, skipped, ignored = read_suricata(args.log)
    with (BASE_DIR / "watchlist.json").open(encoding="utf-8") as file:
        cves = json.load(file)
    stats, traffic_alerts = analyze_traffic(events)
    documents, api_status = load_vulners(cves, args.demo)
    vulnerabilities, vulnerability_alerts = analyze_vulnerabilities(cves, documents, api_status)
    alerts = traffic_alerts + vulnerability_alerts
    notification = notify(alerts, args.demo, args.telegram)
    report = {
        "suricata": {"file": args.log.name,
                     "source": "synthetic_sample" if args.log.resolve() == (BASE_DIR / "logs" / "eve.json").resolve() else "user_log",
                     "analyzed_events": len(events),
                     "skipped_lines": skipped, "ignored_events": ignored},
        "vulners": {"status": api_status, "cvss_threshold": CVSS_LIMIT},
        "dns_threshold_per_minute": DNS_LIMIT,
        "ip_stats": stats,
        "vulnerabilities": vulnerabilities,
        "alerts": alerts,
        "telegram_status": notification,
        "automatic_blocking": False,
    }
    save_results(report, args.output)
    print(f"Обработано событий: {len(events)}; предупреждений: {len(alerts)}")
    print(f"Vulners: {api_status}; Telegram: {notification}")
    print("Отчёты сохранены.")


if __name__ == "__main__":
    main()
