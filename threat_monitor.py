"""Defensive threat-monitoring demo: Suricata logs + optional threat-intel APIs."""
from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests

BASE_DIR = Path(__file__).resolve().parent
LOGGER = logging.getLogger("threat_monitor")
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
RISK_LEVELS = ("Низкий", "Средний", "Высокий", "Критический")


def load_env_file(path: Path) -> None:
    """Load KEY=VALUE pairs without overriding existing environment variables."""
    if not path.is_file():
        return
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip("\"'")
            if key:
                os.environ.setdefault(key, value)
    except OSError as exc:
        LOGGER.warning("Не удалось прочитать файл окружения %s: %s", path, exc)


def load_config(path: Path) -> Dict[str, Any]:
    defaults: Dict[str, Any] = {
        "log_file": "sample_data/suricata/eve.json",
        "intel_file": "sample_data/vulnerability_intel.json",
        "output_dir": "reports",
        "cvss_threshold": 7.0,
        "frequency_threshold": 3,
        "request_timeout": 8,
        "vt_base_url": "https://www.virustotal.com/api/v3",
        "vulners_url": "https://vulners.com/api/v3/search/lucene/",
    }
    if not path.is_file():
        LOGGER.warning("Файл настроек не найден (%s), используются значения по умолчанию", path)
        return defaults
    try:
        with path.open("r", encoding="utf-8") as config_file:
            user_config = json.load(config_file)
        if not isinstance(user_config, dict):
            raise ValueError("корневое значение config.json должно быть объектом")
        defaults.update(user_config)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        LOGGER.error("Ошибка чтения настроек %s: %s; используются значения по умолчанию", path, exc)
    return defaults


def resolve_path(value: str, base_dir: Path = BASE_DIR) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else base_dir / path


def extract_cves(event: Dict[str, Any]) -> List[str]:
    values: List[str] = []
    direct = event.get("cve")
    if isinstance(direct, str):
        values.append(direct)
    alert = event.get("alert")
    if isinstance(alert, dict):
        metadata = alert.get("metadata", {})
        if isinstance(metadata, dict):
            for key, value in metadata.items():
                if "cve" in str(key).lower():
                    values.extend(value if isinstance(value, list) else [value])
        values.extend(CVE_PATTERN.findall(str(alert.get("signature", ""))))
    found: List[str] = []
    for value in values:
        found.extend(CVE_PATTERN.findall(str(value)))
    return sorted({cve.upper() for cve in found})


def load_suricata_logs(path: Path) -> Tuple[List[Dict[str, Any]], List[str]]:
    events: List[Dict[str, Any]] = []
    issues: List[str] = []
    if not path.is_file():
        message = "файл логов не найден"
        LOGGER.warning("%s: %s", message, path)
        return events, [message]
    try:
        with path.open("r", encoding="utf-8") as log_file:
            for line_number, raw_line in enumerate(log_file, start=1):
                if not raw_line.strip():
                    continue
                try:
                    item = json.loads(raw_line)
                    if not isinstance(item, dict):
                        raise ValueError("ожидался JSON-объект")
                    events.append(item)
                except (json.JSONDecodeError, ValueError) as exc:
                    issues.append("строка %s: %s" % (line_number, exc))
        if issues:
            LOGGER.warning("Пропущено поврежденных строк в %s: %d", path, len(issues))
    except (OSError, UnicodeError) as exc:
        message = "ошибка чтения логов: %s" % exc
        LOGGER.error("%s (%s)", message, path)
        issues.append(message)
    return events, issues


def load_vulnerability_intel(path: Path) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    if not path.is_file():
        message = "файл локальных сведений об уязвимостях не найден"
        LOGGER.warning("%s: %s", message, path)
        return {}, [message]
    try:
        with path.open("r", encoding="utf-8") as intel_file:
            payload = json.load(intel_file)
        records = payload.get("vulnerabilities", []) if isinstance(payload, dict) else payload
        if not isinstance(records, list):
            raise ValueError("ожидался список vulnerabilities")
        index: Dict[str, Dict[str, Any]] = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            cve = str(record.get("cve", record.get("id", ""))).upper()
            if CVE_PATTERN.fullmatch(cve):
                index[cve] = record
        return index, []
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        message = "не удалось загрузить локальную базу уязвимостей: %s" % exc
        LOGGER.error("%s (%s)", message, path)
        return {}, [message]


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def get_cvss(record: Dict[str, Any]) -> float:
    value: Any = record.get("cvss", record.get("cvss_score", 0))
    if isinstance(value, dict):
        value = value.get("score", value.get("baseScore", 0))
    source = record.get("_source")
    if not value and isinstance(source, dict):
        value = source.get("cvss", source.get("cvss3", {}))
        if isinstance(value, dict):
            value = value.get("score", value.get("baseScore", 0))
    return max(0.0, min(10.0, _safe_float(value)))


def get_vt_malicious_count(payload: Dict[str, Any]) -> int:
    try:
        return max(0, int(payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {}).get("malicious", 0)))
    except (AttributeError, TypeError, ValueError):
        return 0


def fetch_virustotal_ip(ip: str, api_key: str, base_url: str, timeout: int) -> Dict[str, Any]:
    """Fetch one IP summary. Errors are logged and represented as empty results."""
    try:
        response = requests.get(
            "%s/ip_addresses/%s" % (base_url.rstrip("/"), ip),
            headers={"x-apikey": api_key}, timeout=timeout,
        )
        if response.status_code == 429:
            LOGGER.warning("VirusTotal: достигнут лимит запросов для IP %s (HTTP 429)", ip)
            return {}
        response.raise_for_status()
        payload = response.json()
        return payload if isinstance(payload, dict) else {}
    except requests.RequestException as exc:
        LOGGER.warning("VirusTotal недоступен для IP %s: %s", ip, exc)
    except (ValueError, json.JSONDecodeError) as exc:
        LOGGER.warning("VirusTotal вернул некорректный JSON для IP %s: %s", ip, exc)
    return {}


def fetch_vulners_cve(cve: str, api_key: str, url: str, timeout: int) -> Dict[str, Any]:
    """Search Vulners for a single CVE; API failures do not stop local analysis."""
    try:
        response = requests.post(
            url, headers={"X-Api-Key": api_key},
            json={"query": cve, "size": 10}, timeout=timeout,
        )
        if response.status_code == 429:
            LOGGER.warning("Vulners: достигнут лимит запросов для %s (HTTP 429)", cve)
            return {}
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            return {}
        results = payload.get("data", {}).get("search", [])
        if isinstance(results, list):
            matching = [item for item in results if isinstance(item, dict)]
            if matching:
                best = max(matching, key=get_cvss)
                return {"cve": cve, "cvss": get_cvss(best), "title": best.get("_source", {}).get("title", cve), "source": "Vulners API"}
    except requests.RequestException as exc:
        LOGGER.warning("Vulners недоступен для %s: %s", cve, exc)
    except (ValueError, json.JSONDecodeError, AttributeError) as exc:
        LOGGER.warning("Vulners вернул некорректный ответ для %s: %s", cve, exc)
    return {}


def aggregate_events(events: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = {}
    for event in events:
        ip = str(event.get("src_ip", "")).strip()
        if not ip:
            continue
        item = grouped.setdefault(ip, {"event_count": 0, "alert_count": 0, "cves": set(), "signatures": []})
        item["event_count"] += 1
        alert = event.get("alert")
        if isinstance(alert, dict):
            item["alert_count"] += 1
            signature = str(alert.get("signature", "")).strip()
            if signature and signature not in item["signatures"]:
                item["signatures"].append(signature)
        item["cves"].update(extract_cves(event))
    return grouped


def calculate_risk_score(cvss: float, vt_malicious: int, event_count: int, frequency_threshold: int) -> float:
    """Score 0-100: 40% CVSS, 35% VT detections, 25% log frequency."""
    frequency_threshold = max(1, frequency_threshold)
    cvss_factor = max(0.0, min(10.0, cvss)) / 10.0
    vt_factor = min(max(0, vt_malicious) / 5.0, 1.0)
    frequency_factor = min(max(0, event_count) / float(frequency_threshold), 1.0)
    return round(100.0 * (0.40 * cvss_factor + 0.35 * vt_factor + 0.25 * frequency_factor), 2)


def risk_level(score: float) -> str:
    if score >= 80:
        return "Критический"
    if score >= 60:
        return "Высокий"
    if score >= 30:
        return "Средний"
    return "Низкий"


def analyze_events(
    events: Sequence[Dict[str, Any]], intel: Dict[str, Dict[str, Any]],
    cvss_threshold: float = 7.0, frequency_threshold: int = 3,
    vt_results: Optional[Dict[str, Dict[str, Any]]] = None,
    vulners_results: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    grouped = aggregate_events(events)
    vt_results = vt_results or {}
    vulners_results = vulners_results or {}
    records: List[Dict[str, Any]] = []
    for ip, summary in sorted(grouped.items()):
        cve_records = [intel[cve] for cve in summary["cves"] if cve in intel]
        api_cve_records = [vulners_results[cve] for cve in summary["cves"] if cve in vulners_results]
        best_intel = max(cve_records + api_cve_records, key=get_cvss, default={})
        cvss = get_cvss(best_intel)
        vt_payload = vt_results.get(ip, {})
        vt_malicious = get_vt_malicious_count(vt_payload)
        suspicious = (
            summary["alert_count"] > 0
            or summary["event_count"] >= max(1, frequency_threshold)
            or cvss >= cvss_threshold
            or vt_malicious > 0
        )
        if not suspicious:
            continue
        score = calculate_risk_score(cvss, vt_malicious, summary["event_count"], frequency_threshold)
        level = risk_level(score)
        records.append({
            "ip": ip,
            "event_count": summary["event_count"],
            "alert_count": summary["alert_count"],
            "cves": sorted(summary["cves"]),
            "cvss": cvss,
            "vt_malicious": vt_malicious,
            "risk_score": score,
            "risk_level": level,
            "signatures": summary["signatures"],
            "vulnerability_title": str(best_intel.get("title", "")),
            "sources": ["Suricata logs"] + (["local vulnerability snapshot"] if cve_records else []) + (["Vulners API"] if api_cve_records else []) + (["VirusTotal API"] if vt_payload else []),
        })
    return records


def respond_to_threats(records: Sequence[Dict[str, Any]]) -> None:
    for record in records:
        level = record["risk_level"]
        if level == "Критический":
            LOGGER.critical("ИМИТАЦИЯ БЛОКИРОВКИ IP %s (risk=%s)", record["ip"], record["risk_score"])
        elif level == "Высокий":
            LOGGER.warning("УВЕДОМЛЕНИЕ: высокий риск для IP %s (risk=%s)", record["ip"], record["risk_score"])
        elif level == "Средний":
            LOGGER.warning("В журнал записана угроза среднего уровня: %s (risk=%s)", record["ip"], record["risk_score"])
        else:
            LOGGER.info("В журнал записана угроза низкого уровня: %s (risk=%s)", record["ip"], record["risk_score"])


def write_report(records: Sequence[Dict[str, Any]], output_dir: Path, report_format: str, issues: Sequence[str], sources: Sequence[str]) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()
    if report_format == "csv":
        report_path = output_dir / "threat_report.csv"
        fieldnames = ["ip", "event_count", "alert_count", "cves", "cvss", "vt_malicious", "risk_score", "risk_level", "signatures", "vulnerability_title", "sources"]
        with report_path.open("w", encoding="utf-8-sig", newline="") as output_file:
            writer = csv.DictWriter(output_file, fieldnames=fieldnames)
            writer.writeheader()
            for record in records:
                row = dict(record)
                for key in ("cves", "signatures", "sources"):
                    row[key] = json.dumps(row[key], ensure_ascii=False)
                writer.writerow(row)
        return report_path
    report_path = output_dir / "threat_report.json"
    payload = {
        "generated_at": generated_at,
        "sources": list(sources),
        "issues": list(issues),
        "threat_count": len(records),
        "threats": list(records),
    }
    with report_path.open("w", encoding="utf-8") as output_file:
        json.dump(payload, output_file, ensure_ascii=False, indent=2)
    return report_path


def create_charts(records: Sequence[Dict[str, Any]], output_dir: Path) -> List[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    generated: List[Path] = []
    frame = pd.DataFrame(list(records))
    by_ip_path = output_dir / "threats_by_ip.png"
    if not frame.empty:
        chart_data = frame.sort_values("event_count", ascending=False).head(5)
        plt.figure(figsize=(9, 5))
        plt.bar(chart_data["ip"].astype(str), chart_data["event_count"], color="#e76f51")
        plt.title("Топ-5 подозрительных IP по числу событий")
        plt.xlabel("IP-адрес")
        plt.ylabel("Количество событий")
        plt.xticks(rotation=25, ha="right")
        plt.tight_layout()
    else:
        plt.figure(figsize=(8, 4))
        plt.text(0.5, 0.5, "Угрозы не обнаружены", ha="center", va="center", fontsize=14)
        plt.axis("off")
        plt.title("Подозрительные IP")
    plt.savefig(by_ip_path, dpi=150)
    plt.close()
    generated.append(by_ip_path)

    risk_path = output_dir / "risk_distribution.png"
    counts = frame["risk_level"].value_counts().reindex(RISK_LEVELS, fill_value=0) if not frame.empty else pd.Series(0, index=RISK_LEVELS)
    plt.figure(figsize=(8, 5))
    colors = ["#2a9d8f", "#e9c46a", "#f4a261", "#e63946"]
    plt.bar(counts.index, counts.values, color=colors)
    plt.title("Распределение угроз по уровням риска")
    plt.xlabel("Уровень риска")
    plt.ylabel("Количество угроз")
    plt.tight_layout()
    plt.savefig(risk_path, dpi=150)
    plt.close()
    generated.append(risk_path)
    return generated


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Анализатор событий Suricata с обогащением данными threat-intel.")
    parser.add_argument("--config", default=str(BASE_DIR / "config.json"), help="Путь к JSON-файлу настроек")
    parser.add_argument("--log-file", help="Путь к Suricata eve.json (JSON Lines)")
    parser.add_argument("--intel-file", help="Путь к локальному снимку данных об уязвимостях")
    parser.add_argument("--cvss-threshold", type=float, help="Порог CVSS для выявления угрозы (0-10)")
    parser.add_argument("--frequency-threshold", type=int, help="Число событий для выявления частого трафика")
    parser.add_argument("--report-format", choices=("json", "csv"), default="json", help="Формат отчёта")
    parser.add_argument("--output-dir", help="Каталог для отчёта и графиков")
    parser.add_argument("--offline", action="store_true", help="Не обращаться к внешним API")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    config_path = Path(args.config).expanduser()
    if not config_path.is_absolute():
        config_path = Path.cwd() / config_path
    config = load_config(config_path)
    load_env_file(config_path.parent / ".env")

    log_path = resolve_path(args.log_file or str(config["log_file"]))
    intel_path = resolve_path(args.intel_file or str(config["intel_file"]))
    output_dir = resolve_path(args.output_dir or str(config["output_dir"]))
    cvss_threshold = args.cvss_threshold if args.cvss_threshold is not None else float(config["cvss_threshold"])
    frequency_threshold = args.frequency_threshold if args.frequency_threshold is not None else int(config["frequency_threshold"])
    timeout = max(1, int(config.get("request_timeout", 8)))
    if not 0 <= cvss_threshold <= 10:
        LOGGER.error("Порог CVSS должен быть от 0 до 10")
        return 2
    if frequency_threshold < 1:
        LOGGER.error("Порог частоты должен быть не меньше 1")
        return 2

    events, log_issues = load_suricata_logs(log_path)
    intel, intel_issues = load_vulnerability_intel(intel_path)
    grouped = aggregate_events(events)
    vt_results: Dict[str, Dict[str, Any]] = {}
    vulners_results: Dict[str, Dict[str, Any]] = {}
    vt_key = "" if args.offline else os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    vulners_key = "" if args.offline else os.getenv("VULNERS_API_KEY", "").strip()
    if vt_key:
        for ip in grouped:
            vt_results[ip] = fetch_virustotal_ip(ip, vt_key, str(config["vt_base_url"]), timeout)
    else:
        LOGGER.info("VirusTotal API отключён: задайте VIRUSTOTAL_API_KEY или используйте --offline")
    if vulners_key:
        cves = sorted({cve for summary in grouped.values() for cve in summary["cves"]})
        for cve in cves:
            result = fetch_vulners_cve(cve, vulners_key, str(config["vulners_url"]), timeout)
            if result:
                vulners_results[cve] = result
    else:
        LOGGER.info("Vulners API отключён: задайте VULNERS_API_KEY или используйте --offline")

    records = analyze_events(events, intel, cvss_threshold, frequency_threshold, vt_results, vulners_results)
    respond_to_threats(records)
    enabled_sources = ["Suricata JSON logs", "локальный снимок threat-intel"]
    if vt_key:
        enabled_sources.append("VirusTotal API")
    if vulners_key:
        enabled_sources.append("Vulners API")
    issues = log_issues + intel_issues
    report_path = write_report(records, output_dir, args.report_format, issues, enabled_sources)
    chart_paths = create_charts(records, output_dir)
    LOGGER.info("Анализ завершён: событий=%d, угроз=%d", len(events), len(records))
    LOGGER.info("Отчёт: %s", report_path)
    for chart_path in chart_paths:
        LOGGER.info("График: %s", chart_path)
    if issues:
        LOGGER.warning("Есть проблемы с источниками данных; анализ продолжен с доступными данными")
    return 0


if __name__ == "__main__":
    sys.exit(main())
