"""Композиционный анализ: снимок метрик проекта из Dependency-Track.

Использование: python dt_analysis.py <DT_URL> <проект> <версия> <файл_отчёта>
Ключ API берётся из переменной окружения DT_API_KEY.
Ждёт обновления метрик после загрузки SBOM и сохраняет отчёт в JSON.
"""
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests


def find_project(headers, dt_url: str, name: str, version: str):
    """Возвращает uuid проекта с точным совпадением имени и версии, либо None."""
    resp = requests.get(
        f"{dt_url}/api/v1/project",
        headers=headers,
        params={"name": name},
        timeout=60,
    )
    if resp.ok:
        for item in resp.json():
            if item.get("version") == version:
                return item["uuid"]
    return None


def parse_timestamp(value):
    """DT в разных версиях отдаёт время либо миллисекундами, либо ISO-строкой."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return value / 1000.0
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def main() -> int:
    if len(sys.argv) != 5:
        print("Использование: python dt_analysis.py <DT_URL> <проект> <версия> <файл_отчёта>")
        return 2
    dt_url, project, version, report_path = sys.argv[1], sys.argv[2], sys.argv[3], Path(sys.argv[4])
    headers = {"X-Api-Key": os.environ.get("DT_API_KEY", "")}

    uuid = find_project(headers, dt_url, project, version)
    if not uuid:
        print(f"Проект {project} {version} не найден в Dependency-Track. Сначала загрузите SBOM.")
        return 1

    print("Ожидание обновления метрик Dependency-Track...")
    deadline = time.time() + 90
    metrics = None
    first = True
    while time.time() < deadline:
        resp = requests.get(
            f"{dt_url}/api/v1/metrics/project/{uuid}/current",
            headers=headers,
            timeout=60,
        )
        if first:
            print(f"Первый опрос метрик: HTTP {resp.status_code}: {resp.text[:300]}")
            first = False
        if resp.ok:
            m = resp.json()
            ts = parse_timestamp(m.get("lastBomImport"))
            if ts and (time.time() - ts) < 600:      # загрузка SBOM была за последние 10 минут
                metrics = m
                break
            if not ts and m.get("lastBomImport"):
                print(f"Неизвестный формат lastBomImport: {m.get('lastBomImport')!r}")
        time.sleep(5)

    if metrics is None:
        print("Метрики не обновились за отведённое время (90 с).")
        print("Проверьте в DT: проект 1.1.22 открыт, SBOM загружен, метрики видны на вкладке Metrics?")
        return 1

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    risk = metrics.get("inheritedRiskScore", metrics.get("riskScore"))
    print(f"Композиционный анализ: уязвимостей {metrics.get('vulnerabilities')} "
          f"(критических {metrics.get('critical')}, высоких {metrics.get('high')}), "
          f"риск-скор {risk}")
    print(f"Отчёт сохранён: {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
