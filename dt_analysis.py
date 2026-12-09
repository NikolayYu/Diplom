"""Композиционный анализ: снимок метрик проекта из Dependency-Track.

Использование: python dt_analysis.py <DT_URL> <проект> <версия> <файл_отчёта>
Ключ API берётся из переменной окружения DT_API_KEY.
Ждёт стабилизации метрик после загрузки SBOM и сохраняет отчёт в JSON.
"""
import json
import os
import sys
import time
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
        try:
            items = resp.json()
        except ValueError:
            items = []
        for item in items:
            if item.get("version") == version:
                return item["uuid"]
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

    print("Ожидание стабилизации метрик Dependency-Track...")
    deadline = time.time() + 180
    metrics = None
    prev = None
    stable_since = None
    while time.time() < deadline:
        resp = requests.get(
            f"{dt_url}/api/v1/metrics/project/{uuid}/current",
            headers=headers,
            timeout=60,
        )
        if resp.ok:
            try:
                m = resp.json()
            except ValueError:
                m = None          # пустое тело (204) или не-JSON — метрик ещё нет
            if isinstance(m, dict) and m:
                if m == prev:
                    if stable_since and time.time() - stable_since >= 15:
                        metrics = m          # цифры не меняются 15 секунд — анализ завершён
                        break
                    stable_since = stable_since or time.time()
                else:
                    stable_since = None
                prev = m
        time.sleep(5)

    if metrics is None:
        print("Метрики не стабилизировались за отведённое время (180 с).")
        return 1

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    risk = metrics.get("inheritedRiskScore", metrics.get("riskScore"))
    print(f"Композиционный анализ: уязвимостей {metrics.get('vulnerabilities')} "
          f"(критических {metrics.get('critical')}, высоких {metrics.get('high')}, "
          f"средних {metrics.get('medium')}), риск-скор {risk}")
    print(f"Отчёт сохранён: {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
