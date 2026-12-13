"""Загрузка SBOM в Dependency-Track через UUID проекта.

Использование: python upload_sbom.py <DT_URL> <имя_проекта> <файл_sbom> <версия>
Ключ API берётся из переменной окружения DT_API_KEY.
Если проекта с такой версией нет — сначала создаётся (POST, при отказе PUT).
"""
import base64
import json
import time
import os
import sys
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
            if item.get("name") == name and item.get("version") == version:
                return item["uuid"]
    return None


def main() -> int:
    if len(sys.argv) not in (5, 6):
        print("Использование: python upload_sbom.py <DT_URL> <проект> <файл_sbom> <версия>")
        return 2
    dt_url, project, bom_path, version = sys.argv[1], sys.argv[2], Path(sys.argv[3]), sys.argv[4]
    receipt_path = Path(sys.argv[5]) if len(sys.argv) == 6 else Path("artifacts") / f"upload-{version}.json"
    receipt_path.unlink(missing_ok=True)
    headers = {"X-Api-Key": os.environ.get("DT_API_KEY", "")}

    # 1. Найти или создать проект
    uuid = find_project(headers, dt_url, project, version)
    if uuid:
        print(f"Проект найден: {project} {version} (uuid {uuid})")
    else:
        resp = requests.post(
            f"{dt_url}/api/v1/project",
            headers=headers,
            json={"name": project, "version": version},
            timeout=60,
        )
        if resp.ok:
            uuid = resp.json().get("uuid") or find_project(headers, dt_url, project, version)
            print(f"Проект создан: {project} {version} (uuid {uuid})")
        else:
            # эта версия DT создаёт проекты через PUT
            resp = requests.put(
                f"{dt_url}/api/v1/project",
                headers=headers,
                json={"name": project, "version": version},
                timeout=60,
            )
            if resp.ok:
                uuid = find_project(headers, dt_url, project, version)
                print(f"Проект создан (PUT): {project} {version} (uuid {uuid})")
            else:
                print(f"Не удалось создать проект: HTTP {resp.status_code}: {resp.text[:300]}")
                return 1

    # Сохраняем предыдущую отметку: повторная загрузка той же версии не должна
    # принять старый анализ за новый, даже если локальные часы отличаются.
    project_response = requests.get(f"{dt_url}/api/v1/project/{uuid}", headers=headers, timeout=60)
    project_response.raise_for_status()
    previous_import_ms = project_response.json().get("lastBomImport") or 0

    # 2. Загрузить SBOM по UUID проекта
    payload = {
        "project": uuid,
        "isLatest": True,
        "bom": base64.b64encode(bom_path.read_bytes()).decode("ascii"),
    }
    upload_started_ms = int(time.time() * 1000)
    resp = requests.put(f"{dt_url}/api/v1/bom", headers=headers, json=payload, timeout=60)
    if not resp.ok:
        print(f"Ошибка загрузки SBOM: HTTP {resp.status_code}")
        return 1
    try:
        token = resp.json()["token"]
        if not isinstance(token, str) or not token: raise ValueError("empty token")
    except (ValueError, KeyError, TypeError):
        print("Ответ сервера не содержит токен обработки SBOM")
        return 1
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps({"token":token,"project_uuid":uuid,"project":project,"version":version,"upload_started_ms":upload_started_ms,"previous_import_ms":previous_import_ms}), encoding="utf-8")
    print(f"SBOM принят сервером; квитанция сохранена: {receipt_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
