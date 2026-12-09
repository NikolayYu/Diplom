"""Загрузка SBOM в Dependency-Track через UUID проекта.

Использование: python upload_sbom.py <DT_URL> <имя_проекта> <файл_sbom> <версия>
Ключ API берётся из переменной окружения DT_API_KEY.
Если проекта с такой версией нет — сначала создаётся (POST, при отказе PUT).
"""
import base64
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
            if item.get("version") == version:
                return item["uuid"]
    return None


def main() -> int:
    if len(sys.argv) != 5:
        print("Использование: python upload_sbom.py <DT_URL> <проект> <файл_sbom> <версия>")
        return 2
    dt_url, project, bom_path, version = sys.argv[1], sys.argv[2], Path(sys.argv[3]), sys.argv[4]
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

    # 2. Загрузить SBOM по UUID проекта
    payload = {
        "project": uuid,
        "isLatest": True,
        "bom": base64.b64encode(bom_path.read_bytes()).decode("ascii"),
    }
    resp = requests.put(f"{dt_url}/api/v1/bom", headers=headers, json=payload, timeout=60)
    print(f"HTTP {resp.status_code}: {resp.text[:300]}")
    return 0 if resp.ok else 1


if __name__ == "__main__":
    sys.exit(main())
