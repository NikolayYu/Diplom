"""Загрузка SBOM в Dependency-Track: PUT /api/v1/bom, JSON с base64.

Использование: python upload_sbom.py <DT_URL> <имя_проекта> <файл_sbom> <версия>
Ключ API берётся из переменной окружения DT_API_KEY.
"""
import base64
import os
import sys
from pathlib import Path

import requests


def main() -> int:
    if len(sys.argv) != 5:
        print("Использование: python upload_sbom.py <DT_URL> <проект> <файл_sbom> <версия>")
        return 2
    dt_url, project, bom_path, version = sys.argv[1], sys.argv[2], Path(sys.argv[3]), sys.argv[4]

    payload = {
        "projectName": project,
        "projectVersion": version,
        "isLatest": True,
        "bom": base64.b64encode(bom_path.read_bytes()).decode("ascii"),
    }
    resp = requests.put(
        f"{dt_url}/api/v1/bom",
        headers={"X-Api-Key": os.environ.get("DT_API_KEY", "")},
        json=payload,
        timeout=60,
    )
    print(f"HTTP {resp.status_code}: {resp.text[:300]}")
    return 0 if resp.ok else 1


if __name__ == "__main__":
    sys.exit(main())
