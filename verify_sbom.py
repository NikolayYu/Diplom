"""Проверка соответствия SBOM фактически установленному окружению Python."""
import importlib.metadata as md
import json
import re
import sys
from pathlib import Path

def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()

def main():
    sbom = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    installed = {(norm(d.metadata["Name"]), d.version) for d in md.distributions() if d.metadata.get("Name")}
    found = {(norm(c.get("name", "")), c.get("version")) for c in sbom.get("components", []) if c.get("purl", "").startswith("pkg:pypi/")}
    missing = sorted(installed - found)
    result = {"installed_count": len(installed), "matched_count": len(installed - set(missing)), "missing": [{"name": n, "version": v} for n, v in missing], "installed": [{"name": n, "version": v} for n, v in sorted(installed)]}
    Path(sys.argv[2]).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Проверено установленных пакетов: {len(installed)}; найдено в SBOM: {result['matched_count']}; отсутствует: {len(missing)}")
    for name, version in missing: print(f"ОТСУТСТВУЕТ: {name} {version}")
    return bool(missing) or not installed

if __name__ == "__main__":
    sys.exit(main())
