"""Программный оркестратор с двумя контурами: сборки (build) и выпуска (release).

Контуры описываются декларативно в orchestrator.yaml.
Запуск: python orchestrator.py build|release|all -v <версия>
"""

import argparse
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import yaml


class Orchestrator:
    def __init__(self, config_path: str):
        cfg_path = Path(config_path)
        if not cfg_path.exists():
            raise SystemExit(f"Файл конфигурации не найден: {cfg_path}")
        self.cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        self.artifacts = Path(self.cfg.get("artifacts_dir", "artifacts"))
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.log_file = Path(self.cfg.get("log_file", "logs/orchestrator.log"))
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self.variables = dict(self.cfg.get("variables", {}))

    # ---------- служебные методы ----------

    def log(self, message: str, level: str = "INFO") -> None:
        line = f"{datetime.now():%Y-%m-%d %H:%M:%S} [{level}] {message}"
        print(line, flush=True)
        with self.log_file.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    def substitute(self, text: str, version: str) -> str:
        replacements = {
            "{version}": version,
            "{artifacts_dir}": self.artifacts.as_posix(),
        }
        for key, value in self.variables.items():
            replacements["{" + key + "}"] = str(value)
        for old, new in replacements.items():
            text = text.replace(old, new)
        return os.path.expandvars(text)  # раскрывает %DT_API_KEY% и т.п.

    # ---------- исполнение ----------

    def run_step(self, step: dict, version: str) -> bool:
        name = step.get("name", "без имени")
        cmd = self.substitute(step["cmd"], version)
        cwd = step.get("cwd", ".")
        self.log(f"[RUN]   {name}")
        self.log(f"        команда: {cmd}")
        started = time.monotonic()
        process = subprocess.run(
            cmd, shell=True, cwd=cwd,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
        )
        duration = time.monotonic() - started
        if process.stdout:
            for line in process.stdout.splitlines():
                self.log(f"        {line}")
        if process.returncode == 0:
            self.log(f"[OK]    {name} ({duration:.1f} c)")
            return True
        self.log(f"[FAIL]  {name}: код возврата {process.returncode}", level="ERROR")
        return False

    def run_circuit(self, circuit_name: str, version: str) -> bool:
        circuit = self.cfg.get("circuits", {}).get(circuit_name)
        if circuit is None:
            raise SystemExit(f"Контур «{circuit_name}» не описан в конфигурации")
        self.log(f"===== КОНТУР {circuit_name.upper()} | версия {version} =====")
        results = {}
        for step in circuit:
            ok = self.run_step(step, version)
            name = step.get("name", "без имени")
            results[name] = "ok" if ok else "ОШИБКА"
            if not ok and not step.get("continue_on_error", False):
                self.print_summary(results)
                self.log(
                    f"Контур «{circuit_name}» прерван на шаге «{name}»",
                    level="ERROR",
                )
                return False
        self.print_summary(results)
        self.log(f"Контур «{circuit_name}» завершён успешно")
        return True

    def print_summary(self, results: dict) -> None:
        self.log("----- Итоги шагов -----")
        for name, status in results.items():
            self.log(f"        {status:7} {name}")


def main():
    parser = argparse.ArgumentParser(description="Оркестратор контуров сборки и выпуска")
    parser.add_argument("circuit", choices=["build", "release", "all"],
                        help="какой контур запустить (all = build, затем release)")
    parser.add_argument("-c", "--config", default="orchestrator.yaml")
    parser.add_argument("-v", "--version", default=None,
                        help="версия проекта, например 1.1.0")
    args = parser.parse_args()

    version = args.version or datetime.now().strftime("%Y.%m.%d.%H%M")
    orchestrator = Orchestrator(args.config)

    if args.circuit == "build":
        ok = orchestrator.run_circuit("build", version)
    elif args.circuit == "release":
        ok = orchestrator.run_circuit("release", version)
    else:
        ok = orchestrator.run_circuit("build", version)
        if ok:
            ok = orchestrator.run_circuit("release", version)

    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
