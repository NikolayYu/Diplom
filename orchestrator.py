"""Программный оркестратор с двумя контурами: сборки (build) и выпуска (release).

Контуры описываются декларативно в orchestrator.yaml.
Запуск: python orchestrator.py build|release|all -v <версия>

Встроенные подсистемы оркестратора (шаги с ключом action:):
  inventory     — инвентаризация заимствованных компонентов из SBOM CycloneDX;
  policy_check  — принятие решения о выпуске по политике допустимости (policy.yaml).

Публикация тега управляется флагом publish_tag в конфигурации:
  true  — шаг «Публикация тега» выполняется (по умолчанию);
  false — шаги публикации (git push) пропускаются, релиз завершается
          после локального тегирования.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import yaml


def load_env(path: Path) -> int:
    """Читает файл .env и задаёт переменные окружения (не перезаписывая существующие)."""
    if not path.exists():
        return 0
    loaded = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.partition("=")
        name, value = name.strip(), value.strip().strip('"').strip("'")
        if name and name not in os.environ:
            os.environ[name] = value
            loaded += 1
    return loaded


class Orchestrator:
    def __init__(self, config_path: str, version: str):
        cfg_path = Path(config_path)
        if not cfg_path.exists():
            raise SystemExit(f"Файл конфигурации не найден: {cfg_path}")
        self.cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        self.artifacts = Path(self.cfg.get("artifacts_dir", "artifacts"))
        self.artifacts.mkdir(parents=True, exist_ok=True)
        log_template = self.cfg.get("log_file", "logs/orchestrator-{version}.log")
        self.log_file = Path(log_template.replace("{version}", version))
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self.variables = dict(self.cfg.get("variables", {}))
        self.export_dir = self.cfg.get("export_dir")
        self.publish_tag = bool(self.cfg.get("publish_tag", True))

    # ---------- служебные методы ----------

    def log(self, message: str, level: str = "INFO") -> None:
        line = f"{datetime.now():%Y-%m-%d %H:%M:%S} [{level}] {message}"
        print(line, flush=True)
        with self.log_file.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    def substitute(self, text: str, version: str) -> str:
        replacements = {
            "{version}": version,
            "{python}": sys.executable,
            "{artifacts_dir}": self.artifacts.as_posix(),
        }
        for key, value in self.variables.items():
            replacements["{" + key + "}"] = str(value)
        for old, new in replacements.items():
            text = text.replace(old, new)
        return os.path.expandvars(text)  # раскрывает %DT_API_KEY% и т.п.

    def copy_with_retry(self, src: Path, dst: Path, attempts: int = 3) -> bool:
        """Копирование с повторами: файл на Windows может быть занят антивирусом или индексатором."""
        for attempt in range(1, attempts + 1):
            try:
                shutil.copy2(src, dst)
                return True
            except PermissionError as err:
                if attempt == attempts:
                    self.log(f"        пропущен {src.name}: {err}", level="WARN")
                    return False
                time.sleep(1)
        return False

    def export_outputs(self) -> None:
        """Выгрузка артефактов и журналов в папку проекта (export_dir из конфига)."""
        if not self.export_dir:
            return
        dst = Path(self.export_dir)
        try:
            count = 0
            for src in (self.artifacts, self.log_file.parent):
                if not src.exists():
                    continue
                for item in src.rglob("*"):
                    if item.is_file():
                        target = dst / item
                        target.parent.mkdir(parents=True, exist_ok=True)
                        if self.copy_with_retry(item, target):
                            count += 1
            self.log(f"Выгрузка результатов в {dst}: скопировано файлов {count}")
        except OSError as err:
            self.log(f"Выгрузка результатов не удалась: {err}", level="WARN")

    # ---------- встроенные подсистемы ----------

    def run_builtin(self, step: dict, version: str) -> bool:
        name = step.get("name", "без имени")
        self.log(f"[RUN]   {name}")
        started = time.monotonic()
        actions = {
            "inventory": self.builtin_inventory,
            "policy_check": self.builtin_policy_check,
        }
        handler = actions.get(step.get("action"))
        if handler is None:
            self.log(f"        неизвестное встроенное действие «{step.get('action')}»",
                     level="ERROR")
            return False
        ok = handler(step, version)
        if ok:
            self.log(f"[OK]    {name} ({time.monotonic() - started:.1f} c)")
        else:
            self.log(f"[FAIL]  {name}", level="ERROR")
        return ok

    def builtin_inventory(self, step: dict, version: str) -> bool:
        """Подсистема инвентаризации: сводка заимствованных компонентов из SBOM."""
        sbom_path = Path(self.substitute(step["sbom"], version))
        if not sbom_path.exists():
            self.log(f"        SBOM не найден: {sbom_path}", level="ERROR")
            return False
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        components = sbom.get("components", [])
        self.log(f"        Инвентаризация заимствованных компонентов: {len(components)}")
        for comp in components:
            self.log(f"          - {comp.get('name')} {comp.get('version')} "
                     f"({comp.get('type', 'library')})")
        return True

    def builtin_policy_check(self, step: dict, version: str) -> bool:
        """Подсистема принятия решений: проверка отчёта анализа по политике допустимости.

        Нарушение политики -> False -> контур прерывается -> код возврата 1,
        конвейер останавливается, слияние блокируется защитой ветки.
        """
        policy_path = Path(self.substitute(step.get("policy", "policy.yaml"), version))
        report_path = Path(self.substitute(step["report"], version))
        if not policy_path.exists():
            self.log(f"        Файл политики не найден: {policy_path}", level="ERROR")
            return False
        if not report_path.exists():
            self.log(f"        Отчёт анализа не найден: {report_path} — "
                     f"сначала выполните контур build версии {version}", level="ERROR")
            return False
        policy = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
        metrics = json.loads(report_path.read_text(encoding="utf-8"))
        proof_path = Path(str(report_path) + ".proof.json")
        try:
            proof = json.loads(proof_path.read_text(encoding="utf-8"))
            if proof.get("status") != "COMPLETED" or proof.get("version") != version or proof.get("sha256") != hashlib.sha256(report_path.read_bytes()).hexdigest():
                raise ValueError("неверное подтверждение анализа")
        except (OSError, ValueError, TypeError):
            self.log("Отсутствует достоверное подтверждение завершения анализа; выпуск запрещён", level="ERROR")
            return False
        self.log(f"        Политика допустимости: {policy_path}")
        return self.evaluate_metrics(metrics, policy)

    def evaluate_metrics(self, metrics, policy):
        checks = [
            ("критических уязвимостей", ("critical",), "max_critical"),
            ("высоких уязвимостей", ("high",), "max_high"),
            ("средних уязвимостей", ("medium",), "max_medium"),
            ("риск-скор", ("inheritedRiskScore", "riskScore"), "max_risk"),
        ]
        violations = []
        for label, mkeys, pkey in checks:
            if pkey not in policy or not isinstance(policy[pkey], (int, float)) or isinstance(policy[pkey], bool):
                self.log(f"Отсутствует или некорректен порог {pkey}", level="ERROR")
                return False
            fact = None
            for mkey in mkeys:
                if metrics.get(mkey) is not None:
                    fact = metrics[mkey]
                    break
            limit = policy[pkey]
            if not isinstance(fact, (int, float)) or isinstance(fact, bool) or fact < 0 or fact != fact or limit < 0 or limit != limit:
                self.log(f"Отсутствует или некорректна метрика {label}", level="ERROR")
                return False
            ok = fact <= limit
            self.log(f"        {label}: {fact} (лимит {limit}) — "
                     f"{'соответствует' if ok else 'НАРУШЕНИЕ'}")
            if not ok:
                violations.append(f"{label} {fact} > {limit}")
        if violations:
            self.log("РЕШЕНИЕ: выпуск ЗАБЛОКИРОВАН — " + "; ".join(violations), level="ERROR")
            return False
        self.log("РЕШЕНИЕ: выпуск РАЗРЕШЁН — политика допустимости соблюдена")
        return True

    # ---------- исполнение ----------

    def run_step(self, step: dict, version: str) -> bool:
        name = step.get("name", "без имени")
        if "action" in step:                      # встроенная подсистема оркестратора
            return self.run_builtin(step, version)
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
        try:
            for step in circuit:
                name = step.get("name", "без имени")
                # публикация тега управляется флагом publish_tag (по умолчанию включена)
                if not self.publish_tag and "git push" in step.get("cmd", ""):
                    self.log(f"[SKIP]  {name}: публикация отключена (publish_tag: false)")
                    continue
                ok = self.run_step(step, version)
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
        finally:
            self.export_outputs()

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

    n_env = load_env(Path(__file__).parent / ".env")
    if n_env:
        print(f"Загружен файл .env: переменных {n_env}")

    version = args.version or datetime.now().strftime("%Y.%m.%d.%H%M")
    orchestrator = Orchestrator(args.config, version)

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
