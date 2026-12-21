# SCA orchestrator

CI builds an isolated Python environment, inventories installed packages using Syft, checks SBOM coverage, and uploads CycloneDX to Dependency-Track. Dependency-Track 4.14 is polled until the uploaded project's BOM import timestamp is followed by a vulnerability analysis and by a metrics measurement; metrics are cross-checked against unsuppressed findings. If any condition is missing or times out, release is blocked. Results reflect the available analyzers and vulnerability data; source freshness and individual analyzer errors need separate monitoring. The runner and server clocks should be synchronized.

Set `DT_API_KEY` as a GitHub Actions secret and configure `DT_URL` in orchestrator.yaml. On Windows install Python 3.12, Git, Syft, PyYAML and requests; run `python orchestrator.py build -v VERSION` followed by `python orchestrator.py release -v VERSION`. The build recreates `.venv-sca` with `venv --clear`; do not store personal files there. GitHub CI runs a negative medium-severity policy check on real data when at least one medium finding is present and then applies the normal policy. No API credentials are stored in the repository. The uploaded CycloneDX lists installed components, but graph edges are not verified.

# Реестр компонентов и рисков

Приложение хранит компоненты, обнаружения и решения по ним в локальной базе SQLite. Можно искать компоненты, добавлять записи, изменять статус риска с обязательным обоснованием при закрытии или принятии и выгружать данные в JSON. Ввод выполняется вручную: приложение не является интерфейсом Dependency-Track и не принимает автоматических решений о выпуске.

Запуск: `python -m pip install -r requirements.txt`, затем `python main.py`. Открыть http://127.0.0.1:5000. Данные находятся в `instance/register.sqlite3`; каталог `instance` исключён из Git. Остановить сервер: Ctrl+C. При необходимости порт задаётся переменной `APP_PORT`.

Приложение рассчитано на локальное использование одним пользователем. Учётные записи и разграничение доступа не реализованы; не публикуйте его в сеть. При смене статуса «Устранён» или «Риск принят» требуется текстовое обоснование. Для проверки: `python -m unittest -v test_app test_sca`.
