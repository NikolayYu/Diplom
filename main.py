"""Типовое приложение на Python для тестирования конвейера SBOM.

Простой REST-сервис на Flask: хранилище заметок в памяти
и служебные маршруты, использующие все прямые зависимости.
Запуск: python app.py (порт и адрес — переменными окружения или по умолчанию).
"""

import base64
import io
import os

import dns.resolver
import idna
import requests
import yaml
from cryptography.fernet import Fernet
from flask import Flask, jsonify, request
from jinja2 import Template
from paramiko import RSAKey
from PIL import Image
from werkzeug.utils import secure_filename

app = Flask(__name__)

HOST = os.environ.get("APP_HOST", "127.0.0.1")
PORT = int(os.environ.get("APP_PORT", "5000"))
APP_NAME = os.environ.get("APP_NAME", "sbom-test-app")

_MEMO = []                        # хранилище заметок в памяти
_ENC_KEY = Fernet.generate_key()  # ключ шифрования для демо-маршрута


@app.route("/health")
def health():
    return jsonify(status="ok", app=APP_NAME)


@app.route("/notes", methods=["GET", "POST"])
def notes():
    if request.method == "POST":
        text = request.get_json(force=True).get("text", "")
        _MEMO.append({"id": len(_MEMO) + 1, "text": text})
        return jsonify(saved=True), 201
    return jsonify(notes=_MEMO)


@app.route("/report")
def report():
    """Отчёт по заметкам, отрисованный шаблоном Jinja2."""
    tpl = Template(
        "<h1>Отчёт</h1><ul>"
        "{% for n in notes %}<li>{{ n.text }}</li>{% endfor %}"
        "</ul>"
    )
    return tpl.render(notes=_MEMO)


@app.route("/domain")
def domain():
    """Кодирование интернационализированного домена (idna)."""
    name = request.args.get("name", "")
    return jsonify(punycode=idna.encode(name).decode())


@app.route("/fetch")
def fetch():
    """Получение внешнего ресурса (requests)."""
    url = request.args.get("url")
    if not url:
        return jsonify(error="укажите url"), 400
    resp = requests.get(url, timeout=5)
    return jsonify(status_code=resp.status_code, length=len(resp.content))


@app.route("/resolve/<host>")
def resolve(host):
    """DNS-запрос (dnspython)."""
    answers = dns.resolver.resolve(host, "A")
    return jsonify(addresses=[r.address for r in answers])


@app.route("/sign", methods=["POST"])
def sign():
    """Шифрование полезной нагрузки (cryptography) и RSA-ключ (paramiko)."""
    data = request.get_json(force=True)
    token = Fernet(_ENC_KEY).encrypt(data.get("payload", "").encode())
    key = RSAKey.generate(bits=2048)
    return jsonify(token=token.decode(), key_fingerprint=key.get_fingerprint())


@app.route("/image", methods=["POST"])
def image():
    """Сжатие загруженного изображения (Pillow) с безопасным именем (Werkzeug)."""
    f = request.files.get("file")
    if not f:
        return jsonify(error="файл не передан"), 400
    name = secure_filename(f.filename or "upload.png")
    img = Image.open(io.BytesIO(f.read()))
    img.thumbnail((256, 256))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return jsonify(file=name, preview=base64.b64encode(buf.getvalue()).decode())


if __name__ == "__main__":
    app.run(host=HOST, port=PORT)
