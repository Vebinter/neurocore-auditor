"""
Тестовый файл для проверки всех 9 правил Python AST Auditor (PY-001 — PY-009)
Этот файл содержит НАМЕРЕННЫЕ уязвимости для тестирования сканера.
НЕ ИСПОЛЬЗОВАТЬ В ПРОДАКШЕНЕ!
"""

import os
import pickle
import yaml
import subprocess
import hashlib
import sqlite3
import requests

# PY-001: Использование небезопасной функции eval()
user_input = "2+2"
result = eval(user_input)  # CRITICAL

# PY-002: Использование небезопасной функции exec()
code = "print('hello')"
exec(code)  # CRITICAL

# PY-003: Небезопасная десериализация pickle.loads()
data = b"\x80\x04\x95..."
obj = pickle.loads(data)  # HIGH

# PY-004: Небезопасный yaml.load() без SafeLoader
yaml_str = "key: value"
config = yaml.load(yaml_str)  # HIGH

# PY-005: Выполнение системной команды через os.system()
os.system("ls -la /etc")  # HIGH

# PY-006: Вызов subprocess с параметром shell=True
subprocess.run("rm -rf /", shell=True)  # HIGH
subprocess.call("echo test", shell=True)  # HIGH

# PY-007: SQL-инъекция через динамическую подстановку в execute()
conn = sqlite3.connect(":memory:")
cursor = conn.cursor()
uid = "1 OR 1=1"
cursor.execute(f"SELECT * FROM users WHERE id = {uid}")  # CRITICAL

# PY-008: Слабые криптографические хеши MD5 / SHA-1
weak_hash = hashlib.md5(b"password").hexdigest()  # MEDIUM

# PY-009: Отключение проверки SSL-сертификатов (verify=False)
resp = requests.get("https://example.com", verify=False)  # HIGH

# Дополнительно: захардкоженный пароль (ловит Secret Scanner)
DB_PASSWORD = "SuperSecretPass2026"
API_KEY = "sk-1234567890abcdef"

# Безопасные альтернативы (НЕ должны ловиться):
import ast
safe_result = ast.literal_eval("2+2")
safe_config = json.loads('{"key": "value"}') if False else {}
subprocess.run(["ls", "-la"], check=True)
cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))
strong_hash = hashlib.sha256(b"password").hexdigest()
safe_resp = requests.get("https://example.com", verify=True)
