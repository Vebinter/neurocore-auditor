# NeuroCore DevSecOps Auditor

**Локальный ИИ-аудитор кода и конфигураций для защиты от утечек секретов и уязвимостей.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

## 🎯 Что это?

NeuroCore Auditor — коробочное решение для локального аудита безопасности кода и конфигураций. **Все данные остаются на вашем сервере** — никаких утечек коммерческой тайны.

### Возможности:

- 🔍 **Secret Scanner** — находит захардкоженные пароли, API-ключи, токены, приватные ключи
- 🐳 **Dockerfile Auditor** — проверяет Dockerfile на небезопасные настройки
- 🌐 **Nginx Auditor** — проверяет конфигурацию Nginx на уязвимости
- 🐍 **Python AST Auditor** — глубокий анализ синтаксического дерева (9 правил `PY-001` — `PY-009`: `eval`, `exec`, `pickle`, `yaml.load`, `os.system`, `shell=True`, SQLi в `execute()`, MD5/SHA1, SSL `verify=False`)
- 🤖 **AI Analysis** (опционально) — локальная LLM (Ollama) для анализа находок
- 🔒 **100% локально** — никаких облаков, никаких утечек

## 🚀 Быстрый старт

### Установка

```bash
# Клонируем репозиторий
git clone https://github.com/Vebinter/neurocore-auditor.git
cd neurocore-auditor

# Создаём виртуальное окружение
python3 -m venv .venv
source .venv/bin/activate

# Устанавливаем зависимости
pip install -r requirements.txt
```

### Использование

```bash
# Сканирование директории
PYTHONPATH=. python3 software/auditor/cli/main.py --path /path/to/your/project

# Сканирование без AI-анализа (быстрее)
PYTHONPATH=. python3 software/auditor/cli/main.py --path /path/to/your/project --no-ai

# Сканирование Git diff (последние изменения)
PYTHONPATH=. python3 software/auditor/cli/main.py --git
```

### 📊 Пример отчёта

```
╭────────────────────────────────────────────────────────────╮
│ NeuroCore DevSecOps Auditor v0.3                           │
│ Гибридный статический и локальный ИИ-аудит                 │
╰────────────────────────────────────────────────────────────╯

🔴 CRITICAL: Password in URL
   Файл: app.py:1
   Строка: DB_URL = "postgres://admin:SuperSecret@10.0.0.15:5432/prod_db"
   Рекомендация: Используйте переменные окружения

🔴 HIGH: Telegram Bot Token
   Файл: app.py:2
   Строка: TELEGRAM_TOKEN = "123456789:ABCdef..."
   Рекомендация: Переместите в .env файл

🟡 MEDIUM: Container runs as root
   Файл: Dockerfile:2
   Рекомендация: USER appuser
```

## 🛡️ Правила сканирования

### Secrets (11 правил):
- AWS Access Keys
- GitHub/GitLab Tokens
- Telegram Bot Tokens
- Private Keys (RSA, SSH, PGP)
- Passwords in URLs
- Generic API Keys
- JWT Tokens
- Slack Tokens
- Database connection strings

### Dockerfile (6 правил):
- Запуск от root
- Использование `:latest` тега
- `curl | bash` паттерн
- `chmod 777`
- Отсутствие HEALTHCHECK
- Секреты в ENV

### Nginx (5 правил):
- Устаревшие SSL/TLS протоколы
- Weak ciphers
- Autoindex enabled
- Server tokens on
- Отсутствие HSTS

### Python AST (9 правил `PY-001` — `PY-009`):
- `PY-001`: `eval()` — CRITICAL
- `PY-002`: `exec()` — CRITICAL
- `PY-003`: `pickle.loads()` — HIGH
- `PY-004`: `yaml.load()` без SafeLoader — HIGH
- `PY-005`: `os.system()` — HIGH
- `PY-006`: `subprocess` с `shell=True` — HIGH
- `PY-007`: SQL-инъекция в `execute()` — CRITICAL
- `PY-008`: Слабые хеши MD5/SHA1 — MEDIUM
- `PY-009`: SSL `verify=False` — HIGH

## 🤖 AI Analysis (опционально)

Для включения AI-анализа установите Ollama:

```bash
# Установка Ollama
curl -fsSL https://ollama.ai/install.sh | sh

# Загрузка модели
ollama pull qwen2.5-coder:1.5b

# Запуск с AI
PYTHONPATH=. python3 software/auditor/cli/main.py --path /path/to/project
```

## 🔒 Безопасность

- ✅ Все данные обрабатываются локально
- ✅ Никаких облачных API (кроме опционального Ollama)
- ✅ Никаких телеметрии или отправки данных
- ✅ Open-source код — можете проверить сами

## 📈 Roadmap

- [ ] GitLab/GitFlic интеграция (webhooks)
- [ ] Web UI для отчётов
- [ ] Docker-образ для коробочного развёртывания
- [ ] Больше правил для Kubernetes, Terraform
- [ ] Интеграция с CI/CD

## 🤝 Contributing

Pull requests welcome! Для крупных изменений сначала откройте issue.

## 📄 License

MIT License — см. LICENSE

## ⚠️ Disclaimer

Это инструмент для разработчиков, а не сертифицированное средство защиты информации. Для compliance с ФСТЭК/ФСБ проконсультируйтесь с юристом.

---

Сделано с ❤️ для безопасной разработки
