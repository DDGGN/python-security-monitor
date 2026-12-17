# Автоматизированный мониторинг и реагирование на угрозы

Учебная программа на Python для анализа событий сетевой безопасности.

**Источники данных:** журнал Suricata в формате EVE JSON и API Vulners. Программа проверяет DNS-активность и предупреждения Suricata, оценивает CVE по CVSS, выводит предупреждения, поддерживает отправку уведомлений в Telegram и сохраняет отчёты.

## 1. Сбор данных

- `logs/eve.json` — искусственно подготовленный пример журнала Suricata. Каждая строка — отдельный JSON-объект. В файле есть DNS-запросы, DNS-ответ, предупреждения, событие flow и специально испорченная строка для проверки обработки ошибок.
- `watchlist.json` — список идентификаторов CVE для проверки через Vulners.
- `fixtures/vulners_demo.json` — **локальный учебный ответ**, имитирующий структуру ответа API. Это не выгрузка, полученная реальным запросом.

Для получения сведений из Vulners используется HTTP-запрос через библиотеку `requests` с ключом в заголовке `X-Api-Key`. Для каждого CVE также запрашивается запись `NVD:CVE-…`, доступная на бесплатной лицензии. Предпочитается оценка NVD, при её отсутствии проверяются обычный CVE и запись `CVELIST:CVE-…`. Поле `source_id` в отчёте показывает источник оценки; отсутствие оценки обозначается `score_missing`, а не нулевой серьёзностью.

## 2. Анализ

Используются `json` для чтения событий, `pandas` для группировки и подсчёта, `requests` для запроса к API, `matplotlib` для графика. Модуль `json` входит в стандартную библиотеку Python.

Правила анализа:

- **5 и более DNS-запросов с IP за календарную минуту** — подозрительная DNS-активность.
- Предупреждение Suricata с `severity` 1 или 2 — потенциально опасное событие.
- **CVSS от 7 баллов** — потенциально серьёзная уязвимость. При наличии используется CVSS v3, иначе основное поле CVSS из Vulners.

Пороги заданы константами в начале `monitor.py` и выбраны для учебного примера.

## 3. Реагирование

Скрипт выводит обнаруженные угрозы в консоль и сохраняет рекомендации в `alerts.txt`. Для частых DNS-запросов выводится сообщение об **имитации блокировки IP**. Реальная блокировка отсутствует.

В демонстрационном режиме программа имитирует отправку в Telegram. В режиме с аргументом `--telegram` и настроенными секретами делает реальный запрос к Telegram Bot API. Результат отражается в поле `telegram_status` отчёта.

## 4. Установка и запуск

Python 3.8+; для выполнения удобно использовать актуальную версию Python в Google Colab. Проверка выполнена на Python 3.12.

### Локально

```bash
git clone https://github.com/DDGGN/python-security-monitor.git
cd python-security-monitor
python -m pip install -r requirements.txt
python monitor.py --demo
```

Результаты создаются в папке `results/`. Демонстрация воспроизводима без сетевых запросов после установки зависимостей.

### Google Colab — демонстрационный режим

В новой ячейке:

```python
!git clone https://github.com/DDGGN/python-security-monitor.git
%cd python-security-monitor
!pip -q install -r requirements.txt
!python monitor.py --demo
```

Чтобы увидеть график прямо в Colab:

```python
from IPython.display import Image, display
display(Image(filename="results/chart.png"))
```

### Рабочий режим с Vulners и Telegram

1. Получить собственный API-ключ [Vulners](https://docs.vulners.com/docs/quickstart/authentication/). Доступ зависит от условий аккаунта и тарифа.
2. В Telegram создать бота через официальный [BotFather](https://t.me/BotFather), открыть чат с этим ботом и отправить `/start`. Нужны токен бота и ID своего чата.
3. В Colab открыть раздел **Secrets** (значок ключа), добавить `VULNERS_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` и разрешить доступ текущему ноутбуку. Не выводить секреты, не вставлять их в код и не загружать в GitHub.

Если ID чата ещё неизвестен, после отправки `/start` можно выполнить в личном Colab (после добавления токена в Secrets):

```python
from google.colab import userdata
import requests

token = userdata.get("TELEGRAM_BOT_TOKEN")
response = requests.get(f"https://api.telegram.org/bot{token}/getUpdates", timeout=15)
data = response.json()
if data.get("ok"):
    for update in data["result"]:
        if "message" in update:
            print(update["message"]["chat"]["id"])
```

Сохранить ID в Secrets. Не публиковать эту ячейку с приватным выводом.

Выполнить в Colab:

```python
import os
from google.colab import userdata

for name in ["VULNERS_API_KEY", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"]:
    os.environ[name] = userdata.get(name)

!python monitor.py --telegram --output results_live
```

Для одного Vulners, без реальной отправки в Telegram, достаточно задать `VULNERS_API_KEY` и выполнить `python monitor.py --output results_live`.

При успехе Vulners отчёт показывает `vulners.status = "live"`; при успешной отправке Telegram — `telegram_status = "sent"`. Без ключа статус Vulners — `not_configured`, при ошибке запроса — `unavailable` или `invalid_response`. Непроверенные CVE не считаются безопасными. Если Telegram не настроен или отправка не удалась, консольные предупреждения и отчёты всё равно сохраняются. Папка `results_live/` исключена из Git, чтобы случайно не публиковать реальные данные.

Реальные ключи не приложены. Запросы с авторизацией и отправка Telegram проверены автоматическими тестами с подменой HTTP-ответов, включая формат бесплатной лицензии Vulners. Дополнительно выполнен сквозной сетевой запуск в Google Colab (см. ниже).

## 5. Результаты демонстрации

| Показатель | Значение |
|---|---:|
| Обработано событий DNS-запросов и alert | 19 |
| Пропущено некорректных строк | 1 |
| Проигнорировано прочих событий | 2 |
| IP-адресов в анализе | 5 |
| Подозрительных IP | 2 |
| CVE выше порога 7 | 2 из 3 |
| Всего предупреждений | 4 |

IP `192.168.1.10` имеет 8 запросов за одну минуту (10 за весь журнал), а для `192.168.1.30` зафиксировано серьёзное предупреждение Suricata. Два CVE в тестовом ответе превысили порог CVSS. В отчёте указаны статусы `demo` и `simulated`.

![График: топ-5 IP по DNS-запросам за минуту](results/chart.png)

## Проверка с реальными API (17 декабря 2026 года)

В Google Colab выполнена команда:

```bash
python monitor.py --telegram --output results_live
```

Для анализа использован приложенный синтетический журнал Suricata; Vulners и Telegram подключены с настоящими учетными данными через переменные окружения.

| Показатель | Подтверждённый результат |
|---|---:|
| Обработано событий | 19 |
| Предупреждений по трафику | 2 |
| CVE-2023-6548 (Vulners) | CVSS 8,8 |
| CVE-2021-44228 (Vulners) | CVSS 10,0 |
| Всего предупреждений | 4 |
| Статус Vulners | `live` |
| Статус Telegram | `sent` |
| Автоматические тесты в Colab | 15 из 15 |

Получение сообщения с четырьмя предупреждениями в Telegram подтверждено. Программа сообщила об успешном сохранении отчётов. В репозитории оставлены воспроизводимые демонстрационные отчёты и PNG; результаты рабочего запуска сохраняются отдельно в `results_live/`. API-ключ, токен бота и идентификатор чата не публикуются.

## Файлы проекта

| Файл | Назначение |
|---|---|
| `monitor.py` | Сбор, анализ, реагирование, отчёты |
| `logs/eve.json` | Демонстрационный EVE JSON Suricata |
| `watchlist.json` | Список CVE для запроса |
| `fixtures/vulners_demo.json` | Учебный ответ API Vulners |
| `results/report.json` | Общая статистика, CVE, предупреждения, статусы |
| `results/report.csv` | Статистика по IP |
| `results/vulnerabilities.csv` | Таблица оценок CVE |
| `results/alerts.txt` | Предупреждения и рекомендации |
| `results/chart.png` | График |
| `demo_output.txt` | Пример вывода скрипта |
| `ОТЧЕТ.md` | Отчёт о выполненной практической работе |
| `tests/test_monitor.py` | Автоматические проверки |

Запуск тестов:

```bash
python -m unittest discover -s tests -v
```

## Ограничения

Учащённые DNS-запросы и алерты — индикаторы для дальнейшей проверки, не доказательство атаки. Порог DNS относится к отдельным календарным минутам, а не скользящему окну. CVSS характеризует серьёзность CVE, но не доказывает наличие уязвимого ПО в конкретной сети. Используются только синтетические логи и тестовый ответ; внешние запросы выполняются по явной команде без аргумента `--demo`. Реальных вирусов, сканирования и изменений настроек сети нет.

## Документация

- [Suricata: EVE JSON Format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html).
- [Vulners: Search API, Full data by id](https://docs.vulners.com/docs/api/search/) и [формат ответов](https://docs.vulners.com/docs/api/openapi/), [правила бесплатного доступа](https://vulners.com/blog/access_update_2025/).
- [Telegram Bot API: sendMessage](https://core.telegram.org/bots/api#sendmessage).
- [NVD: CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228); пример CVE-2023-6548 приведён в документации Vulners; [CVE-2023-35671](https://www.tenable.com/cve/CVE-2023-35671). Баллы демонстрационного файла сохранены как учебные примеры, не как результат текущего API-запроса.
