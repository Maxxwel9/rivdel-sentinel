# RivDel Sentinel

**Modular Network Security Monitoring, Threat Intelligence and Vulnerability Assessment Platform**

RivDel Sentinel — модульная платформа мониторинга информационной безопасности на Python. Она анализирует сетевые события Suricata и Zeek, обнаруживает подозрительную активность, коррелирует события, проверяет репутацию IP-адресов и выполняет аудит обнаруженного программного обеспечения на известные уязвимости.

Проект объединяет два самостоятельных направления:

1. **Network Threat Intelligence** — анализ сетевой активности, корреляция Suricata и Zeek, проверка IP через AbuseIPDB и VirusTotal.
2. **Vulnerability Intelligence** — обработка Zeek Software Inventory, поиск уязвимостей через Vulners и оценка риска по хостам.

Результаты обеих веток попадают в общую систему отчётности. Сетевой риск и риск уязвимостей рассчитываются отдельно и не объединяются в одну оценку.

> Проект предоставляет пакетный анализ подготовленных логов и локальный просмотр сформированных отчётов. Это не система постоянного live-мониторинга.

---

## Возможности

- Импорт Suricata EVE JSON.
- Импорт Zeek Network JSON и TSV.
- Импорт Zeek Software Inventory JSON и TSV.
- Нормализация сетевых событий и наблюдений программного обеспечения.
- Обнаружение подозрительной активности по настраиваемым TOML-правилам.
- Корреляция Suricata ALERT и Zeek NETWORK_CONNECTION.
- Проверка репутации публичных IP через AbuseIPDB и VirusTotal.
- Поиск известных уязвимостей ПО через Vulners Smart Audit.
- Расчёт сетевого риска и отдельная оценка риска уязвимостей.
- Формирование инцидентов и аудита действий реагирования.
- Симуляция блокировки без изменения системного firewall.
- Экспорт результатов в JSON и CSV, построение PNG-диаграммы.
- Локальный Web Dashboard для просмотра отчётов.
- Обработка ошибок отдельных источников и внешних API.
- Автоматизированные тесты.

## Архитектура

RivDel Sentinel реализован как модульный монолит. Компоненты логически разделены, но выполняются в рамках одного приложения.

### Network Threat Intelligence

```text
Suricata EVE JSON ─┐
                  ├─> Ingestion ─> Normalization
Zeek JSON / TSV ──┘                    |
                                       v
                                   Detection
                                       |
                                       v
                                  Correlation
                                       |
                                       v
                          AbuseIPDB / VirusTotal
                                       |
                                       v
                                  Network Risk
                                       |
                                       v
                              Incident / Response
                                       |
                                       v
                                  Reporting
```

Корреляция учитывает направленный сетевой кортеж:

- Source IP;
- Destination IP;
- Source Port;
- Destination Port;
- Transport Protocol.

Дополнительно проверяется временное окно корреляции и Community ID, если он присутствует в обоих источниках. Корреляция не выполняется только по IP-адресу. Обратное направление потока в текущей версии не нормализуется.

### Vulnerability Intelligence

```text
Zeek Software Inventory
          |
          v
  Software Observation
          |
          v
      Vulners API
          |
          v
  Vulnerability Audit
          |
          v
    Host Assessment
          |
          v
   Vulnerability Risk
          |
          v
      Reporting
```

Для каждого программного наблюдения сохраняются доступные сведения о хосте, продукте, версии и метаданных. Vulners Smart Audit используется для сопоставления программного обеспечения с известными продуктами и поиска связанных уязвимостей.

---

## Модели оценки риска

В проекте используются две независимые модели.

### Network Risk

Сетевая модель учитывает четыре фактора:

| Фактор | Вес |
|---|---:|
| Suricata severity | 35% |
| Threat Intelligence | 35% |
| Zeek behavior | 20% |
| Repeat events | 10% |

Если фактор недоступен, он исключается из расчёта, а веса оставшихся доступных факторов нормализуются:

```text
normalized_weight = factor_weight / available_weight
contribution = factor_score * normalized_weight
risk_score = sum(contributions)
```

Повторяемость событий пока не реализована как полноценный независимый фактор и имеет статус `UNKNOWN`. Поэтому фактическая оценка рассчитывается по доступным факторам; неизвестные данные не трактуются как нулевой риск.

Для VirusTotal используется нормализованная оценка:

```text
(malicious + 0.5 * suspicious) / total_engines * 100
```

Если несколько провайдеров возвращают пригодные результаты, для фактора Threat Intelligence используется максимальная доступная оценка. Исходные метрики провайдеров сохраняются отдельно.

### Vulnerability Risk

Оценка выполняется отдельно для каждого хоста на основании результатов аудита его программного обеспечения.

```text
vulnerability_risk_score = max_cvss_score * 10
```

Например, CVSS 8.1 соответствует Risk Score 81.

- Если все компоненты успешно проверены и CVE с CVSS не обнаружены, оценка может быть равна нулю.
- Если данные неполные или у части найденных уязвимостей отсутствует CVSS, результат может иметь статус `PARTIAL`.
- Если нет достоверно проверенных компонентов или невозможно рассчитать оценку, результат остаётся `UNKNOWN`, а числовая оценка не формируется.

Отсутствие найденных CVE не гарантирует отсутствие любых уязвимостей: результат зависит от полноты инвентаризации, качества сопоставления и данных провайдера.

### Уровни риска

| Уровень | Диапазон |
|---|---:|
| LOW | 0–24 |
| MEDIUM | 25–49 |
| HIGH | 50–74 |
| CRITICAL | 75–100 |

Сетевой риск и риск уязвимостей не складываются в одну числовую оценку.

---

## Реагирование и инциденты

Для сетевых активностей предусмотрена следующая политика:

| Уровень риска | Действие |
|---|---|
| LOW | LOG |
| MEDIUM | REVIEW |
| HIGH | NOTIFY |
| CRITICAL | NOTIFY + SIMULATED_BLOCK |

Каждое действие формирует запись аудита. Инциденты содержат снимок оценки риска и ссылки на связанные события и результаты обнаружения.

Статусы инцидентов:

- `NEW`;
- `ACKNOWLEDGED`;
- `INVESTIGATING`;
- `RESOLVED`;
- `FALSE_POSITIVE`.

**Ограничения текущей реализации:**

- блокировка симулируется внутри приложения;
- системный firewall и сетевое оборудование не изменяются;
- внешние уведомления фактически не отправляются;
- `NOTIFY` является аудируемым действием;
- кандидаты на симуляцию блокировки задаются явно через CLI;
- проверяются допустимость IP, его публичность и allowlist;
- постоянное хранилище инцидентов между запусками пока не реализовано.

---

## Технологический стек

- Python 3.12;
- Pydantic 2 и pydantic-settings;
- HTTPX;
- FastAPI и Uvicorn;
- Jinja2;
- Matplotlib;
- pytest и pytest-cov;
- Ruff.

## Требования

- Python 3.12;
- pip;
- Linux, macOS или Windows;
- исходные логи Suricata и/или Zeek.

Для проверки репутации необходимы API-ключи AbuseIPDB и/или VirusTotal. Для аудита программного обеспечения нужен API-ключ Vulners. Внешние провайдеры можно включать независимо друг от друга.

---

## Установка

### Linux / macOS

```bash
git clone https://github.com/Maxxwel9/rivdel-sentinel.git
cd rivdel-sentinel

python3.12 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e ".[dev,web]"

cp .env.example .env
sentinel config-check
```

### Windows PowerShell

```powershell
git clone https://github.com/Maxxwel9/rivdel-sentinel.git
cd rivdel-sentinel

py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e ".[dev,web]"

Copy-Item .env.example .env
sentinel config-check
```

Если PowerShell блокирует активацию окружения, для текущего окна можно выполнить:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

---

## Конфигурация

Настройки задаются через `.env`. Файл `.env` предназначен для локальных параметров и секретов и не должен попадать в Git.

Основные параметры:

| Переменная | Назначение |
|---|---|
| `APP_NAME` | Название приложения |
| `APP_ENV` | Окружение |
| `LOG_LEVEL` | Уровень логирования |
| `CORRELATION_WINDOW_SECONDS` | Временное окно корреляции |
| `ABUSEIPDB_ENABLED` | Включение AbuseIPDB |
| `ABUSEIPDB_API_KEY` | API-ключ AbuseIPDB |
| `VIRUSTOTAL_ENABLED` | Включение VirusTotal |
| `VIRUSTOTAL_API_KEY` | API-ключ VirusTotal |
| `VULNERS_ENABLED` | Включение Vulners |
| `VULNERS_API_KEY` | API-ключ Vulners |
| `VULNERS_MIN_MATCH_CONFIDENCE` | Минимальная уверенность сопоставления ПО |

Для каждого провайдера также предусмотрены параметры тайм-аута, кэширования, ограничения параллельных запросов и обработки ограничений частоты запросов.

Пример конфигурации без включённых внешних API:

```dotenv
APP_NAME="RivDel Sentinel"
APP_ENV=development
LOG_LEVEL=INFO
CORRELATION_WINDOW_SECONDS=300

ABUSEIPDB_ENABLED=false
ABUSEIPDB_API_KEY=

VIRUSTOTAL_ENABLED=false
VIRUSTOTAL_API_KEY=

VULNERS_ENABLED=false
VULNERS_API_KEY=
VULNERS_MIN_MATCH_CONFIDENCE=70
```

Чтобы включить провайдера, установите соответствующий `*_ENABLED=true` и укажите действительный ключ. Не публикуйте `.env`, API-ключи и другие секреты в GitHub или отчётах.

Проверка конфигурации:

```bash
sentinel config-check
```

---

## Использование CLI

Посмотреть доступные команды:

```bash
sentinel --help
sentinel analyze --help
```

### Анализ Suricata

```bash
sentinel analyze \
  --suricata /path/to/eve.json
```

### Анализ Zeek

```bash
sentinel analyze \
  --zeek-json /path/to/conn.json
```

Для TSV:

```bash
sentinel analyze \
  --zeek-tsv /path/to/conn.log
```

### Совместный анализ Suricata и Zeek

```bash
sentinel analyze \
  --suricata /path/to/eve.json \
  --zeek-json /path/to/conn.json
```

### Анализ инвентаризации программного обеспечения

JSON:

```bash
sentinel analyze \
  --zeek-software-json /path/to/software.json
```

TSV:

```bash
sentinel analyze \
  --zeek-software-tsv /path/to/software.log
```

### Совместный анализ сети и программного обеспечения

```bash
sentinel analyze \
  --suricata /path/to/eve.json \
  --zeek-json /path/to/conn.json \
  --zeek-software-json /path/to/software.json \
  --rules config/rules.toml \
  --output-dir reports \
  --output-prefix investigation-001
```

Аргументы источников можно указывать повторно для обработки нескольких файлов одного типа.

### Собственные правила

```bash
sentinel analyze \
  --suricata /path/to/eve.json \
  --rules config/rules.toml
```

### Симуляция блокировки

```bash
sentinel analyze \
  --suricata /path/to/eve.json \
  --zeek-json /path/to/conn.json \
  --block-candidate 8.8.8.8 \
  --actor analyst
```

`--block-candidate` передаёт адрес симулятору реагирования. Реальная блокировка IP не выполняется.

### Параметры отчётов

```bash
sentinel analyze \
  --suricata /path/to/eve.json \
  --output-dir ./reports \
  --output-prefix investigation-001
```

Каталог и префикс отчётов настраиваются через `--output-dir` и `--output-prefix`.

Дополнительные параметры анализа и отчётности:

- `--min-cvss SCORE` — минимальный CVSS для включения уязвимости в оценку риска хоста (от 0.0 до 10.0; по умолчанию 0.0). Уязвимости с неизвестным CVSS не отбрасываются.
- `--report-format {json,csv,both}` — выбор формата структурированного отчёта. PNG-график формируется всегда.

При выборе `json` или `csv` второй структурированный формат не создаётся. Значение `both` формирует оба формата.

---

## Проверка внешних API на собственных ключах

Демонстрационный набор предназначен для проверки pipeline и не использует реальные адреса узлов сети. IP-адреса в нём относятся к специальным диапазонам документации, поэтому такой набор не подходит для проверки репутации реальных IP через AbuseIPDB и VirusTotal.

Для проверки интеграций:

1. Создайте локальный `.env` из `.env.example`.
2. Внесите собственные API-ключи.
3. Включите только те провайдеры, которые хотите проверить.
4. Запустите анализ на собственных логах, к которым у вас есть разрешённый доступ.

Пример настроек:

```dotenv
ABUSEIPDB_ENABLED=true
ABUSEIPDB_API_KEY=your_abuseipdb_key

VIRUSTOTAL_ENABLED=true
VIRUSTOTAL_API_KEY=your_virustotal_key

VULNERS_ENABLED=true
VULNERS_API_KEY=your_vulners_key
```

Запуск на собственных данных:

```bash
sentinel analyze \
  --suricata /path/to/eve.json \
  --zeek-json /path/to/conn.json \
  --zeek-software-json /path/to/software.json \
  --rules config/rules.toml \
  --output-dir reports \
  --output-prefix api-check
```

Для проверки AbuseIPDB и VirusTotal в логах должны присутствовать публичные IP-адреса. Для Vulnerability Intelligence необходима инвентаризация ПО с определяемыми названиями продуктов и версиями.

После выполнения проверьте JSON- и CSV-отчёты. Результат `UNKNOWN` означает, что достоверная оценка не была получена; его нельзя трактовать как подтверждение отсутствия угроз или уязвимостей.

Доступность результатов зависит от корректности ключей, тарифных ограничений и ответов внешних провайдеров. Не передавайте преподавателю или другим лицам свои API-ключи.

### Прямая проверка внешних API

Для проверки интеграций без подготовки логов предусмотрена команда `sentinel api-check`:

```bash
sentinel api-check \
  --ip 8.8.8.8 \
  --software-name "Apache httpd" \
  --software-version 2.4.49
```

Параметры:

- `--ip` — IP-адрес для проверки репутации через AbuseIPDB и VirusTotal;
- `--software-name` — название программного продукта для поиска уязвимостей;
- `--software-version` — версия программного продукта для сопоставления с Vulners.

Проверяются только включённые в конфигурации провайдеры. Отключённые отмечаются как `SKIPPED`. Команда выводит статусы и доступные метрики проверок, а для Vulners — найденные уязвимости.

`NO_DATA` и `NO_MATCH` являются допустимыми результатами: они не означают ошибку подключения. Статус `UNKNOWN` или ошибка провайдера приводят к ненулевому коду завершения. Если все провайдеры отключены, команда также завершается с ошибкой.

Пример использует публичный IP и Apache httpd 2.4.49. Для проверки собственных систем используйте адреса и версии ПО, на анализ которых у вас есть разрешение.

---

### Просмотр API-обогащённого отчёта в Web Dashboard

Команда `sentinel api-check` предназначена только для диагностики доступности внешних API. Она выводит результаты в терминал, но **не создаёт отчёт и не обновляет Web Dashboard**.

Чтобы получить отчёт с результатами внешнего обогащения, необходимо запустить `sentinel analyze` с включёнными API-провайдерами.

**1. Настройте `.env`.**

Для демонстрационного набора включите Vulners:

```dotenv
VULNERS_ENABLED=true
VULNERS_API_KEY=your_vulners_key

ABUSEIPDB_ENABLED=false
VIRUSTOTAL_ENABLED=false
```

**2. Сгенерируйте демонстрационные данные (если ещё не сделали этого).**

```bash
python examples/demo/generate_demo.py
```

**3. Запустите анализ с API-обогащением.**

```bash
sentinel analyze \
  --suricata examples/demo/suricata-eve.json \
  --zeek-json examples/demo/zeek-conn.json \
  --zeek-software-json examples/demo/zeek-software.json \
  --rules config/rules.toml \
  --output-dir reports \
  --block-candidate 8.8.8.8 \
  --output-prefix rivdel-api-demo
```

В результате будет создан отдельный отчёт:

- `reports/rivdel-api-demo.json`;
- `reports/rivdel-api-demo.csv`;
- `reports/rivdel-api-demo-risk.png`.

При включённом Vulners результаты аудита обнаруженного программного обеспечения будут добавлены в JSON-отчёт.

**4. Откройте Web Dashboard.**

```bash
sentinel web
```

Перейдите в браузере по адресу `http://127.0.0.1:8765` и выберите отчёт `rivdel-api-demo`.

В Dashboard будут доступны результаты анализа и API-обогащения, включая разделы Vulnerability Intelligence и Vulnerability Assessment.

**Важно:** Web Dashboard отображает уже сформированные отчёты и самостоятельно не запускает API-проверки. Для обновления результатов сначала необходимо повторно выполнить `sentinel analyze`. Для проверки AbuseIPDB и VirusTotal используйте собственные логи с публичными IP-адресами и включёнными соответствующими провайдерами.

---

## Демонстрационный запуск

В репозитории есть готовый набор синтетических данных. Для него не нужны API-ключи, установленная Suricata или работающий сетевой сенсор.

### 1. Генерация данных

```bash
python examples/demo/generate_demo.py
```

Генерируются:

- `suricata-eve.json`;
- `zeek-conn.json`;
- `zeek-software.json`.

### 2. Запуск анализа

```bash
env \
  ABUSEIPDB_ENABLED=false \
  VIRUSTOTAL_ENABLED=false \
  VULNERS_ENABLED=false \
  sentinel analyze \
    --suricata examples/demo/suricata-eve.json \
    --zeek-json examples/demo/zeek-conn.json \
    --zeek-software-json examples/demo/zeek-software.json \
    --rules config/rules.toml \
    --output-dir reports \
    --block-candidate 8.8.8.8 \
    --output-prefix rivdel-demo
```

Для Windows PowerShell используйте:

```powershell
$previousEnv = @{}
$envNames = @(
    "ABUSEIPDB_ENABLED",
    "VIRUSTOTAL_ENABLED",
    "VULNERS_ENABLED"
)

foreach ($name in $envNames) {
    $previousEnv[$name] = [Environment]::GetEnvironmentVariable($name, "Process")
    [Environment]::SetEnvironmentVariable($name, "false", "Process")
}

try {
    $sentinelArgs = @(
        "--suricata", "examples/demo/suricata-eve.json",
        "--zeek-json", "examples/demo/zeek-conn.json",
        "--zeek-software-json", "examples/demo/zeek-software.json",
        "--rules", "config/rules.toml",
        "--output-dir", "reports",
        "--block-candidate", "8.8.8.8",
        "--output-prefix", "rivdel-demo"
    )

    sentinel analyze @sentinelArgs
} finally {
    foreach ($name in $envNames) {
        [Environment]::SetEnvironmentVariable($name, $previousEnv[$name], "Process")
    }
}
```

В актуальной демонстрации обрабатываются 113 синтетических событий и 5 наблюдений программного обеспечения. Результат включает:

- 7 Detection Findings;
- 5 коррелированных сетевых активностей и 2 поведенческие активности Zeek;
- 7 оценённых активностей и 7 созданных инцидентов;
- 7 записей реагирования;
- распределение сетевого риска: 1 LOW, 2 MEDIUM, 3 HIGH и 1 CRITICAL;
- 3 оценки инвентаризации ПО по хостам.

Часть событий не связывается с отдельными инцидентами: поведенческие события Zeek агрегируются в самостоятельные активности. В демонстрационном запуске 71 событие остаётся некоррелированным.

Параметр `--block-candidate 8.8.8.8` демонстрирует реакцию `simulated_block`: адрес добавляется в имитационный список блокировки. Системный firewall при этом не изменяется, реальная блокировка не выполняется.

Внешние провайдеры AbuseIPDB, VirusTotal и Vulners отключены. Поэтому результаты Threat Intelligence и Vulnerability Intelligence имеют статус `UNKNOWN`. Нулевое количество подтверждённых уязвимостей в этом запуске не означает, что уязвимостей нет: проверка Vulners не выполнялась.

### 3. Опубликованные результаты

Готовые результаты демонстрационного анализа доступны в репозитории:

- [Полный JSON-отчёт](reports/rivdel-demo.json)
- [CSV-отчёт](reports/rivdel-demo.csv)
- [PNG-график распределения сетевых рисков](reports/rivdel-demo-risk.png)

![График распределения сетевых рисков](reports/rivdel-demo-risk.png)

### 4. Web Dashboard

```bash
sentinel web
```

Откройте в браузере:

http://127.0.0.1:8765

Выберите отчёт `rivdel-demo`.

---

## Web Dashboard

Web Dashboard предназначен для локального просмотра уже сформированных JSON-отчётов.

Запуск:

```bash
sentinel web
```

По умолчанию панель доступна по адресу `http://127.0.0.1:8765`. Можно указать собственный адрес и порт:

```bash
sentinel web --host 127.0.0.1 --port 9000
```

Возможности:

- просмотр доступных отчётов;
- просмотр сводных показателей;
- просмотр сетевых активностей и оценок риска;
- просмотр результатов аудита программного обеспечения;
- скачивание JSON и CSV;
- просмотр и скачивание PNG-диаграммы.

Dashboard не выполняет постоянный live-мониторинг логов. Доступные результаты определяются наличием файлов отчётов; отдельная база истории запусков в рабочем pipeline пока не реализована.

---

## Отчётность

После анализа формируются три файла:

```text
reports/
├── sentinel-report.json
├── sentinel-report.csv
└── sentinel-report-risk.png
```

Имя файлов задаётся параметром `--output-prefix`.

### JSON

Полный структурированный результат анализа, включая:

- нормализованные сетевые события;
- Detection Findings;
- коррелированные активности;
- результаты Threat Intelligence;
- оценки сетевого риска;
- инциденты и аудит реагирования;
- наблюдения программного обеспечения;
- результаты аудита Vulners;
- оценки риска уязвимостей по хостам.

### CSV

Табличное представление результатов. Используются отдельные типы записей:

- `network_activity` — сетевые активности;
- `software_audit` — результаты проверки программного обеспечения.

### PNG

Диаграмма распределения сетевых активностей по уровням сетевого риска. Оценки уязвимостей в эту диаграмму не включаются.

---

## Тестирование и качество кода

Запуск тестов:

```bash
pytest -q
```

Проверка стиля:

```bash
ruff check .
```

Проверка форматирования:

```bash
ruff format --check .
```

Дополнительные проверки:

```bash
pytest --cov=sentinel --cov-report=term-missing
bandit -r src
pip-audit
```

Тесты охватывают парсинг Suricata и Zeek, обработку некорректных данных, корреляцию, обнаружение, расчёт риска, работу внешних API и обработку их ошибок, аудит Vulners, pipeline, JSON/CSV/PNG и Web Dashboard.

Последняя проверка проекта перед публикацией демонстрационных отчётов:

- `ruff check .` — успешно;
- `python -m compileall -q src tests` — успешно;
- `pytest -q` — 470 тестов пройдены.

---

## Выполнение задания повышенной сложности

### Блок A. Корреляция и оценка риска

| Требование | Реализация |
|---|---|
| Корреляция нескольких источников | Сопоставление Suricata и Zeek |
| Не менее двух факторов риска | Используются доступные факторы Suricata, Threat Intelligence и Zeek behavior |
| Четыре уровня риска | LOW, MEDIUM, HIGH, CRITICAL |
| Разные действия реагирования | LOG, REVIEW, NOTIFY, SIMULATED_BLOCK |
| Риск и уровень в отчёте | Сохраняются в JSON и CSV |
| Визуализация | PNG-диаграмма распределения сетевого риска |

Примечание: Repeat events входит в модель с весом 10%, но полноценный расчёт этого фактора пока не реализован; он помечается как `UNKNOWN` и исключается из расчёта.

### Блок B. Конфигурация, CLI, устойчивость и тесты

| Требование | Реализация |
|---|---|
| Настройки вне исходного кода | `.env`, `.env.example`, pydantic-settings |
| Секреты не публикуются | `.env` исключён из Git |
| CLI для путей к логам | Реализовано |
| CLI для CVSS-порога | Реализован аргумент `--min-cvss` (0–10) |
| CLI для выбора формата отчёта | Реализован аргумент `--report-format` (`json`, `csv`, `both`); PNG формируется всегда |
| Обработка ошибок API | Обрабатываются сетевые ошибки, тайм-ауты, некорректные ответы и HTTP 429 |
| Продолжение при проблемах источников | Ошибки отдельных файлов и источников обрабатываются отдельно |
| Логирование | Настраивается через `LOG_LEVEL` |
| Автоматизированные тесты | Pytest; последняя проверка — 470 пройденных тестов |

---

## Текущие ограничения

- Набор правил обнаружения ограничен реализованными TOML-правилами.
- Корреляция поддерживает конкретную пару Suricata ALERT и Zeek NETWORK_CONNECTION.
- Обратное направление сетевого потока пока не нормализуется.
- Повторяемость событий пока не предоставляет полноценный независимый фактор оценки риска.
- Анализ уязвимостей зависит от качества инвентаризации ПО и результатов сопоставления Vulners.
- Отсутствие найденных CVE не гарантирует отсутствие уязвимостей.
- Оценка риска уязвимостей основана на максимальном доступном CVSS и не является полной моделью эксплуатационного риска.
- Реальное воздействие на firewall и сетевую инфраструктуру не реализовано.
- Внешняя отправка уведомлений не реализована.
- Постоянное хранилище инцидентов и результатов анализа ещё не интегрировано в рабочий pipeline.
- Web Dashboard отображает существующие отчёты, но не обеспечивает live-мониторинг.
- `api-check` проверяет доступность настроенных внешних API, но не заменяет полноценный анализ логов через `sentinel analyze`.

## Безопасность

- Не используйте реальные API-ключи в тестовых данных.
- Не коммитьте `.env`.
- Не публикуйте секреты в GitHub и отчётах.
- Не запускайте анализ на данных, к которым у вас нет разрешённого доступа.
- Симулированная блокировка не заменяет полноценную процедуру реагирования на инциденты.
- Перед использованием в реальной инфраструктуре необходимы дополнительные проверки, аудит и тестирование.

---

RivDel Sentinel — учебно-практический проект, демонстрирующий интеграцию сетевого мониторинга, Threat Intelligence, Vulnerability Intelligence, корреляции событий, оценки рисков и формирования результатов анализа на Python.
