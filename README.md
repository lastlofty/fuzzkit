# Fuzzkit

**Фаззинг Python-проектов под ключ: `init → run → triage → CI`.**

Fuzzkit — это CLI и локальный инструмент, который превращает любой Python-репозиторий в цель для coverage-guided фаззинга за одну команду. Он находит функции-кандидаты, сам генерирует harness'ы для [Atheris](https://github.com/google/atheris), запускает фаззинг в изолированном Docker-окружении, дедуплицирует и минимизирует краши, а затем превращает находки в понятный отчёт и регрессионную проверку для CI.

> **Статус:** MVP реализован — `init → run → triage → report → repro → ci → dashboard` работают, включая Docker-песочницу, дедупликацию, delta-debugging минимизацию, Markdown/HTML/SARIF-отчёты, `async`-цели, фаззинг HTTP-приложений FastAPI/Starlette (ASGI) и Flask (WSGI), GitHub Code Scanning, комментарии в PR, composite GitHub Action и офлайн-дашборд с историей запусков. Открытыми остаются подтверждённые находки в реальных open-source библиотеках и адаптеры для других языков (см. дорожную карту).

---

## Установка и быстрый старт

Требования: Python 3.12+ и (для изолированного запуска) Docker с запущенным демоном.

```bash
git clone https://github.com/lastlofty/fuzzkit.git
cd fuzzkit
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"          # или: uv pip install -e ".[dev]"
fuzzkit --version
```

Попробовать на демо-репозитории с тремя намеренно посаженными багами:

```bash
cd examples/vulnerable-parser
fuzzkit init                          # уже выполнено в репозитории; --force пересоберёт конфиг и harness'ы
fuzzkit run --time 1m --workers 2     # Docker-бэкенд выбирается автоматически
fuzzkit report                        # .fuzzkit/runs/<run-id>/report.{md,html,sarif}
fuzzkit dashboard                     # .fuzzkit/dashboard.html — история запусков и известные краши
fuzzkit repro <crash-id>              # повторить конкретный краш
fuzzkit ci                            # быстрая регрессия по сохранённому корпусу и крашам
```

Для собственного проекта:

```bash
cd my-project
fuzzkit init                          # найти цели, создать fuzzkit.yaml, harness'ы и seed'ы
# просмотреть fuzzkit.yaml и .fuzzkit/targets/*.py, при необходимости поправить
fuzzkit run --time 10m --workers 4
fuzzkit report --format all --output ./fuzz-report   # md + html + sarif
```

`fuzzkit run` возвращает `1` при найденных крашах, `fuzzkit ci` — `1` при регрессиях; при успехе обе команды возвращают `0`, а ошибки конфигурации и использования — код `2`. Отладочные сообщения и прогресс идут в stdout.

### Бэкенды

| Бэкенд | Описание |
|---|---|
| `--backend docker` (и `auto` при доступном Docker) | Каждый воркер — отдельный контейнер: non-root uid 10001, без сети, read-only rootfs и исходники, tmpfs `/tmp`, лимиты CPU/памяти/pids, таймаут. |
| `--backend local` | Запуск harness'а локальным Python с установленным `atheris` (переменная `FUZZKIT_PYTHON` задаёт интерпретатор). **Без песочницы** — для разработки и быстрых проверок. |
| `--backend auto` (по умолчанию) | Docker, если демон отвечает; иначе local с предупреждением. |

На macOS arm64 Atheris недоступен как готовый wheel, поэтому Docker-образ собирает его из исходников (clang устанавливается в образ). Первая сборка занимает несколько минут, дальше образ берётся из кеша (тег зависит от Dockerfile, версии Python, зависимостей и настроек санитайзеров).

### GitHub Actions

Composite action в корне репозитория (`action.yml`) ставит fuzzkit, восстанавливает кеш `.fuzzkit/corpus` и `.fuzzkit/crashes` (включая канонические входы крашей `.fuzzkit/crashes/<id>/input` рядом с `index.json`), запускает `fuzzkit ci` и при `report: true` загружает `report.md`/`report.html`/`report.sarif` артефактом. Основной ключ кеша уникален для каждого запуска (`github.run_id`/`github.run_attempt`), чтобы обновлённые корпус и краши сохранялись, а `restore-keys` с стабильными префиксами подхватывают предыдущий кеш. Дополнительно action умеет загружать SARIF в GitHub Code Scanning (`code-scanning: true`) и обновлять комментарий в PR (`comment: true`, по умолчанию):

```yaml
name: Fuzz regression
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # для code-scanning: true
  pull-requests: write     # для comment: true

jobs:
  fuzzkit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: lastlofty/fuzzkit@v1
        with:
          target: ""          # или "parse-packet,decode-escapes"
          report: "true"
          cache: "true"
          code-scanning: "true"
          comment: "true"
```

Входы action: `backend` (`docker`/`local`/`auto`), `target`, `report`, `code-scanning`, `comment`, `python-version`, `working-directory`, `cache`, `cache-key`. При `backend: local` или `backend: auto` action устанавливает Atheris. Для проектов в поддиректории (`working-directory`) action передаёт её в `fuzzkit ci --path-prefix`, поэтому URI артефактов в SARIF становятся относительно корня репозитория (а не поддиректории). Для загрузки SARIF в Code Scanning нужны `security-events: write` и GitHub Advanced Security для приватных репозиториев; для комментария в PR — `pull-requests: write` (шаг комментария не роняет workflow при нехватке прав). Комментарий помечается маркером `<!-- fuzzkit-ci -->` и обновляется на последующих пушах вместо создания нового. Чтобы `ci` реально что-то проверял в CI, корпус и индекс крашей должны быть получены предыдущим `fuzzkit run` и восстановлены из кеша (или закоммичены в вашу ветку/артефакт). Собственный CI проекта (`.github/workflows/ci.yml`) прогоняет unit-тесты и Docker-интеграцию.

---

## Проблема

Coverage-guided фаззинг в Python умеет работать хорошо: Atheris даёт инструментацию и libFuzzer, находит исключения, падения и memory corruption в C-расширениях. Но на практике им почти никто не пользуется, потому что до первого запуска надо:

1. понять, какие функции вообще стоит фаззить;
2. написать harness под каждую цель, включая разбор сырых байтов в типизированные аргументы;
3. собрать Docker-образ с нужной версией Python, зависимостями и санитайзерами;
4. придумать стартовый корпус из тестов и фикстур;
5. запустить всё это на несколько часов и собрать результаты;
6. вручную разобрать десятки одинаковых крашей, минимизировать входы и воспроизвести;
7. не забыть добавить всё это в CI, чтобы найденный баг не вернулся.

Atheris — отличный двигатель, но вокруг него нет «коробки». OSS-Fuzz — только для open-source и тяжёл в онбординге, ClusterFuzzLite требует ручной конфигурации, Hypothesis — это property-based тестирование, а не покрытийный фаззинг.

Fuzzkit закрывает именно эту дыру: **локальный, self-hosted, turnkey-фаззинг для Python-репозиториев.**

---

## Как это выглядит

```bash
pip install -e .                      # из клона репозитория fuzzkit

cd my-project
fuzzkit init                          # найти цели, сгенерировать harness'ы и конфиг
fuzzkit run --time 10m --workers 4    # запустить фаззинг в песочнице
fuzzkit report                        # HTML/Markdown-отчёт с крашами и покрытием
fuzzkit dashboard                     # дашборд по всем запускам проекта
fuzzkit repro <crash-id>              # повторить конкретный краш
fuzzkit ci                            # быстрая регрессия для GitHub Actions
```

Основные флаги: `init [--max-targets N] [--force] [--no-seeds]`, `run [--time 10m] [--workers 4] [--target NAME ...] [--seed N] [--backend auto|docker|local] [--no-minimize]`, `report [--run ID] [--format md|html|sarif|all] [--output DIR] [--path-prefix DIR]`, `dashboard [--output FILE|DIR] [--runs N]`, `repro <crash-id> [--backend ...]`, `ci [--target NAME ...] [--backend ...] [--report] [--path-prefix DIR]`. У всех команд есть `--project/-p DIR`.

### `fuzzkit init`

- Сканирует репозиторий: AST, аннотации типов, `pyproject.toml`, CLI entrypoints, `__all__`.
- Ищет функции-кандидаты: парсеры, валидаторы, сериализаторы, обработчики форматов, чистые функции с `bytes`/`str`/`dict`/`list`/числами на входе, а также модульные HTTP-приложения (`app = FastAPI()`, `Starlette()`, `Flask(__name__)`).
- Оценивает кандидатов: публичный API, покрытие тестами, отсутствие сети/диска/БД, сложность ветвлений.
- Генерирует:
  - `fuzzkit.yaml` — список целей, лимиты, версия Python;
  - `.fuzzkit/targets/<name>.py` — harness'ы для Atheris;
  - `.fuzzkit/seeds/<name>/` — стартовый корпус из тестовых фикстур и примеров.
- Показывает список целей и даёт отредактировать конфиг до запуска.
- Создаёт `.fuzzkit/.gitignore`: harness'ы, seed'ы и `fuzzkit.yaml` коммитятся, а `runs/`, `corpus/`, `crashes/`, `.build/`, `.work/` — локальное состояние.

### `fuzzkit run`

- Собирает Docker-образ под проект: нужная версия Python, зависимости, Atheris; для C-расширений — с ASan/UBSan по запросу.
- Запускает `N` воркеров с изолированными корпусами; после каждого найденного краша воркер перезапускается с оставшимся бюджетом времени (до 16 попыток, seed сдвигается), чтобы один прогон нашёл несколько багов, а не только первый. Корпуса воркеров сливаются по SHA-1 в `.fuzzkit/corpus/<target>/`.
- Ограничения песочницы: non-root (uid 10001), без сети во время фаззинга, лимиты CPU/памяти/pids/времени, read-only rootfs и монтирование исходников, отдельный tmpfs `/tmp`, `cap_drop: ALL`, `no-new-privileges`.
- Собирает артефакты в `.fuzzkit/runs/<run-id>/`:
  - `crash-<id>/input` и `crash-<id>/meta.json` — минимальный вход, стек, цель, команда `fuzzkit repro <id>`, время;
  - `meta.json`, `stats.json` — статус, цели, лимиты, покрытие, число исполнений, скорость, таймлайн для графиков;
  - `corpus/` — снимок корпуса, `raw/` — сырые логи и архивы артефактов воркеров, `config.yaml` — снимок конфига;
  - `report.md` / `report.html` — после `fuzzkit report`.
- Крашем считается: необработанное исключение, падение процесса, сигнал санитайзера, OOM, утечка, зависание сверх таймаута. Ожидаемые исключения валидации (например, `ParseError`), перечисленные в harness, крашем не считаются.

### Триаж

- Нормализация стектрейсов: убираем шум harness'а, префиксы контейнера и абсолютные пути, оставляем сигнатуру «исключение/санитайзер + до трёх кадров кода пользователя». Поддерживаются Python traceback, ASan/UBSan, SIGSEGV, OOM, timeout, leak.
- Дедупликация: `crash-id` — первые 8 hex SHA-256 от `target + сигнатура`, поэтому id стабилен между запусками и машинами. Одинаковые артефакты и краши с одинаковой сигнатурой из разных воркеров склеиваются в одну запись в `.fuzzkit/crashes/index.json` (объединяются `worker_ids`, `runs`, выбирается меньший вход).
- Минимизация: собственный инкрементальный delta debugging поверх `backend.reproduce` (бюджет 48 попыток / 12 с на артефакт); кандидат принимается только если он воспроизводит ту же сигнатуру. Артефакты обрабатываются от меньшего к большему; уже известная сигнатура не минимизируется повторно.
- Для каждого краша сохраняется готовая команда `fuzzkit repro <crash-id>`; `repro` можно запускать с префиксом `crash-` или без него, код выхода `0` — краш воспроизвёлся, `1` — нет.

### `fuzzkit report`

- Markdown/HTML-отчёт (`report.md`, `report.html`): динамика покрытия (inline SVG-график), число новых рёбер/веток, найденные краши, стек, превью минимального входа (repr/hex/ascii), время первого появления, таблица известных крашей со статусами.
- SARIF 2.1.0 (`report.sarif`) для GitHub Code Scanning и других SARIF-потребителей: по одному правилу на краш (имя правила обрезается до лимита GitHub в 255 символов, `id` остаётся полным), `level: error`, локация — самый внутренний пользовательский кадр для Python-исключения (в трейсбеке кадры идут от внешнего к внутреннему) или верхний кадр для санитайзеров/сигналов. Небезопасные URI (абсолютные пути, сегменты `.`/`..`, схемы) пропускаются. Для крашей без кадров (timeout/OOM) берётся файл harness (строка 1), а `.fuzzkit/runs/<run>/crash-<id>/input` используется только если harness не указан (каталоги запусков в `.gitignore` и отсутствуют в CI, поэтому путь к harness — стабильный путь в репозитории). `partialFingerprints.fuzzkitCrashId/v1` = стабильный `crash-id` остаётся для других SARIF-потребителей и join'ов; GitHub Code Scanning сопоставляет алерты в первую очередь по `primaryLocationLineHash`, вычисляемому из файла репозитория, и не использует этот кастомный fingerprint для идентичности алертов. Свойства запуска (`runId`, `fixedCrashIds`, `regressedCrashIds`) сохраняются. На прошедшем CI-прогоне результаты пусты — Code Scanning закрывает исправленные алерты.
- Список «трофеев»: что найдено за прогон, что подтверждено исправленным и что регрессировало.
- `--run <id>` выбирает запуск (по умолчанию последний), `--format md|html|sarif|all`, `--output <dir>`, `--path-prefix <dir>` (префикс URI артефактов в SARIF, чтобы пути были относительно корня репозитория, если проект лежит в поддиректории).

### `fuzzkit dashboard`

- Генерирует один самодостаточный HTML-файл (по умолчанию `.fuzzkit/dashboard.html`) без сети и внешних ресурсов: данные всех запусков встраиваются в момент генерации.
- Показывает историю запусков (fuzz и CI) от новых к старым: сводные карточки, цели, воркеры, графики покрытия, таблицу регрессий CI, краши запуска, невоспроизведённые артефакты и «трофеи».
- Отдельная таблица известных крашей по всему проекту: фильтр по статусу (`open`/`fixed`/`regressed`), полнотекстовый поиск по id/цели/сигнатуре и карточка краша со стеком и превью сохранённого входа.
- `--runs N` ограничивает число последних запусков (по умолчанию 30; известные краши показываются всегда), `--output FILE|DIR` меняет путь (если передан существующий каталог, файл будет создан внутри).
- Все значения из недоверенных целей (стек, сообщения, имена) выводятся через DOM `textContent`; JSON в `<script>` экранирует `<`, `>`, `&`, U+2028/U+2029, поэтому разметка и скрипты из отчётов не исполняются.

### `fuzzkit ci`

- Прогоняет сохранённый корпус, все известные краш-входы и стартовые seed'ы за короткое время (`-runs=0`, один вызов libFuzzer на цель; при падении без артефактов — fallback-повтор краш-входов по одному).
- Падает с понятным сообщением, кодом `1` и артефактами, если краш вернулся; при прохождении помечает открытые краши как `fixed` (`fixed_at = run_id`), а при повторном появлении исправленного краша помечает его `regressed`.
- Пишет полноценный запуск `kind: "ci"` с `meta.json`/`stats.json`; `--report` дополнительно рендерит Markdown/HTML/SARIF (`--path-prefix` задаёт префикс URI в SARIF для проектов в поддиректории).
- Кеширует корпус и краши через GitHub Actions: в `.fuzzkit/crashes` лежат `index.json` и канонические входы `.fuzzkit/crashes/<id>/input`; основной ключ кеша action уникален для каждого запуска, а `restore-keys` используют стабильные префиксы.
- Готовый composite action: `uses: lastlofty/fuzzkit@v1` (см. раздел «GitHub Actions» выше).

---

## Пример `fuzzkit.yaml`

```yaml
version: 1
python: "3.12"

targets:
  - name: parse_message
    entry: mylib.parser:parse_message
    harness: .fuzzkit/targets/parse_message.py
    input: bytes
    seeds:
      - tests/fixtures/valid.msg
      - tests/fixtures/edge.msg
    timeout_seconds: 30

limits:
  cpus: 2.0          # по умолчанию
  memory: 1g         # по умолчанию
  time: 10m          # по умолчанию
  workers: 4         # по умолчанию
  # seed: 123456     # опционально; иначе случайный (сохраняется в meta.json)

sanitizers:
  asan: false
  ubsan: false
```

`--time`/`--workers`/`--seed` в командной строке перекрывают `limits` из конфига; фактически использованные значения сохраняются в `config.yaml` и `meta.json` запуска. Для `fuzzkit ci` `--target` можно повторять.

## Пример сгенерированного harness'а

```python
"""Atheris harness for ``vulnparser.parser:decode_escapes``.

Generated by `fuzzkit init`. Edit freely: this file belongs to you and
is only overwritten when you pass --force to `fuzzkit init`.
"""

import collections.abc as _fuzzkit_abc
import sys as _fuzzkit_sys

import atheris as _fuzzkit_atheris

# Instrument the imported project modules for coverage-guided fuzzing.
with _fuzzkit_atheris.instrument_imports():
    from vulnparser.parser import (
        decode_escapes as _fuzzkit_target,
        ParseError as _FuzzkitExpected0,
        ProtocolError as _FuzzkitExpected1,
    )

_FuzzkitExpectedExceptions = (_FuzzkitExpected0, _FuzzkitExpected1,)


def TestOneInput(data: bytes) -> None:
    fdp = _fuzzkit_atheris.FuzzedDataProvider(data)
    arg0 = data
    try:
        result = _fuzzkit_target(arg0)
        if isinstance(result, _fuzzkit_abc.Iterator):
            for _fuzzkit_item in result:
                pass
    except _FuzzkitExpectedExceptions:
        # Expected validation error, not a crash.
        pass


def main() -> None:
    _fuzzkit_atheris.Setup(_fuzzkit_sys.argv, TestOneInput)
    _fuzzkit_atheris.Fuzz()


if __name__ == "__main__":
    main()
```

Harness'ы генерируются как обычные Python-файлы и остаются в репозитории: их можно читать, править и коммитить. Служебные имена (`main`, `sys`, `atheris`, имя цели) импортируются под приватными алиасами `_fuzzkit_*`, поэтому цель с именем `main` или `sys` не конфликтует с harness'ом. Для функций с `str`/`int`/`bool`/`list`/`dict` аргументами harness использует `FuzzedDataProvider`; знаковые целые по умолчанию ограничены диапазоном `[-128, 127]` (`fdp.ConsumeInt(1)`), а параметры с именами/значениями по умолчанию, похожими на длины, индексы, версии или позиции (`length`, `limit`, `start_pos`, `(1, 0)`), получают неотрицательный диапазон `0..16`, чтобы огромные или отрицательные длины и индексы не приводили к ложным таймаутам и падениям инвариантов, — при необходимости диапазон стоит подобрать вручную. Аннотации-объединения (`str | bytes`, `Sequence[str] | None`) поддерживаются: harness выбирает ветку и лениво генерирует значение. Если функция возвращает итератор или генератор, harness вычитывает его (не более 256 элементов, чтобы не зависнуть на бесконечном `itertools.count()`), чтобы тело цели действительно исполнялось; для `async`-функций так же вычитываются `AsyncIterator`. Исключения валидации собираются по AST: подклассы `ValueError`/`Exception` из модуля цели и исключения, на которые ссылаются достижимые модули проекта (необязательные импорты в `try`/`if TYPE_CHECKING` игнорируются), а также встроенные `ValueError`/`TypeError`/`OverflowError`/`UnicodeDecodeError`/`UnicodeEncodeError`, которые функция явно поднимает или документирует (`:raises`/`Raises:` в Sphinx/Google/NumPy-стиле), ошибки декодирования для `str | bytes`-аргументов и `LookupError`/`ValueError` для параметров с именем `encoding`/`codec`/`charset`; всё это перечисляется в `_FuzzkitExpectedExceptions`, список можно дополнить вручную. Готовые harness'ы демо лежат в `examples/vulnerable-parser/.fuzzkit/targets/`.

Для HTTP-приложений генерируется отдельный harness: `fuzzkit init` находит модульные присваивания `app = FastAPI()` / `Starlette()` / `Flask(__name__)` (включая алиасы импортов) и создаёт цель с именем `http-<переменная>`. Harness не открывает сетевой сокет, а собирает из байтов фаззера структурированный запрос (метод, путь, query, заголовки, тело) и вызывает ASGI-приложение через `asyncio.run(...)` или WSGI-приложение с полным `environ`; для Flask включается `PROPAGATE_EXCEPTIONS`, чтобы исключения обработчиков не проглатывались фреймворком. Ожидаемые исключения в HTTP-harness не перехватываются — любое необработанное исключение приложения считается крашем. Ограничения: распознаются только явные модульные присваивания конструкторов (фабрики вроде `create_app()` и динамическая регистрация не анализируются), OpenAPI-схема пока не используется для генерации запросов. Проверено на демо-проекте с FastAPI и Flask: harness находит посаженный `RuntimeError` во Flask-обработчике; для FastAPI прямой вызов ASGI-приложения с путём `/items/test` воспроизводит `RuntimeError`.

## Опыт на реальных библиотеках

Проверка на открытых Python-библиотеках (Docker-бэкенд, Atheris, свежие версии из GitHub) — это одновременно тест кодогенерации и поиск настоящих багов:

| Библиотека | Цели | Прогон | Результат |
|---|---|---|---|
| `packaging` | `tags:parse_tag` | 15 с, 2 воркера → 3,3 млн execs | 0 крашей |
| `markdown-it-py` | `parseLinkTitle`, `parseLinkDestination` | 20 с, 2 воркера → 4,0 млн execs | 0 крашей |
| `parso` | `python.tokenize:tokenize` | 15 с, 2 воркера → 397 тыс. execs, 254 edges / 1066 ft | 0 крашей |
| `tomlkit` | `loads`, `parse` | 20 с, 2 воркера → 546 тыс. execs, 747/845 edges | 0 крашей |

Подтверждённых багов в самих библиотеках пока не найдено — все обнаруженные падения оказались ложными срабатываниями harness'а, и каждое привело к исправлению анализатора/кодогенерации:

- `packaging.tags.parse_tag` поднимал документированный `ValueError` на ограничении `limit` — теперь поднятые и задокументированные встроенные исключения считаются ожидаемыми (и проверяются в `_FuzzkitExpectedExceptions`).
- `parso.tokenize` падал `AssertionError` при отрицательных `version_info`/`start_pos` — параметры с неотрицательными значениями по умолчанию и типичными именами получают диапазон `0..16`.
- `tomlkit.loads`/`parse` поднимали доменные исключения (`EmptyKeyError`, `UnexpectedEofError`, ...) из другого модуля проекта и `UnicodeDecodeError` на `str | bytes` — теперь harness импортирует корневые публичные исключения достижимых модулей проекта и ловит ошибки декодирования.
- `markdown-it-py` CLI `main` вызывал `argparse`/`SystemExit` — анализатор теперь следует за вызовами локальных и импортированных helper-функций и исключает цели, которые читают файлы, ходят в сеть/БД или разбирают CLI-аргументы, даже если опасный вызов находится не в теле самой цели.
- `tomlkit._compat.decode` падал `ValueError`/`LookupError` на произвольных именах кодировок — для параметров `encoding`/`codec`/`charset` эти исключения считаются ожидаемой ошибкой валидации входа (повторный прогон 10 с, 2 воркера → 4,1 млн execs, 0 крашей).

Дополнительно по итогам аудита анализатора и harness'ов исправлены: зависимость IO-исключения от порядка определения взаимно рекурсивных helper-функций (результаты с обрывом цикла больше не мемоизируются), импорт исключений из необязательных/условных модулей, слишком широкий сбор чужих исключений, отрицательные значения по умолчанию вида `-1` (раньше `UnaryOp` не распознавался и имя `offset` давало неотрицательный диапазон), бесконечные итераторы, секции `Notes` после `Raises` в NumPy-docstring, подстрочные совпадения имён (`report` больше не считается `port`), а также удаление краш-артефактов при переполнении выходной директории мусорными файлами.

---

## Архитектура

```mermaid
flowchart LR
  CLI["fuzzkit CLI"] --> AN["Analyzer<br/>AST, типы, тесты, seed-корпус"]
  CLI --> OR["Orchestrator"]
  AN --> CFG["fuzzkit.yaml + harness'ы"]
  CFG --> OR

  OR -->|Docker SDK| S1["Sandbox worker 1<br/>Atheris + target"]
  OR -->|Docker SDK| S2["Sandbox worker 2<br/>Atheris + target"]
  OR -->|Docker SDK| SN["Sandbox worker N<br/>Atheris + target"]
  OR -.->|--backend local| LB["Local subprocess<br/>(no sandbox)"]

  S1 --> ART["Artifacts store<br/>.fuzzkit/runs/<id>"]
  S2 --> ART
  SN --> ART

  ART --> TR["Triage<br/>нормализация, дедуп, минимайз"]
  TR --> IDX["Crash index<br/>.fuzzkit/crashes/index.json"]
  TR --> REP["Report<br/>Markdown / HTML"]
  IDX --> CI["CI mode<br/>регрессия корпуса и крашей"]
  REP --> CLI
  CI --> CLI
```

### Компоненты

| Компонент | Ответственность |
|---|---|
| **CLI** | `init`, `run`, `report`, `dashboard`, `repro`, `ci`; прогресс, коды выхода. |
| **Analyzer** | Поиск функций-кандидатов, оценка, генерация harness'ов и `fuzzkit.yaml`, извлечение seed-корпуса из тестов и фикстур. |
| **Orchestrator** | Сборка sandbox-образа, запуск воркеров, рестарты после крашей, лимиты, тайм-бюджет, слияние корпуса, сбор артефактов. |
| **Sandbox worker** | Контейнер с Python-проектом, Atheris и libFuzzer; фаззит один harness. |
| **Triage** | Нормализация стеков, дедупликация, delta-debugging минимизация, проверка воспроизводимости, ведение индекса крашей. |
| **Artifacts store** | Локальная папка `.fuzzkit/runs/<run-id>/`; в будущем — S3-совместимое хранилище. |
| **Reporter** | Markdown/HTML-отчёт (inline SVG-графики) и SARIF 2.1.0. |
| **CI adapter** | `fuzzkit ci`, composite GitHub Action, кеш корпуса и индекса крашей, загрузка SARIF в Code Scanning, комментарий в PR. |
| **Web UI (позже)** | FastAPI + React-дашборд: запуски, краши, графики покрытия. |

Архитектурные решения зафиксированы в [`docs/adr/`](docs/adr/): выбор Atheris + Docker-песочницы, нормализация и дедупликация крашей, delta debugging, устройство CI-режима и кеширования, рестарты воркеров и бэкенды.

---

## Технические вызовы

### 1. Автогенерация harness'ов

Нельзя просто взять и вызвать любую функцию на случайных байтах. Analyzer должен:

- отбирать функции с детерминированным поведением и простыми типами аргументов;
- преобразовывать сырые байты в аргументы через `FuzzedDataProvider`;
- различать ожидаемые ошибки валидации и настоящие падения;
- корректно обрабатывать классы, методы (`self`, `@staticmethod`, `@classmethod`) и `async`-функции (harness вызывает их через `asyncio.run`);
- не ломать проект и не запускать опасный код на этапе анализа.

Генерация — эвристическая и всегда показывается пользователю; harness'ы можно править руками.

### 2. Изолированный запуск

Фаззинг исполняет произвольный код, который может падать, зависать, съедать память или писать на диск. Нужны:

- Docker-контейнер на воркер, non-root, без сети во время фаззинга;
- лимиты CPU/памяти/времени и жёсткое убийство зависших процессов;
- отдельные корпуса и временные директории;
- аккуратное логирование, чтобы артефакты не терялись при падении контейнера.

### 3. Триаж крашей

Сырой вывод libFuzzer и санитайзеров шумный. Нужно:

- извлекать сигнатуру и стек из разных форматов (Python traceback, ASan, UBSan, SIGSEGV);
- убирать из стека кадры harness'а и пути сборки;
- группировать одинаковые падения по сигнатуре;
- минимизировать вход и подтверждать, что он всё ещё воспроизводит краш;
- хранить всё в воспроизводимом виде.

### 4. Покрытие и корпус

- Собирать статистику покрытия из libFuzzer и показывать динамику по времени.
- Поддерживать слияние корпусов воркеров без потери уникальных входов.
- Хранить корпус так, чтобы его можно было кешировать в CI и коммитить лучшие находки.

### 5. Воспроизводимость

- Seed передаётся в запуск и сохраняется в метаданных.
- Каждый краш содержит точную команду и версию образа.
- Одинаковый запуск на одинаковом коммите должен давать сопоставимый результат.

---

## Стек

| Слой | Выбор |
|---|---|
| CLI | Python 3.12+, Typer, Rich |
| Анализ кода | стандартный `ast`, инспекция сигнатур, `pyproject.toml` |
| Фаззинг | Atheris + libFuzzer; ASan/UBSan для C-расширений |
| Песочница | Docker SDK for Python, лимиты контейнера |
| Хранение | локальная файловая система (`.fuzzkit/`) |
| Отчёты | Markdown, HTML (шаблоны Jinja2, inline SVG), SARIF 2.1.0 |
| CI | GitHub Action (composite), `actions/cache`, `actions/upload-artifact`, Code Scanning, комментарий в PR |
| Тесты | pytest, in-memory `FakeBackend`, Docker-интеграция с демо-репозиторием |
| Web UI (позже) | FastAPI + React/Vite |

---

## Дорожная карта MVP (2–3 недели)

| Этап | Результат | Статус |
|---|---|---|
| 1 | `fuzzkit init`: поиск целей по AST/аннотациям, генерация harness'ов и `fuzzkit.yaml`, seed-корпус из фикстур. | ✅ |
| 2 | `fuzzkit run`: Docker-образ, запуск Atheris, сбор крашей и корпуса, лимиты. | ✅ |
| 3 | Триаж: нормализация, дедупликация, минимизация, `fuzzkit repro`, Markdown/HTML-отчёт. | ✅ |
| 4 | `fuzzkit ci` + GitHub Action, кеш корпуса, падение на вернувшемся краше. | ✅ |
| 5 | Демо-репозиторий с намеренными багами и прогон на 2–3 реальных open-source библиотеках. | 🟡 демо готово, реальные библиотеки — в работе |

### После MVP

- ✅ SARIF-экспорт, загрузка в GitHub Code Scanning и комментарии в PR.
- ✅ Поддержка `async`-функций и классов/методов в analyzer и harness'ах.
- ✅ Интерактивный офлайн-HTML-дашборд с историей запусков (`fuzzkit dashboard`).
- ✅ Фаззинг HTTP-приложений: FastAPI/Starlette (ASGI) и Flask (WSGI) — сырые HTTP-запросы без сети; OpenAPI-схемы и другие фреймворки пока не поддерживаются.
- Адаптеры для других языков (Ruzzy для Ruby, libFuzzer для C/C++).

---

## Критерии готовности MVP

- ✅ `fuzzkit init` на демо-репозитории находит цели и генерирует рабочий harness без ручных правок.
- ✅ `fuzzkit run --time 5m --workers 4` находит все заранее посаженные баги в демо-репозитории (в интеграционном тесте бюджет сокращён до 20 с / 2 воркеров, но находятся все три: `IndexError` и `ZeroDivisionError` в `parse_packet`, `IndexError` в `decode_escapes`).
- ✅ Каждый найденный краш имеет минимальный вход (1-minimal, в демо — `PKT\x07\x00`, `PKT\x09\x01\x00`, `\`) и воспроизводится командой `fuzzkit repro`.
- ✅ Повторные краши из разных воркеров и с разными входами склеиваются в одну запись (`worker_ids` объединяются).
- ✅ `fuzzkit ci` ловит вернувшийся баг быстрее 60 секунд, помечает исправленные краши `fixed` и не падает на чистом коде.
- ✅ Песочница не даёт цели писать в сеть и за пределы своей временной директории (проверяется Docker-интеграцией: uid 10001, сеть заблокирована, запись в `/opt/project`, `/work` и `/` запрещена, `/tmp` доступен).
- 🟡 Запуск на 2–3 реальных open-source библиотеках и хотя бы один подтверждённый баг с публичным issue — пока не выполнено; трофеи будут добавлены в README по мере появления.
- ✅ CI проекта (`.github/workflows/ci.yml`) прогоняет unit-тесты и integration-тесты с Docker.

---

## Тесты и разработка

```bash
pip install -e ".[dev]"

pytest -q -m "not docker"     # быстрые unit-тесты (без Docker)
pytest -q -m docker           # Docker-интеграция: init → run → triage → repro → report → ci
pytest -q                     # всё вместе
```

Docker-тесты помечены `docker` и `slow`, пропускаются, если Docker-демон недоступен, и переиспользуют один прогон демо-проекта на модуль. Бюджет фаззинга настраивается переменными `FUZZKIT_TEST_RUN_SECONDS` (по умолчанию `20`) и `FUZZKIT_TEST_WORKERS` (`2`); полный приёмочный прогон — `FUZZKIT_TEST_RUN_SECONDS=300 FUZZKIT_TEST_WORKERS=4 pytest -q -m docker`.

Структура тестов: `tests/test_analyze.py`, `test_harness.py`, `test_seeds.py`, `test_scaffold.py` (analyzer и `init`), `test_config.py`, `test_util.py` (конфиг и утилиты), `test_normalize.py`, `test_dedupe.py`, `test_minimize.py`, `test_triage.py` (триаж), `test_stream.py`, `test_orchestrator.py`, `test_ci.py` (оркестрация и CI через `FakeBackend`), `test_report.py`, `test_dashboard.py`, `test_cli.py` (рендер отчётов, включая SARIF и дашборд, и CLI), `test_repo_assets.py` (манифест action, workflow и демо-конфиг), `test_demo.py` (тесты демо-проекта), `test_integration.py` (Docker).

---

## Чем Fuzzkit отличается

| Инструмент | Что делает | Чем Fuzzkit другой |
|---|---|---|
| Atheris | Движок coverage-guided фаззинга Python | Fuzzkit работает поверх Atheris: сам находит цели, генерирует harness'ы, запускает и разбирает результаты. |
| OSS-Fuzz | Постоянный фаззинг open-source проектов | Fuzzkit локальный, self-hosted и подходит для приватных репозиториев. |
| ClusterFuzzLite | CI-фаззинг | Fuzzkit проще в старте: `init` вместо ручной инфраструктуры. |
| Hypothesis | Property-based тестирование | Другой подход: нужны свойства, а Fuzzkit ищет падения без их написания. |
| Schemathesis | Тестирование HTTP API по OpenAPI | Fuzzkit фаззит и обычные Python-функции, и in-process ASGI/WSGI-обработчики сырыми запросами, без требования OpenAPI-схемы. |
| Ruzzy | Фаззер для Ruby | Python-ориентированный, с автогенерацией harness'ов и CI-режимом. |

---

## Вне рамок MVP

- Собственный coverage-движок или замена Atheris/libFuzzer.
- Гарантия отсутствия уязвимостей: фаззинг доказывает только наличие багов, а не их отсутствие.
- Автоматическое исправление найденных ошибок с помощью ИИ.
- Публичный SaaS и многопользовательский дашборд.
- Фаззинг произвольных сетевых сервисов в первой версии.

---

## Структура репозитория

```text
fuzzkit/
├── src/fuzzkit/
│   ├── cli.py                 # Typer-команды init/run/report/dashboard/repro/ci
│   ├── config.py              # fuzzkit.yaml: загрузка, валидация, сохранение
│   ├── scaffold.py            # логика fuzzkit init
│   ├── ci.py                  # fuzzkit ci: регрессия корпуса и крашей
│   ├── paths.py               # раскладка .fuzzkit/
│   ├── util.py, errors.py, __main__.py
│   ├── analyze/
│   │   ├── candidates.py      # AST-поиск и оценка функций-кандидатов
│   │   ├── harness.py         # генерация harness'ов для Atheris
│   │   └── seeds.py           # стартовый корпус из тестов и фикстур
│   ├── runner/
│   │   ├── docker.py          # Docker SDK: образ, песочница, fuzz/repro/regress
│   │   ├── local.py           # локальный subprocess-бэкенд (без песочницы)
│   │   ├── factory.py         # выбор бэкенда auto|docker|local
│   │   ├── orchestrator.py    # воркеры, рестарты, корпус, triage, repro
│   │   └── stream.py          # интерфейс Backend, WorkerSpec, парсер логов
│   ├── triage/
│   │   ├── normalize.py       # нормализация стеков и сигнатуры
│   │   ├── dedupe.py          # crash-id и индекс .fuzzkit/crashes/index.json
│   │   ├── minimize.py        # инкрементальный delta debugging
│   │   └── triage.py          # воспроизведение, дедуп, минимизация, запись
│   └── report/
│       ├── builder.py         # сбор контекста отчёта (fuzz и ci)
│       ├── markdown.py
│       ├── html.py            # Jinja2 + inline SVG
│       ├── dashboard.py       # офлайн-HTML дашборд по истории запусков
│       └── sarif.py           # SARIF 2.1.0 для Code Scanning
├── examples/
│   └── vulnerable-parser/     # демо с тремя посаженными багами
│       ├── fuzzkit.yaml
│       └── .fuzzkit/{targets,seeds,.gitignore}
├── tests/
├── docs/adr/                  # архитектурные решения (ADR 0001–0006)
├── .github/workflows/ci.yml   # unit + Docker integration
├── action.yml                 # composite GitHub Action
├── pyproject.toml
├── LICENSE
└── README.md
```

---

## Лицензия

MIT — см. [`LICENSE`](LICENSE).
