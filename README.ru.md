<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="brand/hero-light.png">
    <img alt="Cirrus — Офлайн-аудитор веб-безопасности и MCP-сервер" src="brand/hero-light.png" width="540">
  </picture>
</p>

<p align="center"><a href="README.md">English</a> | <b>Русский</b></p>

<p align="center">
  <a href="https://github.com/tigran-martirosian/cirrus/releases/latest"><img src="brand/badge-release.png" alt="release: v0.1.0" height="20"></a>
  <a href="https://github.com/tigran-martirosian/cirrus/actions/workflows/ci.yml"><img src="https://github.com/tigran-martirosian/cirrus/actions/workflows/ci.yml/badge.svg" alt="CI" height="20"></a>
  <a href="LICENSE"><img src="brand/badge-license.png" alt="license: MIT" height="20"></a>
  <img src="brand/badge-python.png" alt="python: 3.11+ stdlib only" height="20">
</p>

<p align="center">
  <a href="#быстрый-старт">Быстрый старт</a> ·
  <a href="#команды">Команды</a> ·
  <a href="#границы-безопасности">Безопасность</a> ·
  <a href="CHANGELOG.md">История изменений</a> ·
  <a href="SECURITY.md">SECURITY.md</a>
</p>

`cirrus` — утилита командной строки и MCP-сервер на Python без внешних зависимостей для защитного аудита веб-приложений. Инструмент офлайн анализирует сохраненные HTML-страницы, заголовки, JavaScript и HAR-архивы, выявляя клиентские риски, и включает безопасный проверяльщик для тестовых стендов с программной блокировкой маршрутов оплаты и реальных номеров карт.

## Что находит инструмент

- **Сторонние скрипты рядом с чувствительными формами:** Составляет инвентарь всех внешних скриптов на страницах оплаты и входа, отмечая отсутствие SRI-хэшей, незафиксированные версии CDN и скрипты из публичных облачных бакетов, обращающиеся к полям карт.
- **Скрытый код в тег-менеджерах и A/B-бандлах:** Офлайн разбирает скомпилированные контейнеры Google Tag Manager и CRO-скрипты из HAR-файлов, выявляя перехватчики ввода, неполные фильтры полей и кросс-доменные отправки данных.
- **Проблемы браузерной защиты:** Находит отсутствие или режим report-only у Content-Security-Policy, небезопасные правила `unsafe-inline` и `unsafe-eval`, сессионные куки без защитных флагов, открытые source maps и немаскированную запись сессий на формах оплаты.
- **Ошибки расчета цены без списания средств:** Проверяет явно разрешенные маршруты тестового стенда с точной арифметикой `Decimal`, жестко блокируя маршруты проведения оплаты, разрушительные запросы и действительные номера карт на уровне кода.

## Быстрый старт

Требуется Python 3.11+ без сторонних библиотек.

```bash
pip install .
cirrus audit \
  --capture-dir examples/synthetic-checkout \
  --target-host shop.example.test \
  --sarif report.sarif \
  --html report.html
```

Вывод на встроенном синтетическом примере `shop.example.test`:

```text
cirrus 0.1.0 · offline audit
  pages:    1 total (1 live, 0 waf/blocked)
  findings: 9 (3 error, 6 warning)
  - checkout: mode=raw-pan-to-origin 3p_scripts=4 missing_sri=4 replay=yes
  wrote sarif: report.sarif
  wrote html: report.html
```

<img src="docs/report-preview.png" alt="Автономный HTML-отчет Cirrus по синтетическому примеру shop.example.test" width="880">

## Команды

- **`cirrus audit`** — Полностью офлайн-анализ сохраненных HTML, заголовков, JS и HAR. Выводит JSON, SARIF 2.1.0 (для GitHub Code Scanning), Markdown или автономный HTML-отчет.
- **`cirrus verify`** — Контролируемые проверки на авторизованных тестовых стендах до этапа оплаты (`--emit-template` сначала формирует файл спецификации офлайн для ручной проверки перед отправкой запросов).
- **`cirrus mcp`** — MCP-сервер поверх stdio с четырьмя детерминированными инструментами для AI-агентов и жестким ограничением ответа в `4 КБ` JSON, чтобы сырой HTML не переполнял контекст агента.
- **`cirrus report`** — Сборка отчетов в Markdown и автономном HTML из готового JSON поверхности атаки.

## Границы безопасности

Все ограничения зашиты в код:

- **Офлайн по умолчанию:** `cirrus audit` и `cirrus report` не открывают сетевых соединений.
- **Никаких платежей и списаний:** Маршруты проведения оплаты и удаления (`process.php`, `/charge`, `/pay`, `refund`, `void`, `delete`, неконкретизированный `ajax.php`) заблокированы в коде, редиректы отключены, число запросов ограничено, а действительные номера карт отклоняются до открытия соединения.
- **Без обхода WAF:** Заблокированные страницы фиксируются отдельно как недоступные.
- **Разделение фактов и гипотез:** Подтвержденные клиентские находки (с привязкой к DOM, заголовкам или HAR) отделены от серверных проверок, требующих анализа исходного кода или стенда.

## Тесты

```bash
python -I -m unittest discover -s tests -t .
```

Все тесты работают на синтетических файлах `*.example.test` и локальном тестовом сервере `127.0.0.1`.

## Лицензия

MIT — см. [LICENSE](LICENSE).
