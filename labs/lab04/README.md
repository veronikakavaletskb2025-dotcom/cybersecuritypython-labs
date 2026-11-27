# Лабораторна робота №4 — NVD CVE API та pytest (варіант 12)

Правило варіанта 12: `baseScore >= 6.0` і `cvssData.confidentialityImpact == "LOW"`
у тій самій вибраній оцінці CVSS v3.1 → `review`, інакше `other`.

## Встановлення
```
pip install -r requirements.txt
```

## Запуск
Локальний режим (без мережі):
```
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```
Запит до NVD (один ручний запит):
```
python -m labs.lab04.main --cve CVE-2021-44228
```
Необов'язковий ключ API: змінна середовища `NVD_API_KEY` (передається в заголовку `apiKey`).

## Формат звіту
JSON-об'єкт з ключами: cve_id, variant, description, vuln_status, cvss_version, score,
score_source, vector, rule {threshold, field, expected}, observed, decision
(not_found / rejected / insufficient_data / review / other).

Коди завершення: 0 — звіт сформовано; 1 — помилка отримання/читання/даних;
2 — неправильні аргументи або номер варіанта.

## Перевірка
```
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```
