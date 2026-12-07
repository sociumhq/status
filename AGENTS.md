# status (внешний мониторинг)

Общие правила — `../socium-contracts/RULES.md`. Здесь только то, что относится к мониторингу.

**Репозиторий публичный.** Всё, что сюда попадает, видят все: код, тексты, сообщения коммитов, задачи и журналы
Actions.

## Что здесь

Проверки сервисов Socium из GitHub Actions: `check.py` читает адреса из `checks.json`, при сбое открывает задачу
и пишет в Telegram. `expiry.py` раз в сутки проверяет сроки доменов и TLS-сертификатов. `failover.py` и `dns.py`
работают с записями DNS. Как всё устроено — в [README.md](README.md).

## Правила

- Секреты, внутренние адреса и адрес Admin сюда не кладём: ни в код, ни в `checks.json`, ни в тексты. Нужный
  закрытый адрес проверка берёт из секрета Actions (правило 16).
- Новая проверка — строка в `checks.json`: `id`, `name`, `url`, `expect_status`, `critical` и признак ответа
  (`expect_text`, `expect_json` или `expect_location`), чтобы заглушка с кодом 200 не считалась рабочей. Признак
  берём из живой страницы, устойчивый к правке текстов (`og:site_name`, `data-app`).
- Новый домен продукта — в `checks.json` → `domains`. Сертификаты проверяются у всех имён из `checks.json` и у
  имён лицензий из `failover.LICENCE_HOSTS`.
- Команды `dns.yml` и `failover-drill.yml` меняют боевые записи DNS. Запускает их человек.
- Правка `failover.py`, `dns.py` и расписания — это правка прода: в сообщении коммита записаны проверка до, команда
  отката и проверка после (правило 22).
- В сообщениях коммитов и задачах не пишем то, что не должно быть открытым.

## Проверка

```bash
python3 -m py_compile check.py dns.py expiry.py failover.py
python3 -m unittest discover -s tests -v   # без сети; то же гоняет test.yml на каждый push
python3 check.py --dry-run                 # живые адреса, без issue и Telegram
python3 expiry.py --dry-run                # сроки, без issue и Telegram
```
