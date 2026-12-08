# Расследование: пропуск секретов из JSON и усечённого JWT

## Root cause
Подтверждены две независимые причины. `credential-assignment` заканчивал ключевое слово границей `\b` и сразу требовал `:`/`=`, поэтому закрывающая кавычка JSON/JSONC-ключа разрывала матч; отдельного UUID-детектора нет намеренно. JWT-детектор требовал все три сегмента, а decode-and-scan маскировал блоб только при совпадении внутри декодированного текста — обычный JWT-заголовок с `alg`/`typ` таким совпадением не был. Поэтому усечение после начала второго сегмента оставляло видимым весь заголовок.

Исправление: quoted-key допущен в generic credential-assignment; добавлен `jwt-header`, который принимает base64url только после строгого декодирования JSON с строковым `alg` или `typ`. Он расположен после полного `jwt`, поэтому полный токен маскируется одним событием. Глобальный UUID-паттерн не добавлен: UUID без credential-контекста остаётся чистым, чтобы не маскировать обычные идентификаторы.

После независимого review фикс усилен: `jwt-header` захватывает до двух доступных segment-фрагментов после валидного заголовка (payload и даже короткую signature), а декодируемый header ограничен 8192 символами. Отдельные `json-credential` и `json-credential-escaped` маскируют всё quoted string-значение с пробелами/escape и значения в escaped nested JSON, сохраняя структурные разделители; generic legacy assignment остаётся для bare/scalar-форм.

## Тупики (T1..Tn)
- T1 (первая версия фикса, найдено независимым review): маскировать только JWT-заголовок недостаточно. При `header.payload` без signature либо при signature короче 8 символов полный `jwt` не матчится, а payload остаётся открытым. Требуется маскировать весь доступный фрагмент токена, а не только header.
- T2 (первая версия фикса, найдено независимым review): прежняя value-группа до первого whitespace/quote оставляет хвост JSON string с пробелами и escaped quote; escaped nested JSON вообще не матчится. Нужен отдельный разбор quoted/escaped value без ослабления legacy assignment.
- T3 (первая версия фикса, найдено независимым review): validator JWT-header декодировал неограниченный candidate. Нужен верхний предел размера и long-invalid регрессионный тест.
- T4 (дополнительный однострочный performance-probe): PowerShell не запустил команду из-за quoting (`Missing closing '}'`). Продуктовых выводов из этого probe нет; он не использовался для чекпоинтов, повторный независимый review и тесты ресурсного лимита прошли.

## Чекпоинты (CHK-1..N)
- CHK-0 (входное воспроизведение пользователя, не runtime-проверка): два токена из JSON-вывода не замаскированы; значения здесь не сохраняются.
- CHK-1 (`node --test test/json-secret-masking.test.ts`, до исправления): 6 из 10 синтетических регрессионных проверок падают — quoted JSON/YAML-ключ, комбинированный усечённый вывод, header-only/alg-only JWT и повторно закодированный JWT-заголовок. Полный JWT, bare UUID, benign base64url и идемпотентность не дают ложных срабатываний. Значения canary в журнал не переносятся.
- CHK-2 (после исправления): 70/70 профильных тестов (`json-secret-masking`, `scan`, `scan-encoded`) зелёные; `tsc --noEmit` exit 0. Подтверждены quoted double/single keys, UUID под credential-ключом, header-only и усечённый JWT, полный JWT без двойной маски, encoded header, benign JSON base64url и bare UUID без совпадений.
- CHK-3 (runtime hook integration): `tool.execute.after` маскирует оба синтетических значения в результате shell; 14/14 профильных scan/hook-тестов зелёные.
- CHK-4 (полный прогон): 211/211 тестов pass, включая e2e provider-wire; `tsc --noEmit` exit 0.
- CHK-5 (расширенные review-кейсы до второго исправления): 5/15 проверок падают — хвост `.ey`, полный payload двухсегментного JWT, короткая signature, JSON string с пробелами/escaped quote, escaped nested JSON. Long-invalid semantic check проходит; лимит декодирования добавляется как отдельная защита ресурса.
- CHK-6 (после второго исправления): 79/79 профильных scan/encoded/hook-тестов зелёные, typecheck exit 0. Закрыты двухсегментный JWT, short signature, хвост `.ey`, JSON string с пробелами/escaped quote и escaped nested JSON; header decode ограничен 8192 символами.
- CHK-7 (финальный прогон после review): 216/216 тестов pass, включая provider-wire e2e; повторный `tsc --noEmit` exit 0.
- CHK-8 (повторное независимое review): все три замечания подтверждены закрытыми, связанных correctness/security-регрессий не найдено; дополнительные targeted tests 19/19 pass.

## Артефакты и очистка
- `src/patterns.ts`: quoted credential-ключ, отдельные JSON string/escaped JSON-паттерны и валидируемый `jwt-header` для неполных JWT; лимит 8192 на header candidate.
- `test/json-secret-masking.test.ts`: 15 регрессионных тестов на синтетических canary; `test/guard-opts.test.ts`: integration-проверка tool.after.
- `README.md`, `docs/masking-guide.md`: новые формы детекции и остаточные ограничения усечённых значений/zero-match audit.
- Реальные значения и payload в файлы не копировались. Временные runtime-каталоги e2e удалены самим тестом; дополнительных probe-файлов не создано. Существующие `.tmp-audit-*` и несвязанные изменения рабочего дерева не тронуты.
