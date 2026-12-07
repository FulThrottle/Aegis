# Новий локальний стенд Aegis

Створений 14.10.2026 за вибором користувача. Усе стосується D:\Aegis.

| Компонент | Адреса | Ізоляція |
|---|---|---|
| Synapse | http://localhost:18008 | aegis-sandbox-synapse; окрема runtime/synapse |
| Element | http://localhost:18080 | aegis-sandbox-element; окремі sender/recipient WebView профілі |
| KMS | http://127.0.0.1:18081 | окремий процес і runtime/kms/kms.db |
| Web Admin | http://localhost:18082 | окремий Aegis.Admin.Web, runtime/admin, cookie login |

Контейнерні порти прив’язані до 127.0.0.1. Імена/мережа aegis-sandbox, образи зафіксовані digest у compose.yaml. Federation listener видалено, вихідна federation whitelist порожня, відкрита реєстрація вимкнена. HTTP — лише локальна перевірка з явним дозволом; це не production TLS чи захист від іншого привілейованого процесу на цьому ПК.

Базова схема відповідає [офіційному Synapse Docker workflow](https://github.com/element-hq/synapse/blob/develop/docker/README.md) та [Element Docker configuration](https://github.com/element-hq/element-web/blob/develop/docs/install.md). Для production потрібні окрема TLS/операційна модель і перевірка актуальних релізів.

Тестові Matrix IDs: `@sender:aegis.localhost`, `@recipient:aegis.localhost`. Паролі створені випадково й збережені у runtime/test-accounts.dpapi для поточного Windows-користувача. Runtime виключено з Git. Не переносити цю папку, signing key, паролі, коди чи базу до звіту. Відновлення стенда після втрати runtime потребує створення нових акаунтів/ключів; копіювання вихідного проєкту не копіює ці дані.

## Запуск і зупинка

```powershell
Set-Location D:\Aegis
docker compose -f .\deploy\local-test\compose.yaml up -d
.\deploy\local-test\Start-Kms.ps1
.\deploy\local-test\Show-TestCredentials.ps1
```

Остання команда показує паролі тільки у вашій локальній консолі; не надсилайте їх у чат. Start-Kms запускати один раз; перед повторним запуском/збіркою API виконати Stop-Kms. Для зупинки:

```powershell
.\deploy\local-test\Stop-Kms.ps1
docker compose -f .\deploy\local-test\compose.yaml stop
```

Не використовуйте `down -v`, загальне очищення Docker чи зупинку всіх dotnet процесів. Stop-Kms перевіряє PID і шлях до D API. Копія C та інші контейнери не залучені.

Швидкий запуск перевірки без показу коду/пароля в консолі:

```powershell
.\deploy\local-test\Prepare-TestUser.ps1 -User recipient
# Код KMS уже в буфері: вставте його у «Налаштуваннях» після Hello.
.\deploy\local-test\Copy-TestPassword.ps1 -User recipient
# Пароль уже в буфері: вставте у форму входу Element, username recipient.
```

Для sender використовуйте ті самі команди з -User sender. Кожний виклик Prepare-TestUser видає новий одноразовий код, а його активація замінює попередній KMS сеанс цього акаунта. Буфер містить секрет — після вставки очищайте локально `Set-Clipboard -Value ''`.

## Ручний сценарій Windows Hello / Element

Автоматичні перевірки вже пройдені, але наведений сценарій **ще не засвідчений**. Windows Hello потребує участі користувача; fake gate у HTTP harness його не замінює.

1. Спершу підготуйте одержувача:

   ```powershell
   .\deploy\local-test\Issue-Activation.ps1 -User recipient
   .\deploy\local-test\Start-Client.ps1 -User recipient
   ```

   Підтвердьте запуск через справжній Hello. У «Налаштуваннях» вставте одноразовий код із вашої консолі, натисніть «Підключити Aegis», підтвердьте Hello для реєстрації ключа. У Element увійдіть як recipient. Запишіть успіх без паролів/кодів. Закрийте застосунок; приватний ключ зберігається локально.

2. Аналогічно Issue-Activation/Start-Client із `-User sender`; у Element увійдіть як sender. Створіть приватну **зашифровану** кімнату, запросіть recipient. Підтвердіть вступ recipient через його окремий профіль; можна перемикати послідовно, застосунок не вимагає одночасних вікон.

3. Для кожного TXT/PDF/DOCX/XLSX: задайте `@recipient:aegis.localhost`, TTL і «Одна видача», виберіть файл, підтвердьте Hello. Поле шляху містить готовий ciphertext `.aegis`. Через штатне прикріплення Element виберіть **саме цей файл**. Після фактичного надсилання натисніть «Доставлено»; «Стан» має показати Available. Aegis не підтверджує Matrix receipt самостійно.

4. Відкрийте профіль recipient, отримайте/оновіть його код KMS і активуйтеся. У кімнаті натисніть захищене вкладення. Очікується контрольоване завантаження `.aegis`; натисніть «Відкрити захищений документ», підтвердьте Hello, перевірте текст. Звірте формат і маркер. Після завершеного перегляду нове відкриття one-open має отримати AlreadyRedeemed.

5. Натисніть «Закрити перегляд», змініть вкладку, завершіть сеанс — текст має зникнути. Ctrl+C/контекстне меню в захищеному перегляді не копіюють текст. Це не обіцянка захисту від screenshot/pagefile/dump. Окремо перевірте PDF без текстового шару.

6. Негативні перевірки на **нових документах**: до «Доставлено» — доступ закритий; sender не може відкрити документ recipient; після TTL — Expired; sender «Відкликати» — Revoked; «Помилка доставки» не відкриває доступ. Після перезапуску sender може «Вибрати надісланий файл» для статусу/керування.

7. Перевірте повтор після перерваної відповіді: той самий файл/клік протягом 60 с зберігає OperationId. Клієнт не повторює автоматично успішний завершений перегляд. Server retry window не перевищує 2 хв/TTL. Для controlled failure injection використовуйте окремий тест, не загальні мережеві/службові зміни.

8. Зафіксуйте дати, account IDs, формати, реальні стани, URI тип (HTTP/blob), поведінку кешу/закриття й відмови Hello. Не записуйте повідомлення з секретами чи активні session credentials. До цих спостережень повний WPF/Element E2E не вважається завершеним.

## Відтворення компонентних перевірок

```powershell
.\deploy\local-test\Stop-Kms.ps1
dotnet build .\server\Aegis.Kms.slnx --no-restore
dotnet run --project .\tools\RecipientValidation\RecipientValidation.csproj -- .\artifacts\recipient-validation\new-run --benchmark
.\deploy\local-test\Start-Kms.ps1
```

Використовуйте нову порожню new-run папку. Harness має власний KMS на вільному loopback-порту, акаунти, recipient RSA/DPAPI і fake Hello; він не входить у Matrix і не змінює акаунти цього стенда. Результати JSON/CSV містять стани/часи, а не токени. По 5 прогрівів і 30 вимірювань на формат. Не прирівнюйте це до ручного Hello/Element чи повного порівняльного експерименту ОС.

## Вебадміністратор

Окремий вхід **http://localhost:18082**, логін **admin**. Панель вже ініціалізована. Start-Admin.ps1 запускає її, Copy-AdminPassword.ps1 копіює пароль із DPAPI до буфера без показу. Перед збіркою серверної solution виконайте Stop-Admin.ps1 та Stop-Kms.ps1. Повна інструкція: ../../docs/admin-web.md. Усі synthetic paneltest/panellink/panelban акаунти, створені для валідації, залишено заблокованими; sender/recipient збережені.
