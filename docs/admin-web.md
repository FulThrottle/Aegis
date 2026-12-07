# Current Docker administration — 2026-10-18

Active Admin is aegis-platform-admin at the same localhost:18082 address. Start using
D:\Aegis\Start-Server.cmd; existing credentials are retained, old Windows cookies
require sign-in again. Admin talks only to KMS via its authenticated internal API and
has no DB password/mount or Matrix service credential. State/secret/backup details:
../deploy/platform/README.md and validation/docker-platform-2026-10-18.md.
The former Windows/DPAPI/SQLite setup below is preserved historical rollback context.
Do not run it alongside the active Docker services on the same ports.

# Вебадміністрування Aegis

Робоча копія: D:\Aegis. Новий локальний стенд, 14.10.2026.

## Вхід

Панель: **http://localhost:18082**. Ім’я вебадміністратора: **admin**.

Пароль випадковий, окремий від Matrix і Windows Hello. Він зберігається під DPAPI поточного Windows-користувача, не в Git. Щоб скопіювати його без показу в консолі:

```powershell
Set-Location D:\Aegis
.\deploy\local-test\Copy-AdminPassword.ps1
```

Вставте пароль у форму вебвходу. Не надсилайте його в чат. Після вставки можна очистити буфер `Set-Clipboard -Value ''`.

Панель уже ініціалізована. Після перезапуску комп’ютера:

```powershell
docker compose -f .\deploy\local-test\compose.yaml up -d
.\deploy\local-test\Start-Kms.ps1
.\deploy\local-test\Start-Admin.ps1
```

Start запускати один раз; для повторного запуску спершу Stop відповідної служби. Initialize-Admin.ps1 потрібний лише один раз для нового стенда; він відмовляється перезаписувати наявні credentials.

Адреси: Matrix 18008, Element 18080, KMS 18081, Admin 18082 — тільки loopback. WPF не містить адміністраторського входу й не змінює Windows Hello. Панель працює як окремий ASP.NET Core процес Aegis.Admin.Web.

## Можливості

- Перегляд і пошук Matrix-користувачів, сторінки по 100 записів.
- Створення звичайного Matrix/KMS акаунта. Пароль Element генерується, код Aegis діє одну годину; обидва показуються лише у відповіді на створення. Передавання користувачу — окремим захищеним способом вручну.
- «Підключити Aegis» для вже наявного звичайного Matrix-акаунта. Пароль Matrix і локальний recipient key при цьому не змінюються.
- Видача одноразового коду Aegis активному, незаблокованому користувачу.
- Блокування й розблокування Matrix та KMS.
- Завершення сеансів і генерація нового пароля Element.
- Картка користувача: час останнього звернення, Matrix-пристрої, KMS-сеанси, кількість надісланих документів і сеансів видачі ключа, наявність зареєстрованого recipient key, останні події доступу.
- Журнал дій вебадміністратора та видимий стан незавершеної синхронізації.

Вебвхід поки один — bootstrap administrator. Створювані через панель користувачі не отримують адміністративних прав. Службові Matrix-адміністратори захищені від змін через ці користувацькі операції, включно з прямими POST-запитами. Повне керування кількома вебадміністраторами/RBAC не входить до цієї версії.

## Що означає блокування

Спочатку KMS переводить акаунт у Suspended та в одній транзакції відкликає access/refresh сеанси, невикористані коди активації й Authorized release sessions. Простий повтор ProvisionAccount не обходить цей стан.

Потім через Synapse Admin API виставляються locked і suspended. Вхід і синхронізація раніше виданим звичайним Matrix-токеном під час блокування перевірені як заборонені. Акаунт не деактивується, не видаляється з кімнат, recipient private key Aegis не змінюється.

Розблокування спочатку узгоджує Matrix, потім активує KMS. Старі KMS-токени/коди не відновлюються — видайте новий код Aegis. Matrix lock є оборотним: для примусового видалення Matrix-пристроїв і їхніх токенів використовуйте окремо «Завершити сеанси».

«Завершити сеанси» та зміна пароля виходять із Matrix-пристроїв; для зашифрованих чатів може знадобитися повторний вхід і відновлення ключів Element. Інтерфейс просить підтвердження. Це відрізняється від простого lock і не скидає локальний RSA-ключ Aegis.

У Matrix/KMS немає спільної розподіленої транзакції. Якщо один сервер недоступний, панель показує pending/failed стан і не називає дію успішною. Для BlockPending є «Завершити блокування». Для помилки створення без Matrix-акаунта повторіть створення з тим самим ім’ям; якщо акаунт уже створився, але відповідь із паролем втрачено, явно видайте новий пароль і завершіть розблокування KMS. Не редагуйте базу вручну.

## Межі активності й конфіденційності

Час останнього звернення — спостереження сервера, а не доказ «зараз онлайн». KMS записує last-seen після успішної перевірки токена. Сеанс видачі ключа не доводить, що людина прочитала документ. Сервер не атестує факт Windows Hello.

Панель не запитує вміст кімнат, account-data секрети чи відкриті документи. У браузер не передаються Matrix admin token, recipient private keys або DEK. Журнал зберігає адміністратора, ціль, тип/результат дії й час; секрети не записуються.

Огляд KMS обмежений 1000 акаунтами, картка — 1000 пристроями, журнали — останніми 100 записами у відповіді. Це локальна версія, не розгортання для довільної кількості користувачів.

## Захист вебпанелі

Окрема cookie-сесія адміністратора: HttpOnly, SameSite=Strict, фіксовані 15 хвилин, перевірка ролі та версії credential. Новий hash пароля після перезапуску робить старі cookies непридатними. Пароль хешується штатним ASP.NET Identity PasswordHasher (PBKDF2, 210000 ітерацій). Cookie keys і bootstrap секрети захищені current-user DPAPI на Windows.

Зміни — тільки POST із antiforgery token. Є ліміт вебвходу 10 запитів на хвилину з IP, Host allowlist, no-store, CSP без inline script, frame-ancestors none, HTML escaping та відсутній CORS-доступ. Matrix service credential залишається на сервері; службовий Matrix-акаунт окремий від веблогіна admin.

Служба навмисно слухає тільки 127.0.0.1:18082. HTTP допустимий для цього локального стенда. Доступ із LAN/інтернету потребує окремого узгодженого розгортання з TLS, контролем мережі, життєвим циклом адміністраторів і резервуванням. Це не виконано приховано цією зміною.

## Збірка і перевірки

```powershell
.\deploy\local-test\Stop-Admin.ps1
.\deploy\local-test\Stop-Kms.ps1
dotnet build .\server\Aegis.Kms.slnx --no-restore
dotnet test .\server\Aegis.Kms.slnx --no-build --no-restore
.\deploy\local-test\Start-Kms.ps1
.\deploy\local-test\Start-Admin.ps1
```

Не збирайте серверні DLL під час роботи відповідних процесів: Windows їх блокує. Stop-скрипти перевіряють PID та точний D шлях і не зупиняють інші dotnet-служби.

tools/Invoke-AdminSmoke.ps1 перевіряє основний HTTP-сценарій; tools/Invoke-AdminExistingUserSmoke.ps1 — підключення наявного Matrix-only акаунта й блокування без попередньої KMS реєстрації. Створюються тільки синтетичні paneltest/panellink/panelban акаунти; завершальна перевірка залишає їх заблокованими. Sender/recipient не змінюються. Часті повтори password-login тестів підпадають під стандартні ліміти Synapse: 5 спроб і відновлення 0.003/сек; політику не вимкнено. Результати — docs/validation/admin-web-2026-10-14.md.

API основа: [Synapse User Admin API](https://element-hq.github.io/synapse/latest/admin_api/user_admin_api.html). Вебавтентифікація: [ASP.NET Core cookie authentication](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/cookie?view=aspnetcore-8.0).
