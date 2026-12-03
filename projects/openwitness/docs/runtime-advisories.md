# Разбор предупреждений glibc и GCC

Проверено 2 декабря 2026 года. Разбор охватывает 21 совпадение OSV для исходных пакетов Debian 13 `glibc 2.41-12+deb13u5` и `gcc-14 14.2.0-19`. Сверены Debian Security Tracker, метаданные пакетов, файловые списки и ELF локальных образов. Значения OSV на уровне исходных пакетов сохранены для повторной проверки при смене образа. [Debian glibc](https://security-tracker.debian.org/tracker/source-package/glibc) · [Debian gcc-14](https://security-tracker.debian.org/tracker/source-package/gcc-14)

## Что проверено в образах

| Архитектура и образ | Проверенный локальный digest |
| --- | --- |
| Linux arm64, API | `sha256:b19bb38e48df5e1df2758a3c8c9287db113a8fef2f3673ce743ba6309f9f2956` |
| Linux amd64, API | `sha256:330484d236cef177aa7f65bed38ea8396caa98d6c91af35f9cdce1e24709d2f0` |
| Linux arm64, OCI-помощник | `sha256:3b47bd1b88d4660e37553c84628611e4bb168a4d2dd3bf882458bead3ee1135f` |

- **API допуска.** Локальные сборки `openwitness-gate:full-audit-nossl` для arm64 и `openwitness-gate:full-audit-amd64` для amd64 содержат `libc6 2.41-12+deb13u5`, `libgcc-s1 14.2.0-19` и метаданные пакетов. Внешние зависимости ELF — `libgcc_s.so.1`, `libm.so.6` и `libc.so.6`, на amd64 также указан ELF-загрузчик. В файловых списках обоих образов отсутствуют `libstdc++` и скрипт `ldd`. Модули `IBM1390.so`, `IBM1399.so`, `ISO-2022-CN-EXT.so` и `UHC.so` присутствуют. [Dockerfile API](../docker/Dockerfile.gate) · [Debian libgcc-s1](https://packages.debian.org/trixie/libgcc-s1) · [Debian libc6](https://packages.debian.org/trixie/libc6)
- **Путь HTTP.** Точка запуска принимает числовой `SocketAddr`. Axum и Serde читают и проверяют JSON. В импортах ELF не найдены `iconv`, POSIX `regcomp` / `regexec`, libc `glob`, широкие функции `scanf`, `gettext` и `setlocale`. Совместно с просмотром кода это отсутствие подтверждённого пути от HTTP до перечисленных функций. Сам по себе список импортов не покрывает все косвенные вызовы внутри библиотек или будущие пути запуска. [HTTP API](platform.md#допуск-через-http) · [Сервер](../crates/ow-platform/src/gate.rs)
- **OCI-помощник.** В Alpine-образе `ow-nft-events:full-audit-manifest` наблюдатель Netlink представляет собой статический ELF. В закреплённом Debian 12 сборщике установлены `libc6` и `libc6-dev 2.36-9+deb12u14`, а также GCC 12. У статического ELF найдены внутренние символы glibc, связанные с локалями, в том числе `__dcgettext` и `setlocale`. Выполняемый код самого наблюдателя принимает сообщения ядра и пишет фиксированный JSON. Он использует `perror` для системных ошибок и не меняет локаль или среду. Запуск помощника использует закреплённый образ, а параметры рабочей нагрузки в его окружение не передаются. Статическая glibc ведётся отдельно от пакетов Alpine и проверяется при обновлении сборщика. [Dockerfile помощника](../docker/Dockerfile.nft) · [Код наблюдателя](../docker/nft-events.c) · [Запуск помощника](../scripts/oci_firewall.py) · [Debian glibc](https://security-tracker.debian.org/tracker/source-package/glibc)

## GCC 14

Семь записей относятся к `libstdc++` или его заголовкам. В образе API используется `libgcc_s` для поддержки скомпилированного Rust, включая разворачивание стека, а сборка приложения не включает C++-код из перечисленных путей. Совпадения OSV объясняются общим исходным пакетом `gcc-14`. Для этого образа затронутый компонент отсутствует. Такой вывод следует пересмотреть, если в образ добавятся C++-зависимости. [GCC libgcc](https://gcc.gnu.org/onlinedocs/gccint/Libgcc.html) · [Debian gcc-14](https://security-tracker.debian.org/tracker/source-package/gcc-14)

| Запись | Компонент |
| --- | --- |
| [CVE-2026-102010](https://security-tracker.debian.org/tracker/CVE-2026-102010) | `erase_if` двоичной кучи расширений `libstdc++`. |
| [CVE-2026-114690](https://security-tracker.debian.org/tracker/CVE-2026-114690) | Параллельный поиск `libstdc++`. |
| [CVE-2026-114691](https://security-tracker.debian.org/tracker/CVE-2026-114691) | Конструктор `std::vector<bool>`. |
| [CVE-2026-115455](https://security-tracker.debian.org/tracker/CVE-2026-115455) | Чтение `std::bitset` из широкого потока C++. |
| [CVE-2026-115456](https://security-tracker.debian.org/tracker/CVE-2026-115456) | Разбор чисел в `std::from_chars`. |
| [CVE-2026-125709](https://security-tracker.debian.org/tracker/CVE-2026-125709) | Буфер файлового потока `libstdc++` при ошибке записи. |
| [CVE-2026-95619](https://security-tracker.debian.org/tracker/CVE-2026-95619) | Выравненное выделение памяти в C++ `operator new`. |

По повторной сверке 3 декабря 2026 года Debian 13 публикует `14.2.0-19`. Шесть случаев исправлены в testing. Для CVE-2026-125709 трекер теперь отмечает исправление в unstable, где опубликован `14.4.0-6`. Debian 13 по-прежнему отмечен затронутым на уровне исходного пакета. [Пакет Debian](https://packages.debian.org/trixie/libgcc-s1) · [Debian gcc-14](https://security-tracker.debian.org/tracker/source-package/gcc-14)

## glibc

### Открытые предупреждения 2026 года

Все семь предупреждений остаются открытыми в Debian 13 `2.41-12+deb13u5` с отметкой Debian `no DSA`. Debian принял исправления для шести случаев в unstable `2.43-8`. CVE-2026-121757 на дату проверки отмечена как открытая и там. Для OpenWitness это открытые предупреждения библиотеки с отсутствием подтверждённой достижимости через API, включая случаи, где модули преобразования физически присутствуют в образе. [Debian glibc](https://security-tracker.debian.org/tracker/source-package/glibc) · [Журнал 2.43-8](https://tracker.debian.org/news/1829974/accepted-glibc-243-8-source-into-unstable/)

| Запись | Участок glibc | Что известно для OpenWitness |
| --- | --- | --- |
| [CVE-2026-100290](https://security-tracker.debian.org/tracker/CVE-2026-100290) | POSIX `regcomp` и `regexec` при ошибке выделения памяти. | Правила допуска не компилируют POSIX-регулярные выражения средствами libc. |
| [CVE-2026-115819](https://security-tracker.debian.org/tracker/CVE-2026-115819) | Семейство широких `scanf`. | JSON обрабатывает Serde. Вызовы широких `scanf` не обнаружены. |
| [CVE-2026-121757](https://security-tracker.debian.org/tracker/CVE-2026-121757) | Преобразование CP949 в UTF-8. | Модуль `UHC.so` присутствует. API принимает UTF-8 и не выбирает конвертер из запроса. |
| [CVE-2026-121758](https://security-tracker.debian.org/tracker/CVE-2026-121758) | Преобразование ISO-2022-CN-EXT. | Модуль присутствует. Вызов преобразования при обработке HTTP не обнаружен. |
| [CVE-2026-124024](https://security-tracker.debian.org/tracker/CVE-2026-124024) | Преобразование UCS-4 в IBM1390 / IBM1399. | Оба модуля присутствуют. Вызов преобразования при обработке HTTP не обнаружен. |
| [CVE-2026-126765](https://security-tracker.debian.org/tracker/CVE-2026-126765) | libc `glob` при сбое выделения памяти. | Каталог задаёт пути оператора. Из HTTP пути для раскрытия масок не принимаются. |
| [CVE-2026-84243](https://security-tracker.debian.org/tracker/CVE-2026-84243) | Загрузка каталогов сообщений в семействе `gettext`. | HTTP не задаёт переменные среды или локаль. У статического наблюдателя есть связанные символы glibc, а среда определяется оператором и идентичностью помощника. |

### Более ранние предупреждения

Debian учитывает семь записей как `unimportant`. Метки CVE сохранены в отчёте. Предупреждения по ASLR и защитам потоков рассматриваются как свойства используемой защиты процесса, поэтому данные о них сохраняются вместе с инвентарём. [Debian glibc](https://security-tracker.debian.org/tracker/source-package/glibc)

| Запись | Проверенное условие или ограничение |
| --- | --- |
| [CVE-2010-4756](https://security-tracker.debian.org/tracker/CVE-2010-4756) | Ресурсоёмкое раскрытие масок `glob`. Сервис допуска не предоставляет удалённое раскрытие путей. |
| [CVE-2018-20796](https://security-tracker.debian.org/tracker/CVE-2018-20796) | Рекурсия POSIX regex. Описание указывает версии до 2.29 включительно, Debian сохраняет отметку для исходного пакета. Вызовов POSIX regex через API не обнаружено. |
| [CVE-2019-9192](https://security-tracker.debian.org/tracker/CVE-2019-9192) | Отдельный случай рекурсии POSIX regex. Диапазон в описании также заканчивается 2.29, оценка Debian сохранена. |
| [CVE-2019-1010022](https://security-tracker.debian.org/tracker/CVE-2019-1010022) | Ограничение защиты стека в потоках. Debian помечает запись как малозначимую, upstream не классифицирует её как проблему безопасности. |
| [CVE-2019-1010023](https://security-tracker.debian.org/tracker/CVE-2019-1010023) | Доверие к ELF при анализе через `ldd`. Скрипт отсутствует в проверенных runtime-образах, API не анализирует ELF через `ldd`. |
| [CVE-2019-1010024](https://security-tracker.debian.org/tracker/CVE-2019-1010024) | Ограничение ASLR при кэшировании стеков потоков. Оценка Debian и upstream сохранена. |
| [CVE-2019-1010025](https://security-tracker.debian.org/tracker/CVE-2019-1010025) | Предсказуемость адресов потоков. Оценка Debian и upstream сохранена. |

## Обновление и остаточные риски

Текущий стабильный пакет `libc6` совпадает с версией проверенных образов. Когда исправление появится в поддерживаемом Debian 13, требуются обновление закреплённых digest, сборки для amd64 и arm64, сверка ELF и SBOM, сквозной тест API допуска и новый запрос OSV. Библиотеки unstable в стабильном образе требуют отдельной проверки ABI и собственного сопровождения. Отдельный musl-вариант требует проверки совместимости и работы с подписанными артефактами. Для статического наблюдателя обновление libc требует пересборки и нового digest помощника. [Debian libc6](https://packages.debian.org/trixie/libc6) · [Политика Distroless](https://github.com/GoogleContainerTools/distroless/security) · [Сквозные тесты](testing.md)

За пределами оценки остаются библиотеки хостовых Docker CLI и Python, сторонние TLS-прокси и образы рабочих нагрузок. Этот разбор фиксирует применимость к указанным образам, без глобального исключения CVE из проверки.
