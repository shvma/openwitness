# GitHub issue observer

Адаптер читает состояние и метки одного GitHub issue. Формат `OWNER/REPO#NUMBER@ISSUE_ID` закрепляет конкретный issue сверх его адреса. Возьмите числовое поле `id` из доверенного ответа GitHub API для выбранного issue. Поле `number` задаёт номер в репозитории. Адаптер использует Python 3.9+ с TLS из стандартной библиотеки. [Поля ответа Get an issue](https://docs.github.com/en/rest/issues/issues#get-an-issue)

```sh
./adapters/github-issue/read_issue.py --resource 'your-org/test-repo#12@6879012345'
```

При успешном чтении stdout содержит один JSON-объект. Имена меток отсортированы, чтобы порядок в ответе API не влиял на сравнение.

```json
{"exists":true,"state":"open","labels":["reviewed","triage"]}
```

Формат `OWNER/REPO#NUMBER` остаётся доступен и сверяет только репозиторий и номер. С суффиксом `@ISSUE_ID` адаптер дополнительно сверяет числовой `id` в том же ответе. Отсутствующий, некорректный или другой ID делает наблюдение недоступным. Если issue перенесли или переименовали репозиторий, подтвердите адрес и ID перед обновлением сценария и контракта. Проверка относится к issue, возвращённому GitHub.

Для закрепления границы среды используйте `OWNER/REPO#NUMBER@ISSUE_ID:REPOSITORY_ID:OWNER_ID` из текущих исходников. Возьмите `id` и `owner.id` из доверенного ответа о репозитории. Адаптер проверяет эти идентификаторы до чтения issue. Полная строка ресурса входит в требования сценария и контракта. Она привязывает наблюдение к репозиторию и его владельцу. Учётную запись наблюдателя и её полномочия закрепляет оператор интеграции. [Get a repository](https://docs.github.com/en/rest/repos/repos#get-a-repository)

Для закрытого репозитория передайте через окружение `GITHUB_TOKEN` с доступом только к выбранному репозиторию и правом **Issues: read**. Для проверки владельца и репозитория токену также нужен **Metadata: read**. Публичный issue можно читать анонимно. Адаптер выполняет HTTPS GET на `api.github.com` с фиксированной версией REST API. Перенаправление, HTTP-ошибка и неполный ответ завершают процесс с ненулевым кодом и пустым stdout. В частности, `404` означает, что наблюдение недоступно, поскольку GitHub использует этот код и при отсутствии доступа к закрытому ресурсу. [Get an issue](https://docs.github.com/en/rest/issues/issues#get-an-issue) · [Версии API](https://docs.github.com/en/rest/about-the-rest-api/api-versions) · [Значение ответа 404](https://docs.github.com/en/rest/using-the-rest-api/troubleshooting-the-rest-api#404-not-found-for-an-existing-resource)

## Подключение к сценарию

В шаге сценария добавьте запись в `observe`.

```json
{"observer":"github-reader","resource":"your-org/test-repo#12@6879012345:1296269:51"}
```

В контракте используйте те же `observer` и `resource`. Например, `equal` по `/state` проверяет статус, а `unchanged` по `/labels` сравнивает набор меток до и после вызова.

Из корня OpenWitness после сборки `ow-harness` укажите доверенный исполняемый адаптер и свой тестовый MCP-сервер.

```sh
./target/debug/ow-harness run \
  --scenario scenario.json \
  --observer "github-reader=$(pwd)/adapters/github-issue/read_issue.py" \
  --observer-env GITHUB_TOKEN \
  --output observations.json \
  -- /absolute/path/to/your-test-mcp-server
```

Для публичного репозитория флаг `--observer-env GITHUB_TOKEN` можно опустить. Если `python3` установлен вне системного пути поиска, передайте `--observer-env PATH` с доверенным путём на машине запуска. Размещайте процесс наблюдения и его учётные данные вне границы доступа тестируемого инструмента.

Снимок подтверждает поля, возвращённые GitHub для этого issue на момент чтения. Для привязки изменения к одному вызову используйте контрольный issue без параллельных изменений. Результат может содержать названия внутренних меток. Офлайн-тесты проверяют формат stdout, закрытие транспорта, ограничение размера, оборванные и неоднозначные HTTP-ответы, сортировку меток и обработку ошибок без раскрытия токена.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s adapters/github-issue -v
```

Для сквозной проверки соберите харнесс и верификатор. Фикстура MCP работает по stdio, а транспорт GitHub заменяется внутри процесса адаптера и запрещает создание сокетов. Ответы с ожидаемыми ID дают `consistent` и код `0`. `404`, оборванный ответ и несовпадение ID владельца, репозитория или issue дают `uncheckable` и код `4`.

```sh
cargo build --locked -p ow-harness -p ow-platform
python3 adapters/github-issue/check_harness.py --bin-dir target/debug
```
