# Python SDK OpenWitness

Пакет `openwitness-sdk` для Python 3.9+ вызывает реальные `GET /healthz`, `GET /readyz` и `POST /v1/admit`. Он работает с отдельным свидетельством и с набором сценариев, возвращает типизированное решение `allow`, `deny` или `review` и различает несовпадение ревизии, ошибки связи и нарушения протокола. Только `decision.allowed` разрешает вызывающей стороне продолжить запуск. [Установка и пример](../sdk/python/README.md)

Сторона допуска задаёт ожидаемые digest артефакта и ревизию каталога из своей конфигурации. Клиент сверяет ответ с обоими значениями и с кодом HTTP. Для удалённого доступа нужен HTTPS с проверкой сертификата и имени хоста. Для локальной службы и `kubectl port-forward` подходит числовой адрес `http://127.0.0.1:8080`.

Для сборки wheel из каталога OpenWitness используйте Python 3.10 или новее.

```bash
python3 -m venv /tmp/openwitness-sdk-env
/tmp/openwitness-sdk-env/bin/python -m pip install --only-binary=:all: --no-deps \
  --require-hashes -r scripts/python-build-requirements.txt
/tmp/openwitness-sdk-env/bin/python -m pip wheel --no-build-isolation --no-deps \
  --wheel-dir /tmp/openwitness-wheels sdk/python
/tmp/openwitness-sdk-env/bin/python -m pip install --no-deps /tmp/openwitness-wheels/openwitness_sdk-0.5.1-py3-none-any.whl
cargo build --locked -p ow-platform -p ow-harness -p ow-fixture -p ow-stand
OPENWITNESS_TEST_BIN_DIR="$PWD/target/debug" \
  /tmp/openwitness-sdk-env/bin/python -B -m unittest discover -s sdk/python/tests -v
```

Переменная `OPENWITNESS_TEST_BIN_DIR` включает сквозные тесты SDK против бинарника `openwitness` и локальных MCP-фикстур. Тесты проверяют одинарный и пакетный допуск, объяснимый отказ, отсутствующее свидетельство и несовпадение утверждённой ревизии каталога.

`Client.submit_checkpoint` передаёт подписанный журнал и контрольную точку приёмнику. Перед отправкой клиент проверяет точный SHA-256 контрольной точки и область, указанную в подписанных данных. После ответа он сверяет квитанцию с теми же данными. Подписи и монотонность проверяет приёмник. Сквозной тест использует установленный SDK и локальный Rust-бинарник. [Приём контрольных точек](provenance.md#receive-sealed-records-over-http)
