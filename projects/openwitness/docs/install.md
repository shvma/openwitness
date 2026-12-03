# Установка OpenWitness из выпуска

Выпуск содержит `openwitness` и `ow-harness`. Установка работает без Rust, Docker и прав администратора на macOS и glibc Linux с x86-64 или ARM64. Матрица сборок рассчитана на macOS 14+ и Linux с glibc 2.35+. Для установщика нужны Python 3.9+ и актуальный авторизованный GitHub CLI с командами `release verify-asset` и `attestation verify`.

## Установка с GitHub Releases

Эти команды работают для опубликованного тега. Укажите репозиторий в `OWNER/REPO` и номер выпущенной версии в `version`. Если нужный тег ещё не опубликован, [запустите пример из исходников](../README.md#первый-сквозной-прогон).

```bash
repo=OWNER/REPO
version=0.1.0
tag="openwitness-v$version"
work="$(mktemp -d)"

gh release download "$tag" --repo "$repo" --pattern install.py --dir "$work" &&
gh release verify-asset "$tag" "$work/install.py" --repo "$repo" &&
gh attestation verify "$work/install.py" --repo "$repo" \
  --hostname github.com \
  --signer-workflow "$repo/.github/workflows/openwitness-release.yml" \
  --predicate-type https://slsa.dev/provenance/v1 \
  --source-ref "refs/tags/$tag" --deny-self-hosted-runners &&
python3 "$work/install.py" --repository "$repo" --version "$version"

"$HOME/.local/bin/openwitness" --version
"$HOME/.local/bin/ow-harness" --help
```

Установщик выбирает платформенный архив и повторяет обе проверки для него. Он проверяет версию бинарника и переключает обе команды на проверенный набор одной заменой ссылки. По умолчанию команды устанавливаются в `~/.local/bin`. Для `--prefix /path` используйте каталог с записью только для вашей учётной записи и доверенных администраторов. Существующий файл в этом каталоге сохраняется, если он не принадлежит установщику.

Архив содержит текст лицензии и уведомления о зависимостях. `SHA256SUMS` удобен для переноса и сверки, а происхождение выпуска устанавливают неизменяемый релиз и аттестация конкретного workflow и тега. [Проверка неизменяемого релиза](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/verify-release-integrity) · [Проверка аттестации](https://cli.github.com/manual/gh_attestation_verify)

## Установка Python SDK из выпуска

Wheel работает в Python 3.9+ и не требует внешних зависимостей. Используйте те же `repo`, `version`, `tag` и `work` в виртуальном окружении Python.

```bash
wheel="openwitness_sdk-${version}-py3-none-any.whl"
gh release download "$tag" --repo "$repo" --pattern "$wheel" --dir "$work" &&
gh release verify-asset "$tag" "$work/$wheel" --repo "$repo" &&
gh attestation verify "$work/$wheel" --repo "$repo" \
  --hostname github.com \
  --signer-workflow "$repo/.github/workflows/openwitness-release.yml" \
  --predicate-type https://slsa.dev/provenance/v1 \
  --source-ref "refs/tags/$tag" --deny-self-hosted-runners &&
python -m pip install --no-deps "$work/$wheel"
```

## Установка из проверенного локального архива

Если архив и установщик уже получены в доверенной среде, сохраните SHA-256 архива из проверенного источника и передайте его явно.

```bash
python3 scripts/install.py --version 0.1.0 \
  --archive /path/openwitness-v0.1.0-aarch64-apple-darwin.tar.gz \
  --sha256 "$approved_archive_sha256" \
  --prefix "$HOME/.local"
```

Установщик сохраняет версии по digest в `libexec/openwitness` под выбранным префиксом. Для возврата к предыдущей версии снова установите её проверенный архив.

## Выпуск для сопровождающих

1. Подготовьте отдельный публичный репозиторий с проверенным экспортом OpenWitness. Workflow рассчитан на путь `projects/openwitness` и корневой файл `.github/workflows/openwitness-release.yml`.
2. Включите неизменяемые релизы и приватные отчёты об уязвимостях. Создайте окружение `openwitness-public-release` с подтверждением сопровождающего и ограничением на теги выпуска. Установите переменную репозитория `OPENWITNESS_PUBLIC_RELEASE=true`.
3. На проверенном коммите создайте тег `openwitness-vMAJOR.MINOR.PATCH`. Версия должна совпасть с Cargo workspace, SDK и Helm chart. Workflow проверяет и собирает четыре нативных архива, wheel, chart и OCI-образ сервиса допуска для `linux/amd64` и `linux/arm64`.
4. После появления черновика проверьте список вложений и доступ к OCI-пакету по digest из `openwitness-gate-image.txt`. При первом выпуске настройте публичную видимость пакета GHCR. Опубликуйте черновик после проверки загрузки пакета без учётных данных. [Настройка неизменяемых релизов](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository/enabling-immutable-releases) · [Container registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)

Упаковывайте выпуск на целевой платформе. Упаковщик сверяет формат и архитектуру обоих бинарников и запускает их с `--version` перед созданием архива. Пример для Apple Silicon.

```bash
cargo +1.95.0 build --locked --release -p ow-platform -p ow-harness
python3 scripts/release.py pack --target aarch64-apple-darwin \
  --bin-dir target/release --output-dir /tmp/openwitness-bundle
python3 scripts/release.py checksums /tmp/openwitness-bundle
python3 -B -m unittest discover -s tests/release
```

Упаковка нормализует пути внутри архива, права и метки времени и сохраняет только полностью записанный архив. Побайтовая повторяемость зависит также от бинарников и инструментов сборки. GitHub workflow фиксирует версию Rust, lock-файл, SHA-256 колеса для сборки SDK и метаданные исходного коммита.

[SDK Python](../sdk/python/README.md) · [Kubernetes](kubernetes.md)
