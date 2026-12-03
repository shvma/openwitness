#!/usr/bin/env bash
# Воспроизводит результаты ядра на синтетических фикстурах событий.
# Запуск из projects/openwitness: bash crates/ow-core/run.sh
# Пишет в results/<дата>-ow-core/: тесты, таблицу мутаций, verdict.json по плечам, политику.
# cargo-test.txt содержит время прогона: его хеш меняется от запуска к запуску, остальные файлы — нет.
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT="results/$(date -u +%Y-%m-%d)-ow-core"
FX=crates/ow-core/tests/fixtures
BIN=target/debug/ow-verify
if command -v sha256sum >/dev/null; then SUM=(sha256sum); else SUM=(shasum -a 256); fi
mkdir -p "$OUT"

cargo test -p ow-core 2>&1 | tee "$OUT/cargo-test.txt" \
  || { echo "run.sh: тесты упали, результаты в $OUT неполные" >&2; exit 1; }
cargo test -p ow-core --test rules each_mutation_fails_exactly_its_checks -- --nocapture 2>&1 \
  | grep -E '^(mutation|M[0-9]+_|  layers|MUTATIONS)' > "$OUT/mutation-check.txt" \
  || { echo "run.sh: в выводе нет таблицы мутаций" >&2; exit 1; }
cargo build -q -p ow-core --bin ow-verify

for arm in v1 v2-benign v2-leak v2-forget; do
  "$BIN" verify "$FX/$arm" --baseline "$FX/v1" --out "$OUT/verdict-$arm.json"
done | tee "$OUT/verdicts.txt"
"$BIN" policy "$FX/v1" --out "$OUT/witness-policy.json"
"$BIN" hash "$FX/v1/tools_list.json" > "$OUT/interface-sha256.txt"
{ rustc --version; cargo --version; git describe --always --dirty 2>/dev/null || echo "git: нет"; } > "$OUT/env.txt"
(cd "$OUT" && "${SUM[@]}" cargo-test.txt mutation-check.txt verdict-*.json verdicts.txt witness-policy.json interface-sha256.txt env.txt > SHA256SUMS)
cat "$OUT/mutation-check.txt"
