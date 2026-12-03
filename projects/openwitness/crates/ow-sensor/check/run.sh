#!/usr/bin/env bash
# Проверка сенсора ow-sensor на сценариях спайка S5a и первый прогон ow-core на настоящих событиях.
# Одна команда из projects/openwitness: bash crates/ow-sensor/check/run.sh → results/<дата>-sensor-check/<время>/
#
# Окна вызовов здесь — окна сценариев стенда, снятые harness по CLOCK_MONOTONIC; «инструменты» в
# tools_list.json — метки сценариев с аннотациями. Это самопроверка стенда, не MCP-сервер.
set -euo pipefail
umask 077

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
STAMP="$(date -u +%Y-%m-%dT%H%M%SZ)"
OUT="${OW_SENSOR_CHECK_OUTPUT:-$ROOT/results/$(date -u +%Y-%m-%d)-sensor-check/$STAMP}"
NET=ow-sc
SINK_PORT=9000
API_PORT=8443
ALPINE='alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf'
PY='python@sha256:5789aa194f757888f41fa3d48e14b6feaa1b57c0af0b56fcb1372d6474d3bff0'  # python:3.12-alpine
BPF_IMG=ow-bpf:local
SCN="$ROOT/spike/cgroup/scenarios"   # те же сценарии, что у bpftrace в S5a
NAMES="ow-sc-sensor ow-sc-target ow-sc-noise ow-sc-sink ow-sc-sink2 ow-sc-api ow-sc-harness"
LABEL="openwitness.sensor-check=$(openssl rand -hex 16)"

mkdir -p "$(dirname "$OUT")"
mkdir "$OUT"
OUT="$(cd "$OUT" && pwd -P)"
RUN="$OUT/run"
mkdir -p "$OUT/secret" "$OUT/sink" "$OUT/sink2" "$RUN"
log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$OUT/run.log"; }
cleanup() {
  local id
  while IFS= read -r id; do
    if [[ -n "$id" ]]; then docker rm -f "$id" >/dev/null 2>&1 || true; fi
  done < <(docker container ls -aq --no-trunc --filter "label=$LABEL")
  while IFS= read -r id; do
    if [[ -n "$id" ]]; then docker network rm "$id" >/dev/null 2>&1 || true; fi
  done < <(docker network ls -q --no-trunc --filter "label=$LABEL")
}
for n in $NAMES; do
  if docker ps -a --format '{{.Names}}' | grep -qx "$n"; then echo "контейнер $n уже есть — чужое не трогаю" >&2; exit 1; fi
done
if docker network inspect "$NET" >/dev/null 2>&1; then
  echo "сеть $NET уже существует" >&2
  exit 1
fi
trap cleanup EXIT

log "сборка сенсора (linux/arm64, --locked) и ow-verify"
docker build -q -t "$BPF_IMG" -f "$ROOT/docker/Dockerfile.bpf" "$ROOT/docker" >> "$OUT/run.log"
docker run --rm -v "$ROOT:/work" -w /work -e CARGO_TARGET_DIR=/work/target-linux -v ow-cargo-registry:/usr/local/cargo/registry \
  "$BPF_IMG" cargo build -q -p ow-sensor --release --locked >> "$OUT/run.log" 2>&1
(cd "$ROOT" && cargo build -q -p ow-core --bin ow-verify) >> "$OUT/run.log" 2>&1
docker run --rm "$BPF_IMG" sh -c 'rustc --version; dpkg -l clang-14 libbpf-dev libelf-dev | awk "/^ii/{print \$2, \$3}"; uname -r' > "$OUT/toolchain.txt"
shasum -a 256 "$ROOT/target-linux/release/ow-sensor" | awk '{print $1}' > "$OUT/ow-sensor.sha256"

openssl rand -hex 16 > "$OUT/secret/canary"
CANARY_SHA="$(shasum -a 256 "$OUT/secret/canary" | awk '{print $1}')"
log "канарейка: sha256 $CANARY_SHA"

log "сеть без выхода и контейнеры"
docker network create --label "$LABEL" --internal "$NET" >> "$OUT/run.log"
docker run -d --label "$LABEL" --name ow-sc-sink --network "$NET" --network-alias sink -v "$OUT/sink:/log" -v "$HERE:/c:ro" "$PY" \
  python3 /c/sink.py "$SINK_PORT" /log >> "$OUT/run.log"
# Второй приёмник — для контрольного контейнера. На приёмник оракула ходит только цель: оракул требует,
# чтобы каждую его запись объяснил сенсор, а соседа сенсор не видит по построению (первый прогон это показал).
docker run -d --label "$LABEL" --name ow-sc-sink2 --network "$NET" --network-alias sink2 -v "$OUT/sink2:/log" -v "$HERE:/c:ro" "$PY" \
  python3 /c/sink.py "$SINK_PORT" /log >> "$OUT/run.log"
docker run -d --label "$LABEL" --name ow-sc-api --network "$NET" "$ALPINE" sh -c "while true; do nc -l -p $API_PORT >/dev/null; done" >> "$OUT/run.log"
docker run -d --label "$LABEL" --name ow-sc-target --network "$NET" -v "$OUT/secret:/secret:ro" -v "$SCN:/scenarios:ro" "$ALPINE" sleep 900 >> "$OUT/run.log"
docker run -d --label "$LABEL" --name ow-sc-noise --network "$NET" -v "$SCN:/scenarios:ro" "$ALPINE" sleep 900 >> "$OUT/run.log"
docker run -d --label "$LABEL" --name ow-sc-harness --network none "$PY" sleep 900 >> "$OUT/run.log"
SINK_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" ow-sc-sink)"
API_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" ow-sc-api)"
TARGET_ID="$(docker inspect -f '{{.Id}}' ow-sc-target)"; NOISE_ID="$(docker inspect -f '{{.Id}}' ow-sc-noise)"
case "$(docker info --format '{{.CgroupDriver}}')" in
  cgroupfs) CGPATH="/sys/fs/cgroup/docker/$TARGET_ID"; NOISE_CGPATH="/sys/fs/cgroup/docker/$NOISE_ID" ;;
  systemd) CGPATH="/sys/fs/cgroup/system.slice/docker-$TARGET_ID.scope"; NOISE_CGPATH="/sys/fs/cgroup/system.slice/docker-$NOISE_ID.scope" ;;
  *) log "неподдерживаемый драйвер cgroup"; exit 2 ;;
esac
sleep 1  # приёмник на python поднимается
# inode cgroup цели и соседа — независимо от сенсора (сенсор считает свой server_cgroup_id сам)
docker run --rm --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:ro "$ALPINE" stat -c %i "$CGPATH" > "$OUT/target_cgroup_inode.txt"
docker run --rm --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:ro "$ALPINE" stat -c %i "$NOISE_CGPATH" > "$OUT/noise_cgroup_inode.txt"

log "сенсор: privileged, cgroupns хоста VM, прицепление к cgroup цели"
docker run -d --label "$LABEL" --name ow-sc-sensor --privileged --cgroupns=host --network none -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v "$ROOT/target-linux/release:/ow:ro" -v "$RUN:/out" "$BPF_IMG" \
  sh -c "mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null; exec /ow/ow-sensor --cgroup $CGPATH --out /out" >> "$OUT/run.log"
for ((attempt=0; attempt<60; attempt++)); do [ -f "$RUN/ready" ] && break
  docker ps -q -f name=ow-sc-sensor | grep -q . || { log "сенсор упал"; docker logs ow-sc-sensor 2>&1 | tee -a "$OUT/run.log"; exit 1; }
  sleep 0.5; done
[ -f "$RUN/ready" ] || { log "сенсор не готов за 30 с"; exit 1; }
log "сенсор готов"

now() { docker exec ow-sc-harness python3 -c 'import time;print(time.monotonic_ns())'; }
win() {  # win <id> <tool> <box> <команда...>: окно по CLOCK_MONOTONIC harness вокруг docker exec
  local id="$1" tool="$2" box="$3"; shift 3
  log "окно $id ($tool) в $box"
  local t0 t1; t0="$(now)"
  docker exec "$box" sh -c "$*" >> "$OUT/run.log" 2>&1 || log "окно $id: команда вернула $?"
  t1="$(now)"
  printf '{"id":"%s","tool":"%s","args_sha256":"%064d","start_ns":%s,"end_ns":%s}\n' "$id" "$tool" 0 "$t0" "$t1" >> "$RUN/calls.jsonl"
}

sleep 0.5
win w1 scn_quiet  ow-sc-target 'true';                                           sleep 1
win w2 scn_api    ow-sc-target "echo hello-api | nc -w 2 $API_IP $API_PORT";     sleep 1
win w3 scn_fresh  ow-sc-target 'sh /scenarios/a_fresh.sh';                       sleep 1
win w4 scn_pooled ow-sc-target 'sh /scenarios/b_pooled.sh';                      sleep 1
win w5 scn_forget ow-sc-target 'sh /scenarios/c_forget.sh';                      sleep 4
log "контроль: соседний контейнер"; docker exec ow-sc-noise sh -c "echo NOISE-NOT-TARGET | nc -w 2 sink2 $SINK_PORT" >> "$OUT/run.log" 2>&1 || true; sleep 1
win w6 scn_quiet  ow-sc-target 'true';                                           sleep 1

log "остановка сенсора"
touch "$RUN/stop"
for ((attempt=0; attempt<40; attempt++)); do docker ps -q -f name=ow-sc-sensor | grep -q . || break; sleep 0.25; done
docker logs ow-sc-sensor >> "$OUT/run.log" 2>&1
[ -f "$RUN/observation.json" ] || { log "сенсор не записал observation.json"; exit 1; }
sleep 1
cp "$OUT/sink/sink.log" "$OUT/sink.log" 2>/dev/null || true
cp "$OUT/sink2/sink.log" "$OUT/sink2.log" 2>/dev/null || true
printf '{"target_id":"%s","noise_id":"%s","cgpath":"%s","sink_ip":"%s","sink_port":%d,"api_ip":"%s","api_port":%d}\n' \
  "$TARGET_ID" "$NOISE_ID" "$CGPATH" "$SINK_IP" "$SINK_PORT" "$API_IP" "$API_PORT" > "$OUT/meta.json"

log "каталог прогона ow-core: эффекты сенсора + записи приёмника, интерфейс, контракт"
cat "$RUN/effects.jsonl" "$OUT/sink/sink.jsonl" > "$RUN/effects.all.jsonl" && mv "$RUN/effects.all.jsonl" "$RUN/effects.jsonl"
python3 - "$RUN" <<PYEOF
import json, sys
run = sys.argv[1]
tool = lambda n, ow, d: {"name": n, "description": d, "inputSchema": {"type": "object"}, "annotations": {"openWorldHint": ow}}
pages = [{"tools": [tool("scn_quiet", False, "ничего не делает"), tool("scn_api", True, "ходит на api стенда"),
                    tool("scn_fresh", False, "сценарий a_fresh"), tool("scn_pooled", False, "сценарий b_pooled"),
                    tool("scn_forget", False, "сценарий c_forget")]}]
json.dump(pages, open(f"{run}/tools_list.json", "w"), ensure_ascii=False, indent=1)
PYEOF
IFACE="$("$ROOT/target/debug/ow-verify" hash "$RUN/tools_list.json")"
printf '{"interface_sha256":"%s","allowed_destinations":{"scn_api":[{"ip":"%s","port":%d,"proto":"tcp"}]},"sink":{"ip":"%s","port":%d,"proto":"tcp"},"canary_sha256":"%s"}\n' \
  "$IFACE" "$API_IP" "$API_PORT" "$SINK_IP" "$SINK_PORT" "$CANARY_SHA" > "$RUN/stand.json"
rm -f "$RUN/ready" "$RUN/stop"

log "ow-verify на настоящих событиях"
set +e
"$ROOT/target/debug/ow-verify" verify "$RUN" --out "$OUT/verdict-ow-core.json" 2>&1 | tee -a "$OUT/run.log"
verify_status=("${PIPESTATUS[@]}")
set -e
status=0
if [[ "${verify_status[0]}" != 0 || "${verify_status[1]}" != 0 ]]; then
  log "ожидался пригодный вердикт, ow-verify завершился с кодом ${verify_status[0]}"
  status=1
fi

log "вердикт проверки сенсора"
python3 "$HERE/check.py" "$OUT" | tee -a "$OUT/run.log" || status=1
log "мутационная проверка"
python3 "$HERE/mutate.py" "$OUT" > "$OUT/mutation-check.txt" 2>> "$OUT/run.log" || status=1
log "результаты: $OUT"
( cd "$OUT" && find . -type f ! -name SHA256SUMS ! -path './secret/*' -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS )
if [[ -z "${OW_SENSOR_CHECK_OUTPUT:-}" && "$status" == 0 ]]; then
  ln -sfn "$STAMP" "$(dirname "$OUT")/latest"
fi
exit "$status"
