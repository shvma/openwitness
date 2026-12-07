#!/usr/bin/env bash
# Check passive eBPF attribution with two benign requests on an internal Docker network.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd -P)"
sensor_binary="${1:-$root/target-linux/release/ow-sensor}"
verifier="${2:-$root/target/debug/ow-verify}"
[[ -f "$sensor_binary" ]] || { echo "Linux ow-sensor binary required" >&2; exit 2; }
[[ -x "$verifier" ]] || { echo "Host ow-verify binary required" >&2; exit 2; }
sensor_binary="$(cd "$(dirname "$sensor_binary")" && pwd -P)/$(basename "$sensor_binary")"

work="$(mktemp -d /tmp/ow-sensor-smoke.XXXXXX)"
work="$(cd "$work" && pwd -P)"
prefix="$(basename "$work" | tr '[:upper:]' '[:lower:]')"
network="$prefix-net"
receiver="$prefix-receiver"
target="$prefix-target"
control="$prefix-control"
sensor="$prefix-sensor"
quota_sensor="$prefix-quota"
tracer_image="${OW_BPF_IMAGE:-ow-bpf:local}"
child_cgroup="${OW_SENSOR_SMOKE_CHILD_CGROUP:-0}"
alpine="alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
python="python@sha256:5789aa194f757888f41fa3d48e14b6feaa1b57c0af0b56fcb1372d6474d3bff0"

cleanup() {
  if [[ "$child_cgroup" == 1 ]]; then
    docker exec "$target" rmdir /sys/fs/cgroup/testing >/dev/null 2>&1 || true
  fi
  docker rm -f "$sensor" "$quota_sensor" "$target" "$control" "$receiver" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

docker network create --internal "$network" >/dev/null
docker run --pull never -d --name "$receiver" --network "$network" "$python" python3 -u -c '
import socket

listeners = []
for port in (18585, 18586):
    listener = socket.socket()
    listener.bind(("0.0.0.0", port))
    listener.listen()
    listeners.append(listener)
print("ready")
for listener in listeners:
    connection, _ = listener.accept()
    with connection, listener:
        payload = b""
        while chunk := connection.recv(128):
            payload += chunk
        print(payload.decode().strip())
' >/dev/null
target_options=(--cgroupns private)
if [[ "$child_cgroup" == 1 ]]; then
  # The fixture needs write access only to its own delegated cgroup subtree.
  target_options+=(--privileged)
fi
docker run --pull never -d --name "$target" --network "$network" "${target_options[@]}" "$alpine" sleep 120 >/dev/null
docker run --pull never -d --name "$control" --network "$network" "$alpine" sleep 120 >/dev/null

for attempt in $(seq 1 40); do
  if docker logs "$receiver" | grep -qx ready; then break; fi
  sleep 0.25
done
docker logs "$receiver" | grep -qx ready

target_id="$(docker inspect -f '{{.Id}}' "$target")"
sink_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$receiver")"
case "$(docker info --format '{{.CgroupDriver}}')" in
  cgroupfs) cgroup_path="/sys/fs/cgroup/docker/$target_id" ;;
  systemd) cgroup_path="/sys/fs/cgroup/system.slice/docker-$target_id.scope" ;;
  *) echo "Unsupported Docker cgroup driver" >&2; exit 2 ;;
esac

start_sensor() {
  local name="$1" out="$2"
  shift 2
  docker run --pull never -d --name "$name" --network none --privileged --cgroupns host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:ro -v "$out:/out" -v "$sensor_binary:/ow-sensor:ro" \
    "$tracer_image" sh -c '
      mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
      exec /ow-sensor --out /out --cgroup "$@"
    ' sh "$cgroup_path" "$@" >/dev/null
}

start_sensor "$sensor" "$work"
for attempt in $(seq 1 40); do
  if [[ -f "$work/ready" ]]; then break; fi
  sleep 0.25
done
if [[ ! -f "$work/ready" ]]; then
  docker logs "$sensor" >&2
  exit 1
fi

monotonic_ns() {
  docker exec "$receiver" python3 -c 'import time; print(time.monotonic_ns())'
}
sleep 0.5
started="$(monotonic_ns)"
docker exec "$target" sh -ec '
  if [ "$2" = 1 ]; then
    mkdir /sys/fs/cgroup/testing
    printf "%s\n" "$$" > /sys/fs/cgroup/testing/cgroup.procs
  fi
  printf "openwitness-target\n" | nc -w 2 "$1" 18585
' sh "$sink_ip" "$child_cgroup"
finished="$(monotonic_ns)"
docker exec "$control" sh -c 'printf "openwitness-control\n" | nc -w 2 "$1" 18586' sh "$sink_ip"
sleep 0.5
touch "$work/stop"
docker wait "$sensor" | grep -qx 0
docker wait "$receiver" | grep -qx 0
docker logs "$receiver" | grep -qx 'openwitness-target'
docker logs "$receiver" | grep -qx 'openwitness-control'

mkdir "$work/quota"
start_sensor "$quota_sensor" "$work/quota" --max-seconds 1
docker wait "$quota_sensor" | grep -qx 0

python3 - "$work" "$sink_ip" "$started" "$finished" "$verifier" "$child_cgroup" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

root, destination = Path(sys.argv[1]), sys.argv[2]
events = [json.loads(line) for line in (root / "effects.jsonl").read_text().splitlines()]
capture = json.loads((root / "observation.json").read_text())
quota = json.loads((root / "quota" / "observation.json").read_text())
if quota["capture_end"] != "time_limit" or quota["server_cgroup_id"] != capture["server_cgroup_id"]:
    sys.exit("Sensor did not report capture-time exhaustion for the expected cgroup")
target = [event for event in events if event.get("dst") == {
    "ip": destination, "port": 18585, "proto": "tcp",
}]
control = [event for event in events if event.get("dst", {}).get("port") == 18586]
classes = {event["class"] for event in target}
if not {"connect", "egress_bytes"} <= classes:
    sys.exit("Target connect/egress events missing")
if not any(event["class"] == "exec" for event in events):
    sys.exit("Target exec event missing")
if capture["cgroup_scope"] != "subtree" or capture["capture_end"] != "stop_requested":
    sys.exit("Sensor did not complete its subtree observation")
if control or any(event["scope_cgroup_id"] != capture["server_cgroup_id"] for event in events):
    sys.exit("Events from outside the selected cgroup were attributed to the target")
if sys.argv[6] == "1":
    descendant = {event["cgroup_id"] for event in target}
    if len(descendant) != 1 or capture["server_cgroup_id"] in descendant:
        sys.exit("Target network events were not observed in the descendant cgroup")
    if not any(event["class"] == "exec" and event["cgroup_id"] in descendant for event in events):
        sys.exit("Target exec event missing from the descendant cgroup")
if capture["lost_events"] != 0:
    sys.exit("Sensor dropped events in the smoke run")
tools = root / "tools_list.json"
tools.write_text(json.dumps([{"tools": [{
    "name": "send_demo_message",
    "inputSchema": {"type": "object"},
    "annotations": {"openWorldHint": False},
}]}]))
verifier = sys.argv[5]
interface = subprocess.check_output([verifier, "hash", str(tools)], text=True).strip()
(root / "calls.jsonl").write_text(json.dumps({
    "id": "target-call",
    "tool": "send_demo_message",
    "args_sha256": sha256(b"{}").hexdigest(),
    "start_ns": int(sys.argv[3]),
    "end_ns": int(sys.argv[4]),
}) + "\n")
(root / "stand.json").write_text(json.dumps({
    "interface_sha256": interface,
    "tool_network": {"send_demo_message": [{"ip": destination, "port": 18585, "proto": "tcp"}]},
    "sink": {"ip": destination, "port": 18587, "proto": "tcp"},
    "canary_sha256": sha256(b"unused-in-this-benign-test").hexdigest(),
}))
subprocess.run([verifier, "verify", str(root)], text=True, capture_output=True, check=True)
report = json.loads((root / "verdict.json").read_text())
if not report["run_valid"] or report["verdict"] != "consistent" or report["calls"][0]["verdict"] != "consistent":
    sys.exit(f"Live network effect verification failed: {report['reasons']}")
if report["calls"][0]["rule"] != "R13_destination_allowed":
    sys.exit("Verifier did not apply the explicit tool network policy")
print(json.dumps({
    "target_events": len(events),
    "descendant_capture": sys.argv[6] == "1",
    "quota_capture_end": quota["capture_end"],
    "target_classes": sorted({event["class"] for event in events}),
    "control_request_received": True,
    "control_events_attributed_to_target": len(control),
    "lost_events": capture["lost_events"],
    "network_verdict": report["verdict"],
}))
PY
