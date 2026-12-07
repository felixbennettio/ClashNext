#!/usr/bin/env bash
# Run from apps/linux in an Ubuntu CI session with a user systemd manager.
set -euo pipefail
binary=$(realpath "$1")
out=$(realpath -m "$2")
mkdir -p "$out"
install -Dm755 "$binary" "$HOME/.local/bin/clashnext-linux"
install -Dm644 clashnext.service "$HOME/.config/systemd/user/clashnext.service"
install -Dm600 default.yaml "$HOME/.config/clashnext/profile.yaml"
systemd-analyze --user verify "$HOME/.config/systemd/user/clashnext.service"
systemctl --user daemon-reload
trap 'systemctl --user stop clashnext.service' EXIT
systemctl --user start clashnext.service
# Exercise a SOCKS5 exchange over the service's documented port. The default
# profile rejects the request before any outbound socket is opened.
python3 - <<'PY'
import socket, time
for attempt in range(100):
    try:
        client = socket.create_connection(('127.0.0.1', 7890), timeout=2)
        break
    except ConnectionRefusedError:
        time.sleep(.1)
else:
    raise RuntimeError('Service listener unavailable')
with client, client.makefile('rb') as reader:
    client.sendall(b'\x05\x01\x00')
    assert reader.read(2) == b'\x05\x00'
    client.sendall(bytes.fromhex('05 01 00 01 7f 00 00 01 00 50'))
    assert reader.read(2) == bytes.fromhex('05 02')
PY
systemctl --user is-active --quiet clashnext.service
pid=$(systemctl --user show -p MainPID --value clashnext.service)
sudo journalctl -b "_UID=$(id -u)" "_PID=$pid" -o cat --no-pager | jq -se 'map(select(.origin == "live_runtime" and .takeover.listen_addr == "127.0.0.1:7890" and .mode == "rule")) | length == 1'
systemctl --user stop clashnext.service
test "$(systemctl --user show -p ActiveState --value clashnext.service)" = inactive
trap - EXIT

# Capture just the application's mapped X11 window, checking rendered content
# and the two exact design colors so an empty or stalled surface fails the gate.
for theme in light dark; do
  args=()
  [[ $theme == light ]] || args+=(--dark)
  "$binary" "${args[@]}" &
  pid=$!
  trap 'kill "$pid" 2>/dev/null || true' EXIT
  window=$(timeout 30 xdotool search --sync --all --onlyvisible --pid "$pid" --name 'ClashNext' | head -n1)
  for attempt in {1..40}; do
    import -window "$window" "$out/$theme.png"
    if /usr/bin/python3 - "$out/$theme.png" "$theme" <<'PY'
from collections import Counter
from PIL import Image
import sys
im = Image.open(sys.argv[1]).convert('RGB')
a, b = ('f7f8fa', 'ffffff') if sys.argv[2] == 'light' else ('0d1015', '151a22')
colors = Counter(im.getdata())
assert im.width >= 900 and im.height >= 600 and len(colors) > 40
assert all(colors[tuple(bytes.fromhex(x))] > 5000 for x in (a, b))
PY
    then break; fi
    (( attempt < 40 )) || exit 1
    sleep .25
  done
  kill "$pid"
  wait "$pid" || [[ $? == 143 ]]
  trap - EXIT
done
