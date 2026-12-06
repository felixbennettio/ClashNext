#!/usr/bin/env bash
set -euo pipefail
umask 077
fixture=$(mktemp -d "$RUNNER_TEMP/cn-awg.XXXXXX")
ns="cn-awg-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
trap 'rm -rf -- "$fixture"' EXIT
curl -fsSL --retry 3 --max-time 90 https://codeload.github.com/amnezia-vpn/amneziawg-go/tar.gz/refs/tags/v0.2.19 -o "$fixture/source.tar.gz"
test "$(stat -c %s "$fixture/source.tar.gz")" = 128081
(cd "$fixture" && sha256sum -c <<< 'd2fde8df81199e2350b43f387fe79b3056a2278457504fa1f91cd170cb0f474b  source.tar.gz')
tar -xzf "$fixture/source.tar.gz" -C "$fixture"
(
  cd "$fixture/amneziawg-go-0.2.19"
  python3 - <<'PY'
from pathlib import Path
path = Path('conn/bind_std.go')
code = path.read_text()
old = 'listenConfig().ListenPacket(context.Background(), network, ":"+strconv.Itoa(port))'
new = 'listenConfig().ListenPacket(context.Background(), network, net.JoinHostPort(map[string]string{"udp4":"127.0.0.1", "udp6":"::1"}[network], strconv.Itoa(port)))'
assert code.count(old) == 1
path.write_text(code.replace(old, new))
PY
  GOTOOLCHAIN=local go build -mod=readonly -trimpath -o "$fixture/awg" .
)
wg genkey > "$fixture/client.key"
touch "$fixture/server.pub"
sudo ip netns add "$ns"
cleanup() {
  for pid in $(sudo ip netns pids "$ns"); do sudo kill "$pid" || true; done
  sudo ip netns del "$ns"
  rm -rf -- "$fixture"
}
trap cleanup EXIT
sudo ip -n "$ns" link set lo up
sudo ip -n "$ns" addr add 127.0.0.2/32 dev lo
sudo ip netns exec "$ns" "$fixture/awg" -f cnawg &
cn="$PWD/target/debug/cn"
helper="$PWD/.github/scripts/awg_peer.py"
sudo ip netns exec "$ns" python3 -I "$helper" configure "$fixture" "$cn"
sudo ip -n "$ns" link set cnawg up
sudo ip netns exec "$ns" sysctl -qw net.ipv4.conf.cnawg.route_localnet=1
sudo ip -n "$ns" route add 10.90.0.2/32 dev cnawg src 127.0.0.2
sudo ip netns exec "$ns" sudo -u "$(id -un)" python3 -I "$helper" reject "$fixture" "$cn"
sudo ip netns exec "$ns" python3 -I "$helper" verify-rejection "$fixture" "$cn"
sudo ip netns exec "$ns" sudo -u "$(id -un)" python3 -I "$helper" exchange "$fixture" "$cn"
sudo ip netns exec "$ns" python3 -I "$helper" verify "$fixture" "$cn"
