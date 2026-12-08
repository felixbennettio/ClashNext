#!/usr/bin/env bash
# Exercise the production binary with LXQt's StatusNotifier plugin on a fresh session bus.
set -euo pipefail
binary=$(realpath "$1")
out=$(realpath "$2")
work=$(mktemp -d)
mkdir -p "$HOME/.config/lxqt"
cat > "$HOME/.config/lxqt/panel.conf" <<'EOF'
[General]
panels=panel1

[panel1]
plugins=statusnotifier, worldclock
position=Top
panelSize=36
alignment=Left
width=100
width-percent=true

[statusnotifier]
type=statusnotifier

[worldclock]
type=worldclock
EOF
openbox &
wm=$!
lxqt-panel &
panel=$!
trap 'kill "$panel" "$wm" 2>/dev/null || true' EXIT
watcher=org.kde.StatusNotifierWatcher
gdbus wait --session --timeout 30 "$watcher"
"$binary" &
app=$!
trap 'kill "$app" "$panel" "$wm" 2>/dev/null || true' EXIT
window=$(timeout 30 xdotool search --sync --all --onlyvisible --pid "$app" --name ClashNext | head -1)
for attempt in {1..60}; do
  items=$(gdbus call --session --dest "$watcher" --object-path /StatusNotifierWatcher \
    --method org.freedesktop.DBus.Properties.Get "$watcher" RegisteredStatusNotifierItems)
  [[ $items == *clashnext* ]] && break
  sleep .25
done
echo "$items"
[[ $items == *clashnext* ]]
# Click the desktop Settings rail entry and verify its distinctive content in pixels.
xdotool windowactivate --sync "$window" mousemove --window "$window" 58 400 click 1
for attempt in {1..15}; do
  import -window "$window" "$work/settings.png"
  text=$(tesseract "$work/settings.png" stdout -l chi_sim --psm 11 2>/dev/null | tr -d '[:space:]')
  [[ $text == *网络监听* || $text == *跟随系统* ]] && break
  sleep .3
done
echo "$text"
[[ $text == *网络监听* || $text == *跟随系统* ]]
xdotool windowminimize "$window"
# Right-click the first panel plugin. OCR the root capture to prove its menu is open.
xdotool mousemove 16 18 click 3
for attempt in {1..10}; do
  import -window root "$work/tray.png"
  text=$(convert "$work/tray.png" -crop 500x550+0+0 -resize 200% png:- | \
    tesseract stdin stdout -l chi_sim+eng --psm 11 2>/dev/null | tr -d '[:space:]')
  [[ $text == *模式* && $text == *ClashNext* ]] && break
  sleep .3
done
echo "$text"
[[ $text == *模式* && $text == *ClashNext* ]]
cp "$work/tray.png" "$out/tray-menu.png"
