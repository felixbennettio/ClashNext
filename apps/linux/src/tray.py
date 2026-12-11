"""Embedded Ayatana StatusNotifierItem. The window owns all proxy operations."""
import sys
import threading
from pathlib import Path

import gi

gi.require_version('Gtk', '3.0')
gi.require_version('AyatanaAppIndicator3', '0.1')
from gi.repository import AyatanaAppIndicator3 as Indicator, GLib, Gtk

icon_path = Path(sys.argv[1]) if len(sys.argv) > 1 else None
icon_name = str(icon_path) if icon_path and icon_path.is_file() else 'network-transmit-receive'
indicator = Indicator.Indicator.new('clashnext', icon_name, Indicator.IndicatorCategory.APPLICATION_STATUS)
menu = Gtk.Menu()


def item(parent, label, action=None):
    entry = Gtk.MenuItem(label=label)
    parent.append(entry)
    if action:
        entry.connect('activate', lambda _: print(action, flush=True))
    return entry


status = item(menu, 'ClashNext')
status.set_sensitive(False)
for label, key in [('规则模式', 'rule'), ('全局模式', 'global'), ('直连模式', 'direct')]:
    item(menu, label, key)
pages = Gtk.Menu()
item(menu, '打开页面').set_submenu(pages)
for index, label in enumerate(('首页', '策略', '连接', '配置', '高级功能', '设置')):
    item(pages, label, str(index))
item(menu, '显示主窗口', 'show')
item(menu, '启动用户服务', 'start')
item(menu, '启停窗口本地核心', 'core')
item(menu, '停止用户服务', 'stop')
item(menu, '退出 ClashNext', 'quit')
menu.show_all()
indicator.set_menu(menu)
indicator.set_status(Indicator.IndicatorStatus.ACTIVE)


def receive():
    for line in sys.stdin:
        GLib.idle_add(status.set_label, line.strip())
    GLib.idle_add(Gtk.main_quit)


threading.Thread(target=receive, daemon=True).start()
Gtk.main()
