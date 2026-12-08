@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package zone.routeforge.clashnext.android

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.activity.SystemBarStyle
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    private val inspector: ProfileInspector by viewModels()
    private val openDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(inspector::inspect)
    }
    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK && VpnService.prepare(this) == null) startAuthorized()
        else inspector.feedback = "VPN permission declined. Offline inspection is available."
    }
    private fun startAuthorized() {
        val p = inspector.profile ?: return
        val session = Tunnel.begin(p.bytes) ?: return
        try { startForegroundService(Intent(this, InstrumentVpnService::class.java).setAction(InstrumentVpnService.START)) }
        catch (_: RuntimeException) { Tunnel.finish(session, "VPN could not start.") }
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val prefs = remember { getSharedPreferences("appearance", MODE_PRIVATE) }
            var theme by remember { mutableStateOf(prefs.getString("theme", "跟随系统") ?: "跟随系统") }
            val dark = theme == "深色" || (theme == "跟随系统" && isSystemInDarkTheme())
            SideEffect {
                val bars = if (dark) SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    else SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.DKGRAY)
                enableEdgeToEdge(statusBarStyle = bars, navigationBarStyle = bars)
            }
            val palette = if (dark) darkColorScheme(
                background = Color(0xFF0D1117), surface = Color(0xFF161C26), onSurface = Color(0xFFF1F5F9),
                primary = Color(0xFF60A5FA), onPrimary = Color(0xFF0D1117), secondaryContainer = Color(0xFF213452),
                onSecondaryContainer = Color(0xFF93C5FD), tertiary = Color(0xFF34D399), outlineVariant = Color(0xFF293344))
            else lightColorScheme(background = Color(0xFFF4F6FA), surface = Color.White, onSurface = Color(0xFF0F172A),
                primary = Color(0xFF2563EB), secondaryContainer = Color(0xFFDBEAFE), onSecondaryContainer = Color(0xFF1D4ED8),
                tertiary = Color(0xFF047857), outlineVariant = Color(0xFFE2E8F0))
            MaterialTheme(colorScheme = palette) {
                val vpn by Tunnel.state.collectAsState()
                Instrument(inspector, vpn, theme, setTheme = { choice ->
                    theme = choice
                    prefs.edit().putString("theme", choice).apply()
                }, open = {
                    try { openDocument.launch(arrayOf("*/*")) }
                    catch (_: ActivityNotFoundException) { inspector.feedback = "System document picker unavailable." }
                }, connect = {
                    try {
                        val request = VpnService.prepare(this)
                        if (request == null) startAuthorized() else consent.launch(request)
                    } catch (_: RuntimeException) { inspector.feedback = "VPN permission unavailable." }
                }, share = { report ->
                    startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain")
                        .putExtra(Intent.EXTRA_TEXT, report), "Share redacted diagnostics"))
                })
            }
        }
    }
}

@Composable private fun Panel(title: String, content: @Composable ColumnScope.() -> Unit) {
    Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(18.dp), shadowElevation = 1.dp,
        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
            content()
        }
    }
}
@Composable private fun Reading(text: String) = Text(text, fontFamily = FontFamily.Monospace,
    style = MaterialTheme.typography.bodyMedium)

private enum class Page(val label: String, val path: String) {
    Home("首页", "M3 10.5L12 3L21 10.5 M5 9V21H10V15H14V21H19V9"),
    Policy("策略", "M6 3a3 3 0 1 0 .01 0 M18 3a3 3 0 1 0 .01 0 M12 15a3 3 0 1 0 .01 0 M7 9l4 6 M17 9l-4 6"),
    Connections("连接", "M2 12H6L9 3L15 21L18 12H22"),
    Profile("配置", "M5 2H14L20 8V22H5Z M14 2V8H20 M8 13H16 M8 17H14"),
    More("更多", "M3 3H10V10H3Z M14 3H21V10H14Z M3 14H10V21H3Z M14 14H21V21H14Z")
}

@Composable private fun Instrument(inspector: ProfileInspector, vpn: VpnState, theme: String, setTheme: (String) -> Unit,
                                   open: () -> Unit, connect: () -> Unit, share: (String) -> Unit) {
    var page by rememberSaveable { mutableStateOf(Page.Home) }
    val session = Tunnel.session
    val command: (Command) -> Unit = { session?.commands?.offer(it) }
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(Modifier.windowInsetsPadding(WindowInsets.safeDrawing), horizontalAlignment = Alignment.CenterHorizontally) {
            key(page) {
                Column(Modifier.weight(1f).widthIn(max = 720.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(if (page == Page.Home) "ClashNext" else page.label, Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineMedium)
                    if (vpn.note.isNotEmpty()) Text(vpn.note)
                    when (page) {
                        Page.Home -> {
                            val state = when (vpn.phase) {
                                Phase.Offline -> "VPN 已停止"
                                Phase.Starting -> "VPN 正在启动"
                                Phase.Live -> "VPN 已连接"
                                Phase.Stopping -> "VPN 正在断开"
                            }
                            Panel("系统隧道") {
                                val online = vpn.phase == Phase.Live
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically) {
                                    Text(state, style = MaterialTheme.typography.titleLarge,
                                        color = when (vpn.phase) {
                                            Phase.Live -> MaterialTheme.colorScheme.tertiary
                                            Phase.Offline -> MaterialTheme.colorScheme.error
                                            else -> MaterialTheme.colorScheme.primary
                                        })
                                    Switch(checked = online, onCheckedChange = {
                                        if (vpn.phase == Phase.Offline) connect() else session?.let(Tunnel::stop)
                                    }, enabled = when (vpn.phase) {
                                        Phase.Offline -> inspector.profile != null && inspector.comparison == null && !inspector.busy
                                        Phase.Live, Phase.Starting -> true
                                        Phase.Stopping -> false
                                    }, modifier = Modifier.semantics { contentDescription = if (vpn.phase == Phase.Offline) "连接 VPN" else "断开 VPN" })
                                }
                                if (vpn.phase == Phase.Offline) Text(inspector.feedback)
                            }
                            Panel("实时流量") { vpn.snapshot?.let { SnapshotSummary(it) } ?: Text("连接后显示隧道流量与速率曲线。") }
                            Panel("当前策略") {
                                Text(vpn.snapshot?.field("mode") ?: "暂无运行模式")
                                Row {
                                    TextButton({ page = Page.Policy }) { Text("查看策略") }
                                    TextButton({ page = Page.Profile }) { Text(if (inspector.profile == null) "导入配置" else "查看配置") }
                                }
                            }
                        }
                        Page.Policy -> { Routes(vpn, command); Metrics(vpn.snapshot) }
                        Page.Connections -> Connections(vpn, command)
                        Page.Profile -> Panel("本地配置") {
                            Text(inspector.feedback)
                            inspector.profile?.let { profile ->
                                Text(listOf("Clash YAML", "Surge conf", "sing-box JSON")[profile.format])
                                Reading("节点 ${profile.counts.field("nodes")} · 策略组 ${profile.counts.field("groups")} · 规则 ${profile.counts.field("rules")}")
                            }
                            OutlinedButton(open, enabled = !inspector.busy && inspector.comparison == null && vpn.phase == Phase.Offline) {
                                Text(if (inspector.profile == null) "导入文件" else "比较新配置")
                            }
                            inspector.comparison?.let { diff ->
                                Diff(diff)
                                Row { TextButton({ inspector.resolve(true) }) { Text("应用变更") }; TextButton({ inspector.resolve(false) }) { Text("保留当前配置") } }
                            }
                        }
                        Page.More -> {
                            Panel("外观") {
                                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    listOf("浅色", "深色", "跟随系统").forEach { name ->
                                        FilterChip(selected = theme == name, onClick = { setTheme(name) }, label = { Text(name) })
                                    }
                                }
                            }
                            Panel("DNS 与 Fake-IP") {
                                val takeover = vpn.snapshot?.getJSONObject("takeover")
                                if (takeover == null) Text("连接后显示内核采样。") else {
                                    Reading("DNS ${if (takeover.getBoolean("dns_enabled")) "已启用" else "已关闭"} · 嗅探 ${if (takeover.getBoolean("sniff_enabled")) "已启用" else "已关闭"}")
                                    val pool = takeover.optJSONObject("fake_ip_pool")
                                    if (pool == null) Text("暂无 Fake-IP 池观测") else {
                                        Reading("IPv4 ${pool.field("ipv4_used")} / ${pool.field("ipv4_capacity")}")
                                        Reading("IPv6 ${pool.field("ipv6_used")} / ${pool.field("ipv6_capacity")}")
                                    }
                                }
                            }
                            Estimate(inspector)
                            Panel("脱敏诊断") {
                                val report = diagnostics(vpn)
                                Reading(report)
                                OutlinedButton({ share(report) }) { Text("分享诊断") }
                            }
                        }
                    }
                }
            }
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface, windowInsets = WindowInsets(0, 0, 0, 0)) {
                Page.entries.forEach { tab ->
                    NavigationBarItem(selected = page == tab, onClick = { page = tab }, label = { Text(tab.label) }, icon = {
                        val path = remember(tab) { PathParser().parsePathString(tab.path).toPath() }
                        val tint = LocalContentColor.current
                        Canvas(Modifier.size(24.dp)) { scale(size.width / 24f, pivot = Offset.Zero) { drawPath(path, tint, style = Stroke(1.8f)) } }
                    })
                }
            }
        }
    }
}

@Composable private fun Diff(d: JSONObject) {
    Text("导入前差异预览", style = MaterialTheme.typography.titleMedium)
    Reading("模式 ${d.field("old_mode")} → ${d.field("new_mode")}")
    for (key in listOf("nodes", "groups")) {
        val delta = d.getJSONObject(key)
        Reading("${if (key == "nodes") "节点" else "策略组"}  +${delta.getJSONArray("added").length()}  −${delta.getJSONArray("removed").length()}  修改 ${delta.getJSONArray("changed").length()}")
    }
    val rules = d.getJSONObject("rules")
    Reading("规则 ${rules.field("old_count")} → ${rules.field("new_count")} · ${if (rules.getBoolean("order_changed")) "顺序改变" else "顺序不变"}")
    Reading("样本路由变更 ${d.getJSONArray("target_changes").length()} / ${d.field("evaluated_targets")}")
    d.getJSONArray("target_changes").objects().forEach { change ->
        Reading("${change.field("target")} · ${change.field("old_final_action")} → ${change.field("new_final_action")}")
    }
}

@Composable private fun SnapshotSummary(s: JSONObject) {
    val traffic = s.getJSONObject("traffic"); val counts = s.getJSONObject("counts"); val takeover = s.getJSONObject("takeover")
    Reading("↑ ${traffic.field("up_bps")} B/s    ↓ ${traffic.field("down_bps")} B/s")
    val history = traffic.getJSONArray("history").objects()
    if (history.isNotEmpty()) {
        val peak = history.maxOf { maxOf(it.getLong("up_bps"), it.getLong("down_bps")) }
        val upColor = MaterialTheme.colorScheme.primary
        val downColor = MaterialTheme.colorScheme.tertiary
        val first = history.first().getLong("unix_sec")
        val duration = (history.last().getLong("unix_sec") - first).coerceAtLeast(1)
        androidx.compose.foundation.Canvas(Modifier.fillMaxWidth().height(48.dp)) {
            fun point(sample: JSONObject, field: String) = androidx.compose.ui.geometry.Offset(
                (sample.getLong("unix_sec") - first).toFloat() / duration * size.width,
                size.height * (1f - sample.getLong(field).toFloat() / peak.coerceAtLeast(1)))
            for (i in 1 until history.size) {
                val previous = history[i - 1]
                val current = history[i]
                drawLine(upColor, point(previous, "up_bps"), point(current, "up_bps"), 2.dp.toPx())
                drawLine(downColor, point(previous, "down_bps"), point(current, "down_bps"), 1.dp.toPx())
            }
        }
        Reading("近期峰值 $peak B/s · ${history.size} 个样本")
    }
    Reading("累计上传 ${traffic.field("bytes_uploaded")} B · 下载 ${traffic.field("bytes_downloaded")} B")
    Reading("活跃 ${counts.field("active_connections")} / 累计 ${counts.field("total_connections")}")
    Reading("直连 ${counts.field("direct_connections")} · 代理 ${counts.field("proxied_connections")} · 拒绝 ${counts.field("rejected_connections")}")
    Reading("${s.field("engine")} · TUN ${if (takeover.getBoolean("tun_active")) "已启用" else "已关闭"}")
}

@Composable private fun Routes(vpn: VpnState, command: (Command) -> Unit) {
    val s = vpn.snapshot
    if (s != null) {
        Panel("路由模式 · ${s.field("mode")}") {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) { listOf("规则", "全局", "直连").forEachIndexed { i, name ->
                FilterChip(selected = s.field("mode") == listOf("rule", "global", "direct")[i],
                    onClick = { command(Command.Mode(i)) }, label = { Text(name) })
            } }
        }
        val groups = s.getJSONObject("groups")
        s.getJSONArray("group_order").strings().forEach { key ->
            val group = groups.getJSONObject(key)
            Panel(key) {
                Reading("${group.field("kind")} · 当前成员 ${group.field("now")}")
                if (group.field("kind") == "select") {
                    var expanded by remember(key) { mutableStateOf(false) }
                    Box {
                        OutlinedButton({ expanded = true }) { Text("切换 $key 的成员") }
                        DropdownMenu(expanded, { expanded = false }) { group.getJSONArray("all").strings().forEach { member ->
                            DropdownMenuItem(text = { Text(member) }, onClick = { expanded = false; command(Command.Select(key, member)) })
                        } }
                    }
                }
            }
        }
    } else Panel("运行策略") { Text("连接 VPN 后可切换模式与策略组。") }
}

@Composable private fun Connections(vpn: VpnState, command: (Command) -> Unit) {
    val snapshot = vpn.snapshot
    if (snapshot == null) {
        Panel("活跃连接") { Text("连接 VPN 后可查看实时连接。") }
        return
    }
    var query by remember { mutableStateOf("") }
    val connections = snapshot.getJSONArray("connections").objects()
    Panel("活跃连接 · ${snapshot.getJSONObject("counts").field("active_connections")}") {
        OutlinedTextField(query, { query = it }, label = { Text("搜索地址、规则或出口") }, singleLine = true)
        Text("已有连接沿用建立时出口。")
    }
    val matches = connections.filter { c -> listOf(c.field("host"), c.field("destination_ip"), c.field("rule"), c.getJSONArray("chains").strings().joinToString()).any { it.contains(query, ignoreCase = true) } }
    if (matches.isEmpty()) Text(if (connections.isEmpty()) "尚未观测到连接" else "没有匹配的连接")
    vpn.observed?.let { Panel("最近观测的链路 · Observed trace") { Reading(it) } }
    matches.forEach { c ->
        val host = c.optString("host").ifBlank { c.field("destination_ip") }
        Panel("连接 #${c.field("id")}") {
            Reading("${c.field("network")} · ${c.field("rule")} · ${c.getJSONArray("chains").strings().joinToString(" → ")}")
            Reading("↑ ${c.field("upload_bps")} B/s · ↓ ${c.field("download_bps")} B/s")
            OutlinedButton({ command(Command.Trace(c.getLong("id"))) }) { Text("查看链路 · $host:${c.field("destination_port")}") }
        }
    }
}

@Composable private fun Estimate(inspector: ProfileInspector) {
    Panel("离线路由模拟") {
        var target by remember { mutableStateOf("") }; var port by remember { mutableStateOf("") }; var udp by remember { mutableStateOf(false) }
        OutlinedTextField(target, { target = it }, label = { Text("域名或 IP") }, singleLine = true)
        OutlinedTextField(port, { port = it }, label = { Text("端口（可选）") }, singleLine = true)
        Row(verticalAlignment = Alignment.CenterVertically) { Checkbox(udp, { udp = it }); Text(if (udp) "UDP" else "TCP") }
        val number = if (port.isEmpty()) 0 else port.toIntOrNull() ?: -1
        OutlinedButton({ inspector.trace(target, number, udp) }, enabled = inspector.profile != null && !inspector.busy && target.trim().encodeToByteArray().size in 1..255 && number in 0..65535) { Text("模拟路由") }
        inspector.estimate?.let { Reading(it) }
    }
}

@Composable private fun Metrics(snapshot: JSONObject?) {
    val nodes = snapshot?.getJSONObject("nodes")
    if (nodes == null || nodes.length() == 0) {
        Panel("节点观测") { Text(if (nodes == null) "连接 VPN 后显示节点样本。" else "当前配置没有代理节点。") }
        return
    }
    var query by remember { mutableStateOf("") }
    var sortByLatency by rememberSaveable { mutableStateOf(false) }
    Panel("节点观测 · ${nodes.length()}") {
        OutlinedTextField(query, { query = it }, label = { Text("搜索节点或协议") }, singleLine = true)
        FilterChip(selected = sortByLatency, onClick = { sortByLatency = !sortByLatency }, label = { Text("按探测延迟排序") })
    }
    val matches = nodes.keys().asSequence().filter { key ->
        key.contains(query, true) || nodes.getJSONObject(key).field("protocol").contains(query, true)
    }.sorted().toList()
    if (matches.isEmpty()) Text("没有匹配的节点")
    val ordered = if (sortByLatency) matches.sortedBy { nodes.getJSONObject(it).optLong("probe_rtt_ms", Long.MAX_VALUE) } else matches
    ordered.forEach { key ->
        val node = nodes.getJSONObject(key)
        Panel(key) {
            fun latency(field: String) = if (node.isNull(field)) "未采样" else "${node.getLong(field)} ms"
            val probe = node.optLong("probe_rtt_ms", -1L)
            val color = when {
                probe < 0 -> MaterialTheme.colorScheme.onSurfaceVariant
                probe < 80 -> MaterialTheme.colorScheme.tertiary
                probe <= 180 -> if (MaterialTheme.colorScheme.background == Color(0xFF0D1117)) Color(0xFFFBBF24) else Color(0xFF92400E)
                else -> MaterialTheme.colorScheme.error
            }
            Text("${node.field("protocol")} · HTTP(S) 探测 ${latency("probe_rtt_ms")}", color = color)
            Reading("握手 ${latency("handshake_rtt_ms")} · EWMA ${latency("ewma_rtt_ms")} · 最近 ${latency("last_rtt_ms")}")
            val exit = node.optJSONObject("exit_observation")
            Reading(if (exit == null) "出口 IP / ASN · 未观测" else
                "出口 ${exit.field("exit_ip")} · ${exit.field("country_code")} · ASN ${exit.field("asn")}\n采样时间 ${exit.field("observed_unix_ms")} ms Unix")
        }
    }
}

// Export by allowlist. Event detail, subjects, hosts, names and profile contents never enter the report.
internal fun diagnostics(vpn: VpnState): String = buildString {
    append("ClashNext · ${vpn.phase.name}")
    vpn.snapshot?.let { s ->
        val counts = s.getJSONObject("counts")
        append("\nContract v${s.getInt("schema_version")} · rules ${s.getInt("rule_count")}")
        append("\nConnections ${counts.getLong("total_connections")} · rejected ${counts.getLong("rejected_connections")}")
        val known = setOf("mode_changed", "group_selected", "profile_reloaded", "rules_updated", "node_failure", "probe_completed", "dns_error", "memory_warning")
        s.getJSONArray("events").objects().takeLast(12).forEach {
            append("\n#${it.getLong("seq")}  ${it.optString("kind").takeIf(known::contains) ?: "event"}")
        }
    }
}
