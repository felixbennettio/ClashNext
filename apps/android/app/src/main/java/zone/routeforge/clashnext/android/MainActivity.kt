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
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CutCornerShape
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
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
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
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
                enableEdgeToEdge(statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT), navigationBarStyle = bars)
            }
            EndfieldTheme(dark) {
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

private val Signal = Color(0xFFFFFA00)
private val CommandInk = Color(0xFF161616)
private val CommandText = Color(0xFFEDEDED)
private val CommandMuted = Color(0xFFB8B8B8)
private val Cut = CutCornerShape(bottomEnd = 6.dp)
private val Mechanical = CubicBezierEasing(0.7f, 0f, 0.2f, 1f)

@OptIn(androidx.compose.ui.text.ExperimentalTextApi::class)
private fun saira(weight: Int, width: Float) = FontFamily(Font(R.font.saira,
    weight = FontWeight(weight),
    variationSettings = FontVariation.Settings(FontVariation.weight(weight), FontVariation.width(width))))

private val LabelFace = saira(600, 125f)
private val NumberFace = saira(700, 112f)
private val EyebrowStyle = TextStyle(fontFamily = LabelFace, fontWeight = FontWeight.SemiBold,
    fontSize = 11.sp, lineHeight = 16.sp, letterSpacing = 1.54.sp)

@Composable private fun EndfieldTheme(dark: Boolean, content: @Composable () -> Unit) {
    val square = CutCornerShape(0.dp)
    val scheme = if (dark) darkColorScheme(
        background = Color(0xFF191919), surface = Color(0xFF222222), surfaceContainer = Color(0xFF222222),
        onBackground = CommandText, onSurface = CommandText, primary = CommandText, onPrimary = CommandInk,
        onSurfaceVariant = Color(0xFFA3A3A3), outline = Color(0xFF737373),
        outlineVariant = Color(0xFF353535), surfaceVariant = Color(0xFF2E2E2E), error = CommandText,
    ) else lightColorScheme(
        background = Color(0xFFF4F4F2), surface = Color.White, surfaceContainer = Color.White,
        onBackground = CommandInk, onSurface = CommandInk, primary = CommandInk, onPrimary = Color.White,
        onSurfaceVariant = Color(0xFF5C5C5C), outline = Color(0xFF858581),
        outlineVariant = Color(0xFFD9D9D6), surfaceVariant = Color(0xFFE4E4E0), error = CommandInk,
    )
    MaterialTheme(colorScheme = scheme, shapes = Shapes(square, square, square, square, square), content = content)
}

@Composable private fun Eyebrow(text: String, color: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Text("// $text", Modifier.clearAndSetSemantics {}, color = color, style = EyebrowStyle)
}

@Composable private fun SectionTitle(title: String, label: String, large: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        if (label.isNotEmpty()) Eyebrow(label)
        Text(title, Modifier.semantics { heading() }, fontWeight = FontWeight.Bold,
            style = if (large) MaterialTheme.typography.headlineMedium else MaterialTheme.typography.titleMedium)
    }
}

@Composable private fun Panel(title: String, label: String = "", content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface)) {
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            SectionTitle(title, label)
            content()
        }
    }
}

@Composable private fun Record(title: String, content: @Composable ColumnScope.() -> Unit) {
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
    Column(Modifier.fillMaxWidth().padding(vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, Modifier.semantics { heading() }, fontWeight = FontWeight.Bold)
        content()
    }
}

@Composable private fun Reading(text: String) = Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant,
    style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = "tnum"))

@Composable private fun EmptyState(text: String) {
    val colors = MaterialTheme.colorScheme
    Row(Modifier.fillMaxWidth().background(colors.surface), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.width(16.dp).height(48.dp).drawBehind {
            clipRect {
                var x = -size.height
                while (x < size.width) {
                    drawLine(colors.onSurface.copy(alpha = .22f), Offset(x, size.height), Offset(x + size.height, 0f), 1.5.dp.toPx())
                    x += 9.2.dp.toPx()
                }
            }
        })
        Text(text, Modifier.weight(1f).padding(12.dp), style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable private fun Action(label: String, modifier: Modifier = Modifier, enabled: Boolean = true,
                               primary: Boolean = false, selected: Boolean? = null, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val focused by interaction.collectIsFocusedAsState()
    val wipe by animateFloatAsState(if (pressed) 1f else 0f, tween(if (pressed) 100 else 200, easing = Mechanical), label = "press")
    val accented = enabled && (primary || selected == true)
    val fill = if (accented) Signal else colors.surfaceVariant
    val text = if (accented) CommandInk else if (enabled) colors.onSurface else colors.onSurfaceVariant
    val input = if (selected == null) Modifier.clickable(interaction, indication = null, enabled = enabled, role = Role.Button, onClick = onClick)
        else Modifier.selectable(selected, interaction, indication = null, enabled = enabled, role = Role.RadioButton, onClick = onClick)
    Box(modifier.heightIn(min = 48.dp).clip(Cut).drawBehind {
        drawRect(fill)
        drawRect(text.copy(alpha = .12f), size = Size(size.width * wipe, size.height))
    }.then(if (focused) Modifier.border(2.dp, text, Cut) else Modifier).then(input)
        .padding(horizontal = 12.dp, vertical = 8.dp), contentAlignment = Alignment.Center) {
        Text(label, color = text, textAlign = TextAlign.Center, style = MaterialTheme.typography.labelLarge,
            fontWeight = if (primary || selected == true) FontWeight.Bold else FontWeight.Medium)
    }
}

private enum class Page(val tab: String, val english: String, val title: String, val section: String) {
    Home("首页", "HOME", "运行总览", "OVERVIEW"),
    Policy("策略", "POLICY", "路由策略", "ROUTING POLICY"),
    Connections("连接", "LINKS", "实时连接", "LIVE CONNECTIONS"),
    Profile("配置", "PROFILE", "配置管理", "PROFILE MANAGEMENT"),
    More("更多", "MORE", "工具与设置", "TOOLS & SETTINGS"),
}

private val Phase.label: String get() = when (this) {
    Phase.Offline -> "VPN 已停止"
    Phase.Starting -> "VPN 正在启动"
    Phase.Live -> "VPN 已连接"
    Phase.Stopping -> "VPN 正在断开"
}

@Composable private fun CommandBar(vpn: VpnState) {
    Row(Modifier.fillMaxWidth().background(CommandInk).windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
        .padding(horizontal = 16.dp, vertical = 10.dp), horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text("ClashNext", Modifier.weight(1f), color = CommandText, fontFamily = LabelFace,
            fontWeight = FontWeight.SemiBold, fontSize = 18.sp)
        val state = when (vpn.phase) {
            Phase.Offline -> "未连接"
            Phase.Starting -> "启动中"
            Phase.Live -> "已连接"
            Phase.Stopping -> "断开中"
        }
        Text(state, Modifier.border(1.dp, CommandMuted).padding(horizontal = 8.dp, vertical = 4.dp),
            color = CommandText, style = MaterialTheme.typography.labelMedium)
    }
}

@Composable private fun Tabs(page: Page, onChange: (Page) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Column(Modifier.fillMaxWidth().background(colors.surface)) {
        HorizontalDivider(color = colors.outlineVariant)
        Row(Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
            .widthIn(max = 720.dp).fillMaxWidth().align(Alignment.CenterHorizontally).selectableGroup().padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(3.dp)) {
            Page.entries.forEach { tab ->
                val selected = page == tab
                val interaction = remember { MutableInteractionSource() }
                val focused by interaction.collectIsFocusedAsState()
                val pressed by interaction.collectIsPressedAsState()
                val foreground = if (selected) CommandInk else colors.onSurface
                val fill = if (selected) Signal else if (pressed) colors.surfaceVariant else colors.surface
                Column(Modifier.weight(1f).heightIn(min = 56.dp).clip(Cut).background(fill)
                    .then(if (focused) Modifier.border(2.dp, foreground, Cut) else Modifier)
                    .selectable(selected, interaction, indication = null, role = Role.Tab) { onChange(tab) }
                    .clearAndSetSemantics { contentDescription = tab.tab }
                    .padding(horizontal = 2.dp, vertical = 6.dp),
                    horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                    Text(tab.english, Modifier.clearAndSetSemantics {}, color = foreground,
                        style = EyebrowStyle.copy(fontSize = 9.sp, letterSpacing = .45.sp), textAlign = TextAlign.Center)
                    Text(tab.tab, color = foreground, style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal, textAlign = TextAlign.Center)
                }
            }
        }
    }
}

@Composable private fun Instrument(inspector: ProfileInspector, vpn: VpnState, theme: String, setTheme: (String) -> Unit,
                                   open: () -> Unit, connect: () -> Unit, share: (String) -> Unit) {
    var page by rememberSaveable { mutableStateOf(Page.Home) }
    val session = Tunnel.session
    val command: (Command) -> Unit = { session?.commands?.offer(it) }
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            CommandBar(vpn)
            key(page) {
                Column(Modifier.weight(1f).windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))
                    .widthIn(max = 720.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    SectionTitle(page.title, page.section, large = true)
                    if (vpn.note.isNotEmpty()) Text(vpn.note, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    when (page) {
                        Page.Home -> Console(inspector, vpn, connect, { session?.let(Tunnel::stop) },
                            openProfile = { page = Page.Profile }, openPolicy = { page = Page.Policy })
                        Page.Policy -> { Routes(vpn, command); Metrics(vpn.snapshot) }
                        Page.Connections -> Connections(vpn, command)
                        Page.Profile -> Panel("本地配置", "LOCAL PROFILE") {
                            Text(inspector.feedback)
                            inspector.profile?.let { profile ->
                                Text(listOf("Clash YAML", "Surge conf", "sing-box JSON")[profile.format])
                                Reading("节点 ${profile.counts.field("nodes")} · 策略组 ${profile.counts.field("groups")} · 规则 ${profile.counts.field("rules")}")
                            }
                            Action(if (inspector.profile == null) "导入文件" else "比较新配置", primary = true,
                                enabled = !inspector.busy && inspector.comparison == null && vpn.phase == Phase.Offline, onClick = open)
                            inspector.comparison?.let { diff ->
                                Diff(diff)
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Action("应用变更", Modifier.weight(1f), primary = true) { inspector.resolve(true) }
                                    Action("保留当前配置", Modifier.weight(1f)) { inspector.resolve(false) }
                                }
                            }
                        }
                        Page.More -> {
                            Panel("外观", "APPEARANCE") {
                                Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("浅色", "深色", "跟随系统").forEach { name ->
                                        Action(name, Modifier.weight(1f), selected = theme == name) { setTheme(name) }
                                    }
                                }
                            }
                            Panel("DNS 与 Fake-IP", "DNS & FAKE-IP") {
                                val takeover = vpn.snapshot?.getJSONObject("takeover")
                                if (takeover == null) EmptyState("连接后显示内核采样。") else {
                                    Reading("DNS ${if (takeover.getBoolean("dns_enabled")) "已启用" else "已关闭"} · 嗅探 ${if (takeover.getBoolean("sniff_enabled")) "已启用" else "已关闭"}")
                                    val pool = takeover.optJSONObject("fake_ip_pool")
                                    if (pool == null) Text("暂无 Fake-IP 池观测") else {
                                        Reading("IPv4 ${pool.field("ipv4_used")} / ${pool.field("ipv4_capacity")}")
                                        Reading("IPv6 ${pool.field("ipv6_used")} / ${pool.field("ipv6_capacity")}")
                                    }
                                }
                            }
                            Estimate(inspector)
                            Panel("脱敏诊断", "REDACTED DIAGNOSTICS") {
                                val report = diagnostics(vpn)
                                Text(report, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                Action("分享诊断") { share(report) }
                            }
                        }
                    }
                }
            }
            Tabs(page) { page = it }
        }
    }
}

@Composable private fun Console(inspector: ProfileInspector, vpn: VpnState, connect: () -> Unit,
                                disconnect: () -> Unit, openProfile: () -> Unit, openPolicy: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val snapshot = vpn.snapshot
    val counts = snapshot?.optJSONObject("counts")
    Column(Modifier.fillMaxWidth().background(colors.surface)) {
        Box(Modifier.width(52.dp).height(4.dp).background(colors.onSurface))
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Eyebrow("SYSTEM TUNNEL")
            Text(vpn.phase.label, Modifier.semantics { heading(); liveRegion = LiveRegionMode.Polite },
                style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            HorizontalDivider(color = colors.outlineVariant)
            Reading("路由模式 / ${snapshot?.field("mode") ?: "未运行"}")
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                Counter("活跃连接", counts?.field("active_connections") ?: "—", Modifier.weight(1f))
                Counter("生效规则", snapshot?.field("rule_count") ?: "—", Modifier.weight(1f))
            }
            Action(if (vpn.phase == Phase.Offline) "连接 VPN" else "断开 VPN", Modifier.fillMaxWidth(),
                enabled = when (vpn.phase) {
                    Phase.Offline -> inspector.profile != null && inspector.comparison == null && !inspector.busy
                    Phase.Live, Phase.Starting -> true
                    Phase.Stopping -> false
                }, primary = vpn.phase == Phase.Offline,
                onClick = if (vpn.phase == Phase.Offline) connect else disconnect)
            if (vpn.phase == Phase.Offline) Text(inspector.feedback, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Action("查看策略", Modifier.weight(1f), onClick = openPolicy)
                Action(if (inspector.profile == null) "导入配置" else "查看配置", Modifier.weight(1f), onClick = openProfile)
            }
        }
    }
    Panel("实时流量", "LIVE TRAFFIC") {
        if (snapshot == null) EmptyState("连接后显示隧道流量与速率曲线。") else SnapshotSummary(snapshot)
    }
}

@Composable private fun Counter(label: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier) {
        Reading(label)
        Text(value, style = TextStyle(fontFamily = NumberFace, fontWeight = FontWeight.Bold,
            fontSize = 32.sp, lineHeight = 38.sp, fontFeatureSettings = "tnum"))
    }
}

@Composable private fun Diff(d: JSONObject) {
    SectionTitle("导入前差异预览", "IMPORT DIFF")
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
        val upColor = MaterialTheme.colorScheme.onSurface
        val downColor = MaterialTheme.colorScheme.onSurfaceVariant
        val first = history.first().getLong("unix_sec")
        val duration = (history.last().getLong("unix_sec") - first).coerceAtLeast(1)
        Canvas(Modifier.fillMaxWidth().height(48.dp)) {
            val dashes = PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 3.dp.toPx()))
            fun point(sample: JSONObject, field: String) = Offset(
                (sample.getLong("unix_sec") - first).toFloat() / duration * size.width,
                size.height * (1f - sample.getLong(field).toFloat() / peak.coerceAtLeast(1)))
            for (i in 1 until history.size) {
                val previous = history[i - 1]
                val current = history[i]
                drawLine(upColor, point(previous, "up_bps"), point(current, "up_bps"), 2.dp.toPx())
                drawLine(downColor, point(previous, "down_bps"), point(current, "down_bps"), 1.dp.toPx(), pathEffect = dashes)
            }
        }
        Reading("上传为实线 / 下载为虚线\n近期峰值 $peak B/s / ${history.size} 个样本")
    }
    Reading("累计上传 ${traffic.field("bytes_uploaded")} B · 下载 ${traffic.field("bytes_downloaded")} B")
    Reading("活跃 ${counts.field("active_connections")} / 累计 ${counts.field("total_connections")}")
    Reading("直连 ${counts.field("direct_connections")} · 代理 ${counts.field("proxied_connections")} · 拒绝 ${counts.field("rejected_connections")}")
    Reading("${s.field("engine")} · TUN ${if (takeover.getBoolean("tun_active")) "已启用" else "已关闭"}")
}

@Composable private fun Routes(vpn: VpnState, command: (Command) -> Unit) {
    val s = vpn.snapshot
    if (s != null) {
        Panel("路由模式 · ${s.field("mode")}", "ROUTING MODE") {
            Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("规则", "全局", "直连").forEachIndexed { i, name ->
                    Action(name, Modifier.weight(1f), selected = s.field("mode") == listOf("rule", "global", "direct")[i]) {
                        command(Command.Mode(i))
                    }
                }
            }
        }
        val groups = s.getJSONObject("groups")
        val order = s.getJSONArray("group_order").strings()
        Panel("策略组", "POLICY GROUPS") {
            if (order.isEmpty()) EmptyState("当前运行配置没有策略组。")
            order.forEach { key ->
                val group = groups.getJSONObject(key)
                Record(key) {
                    Reading("${group.field("kind")} / 当前成员 ${group.field("now")}")
                    if (group.field("kind") == "select") {
                        var expanded by remember(key) { mutableStateOf(false) }
                        Box {
                            Action("切换 $key 的成员") { expanded = true }
                            DropdownMenu(expanded, { expanded = false }, Modifier.widthIn(min = 140.dp, max = 320.dp)) {
                                group.getJSONArray("all").strings().forEach { member ->
                                    Action(member, Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 2.dp),
                                        selected = member == group.field("now")) {
                                        expanded = false
                                        command(Command.Select(key, member))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    } else Panel("运行策略", "LIVE POLICY") { EmptyState("连接 VPN 后可切换模式与策略组。") }
}

@Composable private fun Connections(vpn: VpnState, command: (Command) -> Unit) {
    val snapshot = vpn.snapshot
    if (snapshot == null) {
        Panel("活跃连接", "ACTIVE CONNECTIONS") { EmptyState("连接 VPN 后可查看实时连接。") }
        return
    }
    var query by remember { mutableStateOf("") }
    val connections = snapshot.getJSONArray("connections").objects()
    Panel("活跃连接 / ${snapshot.getJSONObject("counts").field("active_connections")}", "ACTIVE CONNECTIONS") {
        OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), label = { Text("搜索地址、规则或出口") }, singleLine = true)
        Text("已有连接沿用建立时出口。")
    }
    val matches = connections.filter { c -> listOf(c.field("host"), c.field("destination_ip"), c.field("rule"), c.getJSONArray("chains").strings().joinToString()).any { it.contains(query, ignoreCase = true) } }
    if (matches.isEmpty()) EmptyState(if (connections.isEmpty()) "观测到的连接将显示在这里。" else "没有匹配的连接，请换一个搜索词。")
    vpn.observed?.let { Panel("最近观测的链路 · Observed trace") { Reading(it) } }
    if (matches.isNotEmpty()) Panel("连接列表", "CONNECTION LIST") {
        matches.forEach { c ->
            val host = c.optString("host").ifBlank { c.field("destination_ip") }
            Record("连接 #${c.field("id")}") {
                Reading("${c.field("network")} / ${c.field("rule")} / ${c.getJSONArray("chains").strings().joinToString(" → ")}")
                Reading("↑ ${c.field("upload_bps")} B/s / ↓ ${c.field("download_bps")} B/s")
                Action("查看链路 / $host:${c.field("destination_port")}") { command(Command.Trace(c.getLong("id"))) }
            }
        }
    }
}

@Composable private fun Estimate(inspector: ProfileInspector) {
    Panel("离线路由模拟", "OFFLINE ROUTE SIMULATION") {
        var target by remember { mutableStateOf("") }; var port by remember { mutableStateOf("") }; var udp by remember { mutableStateOf(false) }
        OutlinedTextField(target, { target = it }, Modifier.fillMaxWidth(), label = { Text("域名或 IP") }, singleLine = true)
        OutlinedTextField(port, { port = it }, Modifier.fillMaxWidth(), label = { Text("端口（可选）") }, singleLine = true)
        Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Action("TCP", Modifier.weight(1f), selected = !udp) { udp = false }
            Action("UDP", Modifier.weight(1f), selected = udp) { udp = true }
        }
        val number = if (port.isEmpty()) 0 else port.toIntOrNull() ?: -1
        Action("模拟路由", primary = true,
            enabled = inspector.profile != null && !inspector.busy && target.trim().encodeToByteArray().size in 1..255 && number in 0..65535) {
            inspector.trace(target, number, udp)
        }
        inspector.estimate?.let { Reading(it) }
    }
}

@Composable private fun Metrics(snapshot: JSONObject?) {
    val nodes = snapshot?.getJSONObject("nodes")
    if (nodes == null || nodes.length() == 0) {
        Panel("节点观测", "NODE OBSERVATIONS") { EmptyState(if (nodes == null) "连接 VPN 后显示节点样本。" else "当前配置没有代理节点。") }
        return
    }
    var query by remember { mutableStateOf("") }
    var sortByLatency by rememberSaveable { mutableStateOf(false) }
    Panel("节点观测 / ${nodes.length()}", "NODE OBSERVATIONS") {
        OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), label = { Text("搜索节点或协议") }, singleLine = true)
        Action("按探测延迟排序", selected = sortByLatency) { sortByLatency = !sortByLatency }
    }
    val matches = nodes.keys().asSequence().filter { key ->
        key.contains(query, true) || nodes.getJSONObject(key).field("protocol").contains(query, true)
    }.sorted().toList()
    if (matches.isEmpty()) EmptyState("没有匹配的节点，请换一个搜索词。")
    val ordered = if (sortByLatency) matches.sortedBy { nodes.getJSONObject(it).optLong("probe_rtt_ms", Long.MAX_VALUE) } else matches
    ordered.forEach { key ->
        val node = nodes.getJSONObject(key)
        Panel(key) {
            fun latency(field: String) = if (node.isNull(field)) "未采样" else "${node.getLong(field)} ms"
            Text("${node.field("protocol")} / HTTP(S) 探测 ${latency("probe_rtt_ms")}")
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
