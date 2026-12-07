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
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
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
            val palette = if (isSystemInDarkTheme()) darkColorScheme(
                background = Color(0xFF0D1015), surface = Color(0xFF151A22), onSurface = Color(0xFFF1F5F9),
                primary = Color(0xFF97B7FF), outlineVariant = Color(0xFF232B38)) else lightColorScheme(
                background = Color(0xFFF7F8FA), surface = Color.White, onSurface = Color(0xFF0F172A),
                primary = Color(0xFF2563EB), outlineVariant = Color(0xFFE5E8EE))
            MaterialTheme(colorScheme = palette) {
                val vpn by Tunnel.state.collectAsState()
                Instrument(inspector, vpn, open = {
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
    Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium,
        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
            content()
        }
    }
}
@Composable private fun Reading(text: String) = Text(text, fontFamily = FontFamily.Monospace,
    style = MaterialTheme.typography.bodyMedium)

@Composable private fun Instrument(inspector: ProfileInspector, vpn: VpnState, open: () -> Unit,
                                   connect: () -> Unit, share: (String) -> Unit) {
    val pages = listOf("Status", "Routes", "Metrics", "Logs")
    var page by rememberSaveable { mutableIntStateOf(0) }
    val session = Tunnel.session
    val command: (Command) -> Unit = { session?.commands?.offer(it) }
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(Modifier.windowInsetsPadding(WindowInsets.safeDrawing).fillMaxSize(),
            horizontalAlignment = Alignment.CenterHorizontally) {
            Column(Modifier.widthIn(max = 720.dp).fillMaxWidth().padding(16.dp)) {
                Text("ClashNext", style = MaterialTheme.typography.headlineMedium)
                Reading(when (vpn.phase) {
                    Phase.Offline -> "OFFLINE · Profile workspace"
                    Phase.Starting -> "STARTING · Establishing VPN"
                    Phase.Live -> "LIVE · Authorized VPN"
                    Phase.Stopping -> "STOPPING · Releasing VPN"
                })
            }
            PrimaryTabRow(selectedTabIndex = page) {
                pages.forEachIndexed { i, name -> Tab(selected = i == page, onClick = { page = i }, text = { Text(name) }) }
            }
            key(page) {
                Column(Modifier.widthIn(max = 720.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    if (vpn.note.isNotEmpty()) Text(vpn.note)
                    when (page) {
                        0 -> {
                            Panel("Offline profile") {
                                Text(inspector.feedback)
                                inspector.profile?.counts?.let { Reading("Nodes ${it.field("nodes")}   Groups ${it.field("groups")}   Rules ${it.field("rules")}") }
                                OutlinedButton(onClick = open, enabled = !inspector.busy && inspector.comparison == null && vpn.phase == Phase.Offline) {
                                    Text(if (inspector.profile == null) "Open profile…" else "Compare profile…")
                                }
                                inspector.comparison?.let { diff ->
                                    Diff(diff)
                                    Row { TextButton({ inspector.resolve(true) }) { Text("Apply") }; TextButton({ inspector.resolve(false) }) { Text("Keep current") } }
                                }
                            }
                            Panel("System VPN") {
                                if (vpn.phase == Phase.Offline) {
                                    Text("Connect to route device traffic through this profile.")
                                    Button(connect, enabled = inspector.profile != null && inspector.comparison == null && !inspector.busy) { Text("Connect VPN") }
                                } else {
                                    Button({ session?.let(Tunnel::stop) }, enabled = vpn.phase != Phase.Stopping) { Text("Disconnect") }
                                }
                                vpn.snapshot?.let { SnapshotSummary(it) }
                            }
                        }
                        1 -> Routes(inspector, vpn, command)
                        2 -> Metrics(vpn.snapshot)
                        3 -> Panel("Redacted diagnostics") {
                            val diagnostics = diagnostics(vpn)
                            Reading(diagnostics)
                            OutlinedButton({ share(diagnostics) }) { Text("Share diagnostics") }
                        }
                    }
                }
            }
        }
    }
}

@Composable private fun Diff(d: JSONObject) {
    Reading("Mode ${d.field("old_mode")} → ${d.field("new_mode")}")
    for (key in listOf("nodes", "groups")) {
        val delta = d.getJSONObject(key)
        Reading("$key  +${delta.getJSONArray("added").length()}  −${delta.getJSONArray("removed").length()}  changed ${delta.getJSONArray("changed").length()}")
    }
    val rules = d.getJSONObject("rules")
    Reading("Rules ${rules.field("old_count")} → ${rules.field("new_count")} · order changed ${rules.field("order_changed")}")
    Reading("Sample routes changed ${d.getJSONArray("target_changes").length()} / ${d.field("evaluated_targets")}")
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
        Reading("Recent peak $peak B/s · ${history.size} samples")
    }
    Reading("Uploaded ${traffic.field("bytes_uploaded")} B · downloaded ${traffic.field("bytes_downloaded")} B")
    Reading("Active ${counts.field("active_connections")} / total ${counts.field("total_connections")}")
    Reading("Direct ${counts.field("direct_connections")} · proxied ${counts.field("proxied_connections")} · rejected ${counts.field("rejected_connections")}")
    Reading("${s.field("engine")} · DNS ${takeover.field("dns_enabled")} · sniff ${takeover.field("sniff_enabled")}")
}

@Composable private fun Routes(inspector: ProfileInspector, vpn: VpnState, command: (Command) -> Unit) {
    val s = vpn.snapshot
    if (s != null) {
        Panel("Routing mode · ${s.field("mode")}") {
            Row { listOf("Rule", "Global", "Direct").forEachIndexed { i, name ->
                TextButton({ command(Command.Mode(i)) }, enabled = name.lowercase() != s.field("mode")) { Text(name) }
            } }
        }
        Panel("Active connections") {
            val connections = s.getJSONArray("connections").objects()
            if (connections.isEmpty()) Text("No observed connections")
            connections.forEach { c ->
                val id = c.getLong("id")
                val host = c.optString("host").ifBlank { c.field("destination_ip") }
                OutlinedButton({ command(Command.Trace(id)) }) { Text("Trace #$id · $host:${c.field("destination_port")}") }
                Reading("${c.field("network")} · ↑ ${c.field("upload_bps")} B/s · ↓ ${c.field("download_bps")} B/s")
            }
            vpn.observed?.let { Text("Observed trace"); Reading(it) }
        }
        val groups = s.getJSONObject("groups")
        s.getJSONArray("group_order").strings().forEach { key ->
            val group = groups.getJSONObject(key)
            Panel(key) {
                Reading("${group.field("kind")} · selected ${group.field("now")}")
                if (group.field("kind") == "select") {
                    var expanded by remember(key) { mutableStateOf(false) }
                    Box {
                        OutlinedButton({ expanded = true }) { Text("Select member of $key") }
                        DropdownMenu(expanded, { expanded = false }) { group.getJSONArray("all").strings().forEach { member ->
                            DropdownMenuItem(text = { Text(member) }, onClick = { expanded = false; command(Command.Select(key, member)) })
                        } }
                    }
                }
            }
        }
    } else Panel("Runtime routing") { Text("Connect the VPN to inspect active connections and control routing.") }
    Panel("Estimated trace · offline profile") {
        var target by remember { mutableStateOf("") }; var port by remember { mutableStateOf("") }; var udp by remember { mutableStateOf(false) }
        OutlinedTextField(target, { target = it }, label = { Text("Domain or IP") }, singleLine = true)
        OutlinedTextField(port, { port = it }, label = { Text("Port (optional)") }, singleLine = true)
        Row(verticalAlignment = Alignment.CenterVertically) { Checkbox(udp, { udp = it }); Text(if (udp) "UDP" else "TCP") }
        val number = if (port.isEmpty()) 0 else port.toIntOrNull() ?: -1
        OutlinedButton({ inspector.trace(target, number, udp) }, enabled = inspector.profile != null && !inspector.busy && target.trim().encodeToByteArray().size in 1..255 && number in 0..65535) { Text("Estimate route") }
        inspector.estimate?.let { Reading(it) }
    }
}

@Composable private fun Metrics(snapshot: JSONObject?) {
    val nodes = snapshot?.getJSONObject("nodes")
    if (nodes == null || nodes.length() == 0) Panel("Local node metrics") {
        Text(if (nodes == null) "Connect the VPN for node measurements." else "No proxy nodes in this snapshot.")
    } else nodes.keys().asSequence().sorted().forEach { key ->
        val node = nodes.getJSONObject(key)
        Panel(key) {
            fun latency(field: String) = if (node.isNull(field)) "Not sampled" else "${node.getLong(field)} ms"
            Reading("Transport handshake · ${latency("handshake_rtt_ms")}")
            Reading("HTTP(S) probe · ${latency("probe_rtt_ms")}")
            Reading("EWMA latency · ${latency("ewma_rtt_ms")}\nLast RTT · ${latency("last_rtt_ms")}")
            val exit = node.optJSONObject("exit_observation")
            Reading(if (exit == null) "Exit IP / ASN · Not observed" else
                "Exit ${exit.field("exit_ip")} · ${exit.field("country_code")} · ASN ${exit.field("asn")}\nObserved at ${exit.field("observed_unix_ms")} ms Unix")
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
