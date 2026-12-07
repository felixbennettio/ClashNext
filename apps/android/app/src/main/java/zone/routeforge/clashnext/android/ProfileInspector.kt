package zone.routeforge.clashnext.android

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import android.net.VpnService
import android.provider.OpenableColumns
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

internal object NativeProfile {
    init { System.loadLibrary("cn_profile_jni") }
    external fun inspect(format: Int, profile: ByteArray): ByteArray?
    external fun diff(oldFormat: Int, old: ByteArray, newFormat: Int, next: ByteArray): ByteArray?
    external fun estimate(format: Int, profile: ByteArray, target: ByteArray, port: Int, udp: Boolean): ByteArray?
    external fun open(service: VpnService, profile: ByteArray, mtu: Int): Long
    external fun close(handle: Long)
    external fun send(handle: Long, packet: ByteArray, length: Int): Int
    external fun receive(handle: Long, packet: ByteArray): Int
    external fun snapshot(handle: Long): ByteArray?
    external fun mode(handle: Long, value: Int): Int
    external fun select(handle: Long, group: ByteArray, member: ByteArray): Int
    external fun observed(handle: Long, id: Long): ByteArray?
    external fun trim(handle: Long)
}

internal fun ByteArray?.contract(version: Int, origin: String): JSONObject =
    JSONObject(checkNotNull(this).decodeToString()).also {
        check(it.getInt("schema_version") == version && it.getString("origin") == origin && it.getString("status") == "ok")
    }
internal fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }
internal fun JSONArray.strings() = (0 until length()).map { getString(it) }
internal fun JSONObject.field(key: String) = if (isNull(key)) "—" else getString(key)
internal fun JSONObject.traceSummary(): String = buildList {
    add("DNS · ${optJSONObject("dns_step")?.field("status") ?: "—"}")
    optJSONObject("rule_step")?.let { add("Rule · ${it.field("status")}  ${it.field("kind")} #${it.field("rule_index")}") }
    getJSONArray("group_hops").objects().forEach { add("${it.field("group")} → ${it.field("selected")}") }
    getJSONArray("outbound_chain").objects().forEach { add("${it.field("node")} · ${it.field("protocol")}") }
    add("Action · ${field("final_action")}")
}.joinToString("\n")

internal class Profile(val format: Int, val bytes: ByteArray, val counts: JSONObject)
private class InputFailure(val feedback: String) : Exception()
private const val LIMIT = 8 * 1024 * 1024

internal class ProfileInspector(application: Application) : AndroidViewModel(application) {
    var profile by mutableStateOf<Profile?>(null)
        private set
    var comparison by mutableStateOf<JSONObject?>(null)
        private set
    private var candidate: Profile? = null
    var estimate by mutableStateOf<String?>(null)
        private set
    var feedback by mutableStateOf("Choose a Clash YAML, Surge conf or sing-box JSON file (up to 8 MiB).")
    var busy by mutableStateOf(false)
        private set

    private fun work(block: suspend () -> Unit) {
        if (busy) return
        busy = true
        viewModelScope.launch {
            try { block() }
            catch (e: CancellationException) { throw e }
            catch (e: InputFailure) { feedback = e.feedback }
            catch (_: LinkageError) { feedback = "Native library unavailable." }
            catch (_: Exception) { feedback = "Could not read or process this input." }
            finally { busy = false }
        }
    }

    fun inspect(uri: Uri) = work {
        val old = profile
        val (next, diff) = withContext(Dispatchers.IO) {
            val resolver = getApplication<Application>().contentResolver
            if (uri.scheme != ContentResolver.SCHEME_CONTENT) throw InputFailure("Choose a document from the system picker.")
            val bytes = resolver.openInputStream(uri)?.use { input ->
                val output = ByteArrayOutputStream()
                val chunk = ByteArray(65536)
                while (true) {
                    val n = input.read(chunk)
                    if (n == -1) break
                    if (n == 0) throw InputFailure("Document could not be read.")
                    if (output.size() + n > LIMIT) throw InputFailure("Document exceeds 8 MiB.")
                    output.write(chunk, 0, n)
                }
                output.toByteArray()
            } ?: throw InputFailure("Document could not be opened.")
            if (bytes.isEmpty()) throw InputFailure("Document is empty.")
            val extension = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                if (it.moveToFirst()) it.getString(0)?.substringAfterLast('.')?.lowercase() else null
            }
            val format = when (extension) {
                "json" -> 2
                "conf" -> 1
                else -> 0
            }
            val counts = NativeProfile.inspect(format, bytes).contract(1, "offline_profile").getJSONObject("counts")
            Profile(format, bytes, counts) to old?.let {
                NativeProfile.diff(it.format, it.bytes, format, bytes).contract(2, "offline_profile")
            }
        }
        comparison = diff
        if (diff == null) profile = next else candidate = next
        feedback = if (diff == null) "Profile parsed" else "Review changes before replacing the offline profile."
    }

    fun resolve(apply: Boolean) {
        if (apply) { profile = candidate ?: return; estimate = null }
        candidate = null
        comparison = null
        feedback = if (apply) "Profile replaced" else "Current profile retained"
    }

    fun trace(target: String, port: Int, udp: Boolean) = work {
        val p = profile ?: return@work
        estimate = null
        estimate = withContext(Dispatchers.Default) {
            NativeProfile.estimate(p.format, p.bytes, target.trim().encodeToByteArray(), port, udp)
                .contract(2, "offline_profile").traceSummary()
        }
    }
}
