package zone.routeforge.clashnext.android

import android.app.Activity
import android.app.Instrumentation
import android.content.ContentValues
import android.os.Bundle
import android.provider.MediaStore
import android.util.Base64

class FixtureInstrumentation : Instrumentation() {
    private lateinit var payload: ByteArray
    private lateinit var filename: String

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        payload = Base64.decode(requireNotNull(arguments?.getString("fixture")), Base64.DEFAULT)
        filename = if (arguments?.getString("candidate") == "1") "instrument-next.yaml" else "inspector-smoke.yaml"
        start()
    }

    override fun onStart() {
        val resolver = targetContext.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, filename)
            put(MediaStore.MediaColumns.MIME_TYPE, "application/yaml")
            put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        try {
            val service = targetContext.packageManager.getServiceInfo(
                android.content.ComponentName(targetContext, InstrumentVpnService::class.java), 0)
            check(!service.exported && service.permission == android.Manifest.permission.BIND_VPN_SERVICE)
            val trace = NativeProfile.estimate(0, payload, "example.org".encodeToByteArray(), 443, false)
                .contract(2, "offline_profile")
            check(trace.getJSONObject("input").getString("target") == "example.org")
            check(Tunnel.state.value.phase == Phase.Offline && Tunnel.session == null)
            val diagnosticInput = org.json.JSONObject("""{"schema_version":2,"rule_count":1,"counts":{"total_connections":0,"rejected_connections":0},"events":[{"seq":1,"kind":"mode_changed","subject":"fixture-private","detail":"fixture-private"}]}""")
            val report = diagnostics(VpnState(Phase.Live, diagnosticInput))
            check("mode_changed" in report && "fixture-private" !in report)
            val uri = checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values))
            try {
                checkNotNull(resolver.openOutputStream(uri)).use { it.write(payload) }
                check(checkNotNull(resolver.openInputStream(uri)).use { it.readBytes() }.contentEquals(payload))
                values.clear()
                values.put(MediaStore.MediaColumns.IS_PENDING, 0)
                check(resolver.update(uri, values, null, null) == 1)
            } catch (e: Exception) {
                resolver.delete(uri, null, null)
                throw e
            }
            finish(Activity.RESULT_OK, Bundle().apply { putString("fixture", "published") })
        } catch (e: Exception) {
            finish(Activity.RESULT_CANCELED, Bundle().apply { putString("fixture", e.javaClass.simpleName) })
        }
    }
}
