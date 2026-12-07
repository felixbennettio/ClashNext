package zone.routeforge.clashnext.android

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import java.net.InetSocketAddress
import java.net.Socket

// Run in the test APK's own process, so the activity and service under test stay alive.
class TrafficInstrumentation : Instrumentation() {
    private var port = 0
    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        port = requireNotNull(arguments?.getString("port")).toInt()
        start()
    }
    override fun onStart() {
        try {
            Socket().use { socket ->
                socket.soTimeout = 120_000
                socket.connect(InetSocketAddress("10.0.2.2", port), 10_000)
                socket.getOutputStream().write("cn-tun\n".encodeToByteArray())
                val reader = socket.getInputStream().bufferedReader()
                check(reader.readLine() == "cn-tun")
                socket.getOutputStream().write("received\n".encodeToByteArray())
                check(reader.readLine() == "done")
            }
            finish(Activity.RESULT_OK, Bundle().apply { putString("traffic", "roundtrip") })
        } catch (_: Exception) { finish(Activity.RESULT_CANCELED, Bundle()) }
    }
}
