package zone.routeforge.clashnext.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.FileDescriptor
import java.util.concurrent.ArrayBlockingQueue
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONObject

internal enum class Phase { Offline, Starting, Live, Stopping }
internal data class VpnState(val phase: Phase = Phase.Offline, val snapshot: JSONObject? = null,
                             val observed: String? = null, val note: String = "")
internal sealed interface Command {
    data class Mode(val index: Int) : Command
    data class Select(val group: String, val member: String) : Command
    data class Trace(val id: Long) : Command
    data object Trim : Command
}
internal class Session(val profile: ByteArray) {
    val commands = ArrayBlockingQueue<Command>(32)
    @Volatile var stopping = false
}

// Process-local handoff: profile bytes never enter Intent extras, saved state, logs or disk.
internal object Tunnel {
    val state = MutableStateFlow(VpnState())
    @Volatile var session: Session? = null
        private set
    @Synchronized fun begin(profile: ByteArray): Session? {
        if (session != null) return null
        return Session(profile).also { session = it; state.value = VpnState(Phase.Starting) }
    }
    @Synchronized fun stop(s: Session) {
        if (s === session) { s.stopping = true; state.value = VpnState(Phase.Stopping) }
    }
    @Synchronized fun publish(s: Session, snapshot: JSONObject, trace: String?, note: String) {
        if (s === session && !s.stopping) state.value = VpnState(Phase.Live, snapshot, trace, note)
    }
    @Synchronized fun finish(s: Session, note: String) {
        if (s === session) { session = null; state.value = VpnState(note = note) }
    }
}

class InstrumentVpnService : VpnService() {
    companion object {
        const val START = "zone.routeforge.clashnext.android.START"
        const val STOP = "zone.routeforge.clashnext.android.STOP"
        private const val MTU = 1500
    }
    private val main = Handler(Looper.getMainLooper())
    @Volatile private var owner: Session? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val s = Tunnel.session
        if (s == null) { stopSelf(startId); return START_NOT_STICKY }
        if (intent?.action == STOP) { Tunnel.stop(s); return START_NOT_STICKY }
        if (owner != null) return START_NOT_STICKY
        if (intent?.action != START || prepare(this) != null) {
            Tunnel.finish(s, "VPN permission required."); stopSelf(startId); return START_NOT_STICKY
        }
        owner = s
        try {
            val channel = "tunnel"
            checkNotNull(getSystemService(NotificationManager::class.java)).createNotificationChannel(
                NotificationChannel(channel, "VPN connection", NotificationManager.IMPORTANCE_LOW))
            val immutable = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), immutable)
            val stop = PendingIntent.getService(this, 1, Intent(this, javaClass).setAction(STOP), immutable)
            startForeground(1, Notification.Builder(this, channel).setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("ClashNext VPN").setContentText("Routing through the local instrument")
                .setContentIntent(open).setOngoing(true).addAction(0, "Disconnect", stop).build())
            Thread({ serve(s) }, "cn-android-tun").start()
        } catch (_: RuntimeException) {
            Tunnel.finish(s, "Foreground VPN could not start."); stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun serve(s: Session) {
        var handle = 0L
        var note = "Disconnected"
        try {
            if (s.stopping) return
            handle = NativeProfile.open(this, s.profile, MTU)
            check(handle != 0L)
            val first = snapshot(handle)
            val builder = Builder().setSession("ClashNext").setMtu(MTU).setBlocking(false)
                .addAddress("192.0.2.2", 24).addAddress("2001:2:0:1::2", 64)
                .addRoute("0.0.0.0", 0).addRoute("::", 0)
            if (first.getJSONObject("takeover").getBoolean("dns_enabled")) {
                builder.addDnsServer("192.0.2.53").addDnsServer("2001:2:0:1::53")
            }
            if (s.stopping) return
            checkNotNull(builder.establish()).use { tun ->
                Tunnel.publish(s, first, null, "")
                pump(s, handle, tun.fileDescriptor)
            }
        } catch (failure: Exception) {
            // Record only the failure type and code location, never the profile or packet data.
            val frame = failure.stackTrace.firstOrNull { it.className == javaClass.name }
            android.util.Log.w("ClashNextVPN", "${failure.javaClass.simpleName} at ${frame?.methodName}:${frame?.lineNumber}")
            note = "VPN session ended. Check permission and profile settings."
        }
        catch (_: LinkageError) { note = "Native library unavailable." }
        finally {
            if (handle != 0L) NativeProfile.close(handle)
            main.post {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                Tunnel.finish(s, note)
            }
        }
    }

    private fun snapshot(h: Long) = NativeProfile.snapshot(h).contract(2, "live_runtime").also {
        check(it.getJSONObject("takeover").getBoolean("tun_active"))
    }

    // Each side retains one complete packet across EAGAIN. Short writes are fatal for L3.
    private fun pump(s: Session, h: Long, fd: FileDescriptor) {
        val up = ByteArray(MTU); val down = ByteArray(MTU)
        var send = 0; var write = 0; var nextSample = 0L
        var idleDelayMs = 1L
        var trace: String? = null; var note = ""
        while (!s.stopping) {
            val cmd = s.commands.poll()
            if (cmd != null) {
                note = ""
                when (cmd) {
                    is Command.Mode -> if (NativeProfile.mode(h, cmd.index) != 0) note = "Mode change rejected"
                    is Command.Select -> if (NativeProfile.select(h, cmd.group.encodeToByteArray(), cmd.member.encodeToByteArray()) != 0) note = "Selection rejected"
                    is Command.Trace -> trace = try {
                        "Connection #${cmd.id}\n" + NativeProfile.observed(h, cmd.id).contract(2, "live_runtime").also {
                            check(it.getJSONObject("input").getLong("connection_id") == cmd.id)
                        }.traceSummary()
                    } catch (_: Exception) { "Connection no longer available" }
                    Command.Trim -> NativeProfile.trim(h)
                }
                nextSample = 0
            }
            val now = SystemClock.elapsedRealtime()
            if (now >= nextSample) { Tunnel.publish(s, snapshot(h), trace, note); nextSample = now + 1000 }
            var progressed = false
            if (send == 0) send = nonblocking { Os.read(fd, up, 0, up.size).also { check(it > 0) } }
            if (send > 0) when (NativeProfile.send(h, up, send)) {
                0 -> { send = 0; progressed = true }
                1 -> Unit
                else -> error("Packet queue closed")
            }
            if (write == 0) write = NativeProfile.receive(h, down).also { check(it >= 0) }
            if (write > 0 && nonblocking { Os.write(fd, down, 0, write).also { check(it == write) } } > 0) {
                write = 0; progressed = true
            }
            if (progressed) idleDelayMs = 1L else {
                SystemClock.sleep(idleDelayMs)
                idleDelayMs = minOf(32L, idleDelayMs * 2)
            }
        }
    }

    private inline fun nonblocking(io: () -> Int): Int = try { io() } catch (e: ErrnoException) {
        if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) 0 else throw e
    }
    override fun onTrimMemory(level: Int) { super.onTrimMemory(level); owner?.commands?.offer(Command.Trim) }
    override fun onRevoke() { owner?.let(Tunnel::stop); super.onRevoke() }
    override fun onDestroy() { owner?.let(Tunnel::stop); super.onDestroy() }
}
