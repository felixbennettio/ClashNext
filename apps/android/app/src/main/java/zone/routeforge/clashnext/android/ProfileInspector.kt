package zone.routeforge.clashnext.android

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal const val MAX_PROFILE_MIB = 4
private const val MAX_PROFILE_BYTES = MAX_PROFILE_MIB * 1024 * 1024
private const val READ_CHUNK_BYTES = 64 * 1024

internal sealed interface InspectionState {
    data object Idle : InspectionState
    data object Checking : InspectionState
    data object Unreadable : InspectionState
    data object Empty : InspectionState
    data object TooLarge : InspectionState
    data object Rejected : InspectionState
    data object NativeUnavailable : InspectionState
    data object PickerUnavailable : InspectionState

    data class Parsed(val nodes: Long, val groups: Long, val rules: Long) : InspectionState
}

internal class ProfileInspector(application: Application) : AndroidViewModel(application) {
    var state by mutableStateOf<InspectionState>(InspectionState.Idle)
        private set

    fun inspect(uri: Uri) {
        if (state == InspectionState.Checking) return
        state = InspectionState.Checking
        viewModelScope.launch {
            state = inspectProfile(getApplication<Application>().contentResolver, uri)
        }
    }

    fun pickerUnavailable() {
        state = InspectionState.PickerUnavailable
    }
}

private suspend fun inspectProfile(
    resolver: ContentResolver,
    uri: Uri,
): InspectionState = withContext(Dispatchers.IO) {
    if (uri.scheme != ContentResolver.SCHEME_CONTENT) {
        return@withContext InspectionState.Unreadable
    }

    val bytes = ByteArray(MAX_PROFILE_BYTES)
    val length = try {
        val stream = resolver.openInputStream(uri) ?: return@withContext InspectionState.Unreadable
        stream.use { input ->
            var total = 0
            while (total < bytes.size) {
                ensureActive()
                val count = input.read(bytes, total, minOf(READ_CHUNK_BYTES, bytes.size - total))
                if (count == -1) break
                if (count == 0) return@withContext InspectionState.Unreadable
                total += count
            }
            if (total == bytes.size) {
                // Probe for overflow so a document of exactly 4 MiB can still be parsed.
                ensureActive()
                if (input.read() != -1) return@withContext InspectionState.TooLarge
            }
            total
        }
    } catch (_: IOException) {
        return@withContext InspectionState.Unreadable
    } catch (_: SecurityException) {
        return@withContext InspectionState.Unreadable
    } catch (_: IllegalArgumentException) {
        return@withContext InspectionState.Unreadable
    }

    if (length == 0) return@withContext InspectionState.Empty
    ensureActive()
    val counts = LongArray(3)
    try {
        when (NativeProfile.summarize(bytes, length, counts)) {
            0 -> InspectionState.Parsed(counts[0], counts[1], counts[2])
            2 -> InspectionState.Rejected
            else -> InspectionState.NativeUnavailable
        }
    } catch (_: LinkageError) {
        InspectionState.NativeUnavailable
    }
}

private object NativeProfile {
    init {
        System.loadLibrary("cn_profile_jni")
    }

    // The JNI bridge returns the Rust status and writes counts in nodes, groups, rules order.
    external fun summarize(profile: ByteArray, length: Int, counts: LongArray): Int
}
