package zone.routeforge.clashnext.android

import android.app.Activity
import android.app.Instrumentation
import android.content.ContentValues
import android.os.Bundle
import android.provider.MediaStore
import android.util.Base64

class FixtureInstrumentation : Instrumentation() {
    private lateinit var payload: ByteArray

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        payload = Base64.decode(requireNotNull(arguments?.getString("fixture")), Base64.DEFAULT)
        start()
    }

    override fun onStart() {
        val resolver = targetContext.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, "inspector-smoke.yaml")
            put(MediaStore.MediaColumns.MIME_TYPE, "application/yaml")
            put(MediaStore.MediaColumns.RELATIVE_PATH, "Download/")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        try {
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
