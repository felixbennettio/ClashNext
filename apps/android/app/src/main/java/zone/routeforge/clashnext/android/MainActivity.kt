package zone.routeforge.clashnext.android

import android.content.ActivityNotFoundException
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

class MainActivity : ComponentActivity() {
    private val inspector: ProfileInspector by viewModels()
    private val openDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) inspector.inspect(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()
            MaterialTheme(colorScheme = colorScheme) {
                InspectorScreen(inspector.state, onOpen = ::chooseProfile)
            }
        }
    }

    private fun chooseProfile() {
        try {
            // Providers report different MIME types for YAML, so Rust checks the selected content.
            openDocument.launch(arrayOf("*/*"))
        } catch (_: ActivityNotFoundException) {
            inspector.pickerUnavailable()
        }
    }
}

@Composable
private fun InspectorScreen(state: InspectionState, onOpen: () -> Unit) {
    Surface(modifier = Modifier.fillMaxSize()) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .windowInsetsPadding(WindowInsets.safeDrawing)
                .verticalScroll(rememberScrollState()),
            contentAlignment = Alignment.TopCenter,
        ) {
            Column(
                modifier = Modifier
                    .widthIn(max = 520.dp)
                    .fillMaxWidth()
                    .padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(20.dp),
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = stringResource(R.string.inspector_title),
                        style = MaterialTheme.typography.headlineMedium,
                        modifier = Modifier.semantics { heading() },
                    )
                    Text(
                        text = stringResource(R.string.profile_hint, MAX_PROFILE_MIB),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Button(onClick = onOpen, enabled = state != InspectionState.Checking) {
                    Text(stringResource(R.string.open_yaml))
                }
                InspectionResult(state)
            }
        }
    }
}

@Composable
private fun InspectionResult(state: InspectionState) {
    val message = when (state) {
        InspectionState.Idle -> stringResource(R.string.no_profile)
        InspectionState.Checking -> stringResource(R.string.checking_profile)
        InspectionState.Unreadable -> stringResource(R.string.unreadable_profile)
        InspectionState.Empty -> stringResource(R.string.empty_profile)
        InspectionState.TooLarge -> stringResource(R.string.oversized_profile, MAX_PROFILE_MIB)
        InspectionState.Rejected -> stringResource(R.string.rejected_profile)
        InspectionState.NativeUnavailable -> stringResource(R.string.native_unavailable)
        InspectionState.PickerUnavailable -> stringResource(R.string.picker_unavailable)
        is InspectionState.Parsed -> stringResource(R.string.parsed_profile)
    }
    Column(
        modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(message, style = MaterialTheme.typography.titleMedium)
        when (state) {
            InspectionState.Checking -> LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            is InspectionState.Parsed -> SummaryCounts(state)
            else -> Unit
        }
    }
}

@Composable
private fun SummaryCounts(summary: InspectionState.Parsed) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(horizontal = 16.dp)) {
            CountRow(stringResource(R.string.nodes), summary.nodes)
            HorizontalDivider()
            CountRow(stringResource(R.string.groups), summary.groups)
            HorizontalDivider()
            CountRow(stringResource(R.string.rules), summary.rules)
        }
    }
    Text(
        text = stringResource(R.string.node_count_note),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun CountRow(label: String, count: Long) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label)
        Text(count.toString(), style = MaterialTheme.typography.titleMedium)
    }
}
