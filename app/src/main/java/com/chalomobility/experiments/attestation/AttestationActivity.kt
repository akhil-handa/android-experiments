package com.chalomobility.experiments.attestation

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.chalomobility.experiments.ui.theme.ExperimentsTheme

/** Sample screen for device attestation on (possibly non-GMS) POS terminals. */
class AttestationActivity : ComponentActivity() {
    private val viewModel: AttestationViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            ExperimentsTheme {
                AttestationScreen(viewModel)
            }
        }
    }
}

@Composable
private fun AttestationScreen(vm: AttestationViewModel) {
    val state by vm.state.collectAsState()
    val lines by vm.log.lines.collectAsState()
    val listState = rememberLazyListState()

    LaunchedEffect(lines.size) {
        if (lines.isNotEmpty()) listState.scrollToItem(lines.lastIndex)
    }

    Scaffold(modifier = Modifier.fillMaxSize()) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .padding(horizontal = 12.dp, vertical = 8.dp),
        ) {
            Text("Device attestation", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(8.dp))
            StatusCard(state)
            Spacer(Modifier.height(8.dp))

            Row(verticalAlignment = Alignment.CenterVertically) {
                Switch(checked = state.demoPolicy, onCheckedChange = vm::setDemoPolicy, enabled = !state.busy)
                Spacer(Modifier.width(8.dp))
                Text(
                    "Demo policy: accept software attestation (emulator only, NOT for production)",
                    style = MaterialTheme.typography.bodySmall,
                    color = if (state.demoPolicy) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(onClick = vm::checkCapabilities, enabled = !state.busy, modifier = Modifier.weight(1f)) {
                    Text("1. Capabilities")
                }
                OutlinedButton(onClick = vm::attestAndRegister, enabled = !state.busy, modifier = Modifier.weight(1f)) {
                    Text("2. Attest")
                }
                OutlinedButton(onClick = vm::provisionKeys, enabled = !state.busy, modifier = Modifier.weight(1f)) {
                    Text("3. Keys")
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(onClick = vm::runAll, enabled = !state.busy, modifier = Modifier.weight(2f)) { Text("Run all") }
                OutlinedButton(onClick = vm::clearLog, enabled = !state.busy, modifier = Modifier.weight(1f)) { Text("Clear") }
            }
            Spacer(Modifier.height(8.dp))

            LazyColumn(
                state = listState,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(8.dp))
                    .padding(8.dp),
            ) {
                items(lines, key = { it.id }) { line -> LogRow(line) }
            }
        }
    }
}

@Composable
private fun StatusCard(state: AttestationUiState) {
    val container = when (state.trusted) {
        true -> Color(0xFF1B5E20)
        false -> MaterialTheme.colorScheme.errorContainer
        null -> MaterialTheme.colorScheme.secondaryContainer
    }
    val content = when (state.trusted) {
        true -> Color.White
        false -> MaterialTheme.colorScheme.onErrorContainer
        null -> MaterialTheme.colorScheme.onSecondaryContainer
    }
    Card(colors = CardDefaults.cardColors(containerColor = container, contentColor = content), modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(state.headline, fontWeight = FontWeight.SemiBold)
                Text(
                    "Capabilities ${state.capabilities.symbol()}   Attestation ${state.registration.symbol()}   Keys ${state.provisioning.symbol()}",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (state.busy) CircularProgressIndicator(Modifier.width(24.dp).height(24.dp), color = content, strokeWidth = 2.dp)
        }
    }
}

private fun StepState.symbol() = when (this) {
    StepState.PENDING -> "○"
    StepState.RUNNING -> "…"
    StepState.DONE -> "✔"
    StepState.FAILED -> "✖"
}

@Composable
private fun LogRow(line: LogLine) {
    val color = when (line.level) {
        LogLevel.SECTION -> MaterialTheme.colorScheme.primary
        LogLevel.OK -> Color(0xFF2E9E44)
        LogLevel.WARN -> Color(0xFFC88A00)
        LogLevel.ERROR -> MaterialTheme.colorScheme.error
        LogLevel.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Text(
        text = line.text,
        color = color,
        fontFamily = FontFamily.Monospace,
        fontSize = 11.sp,
        lineHeight = 14.sp,
        fontWeight = if (line.level == LogLevel.SECTION) FontWeight.Bold else FontWeight.Normal,
    )
}
