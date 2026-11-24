package com.chalomobility.experiments.attestation

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.chalomobility.attestation.simple.Evaluation
import com.chalomobility.experiments.ui.theme.ExperimentsTheme

/** Hardware key attestation sample: device → mock backend → chain + device-state verdicts. */
class SimpleAttestationActivity : ComponentActivity() {
    private val viewModel: SimpleAttestationViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            ExperimentsTheme {
                SimpleAttestationScreen(viewModel)
            }
        }
    }
}

private val PassGreen = Color(0xFF2E9E44)

@Composable
private fun SimpleAttestationScreen(vm: SimpleAttestationViewModel) {
    val state by vm.state.collectAsState()

    Scaffold(modifier = Modifier.fillMaxSize()) { padding ->
        LazyColumn(
            modifier = Modifier
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Column(Modifier.padding(top = 8.dp)) {
                    Text("Hardware key attestation", style = MaterialTheme.typography.titleLarge)
                    Text(
                        "Backend challenge → Android Keystore key → certificate chain → backend checks",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Button(onClick = vm::run, enabled = !state.running) { Text("Run attestation") }
                    if (state.running) {
                        Spacer(Modifier.width(12.dp))
                        CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 2.dp)
                    }
                }
            }

            state.result?.let { result ->
                item { VerdictBanner(result.trusted) }
            }

            if (state.challengeId != null) {
                item {
                    Section("1. Device – Android Keystore") {
                        MonoLine("Challenge: ${state.challengeId}")
                        state.deviceSummary?.forEach { MonoLine("✔ $it", PassGreen) }
                        state.deviceFailure?.let { failure ->
                            Text("✖ FAILED at: ${failure.step}", color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.SemiBold)
                            Text(failure.reason, style = MaterialTheme.typography.bodyMedium)
                            failure.technicalDetail?.let { MonoLine("Detail: $it") }
                        }
                    }
                }
            }

            state.result?.let { result ->
                item {
                    Section("2. Backend – data received") {
                        result.received.forEach { MonoLine(it) }
                    }
                }
                item { EvaluationCard("3. ${result.chain.title}", result.chain) }
                item { EvaluationCard("4. ${result.deviceState.title}", result.deviceState) }
            }

            state.unexpectedError?.let { error ->
                item { Section("Error") { MonoLine(error, MaterialTheme.colorScheme.error) } }
            }
            item { Spacer(Modifier.padding(bottom = 16.dp)) }
        }
    }
}

@Composable
private fun VerdictBanner(trusted: Boolean) {
    Card(
        colors = CardDefaults.cardColors(
            containerColor = if (trusted) Color(0xFF1B5E20) else MaterialTheme.colorScheme.errorContainer,
            contentColor = if (trusted) Color.White else MaterialTheme.colorScheme.onErrorContainer,
        ),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            if (trusted) "TRUSTED – chain and device state both passed" else "NOT TRUSTED – see the failed checks below",
            modifier = Modifier.padding(12.dp),
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@Composable
private fun EvaluationCard(title: String, evaluation: Evaluation) {
    Section(title, trailing = if (evaluation.passed) "PASS" else "FAIL", trailingPassed = evaluation.passed) {
        evaluation.checks.forEach { check ->
            val color = when (check.label) {
                "PASS" -> PassGreen
                "WARN" -> Color(0xFFC88A00)
                else -> MaterialTheme.colorScheme.error
            }
            Text("[${check.label}] ${check.name}", color = color, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            Text(check.detail, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(start = 12.dp, bottom = 4.dp))
        }
    }
}

@Composable
private fun Section(
    title: String,
    trailing: String? = null,
    trailingPassed: Boolean = true,
    content: @Composable () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                if (trailing != null) {
                    Text(
                        trailing,
                        color = if (trailingPassed) PassGreen else MaterialTheme.colorScheme.error,
                        fontWeight = FontWeight.Bold,
                    )
                }
            }
            Spacer(Modifier.padding(top = 6.dp))
            content()
        }
    }
}

@Composable
private fun MonoLine(text: String, color: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Text(text, fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 14.sp, color = color)
}
