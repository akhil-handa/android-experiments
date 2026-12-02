package com.chalomobility.experiments.fare

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.chalomobility.experiments.ui.theme.ExperimentsTheme
import java.util.Locale

/** Simple bus fare calculator: enter trip details, tap Calculate, see the fare breakdown. */
class FareCalculatorActivity : ComponentActivity() {
    private val viewModel: FareCalculatorViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            ExperimentsTheme {
                FareCalculatorScreen(viewModel)
            }
        }
    }
}

@Composable
private fun FareCalculatorScreen(vm: FareCalculatorViewModel) {
    val state by vm.state.collectAsState()
    var distance by rememberSaveable { mutableStateOf("") }
    var passengers by rememberSaveable { mutableStateOf("1") }
    var mobile by rememberSaveable { mutableStateOf("") }

    Scaffold(modifier = Modifier.fillMaxSize()) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Fare calculator", style = MaterialTheme.typography.titleLarge)

            OutlinedTextField(
                value = distance,
                onValueChange = { distance = it },
                label = { Text("Distance (km)") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = passengers,
                onValueChange = { passengers = it },
                label = { Text("Passengers") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = mobile,
                onValueChange = { mobile = it },
                label = { Text("Mobile number (for receipt)") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                modifier = Modifier.fillMaxWidth(),
            )

            Button(onClick = { vm.calculate(distance, passengers, mobile) }) {
                Text("Calculate fare")
            }

            state.error?.let {
                Text(it, color = MaterialTheme.colorScheme.error)
            }

            state.breakdown?.let { fare ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Fare per passenger: ${rupees(fare.farePerPassenger)}")
                        Text("Passengers: ${fare.passengers}")
                        Text("Subtotal: ${rupees(fare.subtotal)}")
                        Text("Discount: -${rupees(fare.discount)}")
                        Text("Total: ${rupees(fare.total)}", style = MaterialTheme.typography.titleMedium)
                    }
                }
            }
        }
    }
}

private fun rupees(amount: Double): String = "₹" + String.format(Locale.ROOT, "%.2f", amount)
