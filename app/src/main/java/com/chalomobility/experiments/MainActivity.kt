package com.chalomobility.experiments

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.chalomobility.experiments.attestation.SimpleAttestationActivity
import com.chalomobility.experiments.fare.FareCalculatorActivity
import com.chalomobility.experiments.ui.theme.ExperimentsTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            ExperimentsTheme {
                Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
                    Column(modifier = Modifier.padding(innerPadding).padding(16.dp)) {
                        Greeting(name = "World")
                        Spacer(Modifier.height(16.dp))
                        Button(onClick = {
                            startActivity(Intent(this@MainActivity, SimpleAttestationActivity::class.java))
                        }) {
                            Text("Hardware key attestation")
                        }
                        Spacer(Modifier.height(8.dp))
                        Button(onClick = {
                            startActivity(Intent(this@MainActivity, FareCalculatorActivity::class.java))
                        }) {
                            Text("Fare calculator")
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun Greeting(name: String, modifier: Modifier = Modifier) {
    Text(
        text = "Hello $name!",
        modifier = modifier
    )
}

@Preview(showBackground = true)
@Composable
fun GreetingPreview() {
    ExperimentsTheme {
        Greeting("World")
    }
}