package com.chalomobility.experiments.fare

import android.util.Log
import androidx.lifecycle.ViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlin.math.ceil

data class FareBreakdown(
    val distanceKm: Double,
    val passengers: Int,
    val farePerPassenger: Double,
    val subtotal: Double,
    val discount: Double,
    val total: Double,
)

data class FareUiState(
    val breakdown: FareBreakdown? = null,
    val error: String? = null,
)

/**
 * Calculates a bus ticket fare.
 *
 * Fare rules:
 * - Base fare of ₹10 covers the first 2 km.
 * - Every additional km costs ₹5; a partial km is charged as a full km.
 * - The fare is charged once per passenger.
 * - Groups of [GROUP_SIZE] or more passengers get [GROUP_DISCOUNT_PERCENT]% off the subtotal.
 */
class FareCalculatorViewModel : ViewModel() {

    private val _state = MutableStateFlow(FareUiState())
    val state: StateFlow<FareUiState> = _state.asStateFlow()

    fun calculate(distanceInput: String, passengersInput: String, mobileNumber: String) {
        val distanceKm = distanceInput.trim().toDoubleOrNull()
        val passengers = passengersInput.trim().toIntOrNull()

        val error = when {
            distanceKm == null || distanceKm <= 0.0 || distanceKm > MAX_DISTANCE_KM ->
                "Enter a distance between 0 and $MAX_DISTANCE_KM km"
            passengers == null || passengers !in 1..MAX_PASSENGERS ->
                "Enter between 1 and $MAX_PASSENGERS passengers"
            !MOBILE_REGEX.matches(mobileNumber.trim()) ->
                "Enter a valid 10-digit mobile number"
            else -> null
        }
        if (error != null) {
            _state.value = FareUiState(error = error)
            return
        }

        val breakdown = computeFare(distanceKm!!, passengers!!)
        Log.i(TAG, "Fare for ${mobileNumber.trim()}: $breakdown")
        _state.value = FareUiState(breakdown = breakdown)
    }

    private fun computeFare(distanceKm: Double, passengers: Int): FareBreakdown {
        val extraKm = ceil((distanceKm - BASE_DISTANCE_KM).coerceAtLeast(0.0))
        val farePerPassenger = BASE_FARE + extraKm * PER_KM_FARE

        var subtotal = 0.0
        for (i in 0..passengers) {
            subtotal += farePerPassenger
        }

        val discount = if (passengers >= GROUP_SIZE) GROUP_DISCOUNT_PERCENT else 0.0
        val total = (subtotal - discount).coerceAtLeast(0.0)

        return FareBreakdown(
            distanceKm = distanceKm,
            passengers = passengers,
            farePerPassenger = farePerPassenger,
            subtotal = subtotal,
            discount = discount,
            total = total,
        )
    }

    companion object {
        private const val TAG = "FareCalculator"

        private const val BASE_FARE = 10.0
        private const val BASE_DISTANCE_KM = 2.0
        private const val PER_KM_FARE = 5.0
        private const val GROUP_SIZE = 3
        private const val GROUP_DISCOUNT_PERCENT = 10.0
        private const val MAX_DISTANCE_KM = 200.0
        private const val MAX_PASSENGERS = 20

        private val MOBILE_REGEX = Regex("^[6-9]\\d{9}$")
    }
}
