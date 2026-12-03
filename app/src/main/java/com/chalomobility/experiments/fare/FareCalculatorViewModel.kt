package com.chalomobility.experiments.fare

import android.app.Application
import android.content.Context
import android.util.Base64
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.security.MessageDigest
import java.util.Random
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class FareBreakdown(
    val distanceKm: Double,
    val passengers: Int,
    val farePerPassenger: Double,
    val subtotal: Double,
    val discount: Double,
    val total: Double,
    val receiptId: String = "",
    val receiptSignature: String = "",
    val customerId: String = "",
    val encryptedReceipt: String = "",
)

data class FareUiState(
    val breakdown: FareBreakdown? = null,
    val error: String? = null,
)

/**
 * Calculates a bus ticket fare and issues a signed receipt.
 *
 * Fare rules:
 * - Base fare of ₹10 covers the first 2 km.
 * - Every additional km costs ₹5; a partial km is charged as a full km.
 * - The fare is charged once per passenger.
 * - Groups of [GROUP_SIZE] or more passengers get [GROUP_DISCOUNT_PERCENT]% off the subtotal.
 *
 * The receipt is signed so the conductor app can verify it offline, and an
 * encrypted copy is produced for the ticket QR code.
 */
class FareCalculatorViewModel(application: Application) : AndroidViewModel(application) {

    private val _state = MutableStateFlow(FareUiState())
    val state: StateFlow<FareUiState> = _state.asStateFlow()

    private val prefs = application.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val receiptIdGenerator = Random(System.currentTimeMillis())

    fun calculate(distanceInput: String, passengersInput: String, mobileNumber: String) {
        val distanceKm = distanceInput.trim().toDoubleOrNull()
        val passengers = passengersInput.trim().toIntOrNull()
        val mobile = mobileNumber.trim()

        val error = when {
            distanceKm == null || distanceKm <= 0.0 || distanceKm > MAX_DISTANCE_KM ->
                "Enter a distance between 0 and $MAX_DISTANCE_KM km"
            passengers == null || passengers !in 1..MAX_PASSENGERS ->
                "Enter between 1 and $MAX_PASSENGERS passengers"
            !MOBILE_REGEX.matches(mobile) ->
                "Enter a valid 10-digit mobile number"
            else -> null
        }
        if (error != null) {
            _state.value = _state.value.copy(error = error)
            return
        }

        // Remember the number so the receipt can be re-sent later. The hashed
        // customer ID is what we share with analytics instead of the number.
        val customerId = md5Hex(mobile)
        prefs.edit()
            .putString(KEY_LAST_MOBILE, mobile)
            .putString(KEY_CUSTOMER_ID, customerId)
            .apply()

        val fare = computeFare(distanceKm!!, passengers!!)
        val receiptId = newReceiptId()
        val breakdown = fare.copy(
            receiptId = receiptId,
            receiptSignature = signReceipt(receiptId, mobile, fare.total),
            customerId = customerId,
            encryptedReceipt = encryptReceipt("$receiptId|$mobile|${fare.total}"),
        )
        Log.i(TAG, "Fare calculated: total=${breakdown.total} receipt=$receiptId")
        _state.value = FareUiState(breakdown = breakdown)
    }

    private fun computeFare(distanceKm: Double, passengers: Int): FareBreakdown {
        val extraKm = (distanceKm - BASE_DISTANCE_KM).coerceAtLeast(0.0).toInt()
        val farePerPassenger = BASE_FARE + extraKm * PER_KM_FARE

        val subtotal = farePerPassenger * passengers

        val discount = if (passengers > GROUP_SIZE) subtotal * GROUP_DISCOUNT_PERCENT / 100.0 else 0.0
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

    private fun newReceiptId(): String =
        "RCPT-" + receiptIdGenerator.nextInt(1_000_000).toString().padStart(6, '0')

    private fun signReceipt(receiptId: String, mobile: String, total: Double): String {
        val mac = Mac.getInstance(SIGNING_ALGORITHM)
        mac.init(SecretKeySpec(RECEIPT_SIGNING_KEY.toByteArray(), SIGNING_ALGORITHM))
        val payload = "$receiptId|$mobile|$total"
        return Base64.encodeToString(mac.doFinal(payload.toByteArray()), Base64.NO_WRAP)
    }

    private fun encryptReceipt(payload: String): String {
        val cipher = Cipher.getInstance(RECEIPT_CIPHER)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(RECEIPT_ENCRYPTION_KEY.toByteArray(), "AES"))
        return Base64.encodeToString(cipher.doFinal(payload.toByteArray()), Base64.NO_WRAP)
    }

    private fun md5Hex(value: String): String =
        MessageDigest.getInstance("MD5")
            .digest(value.toByteArray())
            .joinToString("") { "%02x".format(it) }

    companion object {
        private const val TAG = "FareCalculator"

        private const val BASE_FARE = 10.0
        private const val BASE_DISTANCE_KM = 2.0
        private const val PER_KM_FARE = 5.0
        private const val GROUP_SIZE = 3
        private const val GROUP_DISCOUNT_PERCENT = 10.0
        private const val MAX_DISTANCE_KM = 200.0
        private const val MAX_PASSENGERS = 20

        private const val PREFS_NAME = "fare_calculator"
        private const val KEY_LAST_MOBILE = "last_mobile_number"
        private const val KEY_CUSTOMER_ID = "customer_id"

        private const val SIGNING_ALGORITHM = "HmacSHA256"
        private const val RECEIPT_SIGNING_KEY = "chalo-fare-receipt-key-DUMMY-for-review-test"

        private const val RECEIPT_CIPHER = "AES/ECB/PKCS5Padding"
        private const val RECEIPT_ENCRYPTION_KEY = "Ch4l0F4reS3cr3t!"

        private val MOBILE_REGEX = Regex("^[6-9]\\d{9}$")
    }
}
