package com.chalomobility.experiments.attestation

import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicLong

enum class LogLevel { SECTION, INFO, OK, WARN, ERROR }

data class LogLine(val id: Long, val level: LogLevel, val text: String)

/**
 * On-screen + logcat log for the attestation sample.
 * Callers mask identifiers before logging (see Codec.mask); credentials and key material are never logged.
 */
class AttestationLog(private val logcatEnabled: Boolean) {
    private val ids = AtomicLong()
    private val _lines = MutableStateFlow<List<LogLine>>(emptyList())
    val lines: StateFlow<List<LogLine>> = _lines.asStateFlow()

    fun section(text: String) = add(LogLevel.SECTION, "\n━━ $text ━━")
    fun info(text: String) = add(LogLevel.INFO, text)
    fun ok(text: String) = add(LogLevel.OK, "✔ $text")
    fun warn(text: String) = add(LogLevel.WARN, "⚠ $text")
    fun error(text: String) = add(LogLevel.ERROR, "✖ $text")

    /** Multi-line output (e.g. the server's verification report), coloured per line by its check label. */
    fun block(text: String) = text.lines().forEach { line ->
        val level = when {
            "[FAIL]" in line || "REJECTED" in line || "DENIED" in line -> LogLevel.ERROR
            "[WARN]" in line -> LogLevel.WARN
            "[PASS]" in line || "REGISTERED" in line || "TRUSTED" in line -> LogLevel.OK
            else -> LogLevel.INFO
        }
        add(level, line)
    }

    fun clear() = _lines.update { emptyList() }

    private fun add(level: LogLevel, text: String) {
        _lines.update { it + LogLine(ids.incrementAndGet(), level, text) }
        if (logcatEnabled) {
            val priority = when (level) {
                LogLevel.ERROR -> Log.ERROR
                LogLevel.WARN -> Log.WARN
                else -> Log.DEBUG
            }
            Log.println(priority, TAG, text)
        }
    }

    companion object {
        const val TAG = "Attestation"
    }
}
