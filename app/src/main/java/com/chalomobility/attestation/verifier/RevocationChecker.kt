package com.chalomobility.attestation.verifier

import java.net.HttpURLConnection
import java.net.URI
import java.security.cert.X509Certificate

class RevocationEntry(val status: String, val reason: String?)

class RevocationResult(
    /** Where the list came from: "live", "cached", "snapshot" or "unavailable". */
    val source: String,
    val revoked: List<Pair<String, RevocationEntry>>,
    val listAvailable: Boolean,
    val note: String?,
)

/**
 * Checks attestation certificate serials against Google's attestation status list.
 *
 * Revocation matters a lot for low-cost / non-GMS devices: leaked attestation keyboxes are widely
 * used to fake "hardware-backed" attestations, and Google revokes them here.
 * Only Google-issued certificates appear on this list. OEM roots need the vendor's own revocation mechanism.
 *
 * Order of sources: live fetch (if enabled, cached for [cacheMillis]) → bundled snapshot → unavailable.
 */
class RevocationChecker(
    private val liveFetchEnabled: Boolean = true,
    private val liveFetcher: () -> String = { httpGet(STATUS_URL) },
    private val snapshotLoader: () -> String? = { loadBundledSnapshot() },
    private val time: TimeSource = TimeSource.SYSTEM,
    private val cacheMillis: Long = 60 * 60 * 1000L,
) {
    private class Cached(val entries: Map<String, RevocationEntry>, val fetchedAt: Long)

    @Volatile
    private var cache: Cached? = null

    fun check(certificates: List<X509Certificate>): RevocationResult {
        val (source, entries, note) = loadList()
        if (entries == null) return RevocationResult("unavailable", emptyList(), false, note)
        val revoked = certificates.mapNotNull { cert ->
            val serial = cert.serialNumber.toString(16).lowercase()
            entries[serial]?.let { serial to it }
        }
        return RevocationResult(source, revoked, true, note)
    }

    private fun loadList(): Triple<String, Map<String, RevocationEntry>?, String?> {
        var note: String? = null
        cache?.let { if (time.nowMillis() - it.fetchedAt < cacheMillis) return Triple("cached", it.entries, null) }
        if (liveFetchEnabled) {
            try {
                val entries = parse(liveFetcher())
                cache = Cached(entries, time.nowMillis())
                return Triple("live", entries, null)
            } catch (e: Exception) {
                note = "Live status list fetch failed (${e.javaClass.simpleName}: ${e.message}); using bundled snapshot"
            }
        }
        return try {
            val snapshot = snapshotLoader() ?: return Triple("unavailable", null, note ?: "No snapshot bundled")
            Triple("snapshot", parse(snapshot), note ?: "Live fetch disabled; using bundled snapshot (may be stale)")
        } catch (e: Exception) {
            Triple("unavailable", null, "Snapshot unreadable: ${e.message}")
        }
    }

    companion object {
        const val STATUS_URL = "https://android.googleapis.com/attestation/status"
        private const val SNAPSHOT_RESOURCE = "trust/revocation_status_snapshot.json"

        @Suppress("UNCHECKED_CAST")
        fun parse(json: String): Map<String, RevocationEntry> {
            val root = MiniJson.parse(json) as? Map<String, Any?> ?: throw IllegalArgumentException("Not a JSON object")
            val entries = root["entries"] as? Map<String, Any?> ?: throw IllegalArgumentException("Missing 'entries'")
            return entries.mapNotNull { (serial, value) ->
                val obj = value as? Map<String, Any?> ?: return@mapNotNull null
                serial.lowercase() to RevocationEntry(obj["status"] as? String ?: "UNKNOWN", obj["reason"] as? String)
            }.toMap()
        }

        fun httpGet(url: String, timeoutMs: Int = 5_000): String {
            val conn = URI(url).toURL().openConnection() as HttpURLConnection
            try {
                conn.connectTimeout = timeoutMs
                conn.readTimeout = timeoutMs
                conn.setRequestProperty("Cache-Control", "no-cache")
                if (conn.responseCode != 200) throw IllegalStateException("HTTP ${conn.responseCode}")
                return conn.inputStream.bufferedReader().use { it.readText() }
            } finally {
                conn.disconnect()
            }
        }

        private fun loadBundledSnapshot(): String? =
            RevocationChecker::class.java.classLoader?.getResourceAsStream(SNAPSHOT_RESOURCE)
                ?.bufferedReader()?.use { it.readText() }
    }
}
