package com.chalomobility.attestation.verifier

import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Issues single-use attestation challenges.
 *
 * A fresh, server-generated nonce in the attestation certificate proves the key was generated for this
 * registration attempt, not replayed from an earlier one or another device.
 * In production this belongs in a shared store (e.g. Redis with TTL) so any backend node can consume it.
 */
class ChallengeStore(
    private val time: TimeSource = TimeSource.SYSTEM,
    private val ttlMillis: Long = 5 * 60 * 1000L,
    private val random: SecureRandom = SecureRandom(),
) {
    class Issued(val challengeId: String, val nonce: ByteArray, val expiresAtMillis: Long)

    sealed class Consumed {
        class Ok(val nonce: ByteArray) : Consumed()
        class Failed(val reason: String) : Consumed()
    }

    private class Entry(val nonce: ByteArray, val expiresAtMillis: Long)

    private val entries = ConcurrentHashMap<String, Entry>()

    fun issue(): Issued {
        purgeExpired()
        val nonce = ByteArray(NONCE_BYTES).also(random::nextBytes)
        val id = UUID.randomUUID().toString()
        val expiresAt = time.nowMillis() + ttlMillis
        entries[id] = Entry(nonce, expiresAt)
        return Issued(id, nonce.copyOf(), expiresAt)
    }

    /** Removes the challenge whatever the outcome, so each id can be used at most once. */
    fun consume(challengeId: String): Consumed {
        val entry = entries.remove(challengeId)
            ?: return Consumed.Failed("Unknown or already-used challenge")
        if (time.nowMillis() > entry.expiresAtMillis) return Consumed.Failed("Challenge expired")
        return Consumed.Ok(entry.nonce)
    }

    private fun purgeExpired() {
        val now = time.nowMillis()
        entries.entries.removeIf { it.value.expiresAtMillis < now }
    }

    companion object {
        const val NONCE_BYTES = 32
    }
}
