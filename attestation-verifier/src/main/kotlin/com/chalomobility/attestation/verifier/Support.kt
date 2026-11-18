package com.chalomobility.attestation.verifier

import org.bouncycastle.util.encoders.Base64
import org.bouncycastle.util.encoders.Hex
import java.security.MessageDigest

/** Clock abstraction (java.time is API 26+ on Android, and the app's minSdk is 24). */
fun interface TimeSource {
    fun nowMillis(): Long

    companion object {
        val SYSTEM = TimeSource { System.currentTimeMillis() }
    }
}

/** Encoding helpers built on Bouncy Castle (java.util.Base64 is API 26+ on Android). */
object Codec {
    fun b64(bytes: ByteArray): String = Base64.toBase64String(bytes)
    fun unb64(text: String): ByteArray = Base64.decode(text)
    fun hex(bytes: ByteArray): String = Hex.toHexString(bytes)
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    fun sha256Hex(bytes: ByteArray): String = hex(sha256(bytes))

    /** First/last characters only, for identifiers that should not appear in full in logs. */
    fun mask(value: String?, visible: Int = 4): String = when {
        value.isNullOrEmpty() -> "-"
        value.length <= visible * 2 -> "*".repeat(value.length)
        else -> value.take(visible) + "…" + value.takeLast(visible)
    }
}

/**
 * Minimal JSON reader (objects, arrays, strings, numbers, booleans, null). Used only to read
 * Google's revocation status list, so the module needs no JSON dependency. Production backends
 * should use their standard JSON library instead.
 */
internal class MiniJson private constructor(private val s: String) {
    private var i = 0

    companion object {
        fun parse(text: String): Any? = MiniJson(text).run {
            val v = readValue(); skipWs()
            if (i != s.length) error("Trailing data at $i")
            v
        }
    }

    private fun error(msg: String): Nothing = throw IllegalArgumentException("JSON: $msg")

    private fun skipWs() { while (i < s.length && s[i].isWhitespace()) i++ }

    private fun readValue(): Any? {
        skipWs()
        if (i >= s.length) error("Unexpected end")
        return when (val c = s[i]) {
            '{' -> readObject()
            '[' -> readArray()
            '"' -> readString()
            't' -> literal("true", true)
            'f' -> literal("false", false)
            'n' -> literal("null", null)
            else -> if (c == '-' || c.isDigit()) readNumber() else error("Unexpected '$c' at $i")
        }
    }

    private fun literal(word: String, value: Any?): Any? {
        if (!s.startsWith(word, i)) error("Bad literal at $i")
        i += word.length
        return value
    }

    private fun readObject(): Map<String, Any?> {
        val map = LinkedHashMap<String, Any?>()
        i++ // {
        skipWs()
        if (s.getOrNull(i) == '}') { i++; return map }
        while (true) {
            skipWs()
            val key = readString()
            skipWs()
            if (s.getOrNull(i) != ':') error("Expected ':' at $i")
            i++
            map[key] = readValue()
            skipWs()
            when (s.getOrNull(i)) {
                ',' -> i++
                '}' -> { i++; return map }
                else -> error("Expected ',' or '}' at $i")
            }
        }
    }

    private fun readArray(): List<Any?> {
        val list = ArrayList<Any?>()
        i++ // [
        skipWs()
        if (s.getOrNull(i) == ']') { i++; return list }
        while (true) {
            list += readValue()
            skipWs()
            when (s.getOrNull(i)) {
                ',' -> i++
                ']' -> { i++; return list }
                else -> error("Expected ',' or ']' at $i")
            }
        }
    }

    private fun readString(): String {
        if (s.getOrNull(i) != '"') error("Expected string at $i")
        i++
        val sb = StringBuilder()
        while (true) {
            if (i >= s.length) error("Unterminated string")
            when (val c = s[i++]) {
                '"' -> return sb.toString()
                '\\' -> {
                    when (val e = s.getOrNull(i++) ?: error("Bad escape")) {
                        '"', '\\', '/' -> sb.append(e)
                        'b' -> sb.append('\b'); 'f' -> sb.append('\u000C'); 'n' -> sb.append('\n')
                        'r' -> sb.append('\r'); 't' -> sb.append('\t')
                        'u' -> {
                            if (i + 4 > s.length) error("Bad unicode escape")
                            sb.append(s.substring(i, i + 4).toInt(16).toChar()); i += 4
                        }
                        else -> error("Bad escape '\\$e'")
                    }
                }
                else -> sb.append(c)
            }
        }
    }

    private fun readNumber(): Number {
        val start = i
        while (i < s.length && (s[i].isDigit() || s[i] in "+-.eE")) i++
        val text = s.substring(start, i)
        return text.toLongOrNull() ?: text.toDoubleOrNull() ?: error("Bad number '$text'")
    }
}
