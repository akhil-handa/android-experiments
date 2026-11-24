package com.chalomobility.attestation.verifier

/** One verification step. Only failed [required] checks fail an evaluation; the rest are reported as warnings. */
class Check(val name: String, val passed: Boolean, val detail: String, val required: Boolean = true) {
    val label: String get() = when {
        passed -> "PASS"
        required -> "FAIL"
        else -> "WARN"
    }
}
