package io.github.sahuseyro.droiddbg.ui

import java.nio.ByteBuffer
import java.nio.ByteOrder

fun ULong.hex(): String = "0x" + toString(16)

/** Fixed-width hex without prefix, for aligned address columns. */
fun ULong.hexPadded(digits: Int): String = toString(16).padStart(digits, '0')

/** Number of hex digits needed to print every address below [end]. */
fun addressDigits(end: ULong): Int {
    val needed = if (end == 0uL) 1 else (end - 1uL).toString(16).length
    return maxOf(8, needed + (needed and 1))
}

fun formatSize(bytes: ULong): String = when {
    bytes < 1024uL -> "$bytes B"
    bytes < 1024uL * 1024uL -> "${bytes / 1024uL} K"
    bytes < 1024uL * 1024uL * 1024uL -> "${trimmed(bytes.toDouble() / (1 shl 20))} M"
    else -> "${trimmed(bytes.toDouble() / (1 shl 30))} G"
}

private fun trimmed(value: Double): String =
    if (value >= 100 || value % 1.0 == 0.0) value.toLong().toString() else "%.1f".format(value)

/** Parses an address typed by the user: hex, with or without `0x`. */
fun parseAddress(text: String): ULong? =
    text.trim().removePrefix("0x").removePrefix("0X").replace("_", "").toULongOrNull(16)

fun signalName(signal: Int): String = when (signal) {
    4 -> "SIGILL"
    5 -> "SIGTRAP"
    6 -> "SIGABRT"
    7 -> "SIGBUS"
    8 -> "SIGFPE"
    9 -> "SIGKILL"
    11 -> "SIGSEGV"
    15 -> "SIGTERM"
    else -> "signal $signal"
}

/** How the text in the search box is turned into bytes. */
enum class PatternKind(val label: String, val hint: String) {
    Hex("HEX", "de ad be ef"),
    Text("TEXT", "exact text"),
    Int32("I32", "e.g. 1337"),
    Int64("I64", "e.g. 1337"),
    Float("F32", "e.g. 99.5"),
    Double("F64", "e.g. 99.5"),
}

/** Encodes a search pattern; numbers are little-endian. Null if invalid. */
fun encodePattern(kind: PatternKind, input: String): ByteArray? {
    val text = input.trim()
    if (text.isEmpty()) return null
    fun le(size: Int, put: ByteBuffer.() -> Unit): ByteArray =
        ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply(put).array()
    return when (kind) {
        PatternKind.Hex -> parseHexBytes(text)
        PatternKind.Text -> input.encodeToByteArray()
        PatternKind.Int32 -> (text.toIntOrNull() ?: text.toUIntOrNull()?.toInt())?.let { le(4) { putInt(it) } }
        PatternKind.Int64 -> (text.toLongOrNull() ?: text.toULongOrNull()?.toLong())?.let { le(8) { putLong(it) } }
        PatternKind.Float -> text.toFloatOrNull()?.takeIf { it.isFinite() }?.let { le(4) { putFloat(it) } }
        PatternKind.Double -> text.toDoubleOrNull()?.takeIf { it.isFinite() }?.let { le(8) { putDouble(it) } }
    }
}

fun parseHexBytes(text: String): ByteArray? {
    val digits = text.filterNot { it.isWhitespace() }
    if (digits.isEmpty() || digits.length % 2 != 0) return null
    return ByteArray(digits.length / 2) { i ->
        digits.substring(2 * i, 2 * i + 2).toIntOrNull(16)?.toByte() ?: return null
    }
}
