package io.github.sahuseyro.droiddbg.ui

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale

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
    if (value >= 100 || value % 1.0 == 0.0) value.toLong().toString() else "%.1f".format(Locale.ROOT, value)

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
enum class PatternKind(val label: String, val field: String, val hint: String) {
    Hex("Hex", "Bytes", "de ad be ef"),
    Text("Text", "UTF-8", "exact text"),
    Int32("Int32", "Value", "1337"),
    Int64("Int64", "Value", "1337"),
    Float("Float", "Value", "99.5"),
    Double("Double", "Value", "99.5"),
}

/** Resident memory for the process list: `96 MB`, `1.2 GB`. */
fun formatKb(kb: Long): String = when {
    kb <= 0 -> "—"
    kb < 1024 -> "$kb KB"
    kb < 10 * 1024 -> "%.1f MB".format(Locale.ROOT, kb / 1024.0)
    kb < 1024 * 1024 -> "${kb / 1024} MB"
    else -> "%.1f GB".format(Locale.ROOT, kb / (1024.0 * 1024.0))
}

fun formatBytes(bytes: Long): String = formatKb(bytes / 1024)

/** The bytes of a pattern as spaced hex, cut short for a one-line preview. */
fun previewHex(bytes: ByteArray, max: Int = 8): String {
    val shown = bytes.take(max).joinToString(" ") { "%02x".format(it.toInt() and 0xFF) }
    return if (bytes.size > max) "$shown …" else shown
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

/** The number little-endian [bytes] hold when read as [kind]. */
fun decodeValue(kind: PatternKind, bytes: ByteArray): String {
    val buffer = ByteBuffer.wrap(bytes.copyOf(8)).order(ByteOrder.LITTLE_ENDIAN)
    return when (kind) {
        PatternKind.Int32 -> buffer.getInt(0).toString()
        PatternKind.Int64 -> buffer.getLong(0).toString()
        PatternKind.Float -> trimFloat(buffer.getFloat(0).toString())
        PatternKind.Double -> trimFloat(buffer.getDouble(0).toString())
        PatternKind.Hex, PatternKind.Text -> previewHex(bytes)
    }
}

private fun trimFloat(text: String): String = text.removeSuffix(".0")

private val ErrorNames = mapOf(
    1 to "EPERM", 2 to "ENOENT", 3 to "ESRCH", 4 to "EINTR", 5 to "EIO", 9 to "EBADF", 10 to "ECHILD",
    11 to "EAGAIN", 12 to "ENOMEM", 13 to "EACCES", 14 to "EFAULT", 16 to "EBUSY", 17 to "EEXIST",
    19 to "ENODEV", 20 to "ENOTDIR", 21 to "EISDIR", 22 to "EINVAL", 24 to "EMFILE", 25 to "ENOTTY",
    28 to "ENOSPC", 32 to "EPIPE", 38 to "ENOSYS", 95 to "EOPNOTSUPP", 110 to "ETIMEDOUT",
    111 to "ECONNREFUSED", 115 to "EINPROGRESS",
)

/** Whether a system call's result is an error number. */
fun isSyscallError(ret: Long): Boolean = ret in -4095L..-1L

/** A system call's result the way strace prints it: `3`, `0x7f…`, `ENOENT`. */
fun syscallResult(ret: Long): String = when {
    // The kernel's own codes for a call a signal cut short, which then
    // starts again by itself.
    ret in -516L..-512L -> "restarted"
    isSyscallError(ret) -> ErrorNames[(-ret).toInt()] ?: "errno ${-ret}"
    ret in 0L..0xffffL -> ret.toString()
    else -> "0x" + ret.toULong().toString(16)
}

/** A system call's arguments: small numbers as they are, addresses in hex. */
fun syscallArgs(args: List<ULong>): String =
    args.joinToString(", ") { if (it > 0xffffuL) it.hex() else it.toString() }

fun parseHexBytes(text: String): ByteArray? {
    val digits = text.filterNot { it.isWhitespace() }
    if (digits.isEmpty() || digits.length % 2 != 0) return null
    return ByteArray(digits.length / 2) { i ->
        digits.substring(2 * i, 2 * i + 2).toIntOrNull(16)?.toByte() ?: return null
    }
}
