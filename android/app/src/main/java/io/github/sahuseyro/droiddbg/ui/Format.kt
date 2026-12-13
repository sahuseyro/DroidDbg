package io.github.sahuseyro.droiddbg.ui

import androidx.annotation.StringRes
import io.github.sahuseyro.droiddbg.R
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

// The same on every processor Android runs on; mirrors crates/proto/src/signal.rs.
private val SignalNames = listOf(
    "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE", "SIGKILL", "SIGUSR1",
    "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGSTKFLT", "SIGCHLD", "SIGCONT", "SIGSTOP", "SIGTSTP",
    "SIGTTIN", "SIGTTOU", "SIGURG", "SIGXCPU", "SIGXFSZ", "SIGVTALRM", "SIGPROF", "SIGWINCH", "SIGIO", "SIGPWR",
    "SIGSYS",
)

fun signalName(signal: Int): String = SignalNames.getOrNull(signal - 1) ?: "signal $signal"

/**
 * The signals a stop can be chosen for: every one with a name but the two
 * the kernel acts on itself and the trap that breakpoints are made of.
 */
val ChoosableSignals: List<Int> = (1..SignalNames.size).filter { it != 5 && it != 9 && it != 19 }

/** What a signal a program is commonly stopped by says went wrong, in a few words. */
@StringRes
fun signalMeaning(signal: Int): Int? = when (signal) {
    4 -> R.string.signal_meaning_ill
    6 -> R.string.signal_meaning_abrt
    7 -> R.string.signal_meaning_bus
    8 -> R.string.signal_meaning_fpe
    11 -> R.string.signal_meaning_segv
    13 -> R.string.signal_meaning_pipe
    31 -> R.string.signal_meaning_sys
    else -> null
}

/** A number a breakpoint noted: small ones as they are, small negative ones as such, the rest in hex. */
fun notedNumber(value: ULong): String {
    val signed = value.toLong()
    return when {
        signed in -0xffffL..-1L -> signed.toString()
        value > 0xffffuL -> value.hex()
        else -> value.toString()
    }
}

/**
 * The expressions in a list typed with commas or semicolons between them;
 * those inside a text or brackets part nothing.
 */
fun splitExpressions(list: String): List<String> {
    val parts = ArrayList<StringBuilder>().apply { add(StringBuilder()) }
    var depth = 0
    var quoted = false
    var escaped = false
    for (c in list) {
        val part = parts.last()
        if (quoted) {
            part.append(c)
            when {
                escaped -> escaped = false
                c == '\\' -> escaped = true
                c == '"' -> quoted = false
            }
            continue
        }
        when (c) {
            ',', ';' -> if (depth == 0) {
                parts.add(StringBuilder())
                continue
            }
            '"' -> quoted = true
            '(', '[' -> depth++
            ')', ']' -> if (depth > 0) depth--
        }
        part.append(c)
    }
    return parts.map { it.toString().trim() }.filter { it.isNotEmpty() }
}

/** A count for a person to read: `1,204`. */
fun grouped(count: Long): String = "%,d".format(Locale.ROOT, count)

/** How the text in the search box is turned into bytes. */
enum class PatternKind(@StringRes val labelRes: Int, @StringRes val fieldRes: Int, @StringRes val hintRes: Int) {
    Hex(R.string.hex, R.string.field_bytes, R.string.hint_hex),
    Text(R.string.pattern_text, R.string.field_utf8, R.string.hint_text),
    Int32(R.string.pattern_int32, R.string.field_value, R.string.hint_int),
    Int64(R.string.pattern_int64, R.string.field_value, R.string.hint_int),
    Float(R.string.pattern_float, R.string.field_value, R.string.hint_float),
    Double(R.string.pattern_double, R.string.field_value, R.string.hint_float),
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

/**
 * Bytes to look for of which some may be left open: only the bits set in
 * [mask] count. With all of them set it is a plain run of bytes.
 */
class Signature(val pattern: ByteArray, val mask: ByteArray) {
    constructor(bytes: ByteArray) : this(bytes, ByteArray(bytes.size) { WHOLE })

    /** Whether every bit counts. */
    val exact: Boolean get() = mask.all { it == WHOLE }

    /** Whether there is a byte given whole, without which there is nothing to look for. */
    val anchored: Boolean get() = mask.any { it == WHOLE }

    /** What the daemon is sent: the pattern, and after it the mask. */
    val payload: ByteArray get() = pattern + mask

    /** The first bytes as they are written, `fd 7b ?? a9`, for a one-line preview. */
    fun preview(max: Int = 8): String {
        val shown = (0 until minOf(max, pattern.size)).joinToString(" ") { i ->
            val byte = pattern[i].toInt() and 0xFF
            val bits = mask[i].toInt() and 0xFF
            val high = if (bits shr 4 == 0) "?" else (byte shr 4).toString(16)
            val low = if (bits and 0xF == 0) "?" else (byte and 0xF).toString(16)
            high + low
        }
        return if (pattern.size > max) "$shown …" else shown
    }

    private companion object {
        const val WHOLE: Byte = -1
    }
}

/**
 * Reads hex bytes in which a `?` leaves half a byte open: `fd 7b ?? a9 4? ?f`.
 * Bytes may run together or stand apart, with blanks or commas between, and
 * a `?` standing alone is a whole byte. Null when the text is not that.
 */
fun parseSignature(text: String): Signature? {
    val pattern = ArrayList<Byte>()
    val mask = ArrayList<Byte>()
    for (word in text.split(' ', '\t', '\n', '\r', ',').filter { it.isNotEmpty() }) {
        if (word == "?") {
            pattern += 0
            mask += 0
            continue
        }
        val digits = word.removePrefix("0x").removePrefix("0X")
        if (digits.isEmpty() || digits.length % 2 != 0) return null
        for (at in digits.indices step 2) {
            var byte = 0
            var bits = 0
            for (digit in digits.substring(at, at + 2)) {
                val value = when (digit) {
                    '?' -> 0
                    in '0'..'9' -> digit - '0'
                    in 'a'..'f' -> digit - 'a' + 10
                    in 'A'..'F' -> digit - 'A' + 10
                    else -> return null
                }
                byte = byte shl 4 or value
                bits = bits shl 4 or if (digit == '?') 0 else 0xF
            }
            pattern += byte.toByte()
            mask += bits.toByte()
        }
    }
    if (pattern.isEmpty()) return null
    return Signature(pattern.toByteArray(), mask.toByteArray())
}

fun parseHexBytes(text: String): ByteArray? {
    val digits = text.filterNot { it.isWhitespace() }
    if (digits.isEmpty() || digits.length % 2 != 0) return null
    return ByteArray(digits.length / 2) { i ->
        digits.substring(2 * i, 2 * i + 2).toIntOrNull(16)?.toByte() ?: return null
    }
}
