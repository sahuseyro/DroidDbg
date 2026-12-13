package io.github.sahuseyro.droiddbg.daemon

import android.content.Context
import android.util.Log
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.ui.UiText
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread

sealed interface RemoteState {
    data object Off : RemoteState

    /** Trying to reach the other machine; [detail] is why it has not yet. */
    data class Reaching(val detail: UiText? = null) : RemoteState

    data object Connected : RemoteState

    /** Given up; trying again would end the same way. */
    data class Failed(val detail: UiText) : RemoteState
}

/**
 * Lets an assistant on another machine use the debugger on this device.
 *
 * A second daemon is started for it, apart from the one this app uses. It
 * connects out to the address the user pasted, proves it holds the key that
 * came with it, and serves that one place for as long as this is on. It
 * does not listen for anyone, and it ends with this app.
 */
class RemoteAssistant(private val context: Context) {
    private val _state = MutableStateFlow<RemoteState>(RemoteState.Off)
    val state: StateFlow<RemoteState> = _state.asStateFlow()

    private val prefs = context.getSharedPreferences("remote", Context.MODE_PRIVATE)
    private var process: Process? = null

    /** The address line used last, to offer it again. */
    val lastLine: String get() = prefs.getString(KEY_LINE, "") ?: ""
    val lastAllowedWrites: Boolean get() = prefs.getBoolean(KEY_WRITES, false)

    /**
     * Connects to [line], `host:port#key` as the other machine printed it.
     * [su] is the `su` that already started this app's own daemon.
     */
    @Synchronized
    fun start(line: String, allowWrites: Boolean, su: String) {
        stop()
        val pairing = pairingIn(line)
        if (pairing == null) {
            _state.value = RemoteState.Failed(whyNot(line))
            return
        }
        prefs.edit().putString(KEY_LINE, pairing).putBoolean(KEY_WRITES, allowWrites).apply()
        val binary = File(context.applicationInfo.nativeLibraryDir, DAEMON_FILE)
        val command = "exec '${binary.absolutePath}' --connect -" + if (allowWrites) " --allow-write" else ""
        val started = try {
            ProcessBuilder(su, "-c", command).start()
        } catch (e: IOException) {
            _state.value = RemoteState.Failed(e.message?.let { UiText.Plain(it) } ?: UiText.of(R.string.remote_could_not_start))
            return
        }
        process = started
        _state.value = RemoteState.Reaching()
        thread(name = "droiddbgd-remote", isDaemon = true) {
            runCatching {
                // The line goes in through stdin, so it is on no command
                // line; stdin staying open is what keeps the daemon alive.
                started.outputStream.write("$pairing\n".toByteArray())
                started.outputStream.flush()
                started.errorStream.bufferedReader().forEachLine { said ->
                    Log.i(TAG, said.substringBefore('#'))
                    if (process === started) report(said)?.let { _state.value = it }
                }
            }
            synchronized(this) {
                if (process === started) {
                    process = null
                    if (_state.value !is RemoteState.Failed) _state.value = RemoteState.Off
                }
            }
        }
    }

    @Synchronized
    fun stop() {
        process?.let { running ->
            // Closing its stdin lets the daemon detach from what it was
            // attached to before it goes.
            runCatching { running.outputStream.close() }
            thread(isDaemon = true) {
                Thread.sleep(STOP_GRACE_MS)
                running.destroy()
            }
        }
        process = null
        _state.value = RemoteState.Off
    }

    companion object {
        private const val TAG = "droiddbgd-remote"
        private const val DAEMON_FILE = "libdroiddbgd.so"
        private const val KEY_LINE = "line"
        private const val KEY_WRITES = "writes"
        private const val STOP_GRACE_MS = 1500L
        private const val KEY_DIGITS = 64
        private const val HEX = "0123456789abcdefABCDEF"
        private val ADDRESS = Regex("""[A-Za-z0-9.\-\[\]:]+:\d{1,5}""")
        private val SPACE = Regex("""\s+""")

        /** The pieces of the key after `#`, put back together. */
        private fun keyIn(afterHash: String): String {
            val key = StringBuilder()
            for (piece in afterHash.trim().split(SPACE)) {
                if (key.length >= KEY_DIGITS || piece.isEmpty() || piece.any { it !in HEX }) break
                key.append(piece)
            }
            return key.toString()
        }

        /**
         * The address line in what was pasted. A terminal breaks a line this
         * long in two and a chat puts quotes or words around it, so line
         * breaks inside the key and anything around the line are let go.
         */
        fun pairingIn(pasted: String): String? {
            val text = pasted.filterNot { it in "`'\"" }
            val hash = text.indexOf('#')
            if (hash < 0) return null
            val address = text.substring(0, hash).trim().split(SPACE).last()
            val key = keyIn(text.substring(hash + 1))
            return if (ADDRESS.matches(address) && key.length == KEY_DIGITS) "$address#$key" else null
        }

        /** What is wrong with a pasted text that holds no address line. */
        fun whyNot(pasted: String): UiText {
            val text = pasted.filterNot { it in "`'\"" }.trim()
            val after = text.substringAfter('#', "")
            val key = keyIn(after).ifEmpty { after.trim().takeWhile { !it.isWhitespace() } }
            return when {
                text.isEmpty() -> UiText.of(R.string.remote_paste_line)
                '#' !in text -> UiText.of(R.string.remote_no_key, KEY_DIGITS)
                key.length < KEY_DIGITS -> UiText.of(R.string.remote_key_short, key.length, KEY_DIGITS)
                key.length > KEY_DIGITS -> UiText.of(R.string.remote_key_long, key.length, KEY_DIGITS)
                key.any { it !in HEX } -> UiText.of(R.string.remote_key_bad_char)
                else -> UiText.of(R.string.remote_not_address)
            }
        }

        /** What a line the daemon logs says about the connection, if anything. */
        fun report(said: String): RemoteState? {
            val what = said.substringAfter("remote: ", "")
            return when {
                what.startsWith("connected") -> RemoteState.Connected
                what.startsWith("disconnected") -> RemoteState.Reaching(UiText.of(R.string.remote_connection_lost))
                // What the daemon says is passed on as it says it.
                what.startsWith("cannot reach") ->
                    RemoteState.Reaching(UiText.Plain(what.substringAfter(": ").replaceFirstChar { it.uppercase() }))
                what.startsWith("refused: ") -> RemoteState.Failed(
                    if ("same key" in what) {
                        UiText.of(R.string.remote_wrong_key)
                    } else {
                        UiText.Plain(what.removePrefix("refused: ").replaceFirstChar { it.uppercase() })
                    },
                )
                else -> null
            }
        }
    }
}
