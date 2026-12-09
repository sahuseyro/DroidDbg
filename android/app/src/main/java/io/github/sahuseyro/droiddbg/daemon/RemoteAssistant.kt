package io.github.sahuseyro.droiddbg.daemon

import android.content.Context
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread

sealed interface RemoteState {
    data object Off : RemoteState

    /** Trying to reach the other machine; [detail] is why it has not yet. */
    data class Reaching(val detail: String? = null) : RemoteState

    data object Connected : RemoteState

    /** Given up; trying again would end the same way. */
    data class Failed(val detail: String) : RemoteState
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
        val pairing = line.trim()
        if (!LINE.matches(pairing)) {
            _state.value = RemoteState.Failed(
                "That is not an address line. It looks like 203.0.113.7:7333# followed by 64 letters and digits.",
            )
            return
        }
        prefs.edit().putString(KEY_LINE, pairing).putBoolean(KEY_WRITES, allowWrites).apply()
        val binary = File(context.applicationInfo.nativeLibraryDir, DAEMON_FILE)
        val command = "exec '${binary.absolutePath}' --connect -" + if (allowWrites) " --allow-write" else ""
        val started = try {
            ProcessBuilder(su, "-c", command).start()
        } catch (e: IOException) {
            _state.value = RemoteState.Failed(e.message ?: "Could not start the daemon.")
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
        private val LINE = Regex("""[^\s#]+:\d{1,5}#[0-9a-fA-F]{64}""")

        /** What a line the daemon logs says about the connection, if anything. */
        fun report(said: String): RemoteState? {
            val what = said.substringAfter("remote: ", "")
            return when {
                what.startsWith("connected") -> RemoteState.Connected
                what.startsWith("disconnected") -> RemoteState.Reaching("The connection was lost.")
                what.startsWith("cannot reach") -> RemoteState.Reaching(what.substringAfter(": ").replaceFirstChar { it.uppercase() })
                what.startsWith("refused: ") -> RemoteState.Failed(
                    if ("same key" in what) "The other machine has a different key. Copy its address line again." else what.removePrefix("refused: ").replaceFirstChar { it.uppercase() },
                )
                else -> null
            }
        }
    }
}
