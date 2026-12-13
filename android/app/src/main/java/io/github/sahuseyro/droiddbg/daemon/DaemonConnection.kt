package io.github.sahuseyro.droiddbg.daemon

import android.content.Context
import android.os.SystemClock
import android.util.Log
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.proto.Command
import io.github.sahuseyro.droiddbg.proto.ConnectionClosedException
import io.github.sahuseyro.droiddbg.proto.DaemonClient
import io.github.sahuseyro.droiddbg.proto.Reply
import io.github.sahuseyro.droiddbg.ui.UiText
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread

sealed interface DaemonState {
    /** Waiting for `su` and the daemon's handshake. */
    data object Starting : DaemonState

    data class Ready(
        val client: DaemonClient,
        val hello: Reply.Hello,
        /** The `su` that started the daemon: `su` from PATH or a full path. */
        val su: String = "su",
        /** From starting `su` to the handshake, grant dialog included. */
        val elapsedMs: Long = 0,
    ) : DaemonState

    data class Failed(val reason: FailReason, val detail: UiText) : DaemonState
}

enum class FailReason {
    /** There is no `su` binary: the device is not rooted. */
    NoRoot,

    /** `su` ran but the daemon never answered: the grant was refused. */
    RootDenied,

    /** The daemon was running and its connection dropped. */
    Lost,

    Other,
}

/**
 * Owns the root daemon process. The daemon is started with
 * `su -c droiddbgd --stdio` and spoken to over its stdin and stdout, so no
 * other app can reach it and it exits as soon as this app goes away.
 */
class DaemonConnection(private val context: Context, private val scope: CoroutineScope) {
    private val _state = MutableStateFlow<DaemonState>(DaemonState.Starting)
    val state: StateFlow<DaemonState> = _state.asStateFlow()

    private var job: Job? = null
    private var process: Process? = null

    /** Starts the daemon, replacing any earlier one. */
    fun connect() {
        job?.cancel()
        process?.destroy()
        _state.value = DaemonState.Starting
        job = scope.launch { _state.value = start() }
    }

    private suspend fun start(): DaemonState {
        val binary = File(context.applicationInfo.nativeLibraryDir, DAEMON_FILE)
        if (!binary.exists()) {
            return DaemonState.Failed(FailReason.Other, UiText.of(R.string.daemon_missing, binary.toString()))
        }
        val startedAt = SystemClock.elapsedRealtime()
        val (started, su) = withContext(Dispatchers.IO) { startSu(binary) }
            ?: return DaemonState.Failed(
                FailReason.NoRoot,
                UiText.of(R.string.daemon_no_su, SU_PATHS.joinToString()),
            )
        process = started
        // The daemon logs to stderr; stdout carries only protocol frames.
        thread(name = "droiddbgd-log", isDaemon = true) {
            runCatching {
                started.errorStream.bufferedReader().forEachLine { Log.i(TAG, it) }
            }
        }

        val client = DaemonClient(started.inputStream, started.outputStream, scope)
        val hello = try {
            // Generous: the user may be looking at the root grant dialog.
            withTimeout(HANDSHAKE_TIMEOUT_MS) { client.request<Reply.Hello>(Command.Hello) }
        } catch (e: ConnectionClosedException) {
            return DaemonState.Failed(FailReason.RootDenied, UiText.of(R.string.daemon_exited_early))
        } catch (e: TimeoutCancellationException) {
            client.close()
            started.destroy()
            return DaemonState.Failed(FailReason.RootDenied, UiText.of(R.string.daemon_no_answer))
        } catch (e: IOException) {
            client.close()
            return DaemonState.Failed(
                FailReason.Other,
                e.message?.let { UiText.Plain(it) } ?: UiText.of(R.string.daemon_handshake_failed),
            )
        }
        if (hello.uid != 0L) {
            client.close()
            return DaemonState.Failed(FailReason.RootDenied, UiText.of(R.string.daemon_not_root, hello.uid))
        }

        scope.launch {
            client.closed.first { it }
            if ((_state.value as? DaemonState.Ready)?.client === client) {
                _state.value = DaemonState.Failed(FailReason.Lost, UiText.of(R.string.daemon_stopped))
            }
        }
        return DaemonState.Ready(client, hello, su, SystemClock.elapsedRealtime() - startedAt)
    }

    /**
     * Runs the daemon through the first `su` that starts. Root managers put
     * `su` in different places (Magisk, KernelSU, APatch and custom ones), so
     * after the one on PATH, the usual locations are tried too. Which manager
     * grants root does not matter: any `su` that gives uid 0 works.
     */
    private fun startSu(binary: File): Pair<Process, String>? {
        val command = "exec '${binary.absolutePath}' --stdio"
        val candidates = listOf("su") + SU_PATHS.filter { File(it).exists() }
        for (su in candidates) {
            try {
                val process = ProcessBuilder(su, "-c", command).start()
                Log.i(TAG, "started through $su")
                return process to su
            } catch (e: IOException) {
                Log.i(TAG, "$su: ${e.message}")
            }
        }
        return null
    }

    private companion object {
        const val TAG = "droiddbgd"
        const val DAEMON_FILE = "libdroiddbgd.so"
        const val HANDSHAKE_TIMEOUT_MS = 60_000L
        val SU_PATHS = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/debug_ramdisk/su",
            "/su/bin/su",
            "/vendor/bin/su",
            "/data/adb/ksu/bin/su",
            "/data/adb/ap/bin/su",
        )
    }
}
