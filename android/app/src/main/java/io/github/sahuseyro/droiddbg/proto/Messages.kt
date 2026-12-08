@file:OptIn(ExperimentalSerializationApi::class)

package io.github.sahuseyro.droiddbg.proto

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator

// Kotlin mirror of crates/proto/src/message.rs. Addresses are ULong
// because the daemon sends them as unsigned 64-bit JSON numbers.

@Serializable
@JsonClassDiscriminator("method")
sealed interface Command {
    @Serializable @SerialName("hello")
    data object Hello : Command

    @Serializable @SerialName("list_processes")
    data object ListProcesses : Command

    @Serializable @SerialName("maps")
    data class Maps(val pid: Int) : Command

    /** The reply payload holds the bytes that could be read. */
    @Serializable @SerialName("read_mem")
    data class ReadMem(val pid: Int, val addr: ULong, val len: Int) : Command

    /** The request payload holds the bytes to write. */
    @Serializable @SerialName("write_mem")
    data class WriteMem(val pid: Int, val addr: ULong) : Command

    /** The request payload holds the pattern to search for. */
    @Serializable @SerialName("scan")
    data class Scan(
        val pid: Int,
        @SerialName("writable_only") val writableOnly: Boolean = false,
        @SerialName("max_matches") val maxMatches: Int = 1000,
    ) : Command

    @Serializable @SerialName("attach")
    data class Attach(val pid: Int) : Command

    @Serializable @SerialName("detach")
    data class Detach(val pid: Int) : Command

    @Serializable @SerialName("threads")
    data class Threads(val pid: Int) : Command

    @Serializable @SerialName("regs")
    data class Regs(val pid: Int, val tid: Int) : Command

    @Serializable @SerialName("interrupt")
    data class Interrupt(val pid: Int) : Command

    @Serializable @SerialName("continue")
    data class Continue(val pid: Int) : Command

    @Serializable @SerialName("step")
    data class Step(val pid: Int, val tid: Int) : Command
}

@Serializable
@JsonClassDiscriminator("type")
sealed interface Reply {
    @Serializable @SerialName("hello")
    data class Hello(
        val protocol: Int,
        @SerialName("daemon_version") val daemonVersion: String,
        val arch: String,
        val pid: Int,
        val uid: Long,
        /** Kernel release, e.g. `6.1.75-android14-11`. Empty from older daemons. */
        val kernel: String = "",
        /** `enforcing`, `permissive`, `disabled` or `unknown`. */
        val selinux: String = "",
    ) : Reply

    @Serializable @SerialName("processes")
    data class Processes(val processes: List<ProcessInfo>) : Reply

    @Serializable @SerialName("maps")
    data class Maps(val regions: List<MapRegion>) : Reply

    @Serializable @SerialName("data")
    data class Data(val addr: ULong) : Reply

    @Serializable @SerialName("written")
    data class Written(val len: Int) : Reply

    @Serializable @SerialName("matches")
    data class Matches(val addrs: List<ULong>, val truncated: Boolean) : Reply

    @Serializable @SerialName("threads")
    data class Threads(val threads: List<ThreadInfo>) : Reply

    @Serializable @SerialName("regs")
    data class Regs(val regs: Registers) : Reply

    @Serializable @SerialName("stopped")
    data class Stopped(val stop: StopInfo) : Reply

    @Serializable @SerialName("done")
    data object Done : Reply
}

@Serializable
@JsonClassDiscriminator("event")
sealed interface Event {
    val pid: Int

    /** A thread stopped on its own; every other thread was stopped too. */
    @Serializable @SerialName("stopped")
    data class Stopped(override val pid: Int, val stop: StopInfo) : Event

    /** The process is gone and its debug session is closed. */
    @Serializable @SerialName("exited")
    data class Exited(override val pid: Int, val status: ExitStatus) : Event
}

@Serializable
data class ErrorInfo(val code: String, val message: String)

@Serializable
data class ProcessInfo(
    val pid: Int,
    val ppid: Int,
    val uid: Long,
    val name: String,
    val cmdline: String,
    /** Resident memory in KiB; 0 for kernel threads. */
    @SerialName("rss_kb") val rssKb: Long = 0,
)

@Serializable
data class MapRegion(
    val start: ULong,
    val end: ULong,
    val perms: String,
    val offset: ULong,
    val path: String,
) {
    val size: ULong get() = end - start
    val readable: Boolean get() = perms.getOrNull(0) == 'r'
    val writable: Boolean get() = perms.getOrNull(1) == 'w'
    val executable: Boolean get() = perms.getOrNull(2) == 'x'
    operator fun contains(addr: ULong): Boolean = addr >= start && addr < end
}

@Serializable
data class ThreadInfo(val tid: Int, val name: String, val stopped: Boolean)

@Serializable
data class Registers(
    val arch: String,
    val pc: ULong,
    val sp: ULong,
    val values: List<Register>,
)

@Serializable
data class Register(val name: String, val value: ULong)

@Serializable
data class StopInfo(val tid: Int, val reason: StopReason, val signal: Int, val pc: ULong)

@Serializable
enum class StopReason {
    @SerialName("interrupt") Interrupt,
    @SerialName("trap") Trap,
    @SerialName("signal") Signal,
}

/** `kind` is `code`, `signal` or `unknown`; `value` is absent for `unknown`. */
@Serializable
data class ExitStatus(val kind: String, val value: Int? = null)

/** Error codes the UI reacts to; the full list is in docs/PROTOCOL.md. */
object ErrorCodes {
    const val NOT_ATTACHED = "not_attached"
    const val NOT_STOPPED = "not_stopped"
    const val MEMORY_FAULT = "memory_fault"
    const val NO_SUCH_PROCESS = "no_such_process"
    const val PERMISSION_DENIED = "permission_denied"
}
