@file:OptIn(ExperimentalSerializationApi::class)

package io.github.sahuseyro.droiddbg.proto

import androidx.annotation.StringRes
import io.github.sahuseyro.droiddbg.R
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

    /**
     * Like [Scan], for bytes of which some are left open, and for a search
     * kept to a range of addresses. The request payload holds the pattern
     * and after it a mask as long, of which only the set bits count.
     */
    @Serializable @SerialName("find_signature")
    data class FindSignature(
        val pid: Int,
        val start: ULong? = null,
        val end: ULong? = null,
        @SerialName("writable_only") val writableOnly: Boolean = false,
        @SerialName("max_matches") val maxMatches: Int = 1000,
    ) : Command

    @Serializable @SerialName("attach")
    data class Attach(val pid: Int) : Command

    /** Starts an app and stops it before any of its own code has run. */
    @Serializable @SerialName("launch")
    data class Launch(@SerialName("package") val packageName: String) : Command

    @Serializable @SerialName("detach")
    data class Detach(val pid: Int) : Command

    @Serializable @SerialName("threads")
    data class Threads(val pid: Int) : Command

    @Serializable @SerialName("regs")
    data class Regs(val pid: Int, val tid: Int) : Command

    /** Changes one register of a stopped thread; answers with them all. */
    @Serializable @SerialName("set_reg")
    data class SetReg(val pid: Int, val tid: Int, val name: String, val value: ULong) : Command

    @Serializable @SerialName("backtrace")
    data class Backtrace(val pid: Int, val tid: Int, val max: Int = 64) : Command

    /** [len] is 1, 2, 4 or 8, and [addr] a multiple of it. */
    @Serializable @SerialName("set_watchpoint")
    data class SetWatchpoint(
        val pid: Int,
        val addr: ULong,
        val len: Int,
        val access: WatchAccess = WatchAccess.Write,
    ) : Command

    @Serializable @SerialName("remove_watchpoint")
    data class RemoveWatchpoint(val pid: Int, val addr: ULong) : Command

    @Serializable @SerialName("watchpoints")
    data class Watchpoints(val pid: Int) : Command

    @Serializable @SerialName("interrupt")
    data class Interrupt(val pid: Int) : Command

    @Serializable @SerialName("continue")
    data class Continue(val pid: Int) : Command

    @Serializable @SerialName("step")
    data class Step(val pid: Int, val tid: Int) : Command

    /**
     * Like [Step], but a call runs until it returns. Answers [Reply.Stopped]
     * when the step is already over, otherwise [Reply.Done] followed later
     * by an [Event.Stopped].
     */
    @Serializable @SerialName("step_over")
    data class StepOver(val pid: Int, val tid: Int) : Command

    /** Runs until the current function has returned; the stop is an event. */
    @Serializable @SerialName("step_out")
    data class StepOut(val pid: Int, val tid: Int) : Command

    /** Resumes until a thread reaches [addr]; the stop is an event. */
    @Serializable @SerialName("run_to")
    data class RunTo(val pid: Int, val addr: ULong) : Command

    /** One that is at [addr] already takes [rule] and counts from nothing again. */
    @Serializable @SerialName("set_breakpoint")
    data class SetBreakpoint(val pid: Int, val addr: ULong, val rule: BreakRule = BreakRule()) : Command

    @Serializable @SerialName("remove_breakpoint")
    data class RemoveBreakpoint(val pid: Int, val addr: ULong) : Command

    @Serializable @SerialName("breakpoints")
    data class Breakpoints(val pid: Int) : Command

    /**
     * The signals the target is stopped for, after setting them to [stop]
     * if that is given. Any other goes straight to the program.
     */
    @Serializable @SerialName("signals")
    data class Signals(val pid: Int, val stop: List<Int>? = null) : Command

    /** Forgets the signal the target stopped for, so the program never gets it. */
    @Serializable @SerialName("drop_signal")
    data class DropSignal(val pid: Int) : Command

    /**
     * [count] instructions from [addr], preceded by up to [before] that end
     * exactly there. The reply payload holds their bytes, back to back.
     */
    @Serializable @SerialName("disasm")
    data class Disasm(val pid: Int, val addr: ULong, val before: Int = 0, val count: Int) : Command

    @Serializable @SerialName("symbolize")
    data class Symbolize(val pid: Int, val addrs: List<ULong>) : Command

    @Serializable @SerialName("find_symbols")
    data class FindSymbols(val pid: Int, val query: String, val max: Int = 100) : Command

    /** Text in [len] bytes at [addr]; [query] keeps only strings containing it. */
    @Serializable @SerialName("strings")
    data class Strings(
        val pid: Int,
        val addr: ULong,
        val len: ULong,
        @SerialName("min_len") val minLen: Int = 4,
        val query: String = "",
        val max: Int = 1000,
    ) : Command

    /** Code and memory that refer to [addr]. */
    @Serializable @SerialName("find_refs")
    data class FindRefs(val pid: Int, val addr: ULong, val max: Int = 500) : Command

    /** The function [addr] lies in, read back as C. */
    @Serializable @SerialName("decompile")
    data class Decompile(val pid: Int, val addr: ULong) : Command

    /** The reply payload holds each patch's original bytes, then its current ones. */
    @Serializable @SerialName("patches")
    data class Patches(val pid: Int) : Command

    /** Undoes the patch containing [addr], or all of them. Answers like [Patches]. */
    @Serializable @SerialName("revert_patch")
    data class RevertPatch(val pid: Int, val addr: ULong? = null) : Command

    /** Starts a value search for the number in the request payload. */
    @Serializable @SerialName("scan_new")
    data class ScanNew(
        val pid: Int,
        val kind: ValueKind = ValueKind.Int,
        @SerialName("writable_only") val writableOnly: Boolean = true,
        val max: Int = 200,
    ) : Command

    /** Keeps the places whose value passes [filter]; `equal` compares with the payload. */
    @Serializable @SerialName("scan_refine")
    data class ScanRefine(val pid: Int, val filter: ScanFilter, val max: Int = 200) : Command

    @Serializable @SerialName("scan_clear")
    data class ScanClear(val pid: Int) : Command

    /** Turns the system call log on or off; [only] names the calls to report. */
    @Serializable @SerialName("trace_syscalls")
    data class TraceSyscalls(val pid: Int, val enabled: Boolean, val only: List<String> = emptyList()) : Command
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

    /** The app's new process, attached and stopped. */
    @Serializable @SerialName("launched")
    data class Launched(val pid: Int, val threads: List<ThreadInfo>) : Reply

    @Serializable @SerialName("regs")
    data class Regs(val regs: Registers) : Reply

    @Serializable @SerialName("stopped")
    data class Stopped(val stop: StopInfo) : Reply

    /** [details] has one entry for each of [addrs], in their order. */
    @Serializable @SerialName("breakpoints")
    data class Breakpoints(val addrs: List<ULong>, val details: List<BreakpointInfo> = emptyList()) : Reply

    @Serializable @SerialName("signals")
    data class Signals(val stop: List<Int>) : Reply

    @Serializable @SerialName("instructions")
    data class Instructions(val instructions: List<Instruction>) : Reply

    /** One entry per address asked about; null where nothing is known. */
    @Serializable @SerialName("names")
    data class Names(val names: List<SymbolRef?>) : Reply

    @Serializable @SerialName("symbols")
    data class Symbols(val symbols: List<SymbolInfo>, val truncated: Boolean) : Reply

    /** Innermost frame first. */
    @Serializable @SerialName("frames")
    data class Frames(val frames: List<StackFrame>) : Reply

    @Serializable @SerialName("watchpoints")
    data class Watchpoints(val watchpoints: List<Watchpoint>) : Reply

    @Serializable @SerialName("strings")
    data class Strings(val strings: List<FoundString>, val truncated: Boolean) : Reply

    @Serializable @SerialName("refs")
    data class Refs(val refs: List<Reference>, val truncated: Boolean) : Reply

    @Serializable @SerialName("patches")
    data class Patches(val patches: List<Patch>) : Reply

    /** The function that starts at [entry] as C, worked out from its machine code. */
    @Serializable @SerialName("pseudocode")
    data class Pseudocode(val entry: ULong, val symbol: SymbolRef? = null, val text: String) : Reply

    /**
     * Where a value search stands: [count] places, the first of them in
     * [addrs], and in the payload the value at each, [width] bytes apiece.
     */
    @Serializable @SerialName("scan_set")
    data class ScanSet(val count: Long, val addrs: List<ULong>, val width: Int, val truncated: Boolean) : Reply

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

    /** System calls finished since the last such event, oldest first. */
    @Serializable @SerialName("syscalls")
    data class Syscalls(override val pid: Int, val calls: List<SyscallRecord>) : Event

    /** What breakpoints with a rule noted since the last such event, oldest first. */
    @Serializable @SerialName("hits")
    data class Hits(override val pid: Int, val hits: List<HitRecord>) : Event
}

/**
 * What a breakpoint does when a thread reaches it. The expressions are in
 * the small language docs/PROTOCOL.md describes.
 */
@Serializable
data class BreakRule(
    /** Only arrivals this holds for count; empty, they all do. */
    val condition: String = "",
    /** So many arrivals that count are let by first. */
    val skip: Int = 0,
    /** After so many it has acted on, the breakpoint removes itself; 0, it stays. */
    val limit: Int = 0,
    /** Note the arrival and let the target run on, instead of stopping it. */
    val log: Boolean = false,
    /** What to work out and note at each arrival. */
    val capture: List<String> = emptyList(),
    /** Note as well what the function returns. */
    val returns: Boolean = false,
    /** A hook: registers to change at each arrival, as `arg1 = 0`. */
    val set: List<String> = emptyList(),
    /** A hook: registers to change where the call returns, as `ret = 1`. */
    @SerialName("on_return") val onReturn: List<String> = emptyList(),
    /** A hook: return to the caller at once without running the function. */
    @SerialName("return_at_once") val returnAtOnce: Boolean = false,
) {
    /** Stop every time and note nothing: what a breakpoint does when given no rule. */
    val isPlain: Boolean get() = this == Plain

    /** Whether it changes the calls it is on. */
    val changes: Boolean get() = set.isNotEmpty() || onReturn.isNotEmpty() || returnAtOnce

    companion object {
        val Plain = BreakRule()
    }
}

/** A breakpoint, with what it does and how often it has been reached. */
@Serializable
data class BreakpointInfo(
    val addr: ULong,
    val rule: BreakRule = BreakRule(),
    /** Arrivals that counted: all of them, or those the condition held for. */
    val hits: Long = 0,
    /** Arrivals the condition could not be worked out for. */
    val failed: Long = 0,
    /** Why the latest of those could not. */
    val failure: String? = null,
)

/**
 * One arrival at a breakpoint with a rule. A function's return comes as a
 * record of its own, with the arrival's [count] and [ret] set.
 */
@Serializable
data class HitRecord(
    val addr: ULong,
    val tid: Int,
    val count: Long,
    val values: List<Captured> = emptyList(),
    val ret: ULong? = null,
    /** The breakpoint reached its limit with this arrival and is gone. */
    val last: Boolean = false,
)

/** What one noted expression came to: a number, a text read at it, or why neither. */
@Serializable
data class Captured(val value: ULong = 0u, val text: String? = null, val error: String? = null)

/** One system call; [ret] is absent for calls that do not return. */
@Serializable
data class SyscallRecord(
    val tid: Int,
    val nr: Long,
    val name: String,
    val args: List<ULong>,
    val ret: Long? = null,
    val path: String? = null,
)

@Serializable
data class FoundString(val addr: ULong, val text: String, val wide: Boolean = false)

@Serializable
data class Reference(val addr: ULong, val kind: RefKind, val symbol: SymbolRef? = null)

@Serializable
enum class RefKind(@StringRes val labelRes: Int) {
    @SerialName("call") Call(R.string.ref_call),
    @SerialName("jump") Jump(R.string.ref_jump),
    @SerialName("branch") Branch(R.string.ref_branch),
    /** Code that computes the address or reads what is stored there. */
    @SerialName("address") Address(R.string.ref_uses),
    /** Memory holding the address as a pointer. */
    @SerialName("pointer") Pointer(R.string.ref_pointer),
}

@Serializable
data class Patch(val addr: ULong, val len: Int)

@Serializable
enum class ValueKind {
    @SerialName("int") Int,
    @SerialName("float") Float,
}

@Serializable
enum class ScanFilter(@StringRes val labelRes: Int) {
    @SerialName("equal") Equal(R.string.filter_equal),
    @SerialName("changed") Changed(R.string.filter_changed),
    @SerialName("unchanged") Unchanged(R.string.filter_same),
    @SerialName("increased") Increased(R.string.filter_higher),
    @SerialName("decreased") Decreased(R.string.filter_lower),
    @SerialName("any") Any(R.string.filter_any),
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
data class StopInfo(
    val tid: Int,
    val reason: StopReason,
    val signal: Int,
    val pc: ULong,
    /**
     * For watchpoint stops, the address of the watchpoint. For a signal the
     * kernel raised over what the thread did, the address it was raised for.
     */
    val addr: ULong? = null,
    /** For signal stops, the process that sent it; absent for one the kernel raised. */
    val sender: Int? = null,
)

/** One call in a backtrace: [pc] is the return address, except in the innermost. */
@Serializable
data class StackFrame(val pc: ULong, val sp: ULong, val symbol: SymbolRef? = null)

@Serializable
data class Watchpoint(val addr: ULong, val len: Int, val access: WatchAccess)

@Serializable
enum class WatchAccess {
    @SerialName("write") Write,
    @SerialName("read_write") ReadWrite,
}

@Serializable
enum class StopReason {
    @SerialName("interrupt") Interrupt,
    @SerialName("trap") Trap,
    @SerialName("breakpoint") Breakpoint,
    /** Watched memory was accessed; the access has already happened. */
    @SerialName("watchpoint") Watchpoint,
    @SerialName("signal") Signal,
}

@Serializable
data class Instruction(
    val addr: ULong,
    val len: Int,
    /** Mnemonic and operands; branch targets are absolute addresses. */
    val text: String,
    val kind: InstructionKind,
    /** Where a direct branch goes, or the address a pc-relative operand names. */
    val target: ULong? = null,
    /** The symbol this instruction belongs to. */
    val symbol: SymbolRef? = null,
    @SerialName("target_symbol") val targetSymbol: SymbolRef? = null,
    /** What the memory at [target] holds, when that says more than the address. */
    val refers: Refers? = null,
)

/** What an instruction's operand leads to. */
@Serializable
@JsonClassDiscriminator("type")
sealed interface Refers {
    /** The text stored at the address the instruction takes. */
    @Serializable @SerialName("string")
    data class Text(val text: String, val wide: Boolean = false, val cut: Boolean = false) : Refers

    /** The pointer the instruction loads, or calls or jumps through. */
    @Serializable @SerialName("pointer")
    data class Pointer(val addr: ULong, val symbol: SymbolRef? = null) : Refers
}

@Serializable
enum class InstructionKind {
    @SerialName("other") Other,
    @SerialName("call") Call,
    @SerialName("jump") Jump,
    @SerialName("branch") Branch,
    @SerialName("return") Return,
    @SerialName("invalid") Invalid,
}

/** An address as a symbol plus an offset into it. */
@Serializable
data class SymbolRef(val module: String, val name: String, val offset: ULong) {
    /** `name` or `name+0x10`. */
    val label: String get() = if (offset == 0uL) name else "$name+0x${offset.toString(16)}"
}

@Serializable
data class SymbolInfo(val module: String, val name: String, val addr: ULong, val size: ULong)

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
