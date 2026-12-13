package io.github.sahuseyro.droiddbg.ui.session

import android.os.SystemClock
import androidx.annotation.StringRes
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.proto.Answer
import io.github.sahuseyro.droiddbg.proto.BreakRule
import io.github.sahuseyro.droiddbg.proto.BreakpointInfo
import io.github.sahuseyro.droiddbg.proto.Captured
import io.github.sahuseyro.droiddbg.proto.FoundString
import io.github.sahuseyro.droiddbg.proto.HitRecord
import io.github.sahuseyro.droiddbg.proto.RefKind
import io.github.sahuseyro.droiddbg.proto.Reference
import io.github.sahuseyro.droiddbg.proto.ScanFilter
import io.github.sahuseyro.droiddbg.proto.SyscallRecord
import io.github.sahuseyro.droiddbg.proto.ValueKind
import io.github.sahuseyro.droiddbg.ui.decodeValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import io.github.sahuseyro.droiddbg.proto.Command
import io.github.sahuseyro.droiddbg.proto.DaemonClient
import io.github.sahuseyro.droiddbg.proto.DaemonException
import io.github.sahuseyro.droiddbg.proto.ErrorCodes
import io.github.sahuseyro.droiddbg.proto.Event
import io.github.sahuseyro.droiddbg.proto.ExitStatus
import io.github.sahuseyro.droiddbg.proto.Instruction
import io.github.sahuseyro.droiddbg.proto.MapRegion
import io.github.sahuseyro.droiddbg.proto.Registers
import io.github.sahuseyro.droiddbg.proto.Reply
import io.github.sahuseyro.droiddbg.proto.StackFrame
import io.github.sahuseyro.droiddbg.proto.StopInfo
import io.github.sahuseyro.droiddbg.proto.StopReason
import io.github.sahuseyro.droiddbg.proto.SymbolInfo
import io.github.sahuseyro.droiddbg.proto.SymbolRef
import io.github.sahuseyro.droiddbg.proto.ThreadInfo
import io.github.sahuseyro.droiddbg.proto.Watchpoint
import io.github.sahuseyro.droiddbg.ui.AddressBook
import io.github.sahuseyro.droiddbg.ui.Location
import io.github.sahuseyro.droiddbg.ui.Module
import io.github.sahuseyro.droiddbg.ui.PatternKind
import io.github.sahuseyro.droiddbg.ui.Signature
import io.github.sahuseyro.droiddbg.ui.UiText
import io.github.sahuseyro.droiddbg.ui.groupModules
import io.github.sahuseyro.droiddbg.ui.parseSignature
import io.github.sahuseyro.droiddbg.ui.encodePattern
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.parseAddress
import io.github.sahuseyro.droiddbg.ui.splitExpressions
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder

enum class SessionTab(@StringRes val labelRes: Int) {
    Maps(R.string.tab_map),
    Code(R.string.tab_code),
    Memory(R.string.tab_memory),
    Registers(R.string.tab_thread),
    Search(R.string.tab_search),
}

/** What the thread tab shows of the selected thread, or of the process it is in. */
enum class ThreadView(@StringRes val labelRes: Int) {
    Registers(R.string.view_registers),
    Calls(R.string.view_calls),
    Stack(R.string.view_stack),
    Syscalls(R.string.view_syscalls),
    Signals(R.string.view_signals),
}

/**
 * One arrival at a breakpoint that notes them: what its expressions came
 * to and, where it asks for that too, what the call returned.
 */
data class Arrival(
    val addr: ULong,
    val tid: Int,
    /** Which of the breakpoint's arrivals this is, the first being 1. */
    val count: Long,
    val values: List<Captured>,
    /** The expressions [values] are of, one each, where they are known. */
    val names: List<String>,
    /** The breakpoint notes returns as well; [ret] holds this one's once it has [returned]. */
    val awaitsReturn: Boolean,
    val returned: Boolean = false,
    val ret: ULong = 0u,
)

/** What the search tab looks for. */
enum class SearchMode(@StringRes val labelRes: Int) {
    /** An exact run of bytes. */
    Hex(R.string.hex),
    /** An exact text. */
    Text(R.string.mode_text),
    /** A number, narrowed down as it changes. */
    Number(R.string.mode_number),
    /** Every string in memory that contains the text. */
    Strings(R.string.mode_strings),
}

/** One place a number search still holds, with the value there now. */
data class ValueHit(val addr: ULong, val value: String)

/** Where a number search stands after [rounds] looks at memory. */
data class ValueSearch(
    val count: Long,
    val hits: List<ValueHit>,
    val truncated: Boolean,
    val kind: PatternKind,
    val rounds: Int,
)

/** What refers to [target]. */
data class References(val target: ULong, val refs: List<Reference>, val truncated: Boolean)

/** The function at [entry] as C, one entry of [lines] to a line. */
class Pseudocode(val entry: ULong, val symbol: SymbolRef?, val text: String) {
    val lines: List<String> = text.lines()
}

/** A change made to memory that is still in place. */
class PatchEntry(val addr: ULong, val original: ByteArray, val current: ByteArray)

/** A name and a remark the user gave an address. */
@Serializable
data class Note(val label: String = "", val comment: String = "") {
    val isEmpty: Boolean get() = label.isEmpty() && comment.isEmpty()
}

/** One 8-byte slot of a thread's stack. */
data class StackWord(val addr: ULong, val value: ULong)

/** One line of the disassembly listing: an instruction and its bytes. */
class CodeLine(val insn: Instruction, val bytes: ByteArray) {
    val addr: ULong get() = insn.addr
    val end: ULong get() = insn.addr + insn.len.toULong()
}

enum class TargetState { Detached, Running, Stopped, Exited }

/** A search the app itself turns down before asking the daemon, with why. */
private class Refusal(val text: UiText) : Exception()

/** What the daemon said, in its own words: not translated. */
private fun DaemonException.said(): UiText = UiText.Plain(message ?: code)

/** The address range the hex view scrolls over; an empty [label] is unmapped memory. */
data class MemoryRange(val start: ULong, val end: ULong, val label: String, val perms: String)

/** One cached chunk of target memory; bytes past [valid] are unreadable. */
class MemoryPage(val bytes: ByteArray, val valid: Int)

/** A request to bring an address into view; [serial] makes repeats distinct. */
data class Jump(val addr: ULong, val serial: Int)

data class SearchHit(val addr: ULong, val region: MapRegion?)

/**
 * Everything the session screen shows for one target process.
 *
 * Memory, maps and search work on any process; threads, registers and
 * execution control need [attach] first.
 */
class SessionViewModel(
    private val client: DaemonClient,
    /** Outlives the view model, for the final detach. */
    private val appScope: CoroutineScope,
    val pid: Int,
    val title: String,
    val subtitle: String,
    /** Where labels and comments are kept between visits; nowhere if null. */
    private val notesFile: File? = null,
    /** The daemon started the target itself and already holds it stopped. */
    caught: Boolean = false,
    /** Where breakpoints, watchpoints and patches are kept for the next attach; nowhere if null. */
    private val sessionFile: File? = null,
) : ViewModel() {
    var tab by mutableStateOf(SessionTab.Maps)
    var target by mutableStateOf(TargetState.Detached)
        private set
    var lastStop by mutableStateOf<StopInfo?>(null)
        private set
    var exitStatus by mutableStateOf<ExitStatus?>(null)
        private set

    /** A debug command is in flight; execution controls are disabled. */
    var busy by mutableStateOf(false)
        private set

    /** One-shot message for the snackbar; cleared by the UI once shown. */
    var notice by mutableStateOf<UiText?>(null)

    // Maps
    var regions by mutableStateOf<List<MapRegion>>(emptyList())
        private set
    /** Locates addresses in [regions]; rebuilt whenever they reload. */
    var book by mutableStateOf(AddressBook.Empty)
        private set
    var modules by mutableStateOf<List<Module>>(emptyList())
        private set
    var mapsLoading by mutableStateOf(false)
        private set
    var mapsFilter by mutableStateOf("")
    /** Path of the module whose regions are listed; one at a time. */
    var expandedModule by mutableStateOf<String?>(null)

    // Memory
    var range by mutableStateOf<MemoryRange?>(null)
        private set
    var cursor by mutableStateOf<ULong?>(null)
        private set
    /** High nibble typed for the byte under the cursor, waiting for the low one. */
    var pendingNibble by mutableStateOf<Int?>(null)
        private set
    /** The hex keypad is open instead of the data inspector. */
    var editing by mutableStateOf(false)
    /** The last byte written, with a serial so the same address flashes again. */
    var lastWrite by mutableStateOf<Pair<ULong, Int>?>(null)
        private set
    var jump by mutableStateOf<Jump?>(null)
        private set
    var addressInput by mutableStateOf("")
    /** Bumped on refresh so visible rows reload their pages. */
    var memoryEpoch by mutableIntStateOf(0)
        private set
    val pages = mutableStateMapOf<ULong, MemoryPage>()
    /** Addresses written during this session, highlighted in the hex view. */
    val edited = mutableStateMapOf<ULong, Unit>()
    private val loadingPages = HashSet<ULong>()
    private val pageOrder = ArrayDeque<ULong>()

    // Code
    /** The loaded stretch of the listing; it grows as the view scrolls. */
    var code by mutableStateOf<List<CodeLine>>(emptyList())
        private set
    var codeLoading by mutableStateOf(false)
        private set
    /** The instruction the action panel is about. */
    var codeSelected by mutableStateOf<ULong?>(null)
    var codeJump by mutableStateOf<Jump?>(null)
        private set
    var codeInput by mutableStateOf("")
    /** Results of a symbol search from the go-to field, shown over the listing. */
    var symbolHits by mutableStateOf<List<SymbolInfo>?>(null)
        private set
    var symbolSearching by mutableStateOf(false)
        private set
    var breakpoints by mutableStateOf<List<ULong>>(emptyList())
        private set
    /** What each breakpoint does, by its address; one that only stops has a plain rule. */
    var breakInfo by mutableStateOf<Map<ULong, BreakpointInfo>>(emptyMap())
        private set
    /** How many arrivals each breakpoint has counted, kept up as they are noted. */
    val reached = mutableStateMapOf<ULong, Long>()

    // A breakpoint's rule, while it is being written.
    /** The address whose breakpoint is being given a rule. */
    var ruleTarget by mutableStateOf<ULong?>(null)
        private set
    /** Note the arrival and run on, instead of stopping. */
    var ruleTraces by mutableStateOf(false)
    var ruleCondition by mutableStateOf("")
    /** The expressions to note, as typed: separated by commas. */
    var ruleCapture by mutableStateOf("")
    var ruleReturns by mutableStateOf(false)
    /** What a hook changes on arrival and where the call returns, as typed. */
    var ruleSet by mutableStateOf("")
    var ruleOnReturn by mutableStateOf("")
    var ruleReturnAtOnce by mutableStateOf(false)
    var ruleSkip by mutableStateOf("")
    var ruleLimit by mutableStateOf("")
    /** Why the daemon would not take the rule as written. */
    var ruleError by mutableStateOf<UiText?>(null)
        private set
    var ruleSaving by mutableStateOf(false)
        private set

    // What breakpoints noted
    /** The newest arrivals, oldest first. */
    val arrivals = mutableStateListOf<Arrival>()
    /** Arrivals noted since the list was last cleared, including those no longer kept. */
    var arrivalCount by mutableLongStateOf(0L)
        private set
    /** The list of arrivals is open over the listing. */
    var traceOpen by mutableStateOf(false)
        private set
    /** Counts every arrival ever listed, so that each has a number of its own. */
    private var arrivalSerial = 0L
    /** Arrivals whose return is still to come, by breakpoint and count, with their number. */
    private val awaited = HashMap<Pair<ULong, Long>, Long>()

    // Signals
    /** The signals the target is stopped for; any other goes straight to the program. */
    var stopsOn by mutableStateOf<List<Int>>(emptyList())
        private set
    /** The stop whose signal was dropped: the program is not handed it. */
    private var droppedStop by mutableStateOf<StopInfo?>(null)
    val signalDropped: Boolean get() = droppedStop != null && droppedStop === lastStop

    /** Symbols of addresses shown outside the listing; null where none is known. */
    val names = mutableStateMapOf<ULong, SymbolRef?>()
    private var codeEpoch = 0
    private var extending = false
    private var codeStartReached = false
    private var codeEndReached = false
    /** Counts stops, so a reply can tell whether one overtook it. */
    private var stopCount = 0

    /** What refers to an address, shown over the listing while it is set. */
    var references by mutableStateOf<References?>(null)
        private set
    var referencesLoading by mutableStateOf(false)
        private set

    /** A function read back as C, shown over the listing while it is set. */
    var pseudocode by mutableStateOf<Pseudocode?>(null)
        private set
    var decompiling by mutableStateOf(false)
        private set

    // Labels and comments, by where in its file an address is.
    val notes = mutableStateMapOf<String, Note>()
    /** The address whose note is being typed. */
    var noteTarget by mutableStateOf<ULong?>(null)
        private set
    var noteLabel by mutableStateOf("")
    var noteComment by mutableStateOf("")

    // Patches
    /** The changes still in place, while their list is open. */
    var patches by mutableStateOf<List<PatchEntry>?>(null)
        private set

    // What is kept for next time, by its place in its file.
    private val lastTime: Deferred<SavedSession> = appScope.async(Dispatchers.IO) {
        sessionFile?.let { file -> runCatching { sessionJson.decodeFromString<SavedSession>(file.readText()) }.getOrNull() }
            ?: SavedSession.Empty
    }
    private var keptLoaded = false
    private val keptBreakpoints = LinkedHashMap<Place, SavedBreakpoint>()
    private val keptWatchpoints = LinkedHashMap<Place, SavedWatchpoint>()
    private val keptPatches = LinkedHashMap<Place, SavedPatch>()
    /** Kept places not set again yet, because their file is not loaded yet. */
    private val waiting = HashSet<Place>()
    private var waitJob: Job? = null
    private var patchSave: Job? = null
    /** Counts the states handed to be written, so that an older one never overwrites a newer. */
    private var keptSerial = 0L
    @Volatile private var keptWritten = 0L

    // System calls
    var tracing by mutableStateOf(false)
        private set
    /** The names typed to narrow the log down, separated by spaces or commas. */
    var syscallFilter by mutableStateOf("")
    /** The newest calls, oldest first. */
    val calls = mutableStateListOf<SyscallRecord>()
    /** Calls logged since tracing began, including those no longer kept. */
    var callCount by mutableLongStateOf(0L)
        private set

    // Search
    var searchMode by mutableStateOf(SearchMode.Hex)
    /** The type a number search is for. */
    var numberKind by mutableStateOf(PatternKind.Int32)
    var valueSearch by mutableStateOf<ValueSearch?>(null)
        private set
    /**
     * Part of a file's name: the memory a search for bytes, a text or
     * strings is kept to. Empty is all of it.
     */
    var stringsModule by mutableStateOf("")
    var strings by mutableStateOf<List<FoundString>?>(null)
        private set
    var stringsTruncated by mutableStateOf(false)
        private set
    var searchInput by mutableStateOf("")
    var searchWritableOnly by mutableStateOf(true)
    var searching by mutableStateOf(false)
        private set
    var searchHits by mutableStateOf<List<SearchHit>?>(null)
        private set
    var searchTruncated by mutableStateOf(false)
        private set
    var searchError by mutableStateOf<UiText?>(null)
        private set
    /** What the last search looked for: what every hit holds. */
    var searchPattern by mutableStateOf<Signature?>(null)
        private set
    var searchMillis by mutableStateOf(0L)
        private set

    // Threads
    var threads by mutableStateOf<List<ThreadInfo>>(emptyList())
        private set
    var selectedTid by mutableStateOf<Int?>(null)
        private set
    var registers by mutableStateOf<Registers?>(null)
        private set
    /** Registers whose value changed since the previous stop. */
    var changedRegisters by mutableStateOf<Set<String>>(emptySet())
        private set
    /** Bumped on every register read, so changed values flash each time. */
    var registerSerial by mutableIntStateOf(0)
        private set
    /** Single steps taken since the target last stopped another way. */
    var stepsSinceStop by mutableIntStateOf(0)
        private set
    var threadView by mutableStateOf(ThreadView.Registers)
    /** The calls that led the selected thread here, innermost first. */
    var frames by mutableStateOf<List<StackFrame>>(emptyList())
        private set
    /** The selected thread's stack, from the stack pointer up. */
    var stackWords by mutableStateOf<List<StackWord>>(emptyList())
        private set
    /** The register being edited, and the text typed for its new value. */
    var editedRegister by mutableStateOf<String?>(null)
        private set
    var registerInput by mutableStateOf("")
    var watchpoints by mutableStateOf<List<Watchpoint>>(emptyList())
        private set

    private val attached get() = target == TargetState.Running || target == TargetState.Stopped

    init {
        viewModelScope.launch {
            client.events.collect { event -> if (event.pid == pid) onEvent(event) }
        }
        loadNotes()
        loadMaps()
    }

    private suspend fun onEvent(event: Event) {
        when (event) {
            is Event.Stopped -> {
                stopCount++
                target = TargetState.Stopped
                lastStop = event.stop
                selectedTid = event.stop.tid
                // A step over a call, or out of a function, ends as a trap.
                if (event.stop.reason == StopReason.Trap) stepsSinceStop++ else stepsSinceStop = 0
                guarded {
                    refreshThreads()
                    afterStop()
                }
            }
            is Event.Exited -> {
                stopCount++
                target = TargetState.Exited
                exitStatus = event.status
                forgetThreads()
            }
            is Event.Syscalls -> {
                callCount += event.calls.size
                calls.addAll(event.calls.takeLast(MAX_CALLS))
                if (calls.size > MAX_CALLS) calls.removeRange(0, calls.size - MAX_CALLS)
            }
            is Event.Hits -> noteArrivals(event.hits)
        }
    }

    /** Files what breakpoints noted: arrivals in their order, each return with its arrival. */
    private fun noteArrivals(records: List<HitRecord>) {
        // The number of the oldest arrival still listed; those of this batch
        // come after the listed ones and are added in one go at the end.
        val oldest = arrivalSerial - arrivals.size
        val fresh = ArrayList<Arrival>()
        for (record in records) {
            val key = record.addr to record.count
            val ret = record.ret
            if (ret != null) {
                val index = ((awaited.remove(key) ?: continue) - oldest).toInt()
                when {
                    index < 0 -> {} // Its arrival is no longer kept.
                    index < arrivals.size -> arrivals[index] = arrivals[index].copy(returned = true, ret = ret)
                    else -> (index - arrivals.size).let { fresh[it] = fresh[it].copy(returned = true, ret = ret) }
                }
                continue
            }
            val rule = breakInfo[record.addr]?.rule
            val awaits = rule?.returns == true
            if (awaits) awaited[key] = arrivalSerial
            val names = rule?.capture?.takeIf { it.size == record.values.size }.orEmpty()
            fresh += Arrival(record.addr, record.tid, record.count, record.values, names, awaits)
            arrivalSerial++
            reached[record.addr] = record.count
            if (record.last) {
                // It was to act so many times and has: the daemon took it out.
                breakpoints = breakpoints - record.addr
                breakInfo = breakInfo - record.addr
            }
        }
        arrivalCount += fresh.size
        arrivals.addAll(fresh)
        if (arrivals.size > MAX_ARRIVALS) arrivals.removeRange(0, arrivals.size - MAX_ARRIVALS)
        // A call that never returns would be waited for without end.
        if (awaited.size > MAX_ARRIVALS) {
            val kept = arrivalSerial - arrivals.size
            awaited.values.removeAll { it < kept }
        }
    }

    /** Drops everything that only an attached target has. */
    private fun forgetThreads() {
        threads = emptyList()
        registers = null
        breakpoints = emptyList()
        breakInfo = emptyMap()
        reached.clear()
        awaited.clear()
        ruleTarget = null
        watchpoints = emptyList()
        frames = emptyList()
        stackWords = emptyList()
        editedRegister = null
        // The log ends with the session; what it recorded stays readable.
        tracing = false
    }

    /** Runs [block], turning protocol failures into state and a notice. */
    private suspend fun guarded(block: suspend () -> Unit) {
        try {
            block()
        } catch (e: DaemonException) {
            when (e.code) {
                ErrorCodes.NOT_ATTACHED -> if (target != TargetState.Exited) target = TargetState.Detached
                ErrorCodes.NO_SUCH_PROCESS -> if (attached) target = TargetState.Exited
            }
            notice = e.said()
        } catch (e: IOException) {
            notice = UiText.of(R.string.lost_connection)
        }
    }

    private fun command(block: suspend () -> Unit) {
        if (busy) return
        busy = true
        viewModelScope.launch {
            guarded(block)
            busy = false
        }
    }

    // ---- Execution control ----

    fun attach() = command {
        client.request<Reply.Threads>(Command.Attach(pid))
        nowStopped()
    }

    /** The daemon holds the target stopped; shows it that way. */
    private suspend fun nowStopped() {
        target = TargetState.Stopped
        lastStop = null
        exitStatus = null
        changedRegisters = emptySet()
        forgetThreads()
        threads = client.request<Reply.Threads>(Command.Threads(pid)).threads
        selectedTid = threads.firstOrNull { it.tid == pid }?.tid ?: threads.firstOrNull()?.tid
        stepsSinceStop = 0
        stopsOn = client.request<Reply.Signals>(Command.Signals(pid)).stop
        afterStop()
        setAgain(onlyWaiting = false)
    }

    fun detach() = command {
        client.request<Reply.Done>(Command.Detach(pid))
        target = TargetState.Detached
        lastStop = null
        forgetThreads()
    }

    fun pause() = command {
        client.request<Reply.Done>(Command.Interrupt(pid))
        target = TargetState.Stopped
        lastStop = null
        stepsSinceStop = 0
        refreshThreads()
        afterStop()
    }

    fun resume() = command {
        val seen = stopCount
        client.request<Reply.Done>(Command.Continue(pid))
        // A breakpoint or watchpoint right ahead can stop it again first.
        nowRunning(seen)
        refreshThreads()
    }

    fun step() = command {
        val tid = selectedTid ?: pid
        lastStop = client.request<Reply.Stopped>(Command.Step(pid, tid)).stop
        stepsSinceStop++
        afterStop()
    }

    /** Steps one instruction, running a call through to its return. */
    fun stepOver() = command {
        val tid = selectedTid ?: pid
        val seen = stopCount
        when (val reply = client.call(Command.StepOver(pid, tid)).reply) {
            is Reply.Stopped -> {
                lastStop = reply.stop
                stepsSinceStop++
                afterStop()
            }
            // Inside the call now; the stop arrives as an event.
            else -> nowRunning(seen)
        }
    }

    /** Runs until the function the thread is in has returned. */
    fun stepOut() = command {
        val seen = stopCount
        client.request<Reply.Done>(Command.StepOut(pid, selectedTid ?: pid))
        nowRunning(seen)
    }

    fun runTo(addr: ULong) = command {
        val seen = stopCount
        client.request<Reply.Done>(Command.RunTo(pid, addr))
        nowRunning(seen)
    }

    /**
     * Marks the target running after a command that set it going, unless
     * it has stopped again already: a short call can report its stop before
     * the command's own answer is handled.
     */
    private fun nowRunning(stopsSeen: Int) {
        if (stopCount != stopsSeen) return
        target = TargetState.Running
        lastStop = null
    }

    /** Brings everything that shows target state up to date after a stop. */
    private suspend fun afterStop() {
        editedRegister = null
        loadRegisters()
        refreshMemory()
        registers?.pc?.let { showCode(it) }
        loadStack()
        // What a rule has counted moved on while the target ran.
        if (breakInfo.values.any { !it.rule.isPlain }) refreshBreakpoints()
    }

    /** Reads the selected thread's call stack and the top of its stack. */
    private suspend fun loadStack() {
        val tid = selectedTid ?: return
        val sp = registers?.sp ?: return
        // Both are extras: a thread whose stack cannot be read still has registers.
        frames = try {
            client.request<Reply.Frames>(Command.Backtrace(pid, tid)).frames
        } catch (e: DaemonException) {
            emptyList()
        }
        stackWords = try {
            val bytes = client.call(Command.ReadMem(pid, sp, STACK_WORDS * 8)).payload
            val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            List(bytes.size / 8) { i -> StackWord(sp + (i * 8).toULong(), buffer.getLong(i * 8).toULong()) }
        } catch (e: DaemonException) {
            emptyList()
        }
        name(stackWords.map { it.value }.filter { locate(it)?.region?.executable == true })
    }

    /** Opens the editor for a register, filled with its current value. */
    fun editRegister(name: String?) {
        editedRegister = name
        registerInput = registers?.values?.firstOrNull { it.name == name }?.value?.toString(16) ?: ""
    }

    /** Writes what was typed into the register being edited. */
    fun submitRegister() {
        val name = editedRegister ?: return
        val tid = selectedTid ?: return
        val value = parseAddress(registerInput)
        if (value == null) {
            notice = UiText.of(R.string.notice_not_hex_number, registerInput.trim())
            return
        }
        command {
            val fresh = client.request<Reply.Regs>(Command.SetReg(pid, tid, name, value)).regs
            val movedPc = fresh.pc != registers?.pc
            registers = fresh
            changedRegisters = setOf(name)
            registerSerial++
            editedRegister = null
            name(listOf(fresh.pc))
            if (movedPc) showCode(fresh.pc)
            loadStack()
        }
    }

    /** The watchpoint that starts at [addr], if there is one. */
    fun watchpointAt(addr: ULong): Watchpoint? = watchpoints.firstOrNull { it.addr == addr }

    /**
     * Sets a watchpoint for writes at [addr], or removes the one there. It
     * covers as many bytes, up to eight, as the address is aligned for,
     * which is what the processor's debug registers can watch.
     */
    fun toggleWatchpoint(addr: ULong) {
        if (!attached) {
            notice = UiText.of(R.string.notice_attach_watchpoints)
            return
        }
        viewModelScope.launch {
            guarded {
                val existing = watchpointAt(addr)
                val change = if (existing != null) {
                    Command.RemoveWatchpoint(pid, addr)
                } else {
                    val len = listOf(8, 4, 2).firstOrNull { addr % it.toULong() == 0uL } ?: 1
                    Command.SetWatchpoint(pid, addr, len)
                }
                watchpoints = client.request<Reply.Watchpoints>(change).watchpoints
                val set = watchpointAt(addr)
                if (existing == null) {
                    notice = UiText.of(R.string.notice_watching, set?.len ?: 0, addr.hex())
                }
                keep(addr) { place ->
                    if (set == null) keptWatchpoints.remove(place) else keptWatchpoints[place] = SavedWatchpoint(place, set.len, set.access)
                }
            }
        }
    }

    fun toggleBreakpoint(addr: ULong) {
        if (!attached) {
            notice = UiText.of(R.string.notice_attach_breakpoints)
            return
        }
        viewModelScope.launch {
            guarded {
                val removing = addr in breakpoints
                val change = if (removing) Command.RemoveBreakpoint(pid, addr) else Command.SetBreakpoint(pid, addr)
                useBreakpoints(client.request<Reply.Breakpoints>(change))
                name(breakpoints)
                keep(addr) { place ->
                    if (removing) keptBreakpoints.remove(place) else keptBreakpoints[place] = SavedBreakpoint(place)
                }
            }
        }
    }

    private fun useBreakpoints(reply: Reply.Breakpoints) {
        breakpoints = reply.addrs
        breakInfo = reply.details.associateBy { it.addr }
        reached.keys.retainAll(reply.addrs.toSet())
        reply.details.forEach { reached[it.addr] = it.hits }
    }

    /** Asks what the breakpoints have counted by now. */
    private suspend fun refreshBreakpoints() {
        if (!attached) return
        // The tallies are an extra: failing to get them must not fail the caller.
        try {
            useBreakpoints(client.request<Reply.Breakpoints>(Command.Breakpoints(pid)))
        } catch (e: DaemonException) {
            return
        }
    }

    // ---- Breakpoint rules ----

    /** What the breakpoint at [addr] does, if there is one. */
    fun ruleAt(addr: ULong): BreakRule? = if (addr in breakpoints) breakInfo[addr]?.rule ?: BreakRule.Plain else null

    /**
     * Opens the editor for the rule of the breakpoint at [addr], which need
     * not be set yet, or closes it. [trace] says what a new one starts as.
     */
    fun editRule(addr: ULong?, trace: Boolean = false) {
        ruleTarget = addr
        ruleError = null
        if (addr == null) return
        if (!attached) {
            ruleTarget = null
            notice = UiText.of(R.string.notice_attach_breakpoints)
            return
        }
        val rule = ruleAt(addr)
        ruleTraces = rule?.log ?: trace
        ruleCondition = rule?.condition ?: ""
        ruleCapture = rule?.capture?.joinToString(", ") ?: ""
        ruleReturns = rule?.returns ?: false
        ruleSet = rule?.set?.joinToString(", ") ?: ""
        ruleOnReturn = rule?.onReturn?.joinToString(", ") ?: ""
        ruleReturnAtOnce = rule?.returnAtOnce ?: false
        ruleSkip = rule?.skip?.takeIf { it > 0 }?.toString() ?: ""
        ruleLimit = rule?.limit?.takeIf { it > 0 }?.toString() ?: ""
        tab = SessionTab.Code
    }

    /** Sets the breakpoint being edited with the rule as it is written. */
    fun submitRule() {
        val addr = ruleTarget ?: return
        if (ruleSaving) return
        fun count(text: String, @StringRes wrong: Int): Int? {
            val typed = text.trim()
            val number = if (typed.isEmpty()) 0 else typed.toIntOrNull()?.takeIf { it >= 0 }
            if (number == null) ruleError = UiText.of(wrong)
            return number
        }
        val skip = count(ruleSkip, R.string.rule_skip_not_number) ?: return
        val limit = count(ruleLimit, R.string.rule_times_not_number) ?: return
        val rule = BreakRule(
            condition = ruleCondition.trim(),
            skip = skip,
            limit = limit,
            log = ruleTraces,
            capture = splitExpressions(ruleCapture),
            // Only a breakpoint that runs on can wait for the return.
            returns = ruleTraces && ruleReturns,
            set = splitExpressions(ruleSet),
            onReturn = splitExpressions(ruleOnReturn),
            // Only a breakpoint that runs on can return from the call.
            returnAtOnce = ruleTraces && ruleReturnAtOnce,
        )
        ruleSaving = true
        ruleError = null
        viewModelScope.launch {
            try {
                useBreakpoints(client.request<Reply.Breakpoints>(Command.SetBreakpoint(pid, addr, rule)))
                ruleTarget = null
                name(breakpoints)
                keep(addr) { place -> keptBreakpoints[place] = SavedBreakpoint(place, rule) }
            } catch (e: DaemonException) {
                // What is wrong with an expression is said where it was typed.
                if (e.code == ErrorCodes.NOT_ATTACHED || e.code == ErrorCodes.NO_SUCH_PROCESS) {
                    ruleTarget = null
                    guarded { throw e }
                } else {
                    ruleError = UiText.Plain((e.message ?: e.code).replaceFirstChar(Char::uppercaseChar))
                }
            } catch (e: IOException) {
                notice = UiText.of(R.string.lost_connection)
            }
            ruleSaving = false
        }
    }

    // ---- What breakpoints noted ----

    /** Opens the list of arrivals over the listing. */
    fun openTrace() {
        traceOpen = true
        pseudocode = null
        references = null
        symbolHits = null
        tab = SessionTab.Code
        viewModelScope.launch { refreshBreakpoints() }
    }

    fun closeTrace() {
        traceOpen = false
    }

    fun clearTrace() {
        arrivals.clear()
        awaited.clear()
        arrivalCount = 0
    }

    // ---- Signals ----

    /** Has the target stopped for [signal] from now on, or no longer. */
    fun toggleSignal(signal: Int) {
        if (!attached) {
            notice = UiText.of(R.string.notice_attach_signals)
            return
        }
        viewModelScope.launch {
            guarded {
                val wanted = if (signal in stopsOn) stopsOn - signal else stopsOn + signal
                stopsOn = client.request<Reply.Signals>(Command.Signals(pid, wanted)).stop
            }
        }
    }

    /** Forgets the signal the target stopped for, so that the program never gets it. */
    fun dropSignal() {
        val stop = lastStop ?: return
        command {
            client.request<Reply.Done>(Command.DropSignal(pid))
            droppedStop = stop
        }
    }

    fun selectThread(tid: Int) {
        if (tid == selectedTid) return
        selectedTid = tid
        registers = null
        changedRegisters = emptySet()
        frames = emptyList()
        stackWords = emptyList()
        editedRegister = null
        if (target == TargetState.Stopped) {
            viewModelScope.launch {
                guarded {
                    loadRegisters()
                    loadStack()
                }
            }
        }
    }

    private suspend fun refreshThreads() {
        threads = client.request<Reply.Threads>(Command.Threads(pid)).threads
        if (threads.none { it.tid == selectedTid }) selectedTid = threads.firstOrNull()?.tid
    }

    private suspend fun loadRegisters() {
        val tid = selectedTid ?: return
        val fresh = client.request<Reply.Regs>(Command.Regs(pid, tid)).regs
        val before = registers?.values?.associate { it.name to it.value }
        changedRegisters = if (before == null) {
            emptySet()
        } else {
            fresh.values.filter { before[it.name] != it.value }.mapTo(HashSet()) { it.name }
        }
        registers = fresh
        registerSerial++
        name(listOf(fresh.pc))
    }

    /** Looks up the symbols of [addrs] that are not known yet. */
    private suspend fun name(addrs: List<ULong>) {
        val unknown = addrs.filter { it !in names }
        if (unknown.isEmpty()) return
        // Names are a nicety: failing to get them must not fail the caller.
        val found = try {
            client.request<Reply.Names>(Command.Symbolize(pid, unknown)).names
        } catch (e: DaemonException) {
            return
        }
        unknown.zip(found).forEach { (addr, symbol) -> names[addr] = symbol }
    }

    // ---- Code ----

    /** Opens the listing at [addr] and selects that instruction. */
    fun openCode(addr: ULong) {
        tab = SessionTab.Code
        // Whatever lies over the listing gives way to it.
        symbolHits = null
        pseudocode = null
        references = null
        traceOpen = false
        codeSelected = addr
        showCode(addr)
    }

    /** Brings [addr] into the listing, loading the code around it if needed. */
    private fun showCode(addr: ULong) {
        if (code.any { it.addr == addr }) {
            codeJump = Jump(addr, (codeJump?.serial ?: 0) + 1)
            return
        }
        val epoch = ++codeEpoch
        codeLoading = true
        viewModelScope.launch {
            try {
                val lines = disassemble(addr, CODE_BEFORE, CODE_CHUNK)
                if (epoch == codeEpoch) {
                    code = lines
                    codeStartReached = false
                    codeEndReached = false
                    codeJump = Jump(addr, (codeJump?.serial ?: 0) + 1)
                }
            } catch (e: DaemonException) {
                if (epoch == codeEpoch && tab == SessionTab.Code) notice = UiText.of(R.string.notice_no_code, addr.hex())
            } catch (e: IOException) {
                notice = UiText.of(R.string.lost_connection)
            }
            if (epoch == codeEpoch) codeLoading = false
        }
    }

    private suspend fun disassemble(addr: ULong, before: Int, count: Int): List<CodeLine> {
        val answer = client.call(Command.Disasm(pid, addr, before, count))
        val instructions = (answer.reply as? Reply.Instructions)?.instructions
            ?: throw IOException("unexpected reply ${answer.reply}")
        var offset = 0
        return instructions.map { insn ->
            val end = minOf(offset + insn.len, answer.payload.size)
            CodeLine(insn, answer.payload.copyOfRange(minOf(offset, end), end)).also { offset = end }
        }
    }

    /** Loads more of the listing at one end, as the view scrolls towards it. */
    fun extendCode(forward: Boolean) {
        if (extending || code.isEmpty() || (if (forward) codeEndReached else codeStartReached)) return
        extending = true
        val epoch = codeEpoch
        viewModelScope.launch {
            val more = try {
                if (forward) {
                    disassemble(code.last().end, 0, CODE_CHUNK)
                } else {
                    val first = code.first().addr
                    disassemble(first, CODE_CHUNK, 1).filter { it.addr < first }
                }
            } catch (e: DaemonException) {
                // The mapping ends here.
                emptyList()
            } catch (e: IOException) {
                emptyList()
            }
            if (epoch == codeEpoch) {
                when {
                    more.isEmpty() -> if (forward) codeEndReached = true else codeStartReached = true
                    forward -> code = (code + more).takeLast(MAX_CODE_LINES)
                    else -> code = (more + code).take(MAX_CODE_LINES)
                }
            }
            extending = false
        }
    }

    /** Shows the pc, or failing that the start of the program's code, when nothing is loaded. */
    fun ensureCode() {
        if (code.isNotEmpty() || codeLoading) return
        val start = registers?.pc ?: regions.firstOrNull { it.executable && it.path.startsWith("/") }?.start ?: return
        showCode(start)
    }

    fun reloadCode() {
        val around = codeSelected ?: registers?.pc ?: code.firstOrNull()?.addr ?: return
        code = emptyList()
        showCode(around)
    }

    /** The go-to field: an address, or part of a symbol's name. */
    fun submitCodeInput() {
        val text = codeInput.trim()
        if (text.isEmpty()) {
            symbolHits = null
            return
        }
        val addr = parseAddress(text)
        if (addr != null && text.startsWith("0x", ignoreCase = true)) {
            openCode(addr)
            return
        }
        if (symbolSearching) return
        symbolSearching = true
        pseudocode = null
        viewModelScope.launch {
            guarded {
                val found = client.request<Reply.Symbols>(Command.FindSymbols(pid, text, MAX_SYMBOLS)).symbols
                // Bare hex digits that name no symbol are an address after all.
                if (found.isEmpty() && addr != null) openCode(addr) else symbolHits = found
            }
            symbolSearching = false
        }
    }

    fun closeSymbolHits() {
        symbolHits = null
    }

    // ---- Maps ----

    fun loadMaps() {
        if (mapsLoading) return
        mapsLoading = true
        viewModelScope.launch {
            guarded { useRegions(client.request<Reply.Maps>(Command.Maps(pid)).regions) }
            mapsLoading = false
        }
    }

    private fun useRegions(fresh: List<MapRegion>) {
        // Sorted by address, as the kernel prints it; AddressBook relies on that.
        regions = fresh
        book = AddressBook(fresh)
        modules = groupModules(fresh)
    }

    val visibleModules: List<Module>
        get() {
            val needle = mapsFilter.trim()
            return if (needle.isEmpty()) modules else modules.filter { it.matches(needle) }
        }

    fun toggleModule(path: String) {
        expandedModule = if (expandedModule == path) null else path
    }

    fun regionAt(addr: ULong): MapRegion? = book.regionAt(addr)

    /** Where [addr] points, as `module+offset`, or null if it is not mapped. */
    fun locate(addr: ULong): Location? = book.locate(addr)

    // ---- Memory ----

    /** Opens the hex view at [addr], scrolling its region into view. */
    fun goTo(addr: ULong) {
        val region = regionAt(addr)
        range = if (region != null) {
            MemoryRange(region.start, region.end, region.path.ifEmpty { "anonymous" }, region.perms)
        } else {
            // Not in the map we have: show a window around it anyway.
            val base = addr and PAGE_MASK.inv()
            val start = if (base >= UNMAPPED_WINDOW) base - UNMAPPED_WINDOW else 0uL
            MemoryRange(start, base + UNMAPPED_WINDOW, "", "----")
        }
        cursor = addr
        pendingNibble = null
        jump = Jump(addr, (jump?.serial ?: 0) + 1)
        addressInput = addr.hex()
        tab = SessionTab.Memory
    }

    fun submitAddress() {
        val addr = parseAddress(addressInput)
        if (addr == null) {
            notice = UiText.of(R.string.notice_not_hex_address, addressInput.trim())
        } else {
            goTo(addr)
        }
    }

    fun select(addr: ULong?) {
        cursor = addr
        pendingNibble = null
        if (addr == null) editing = false
    }

    fun moveCursor(delta: Int) {
        val current = cursor ?: return
        val bounds = range ?: return
        val next = if (delta < 0) current - (-delta).toULong() else current + delta.toULong()
        if (next >= bounds.start && next < bounds.end) {
            cursor = next
            pendingNibble = null
            jump = Jump(next, (jump?.serial ?: 0) + 1)
        }
    }

    /** Hex keypad input: two nibbles make a byte, which is written at once. */
    fun typeNibble(nibble: Int) {
        val addr = cursor ?: return
        val high = pendingNibble
        if (high == null) {
            pendingNibble = nibble
            return
        }
        pendingNibble = null
        val value = ((high shl 4) or nibble).toByte()
        viewModelScope.launch {
            guarded {
                val written = client.request<Reply.Written>(Command.WriteMem(pid, addr), byteArrayOf(value)).len
                if (written == 1) {
                    patchCache(addr, value)
                    edited[addr] = Unit
                    lastWrite = addr to (lastWrite?.second ?: 0) + 1
                    moveCursor(1)
                    keepPatchesSoon()
                }
            }
        }
    }

    /** The cached byte at [addr], or null when its page is not loaded or unreadable. */
    fun byteAt(addr: ULong): Int? {
        val base = addr and PAGE_MASK.inv()
        val page = pages[base] ?: return null
        val offset = (addr - base).toInt()
        return if (offset < page.valid) page.bytes[offset].toInt() and 0xFF else null
    }

    /** [count] cached bytes from [addr]; shorter where the cache runs out. */
    fun bytesAt(addr: ULong, count: Int): ByteArray {
        val out = ByteArray(count)
        for (i in 0 until count) {
            out[i] = (byteAt(addr + i.toULong()) ?: return out.copyOf(i)).toByte()
        }
        return out
    }

    private fun patchCache(addr: ULong, value: Byte) {
        val base = addr and PAGE_MASK.inv()
        val page = pages[base] ?: return
        val offset = (addr - base).toInt()
        if (offset >= page.valid) return
        pages[base] = MemoryPage(page.bytes.copyOf().also { it[offset] = value }, page.valid)
    }

    /** Loads the page at [base] unless it is cached or already on its way. */
    fun ensurePage(base: ULong) {
        if (base in pages || !loadingPages.add(base)) return
        val epoch = memoryEpoch
        viewModelScope.launch {
            val page = try {
                val answer = client.call(Command.ReadMem(pid, base, PAGE_SIZE))
                MemoryPage(answer.payload.copyOf(PAGE_SIZE), answer.payload.size)
            } catch (e: DaemonException) {
                MemoryPage(ByteArray(PAGE_SIZE), 0)
            } catch (e: IOException) {
                null
            }
            loadingPages.remove(base)
            if (epoch != memoryEpoch) {
                // Memory was refreshed while this was on its way. The rows
                // showing the page asked again and were turned away because
                // it was still loading, so fetch what is there now.
                ensurePage(base)
            } else if (page != null) {
                pages[base] = page
                pageOrder.addLast(base)
                while (pageOrder.size > MAX_CACHED_PAGES) pages.remove(pageOrder.removeFirst())
            }
        }
    }

    fun refreshMemory() {
        memoryEpoch++
        pages.clear()
        pageOrder.clear()
    }

    // ---- Search ----

    /** Runs a search of whatever kind the tab is set to. */
    fun search() = when (searchMode) {
        SearchMode.Hex -> scanFor(PatternKind.Hex)
        SearchMode.Text -> scanFor(PatternKind.Text)
        SearchMode.Number -> startValueSearch()
        SearchMode.Strings -> findStrings()
    }

    /** Runs [block] as the one search under way, timing it and catching its failures. */
    private fun searchJob(block: suspend () -> Unit) {
        if (searching) return
        searching = true
        searchError = null
        viewModelScope.launch {
            try {
                if (regions.isEmpty()) useRegions(client.request<Reply.Maps>(Command.Maps(pid)).regions)
                val started = SystemClock.elapsedRealtime()
                block()
                searchMillis = SystemClock.elapsedRealtime() - started
            } catch (e: Refusal) {
                searchError = e.text
            } catch (e: DaemonException) {
                searchError = e.said()
            } catch (e: IOException) {
                searchError = UiText.of(R.string.lost_connection)
            }
            searching = false
        }
    }

    /** The regions a search covers: those of the files named, or all; of those, only the writable if asked. */
    private fun searchedRegions(writableOnly: Boolean): List<MapRegion> {
        val needle = stringsModule.trim()
        return regions.filter {
            it.readable && !it.path.startsWith("[v") && (!writableOnly || it.writable) &&
                (needle.isEmpty() || it.path.contains(needle, ignoreCase = true))
        }
    }

    private fun scanFor(kind: PatternKind) {
        val signature = when (kind) {
            PatternKind.Hex -> parseSignature(searchInput)
            else -> encodePattern(kind, searchInput)?.let(::Signature)
        }
        if (signature == null) {
            searchError = if (kind == PatternKind.Hex) {
                UiText.of(R.string.search_hex_invalid)
            } else {
                UiText.of(R.string.search_type_text)
            }
            return
        }
        if (!signature.anchored) {
            searchError = UiText.of(R.string.search_all_open)
            return
        }
        val module = stringsModule.trim()
        searchJob {
            val found = ArrayList<ULong>()
            var more = false
            if (module.isEmpty() && signature.exact) {
                val reply = client.request<Reply.Matches>(
                    Command.Scan(pid, writableOnly = searchWritableOnly, maxMatches = MAX_MATCHES),
                    signature.pattern,
                )
                found += reply.addrs
                more = reply.truncated
            } else {
                // All of memory, or each stretch the named files are mapped at.
                val ranges: List<Pair<ULong, ULong>?> = if (module.isEmpty()) {
                    listOf(null)
                } else {
                    val stretches = ArrayList<Pair<ULong, ULong>>()
                    for (region in searchedRegions(searchWritableOnly)) {
                        val last = stretches.lastOrNull()
                        if (last != null && last.second == region.start) {
                            stretches[stretches.lastIndex] = last.first to region.end
                        } else {
                            stretches += region.start to region.end
                        }
                    }
                    if (stretches.isEmpty()) {
                        val why = if (searchWritableOnly) R.string.search_no_file_writable else R.string.search_no_file_memory
                        throw Refusal(UiText.of(why, module))
                    }
                    stretches
                }
                for (range in ranges) {
                    val room = MAX_MATCHES - found.size
                    if (room <= 0) {
                        more = true
                        break
                    }
                    val reply = client.request<Reply.Matches>(
                        Command.FindSignature(pid, range?.first, range?.second, searchWritableOnly, room),
                        signature.payload,
                    )
                    found += reply.addrs
                    more = more || reply.truncated
                }
            }
            searchPattern = signature
            searchHits = found.map { SearchHit(it, regionAt(it)) }
            searchTruncated = more
        }
    }

    // ---- Number search ----

    private fun useScanSet(answer: Answer, kind: PatternKind, rounds: Int) {
        val set = answer.reply as? Reply.ScanSet ?: throw IOException("unexpected reply ${answer.reply}")
        val hits = set.addrs.mapIndexed { i, addr ->
            val bytes = answer.payload.copyOfRange(i * set.width, minOf((i + 1) * set.width, answer.payload.size))
            ValueHit(addr, decodeValue(kind, bytes))
        }
        valueSearch = ValueSearch(set.count, hits, set.truncated, kind, rounds)
    }

    /** Finds every place that holds the number typed, to be narrowed down from there. */
    private fun startValueSearch() {
        val kind = numberKind
        val value = encodePattern(kind, searchInput)
        if (value == null) {
            searchError = UiText.of(R.string.search_not_a_number, searchInput.trim(), UiText.of(kind.labelRes))
            return
        }
        searchJob {
            val floating = kind == PatternKind.Float || kind == PatternKind.Double
            val command = Command.ScanNew(
                pid,
                kind = if (floating) ValueKind.Float else ValueKind.Int,
                writableOnly = searchWritableOnly,
                max = MAX_VALUE_HITS,
            )
            useScanSet(client.call(command, value), kind, rounds = 1)
        }
    }

    /**
     * Looks at every place the number search holds again and keeps those
     * whose value passes [filter]. `Equal` compares with the number typed.
     */
    fun refineValues(filter: ScanFilter) {
        val current = valueSearch ?: return
        val value = if (filter == ScanFilter.Equal) {
            encodePattern(current.kind, searchInput) ?: run {
                searchError = UiText.of(R.string.search_type_number_now, UiText.of(current.kind.labelRes))
                return
            }
        } else {
            DaemonClient.EMPTY
        }
        searchJob {
            useScanSet(client.call(Command.ScanRefine(pid, filter, MAX_VALUE_HITS), value), current.kind, current.rounds + 1)
        }
    }

    fun clearValueSearch() {
        valueSearch = null
        searchError = null
        viewModelScope.launch { runCatching { client.call(Command.ScanClear(pid)) } }
    }

    // ---- Strings ----

    /** Lists the strings in the chosen memory that contain the text typed. */
    private fun findStrings() {
        val query = searchInput.trim()
        searchJob {
            val covered = searchedRegions(writableOnly = false)
            if (covered.isEmpty()) throw Refusal(UiText.of(R.string.search_no_file_named, stringsModule.trim()))
            val found = ArrayList<FoundString>()
            var more = false
            for (region in covered) {
                val room = MAX_STRINGS - found.size
                if (room <= 0) {
                    more = true
                    break
                }
                val reply = try {
                    client.request<Reply.Strings>(
                        Command.Strings(pid, region.start, region.size, minLen = MIN_STRING, query = query, max = room),
                    )
                } catch (e: DaemonException) {
                    // A region that went away since the map was read.
                    continue
                }
                found += reply.strings
                more = more || reply.truncated
            }
            strings = found
            stringsTruncated = more
        }
    }

    /** The regions a search covers with the current settings, and their size. */
    val searchScope: Pair<Int, ULong>
        get() {
            val covered = when (searchMode) {
                SearchMode.Strings -> searchedRegions(writableOnly = false)
                SearchMode.Hex, SearchMode.Text -> searchedRegions(searchWritableOnly)
                // A number is looked for wherever it may be kept.
                SearchMode.Number -> regions.filter { it.readable && (!searchWritableOnly || it.writable) }
            }
            return covered.size to covered.fold(0uL) { sum, r -> sum + r.size }
        }

    /** How many results the current kind of search has, once it has run. */
    val searchCount: Long?
        get() = when (searchMode) {
            SearchMode.Hex, SearchMode.Text -> searchHits?.size?.toLong()
            SearchMode.Number -> valueSearch?.count
            SearchMode.Strings -> strings?.size?.toLong()
        }

    // ---- References ----

    /** Finds the code and memory that refer to [addr] and lists them over the listing. */
    fun findReferences(addr: ULong) {
        if (referencesLoading) return
        referencesLoading = true
        references = null
        pseudocode = null
        symbolHits = null
        tab = SessionTab.Code
        viewModelScope.launch {
            guarded {
                val found = client.request<Reply.Refs>(Command.FindRefs(pid, addr, MAX_REFS))
                references = References(addr, found.refs, found.truncated)
                name(listOf(addr))
            }
            referencesLoading = false
        }
    }

    fun closeReferences() {
        references = null
    }

    // ---- Pseudocode ----

    /** Reads the function [addr] lies in back as C and shows it over the listing. */
    fun decompile(addr: ULong) {
        if (decompiling) return
        decompiling = true
        pseudocode = null
        references = null
        symbolHits = null
        tab = SessionTab.Code
        viewModelScope.launch {
            guarded {
                val found = client.request<Reply.Pseudocode>(Command.Decompile(pid, addr))
                pseudocode = Pseudocode(found.entry, found.symbol, found.text)
            }
            decompiling = false
        }
    }

    fun closePseudocode() {
        pseudocode = null
    }

    /** Opens a reference: code in the listing, a pointer in the hex view. */
    fun openReference(reference: Reference) {
        if (reference.kind == RefKind.Pointer) {
            goTo(reference.addr)
        } else {
            references = null
            openCode(reference.addr)
        }
    }

    // ---- Patches ----

    private fun usePatches(answer: Answer) {
        patches = patchEntries(answer)
    }

    private fun patchEntries(answer: Answer): List<PatchEntry> {
        val list = (answer.reply as? Reply.Patches)?.patches ?: throw IOException("unexpected reply ${answer.reply}")
        var offset = 0
        return list.map { patch ->
            val bytes = { answer.payload.copyOfRange(minOf(offset, answer.payload.size), minOf(offset + patch.len, answer.payload.size)).also { offset += patch.len } }
            PatchEntry(patch.addr, bytes(), bytes())
        }
    }

    /** Opens the list of memory changes that are still in place. */
    fun openPatches() {
        viewModelScope.launch { guarded { usePatches(client.call(Command.Patches(pid))) } }
    }

    fun closePatches() {
        patches = null
    }

    /** Puts the original bytes back over the patch at [addr], or over all of them. */
    fun revertPatch(addr: ULong?) {
        viewModelScope.launch {
            guarded {
                val before = patches.orEmpty()
                usePatches(client.call(Command.RevertPatch(pid, addr)))
                val left = patches.orEmpty().mapTo(HashSet()) { it.addr }
                for (patch in before) {
                    if (patch.addr in left) continue
                    for (i in patch.original.indices) edited.remove(patch.addr + i.toULong())
                }
                refreshMemory()
                if (code.isNotEmpty()) reloadCode()
                keepPatches(patches.orEmpty())
            }
        }
    }

    // ---- System calls ----

    /** Turns the system call log on, for the calls named in the filter, or off. */
    fun traceCalls(on: Boolean) {
        if (!attached) {
            notice = UiText.of(R.string.notice_attach_syscalls)
            return
        }
        val only = syscallFilter.split(',', ' ').filter { it.isNotBlank() }
        viewModelScope.launch {
            guarded {
                client.request<Reply.Done>(Command.TraceSyscalls(pid, on, if (on) only else emptyList()))
                if (on && !tracing) {
                    calls.clear()
                    callCount = 0
                }
                tracing = on
            }
        }
    }

    fun clearCalls() {
        calls.clear()
        callCount = 0
    }

    // ---- What is kept for next time ----

    /** Takes in what was kept the last time, once. */
    private suspend fun loadKept() {
        if (keptLoaded) return
        val stored = lastTime.await()
        if (keptLoaded) return
        // Whatever was set while the file was read is newer than it.
        stored.breakpoints.forEach { keptBreakpoints.putIfAbsent(it.place, it) }
        stored.watchpoints.forEach { keptWatchpoints.putIfAbsent(it.place, it) }
        stored.patches.forEach { keptPatches.putIfAbsent(it.place, it) }
        keptLoaded = true
    }

    /** Reads the memory map again if [addr] is in a file loaded since it was last read. */
    private suspend fun placeNow(addr: ULong): Place? {
        book.placeOf(addr)?.let { return it }
        if (book.regionAt(addr) != null) return null
        useRegions(client.request<Reply.Maps>(Command.Maps(pid)).regions)
        return book.placeOf(addr)
    }

    /**
     * Has [change] make what is kept for [addr] what it is now, and files it.
     * Keeping is an extra: failing at it must not fail what was done.
     */
    private suspend fun keep(addr: ULong, change: (Place) -> Unit) {
        try {
            val place = placeNow(addr) ?: return
            loadKept()
            change(place)
            waiting.remove(place)
            writeKept()
        } catch (e: DaemonException) {
            return
        } catch (e: IOException) {
            return
        }
    }

    /** Files the patches once the bytes being typed have come to a rest. */
    private fun keepPatchesSoon() {
        patchSave?.cancel()
        patchSave = viewModelScope.launch {
            delay(PATCH_SAVE_DELAY)
            try {
                keepPatches(patchEntries(client.call(Command.Patches(pid))))
            } catch (e: DaemonException) {
                return@launch
            } catch (e: IOException) {
                return@launch
            }
        }
    }

    /**
     * Keeps [list], every patch now in place. A patch kept for a file that is
     * not loaded now stays as it was kept.
     */
    private suspend fun keepPatches(list: List<PatchEntry>) {
        try {
            useRegions(client.request<Reply.Maps>(Command.Maps(pid)).regions)
        } catch (e: DaemonException) {
            return
        }
        loadKept()
        keptPatches.values.removeAll { book.addressOf(it.place) != null }
        for (patch in list) {
            val place = book.placeOf(patch.addr) ?: continue
            keptPatches[place] = SavedPatch(place, patch.original.toHexString(), patch.current.toHexString())
            waiting.remove(place)
        }
        writeKept()
    }

    private fun writeKept() {
        val file = sessionFile ?: return
        val kept = SavedSession(keptBreakpoints.values.toList(), keptWatchpoints.values.toList(), keptPatches.values.toList())
        val serial = ++keptSerial
        appScope.launch(Dispatchers.IO) {
            synchronized(file) {
                // A later state may have been written first; it is the one to keep.
                if (serial < keptWritten) return@synchronized
                keptWritten = serial
                runCatching {
                    if (kept.isEmpty) {
                        file.delete()
                    } else {
                        file.parentFile?.mkdirs()
                        file.writeText(sessionJson.encodeToString(kept))
                    }
                }
            }
        }
    }

    /**
     * Sets again what was kept the last time: everything, after an attach,
     * or what still waited for its file to load.
     */
    private suspend fun setAgain(onlyWaiting: Boolean) {
        loadKept()
        if (keptBreakpoints.isEmpty() && keptWatchpoints.isEmpty() && keptPatches.isEmpty()) return
        if (onlyWaiting && waiting.isEmpty()) return
        val fresh = client.request<Reply.Maps>(Command.Maps(pid)).regions
        if (fresh != regions) useRegions(fresh)
        if (!onlyWaiting) waiting.clear()
        val wanted = if (onlyWaiting) HashSet(waiting) else null
        val left = HashSet<Place>()
        var setBreakpoints = 0
        var setWatchpoints = 0
        var setPatches = 0
        var failed = 0
        /** Runs [block]; false where the daemon would not do it for this one alone. */
        suspend fun done(block: suspend () -> Unit): Boolean = try {
            block()
            true
        } catch (e: DaemonException) {
            if (e.code == ErrorCodes.NOT_ATTACHED || e.code == ErrorCodes.NO_SUCH_PROCESS) throw e
            failed++
            false
        }
        for (saved in keptBreakpoints.values.toList()) {
            if (wanted != null && saved.place !in wanted) continue
            val addr = book.addressOf(saved.place)
            if (addr == null) {
                left += saved.place
            } else if (addr !in breakpoints && done {
                    useBreakpoints(client.request<Reply.Breakpoints>(Command.SetBreakpoint(pid, addr, saved.rule)))
                }
            ) {
                setBreakpoints++
            }
        }
        for (saved in keptWatchpoints.values.toList()) {
            if (wanted != null && saved.place !in wanted) continue
            val addr = book.addressOf(saved.place)
            if (addr == null) {
                left += saved.place
            } else if (watchpointAt(addr) == null && done {
                    watchpoints = client.request<Reply.Watchpoints>(
                        Command.SetWatchpoint(pid, addr, saved.len, saved.access),
                    ).watchpoints
                }
            ) {
                setWatchpoints++
            }
        }
        for (saved in keptPatches.values.toList()) {
            if (wanted != null && saved.place !in wanted) continue
            val addr = book.addressOf(saved.place)
            val original = saved.original.hexBytes() ?: continue
            val current = saved.current.hexBytes() ?: continue
            if (addr == null) {
                left += saved.place
                continue
            }
            done {
                val now = client.call(Command.ReadMem(pid, addr, current.size)).payload
                when {
                    now.contentEquals(current) -> {}
                    // Only over the bytes it was made over: the file may have changed since.
                    !now.contentEquals(original) -> failed++
                    client.request<Reply.Written>(Command.WriteMem(pid, addr), current).len == current.size -> {
                        for (i in current.indices) edited[addr + i.toULong()] = Unit
                        setPatches++
                    }
                    else -> failed++
                }
            }
        }
        waiting.clear()
        waiting += left
        if (setBreakpoints > 0) name(breakpoints)
        if (setPatches > 0) {
            refreshMemory()
            if (code.isNotEmpty()) reloadCode()
        }
        val set = buildList {
            if (setBreakpoints > 0) add(UiText.plural(R.plurals.count_breakpoints, setBreakpoints))
            if (setWatchpoints > 0) add(UiText.plural(R.plurals.count_watchpoints, setWatchpoints))
            if (setPatches > 0) add(UiText.plural(R.plurals.count_patches, setPatches))
        }
        val told = buildList {
            if (set.isNotEmpty()) {
                val what = when (set.size) {
                    1 -> set[0]
                    2 -> UiText.of(R.string.list_two, set[0], set[1])
                    else -> UiText.of(R.string.list_three, set[0], set[1], set[2])
                }
                add(UiText.of(if (onlyWaiting) R.string.set_again_loaded else R.string.set_again, what))
            }
            if (!onlyWaiting && left.isNotEmpty()) add(UiText.plural(R.plurals.set_again_waiting, left.size))
            if (failed > 0) add(UiText.plural(R.plurals.set_again_failed, failed))
        }
        if (told.isNotEmpty()) notice = UiText.Joined(told)
        if (waiting.isNotEmpty()) waitForLibraries()
    }

    /** Looks for the files of what waits, now and then, while the target is attached. */
    private fun waitForLibraries() {
        if (waitJob?.isActive == true) return
        waitJob = viewModelScope.launch {
            val began = SystemClock.elapsedRealtime()
            while (waiting.isNotEmpty() && attached) {
                val soon = SystemClock.elapsedRealtime() - began < WAIT_QUICKLY_FOR
                delay(if (soon) WAIT_QUICK else WAIT_SLOW)
                if (!attached) break
                guarded { setAgain(onlyWaiting = true) }
            }
        }
    }

    // ---- Labels and comments ----

    /**
     * What an address is filed under: its place in its file, which stays
     * the same from one run to the next, or the bare address in memory that
     * belongs to no file.
     */
    private fun noteKey(addr: ULong): String {
        val location = locate(addr)
        return if (location != null && location.region.path.startsWith("/")) location.label else "@${addr.toString(16)}"
    }

    fun noteAt(addr: ULong): Note? = if (notes.isEmpty()) null else notes[noteKey(addr)]

    /** The user's own name for [addr], if they gave it one. */
    fun labelAt(addr: ULong): String? = noteAt(addr)?.label?.ifEmpty { null }

    /** Opens the editor for the note at [addr], or closes it. */
    fun editNote(addr: ULong?) {
        noteTarget = addr
        val note = addr?.let(::noteAt)
        noteLabel = note?.label ?: ""
        noteComment = note?.comment ?: ""
    }

    /** Files what was typed; a half left empty is removed from the note. */
    fun submitNote() {
        val addr = noteTarget ?: return
        val key = noteKey(addr)
        val fresh = Note(label = noteLabel.trim().replace(' ', '_'), comment = noteComment.trim())
        if (fresh.isEmpty) notes.remove(key) else notes[key] = fresh
        noteTarget = null
        saveNotes()
    }

    private fun loadNotes() {
        val file = notesFile ?: return
        viewModelScope.launch {
            val stored = withContext(Dispatchers.IO) {
                runCatching { Json.decodeFromString<Map<String, Note>>(file.readText()) }.getOrNull()
            }
            // Whatever was typed while the file was read is newer than it.
            stored?.forEach { (key, note) -> if (key !in notes) notes[key] = note }
        }
    }

    private fun saveNotes() {
        val file = notesFile ?: return
        // Only what has a place in a file means anything next time.
        val kept = notes.filterKeys { !it.startsWith("@") }
        appScope.launch(Dispatchers.IO) {
            runCatching {
                file.parentFile?.mkdirs()
                file.writeText(Json.encodeToString(kept))
            }
        }
    }

    /**
     * Releases the target when the user leaves the session, so a process is
     * never left frozen behind a screen that is no longer visible.
     */
    fun leave() {
        if (!attached) return
        target = TargetState.Detached
        lastStop = null
        forgetThreads()
        // On the app scope: the view model's own may already be cancelled.
        appScope.launch { runCatching { client.call(Command.Detach(pid)) } }
    }

    override fun onCleared() = leave()

    // Last, so that every property above has its initial value by now.
    init {
        if (caught) command { nowStopped() }
    }

    companion object {
        const val PAGE_SIZE = 1024
        const val PAGE_MASK: ULong = 1023u
        private const val MAX_CACHED_PAGES = 512
        private const val MAX_MATCHES = 2000
        /** How many places of a number search are listed. */
        private const val MAX_VALUE_HITS = 300
        private const val MAX_STRINGS = 2000
        /** The shortest run of characters that counts as a string. */
        private const val MIN_STRING = 5
        private const val MAX_REFS = 500
        /** How many system calls the log keeps. */
        const val MAX_CALLS = 2000
        /** How many arrivals at breakpoints are kept. */
        const val MAX_ARRIVALS = 2000
        /** Instructions loaded before and from an address the listing opens at. */
        private const val CODE_BEFORE = 48
        private const val CODE_CHUNK = 160
        private const val MAX_CODE_LINES = 1600
        private const val MAX_SYMBOLS = 200
        /** How much of the stack is shown, in 8-byte words. */
        private const val STACK_WORDS = 96
        private val UNMAPPED_WINDOW: ULong = 0x10000u
        /** How long typing must rest before the patches are kept. */
        private const val PATCH_SAVE_DELAY = 800L
        /** How often, and for how long that often, the files of what waits are looked for. */
        private const val WAIT_QUICK = 400L
        private const val WAIT_QUICKLY_FOR = 30_000L
        private const val WAIT_SLOW = 3_000L
        private val sessionJson = Json { ignoreUnknownKeys = true }
    }
}
