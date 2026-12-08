package io.github.sahuseyro.droiddbg.ui.session

import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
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
import io.github.sahuseyro.droiddbg.ui.groupModules
import io.github.sahuseyro.droiddbg.ui.encodePattern
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.parseAddress
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder

enum class SessionTab(val label: String) {
    Maps("Map"), Code("Code"), Memory("Memory"), Registers("Thread"), Search("Search")
}

/** What the thread tab shows of the selected thread. */
enum class ThreadView(val label: String) {
    Registers("Registers"), Calls("Call stack"), Stack("Stack")
}

/** One 8-byte slot of a thread's stack. */
data class StackWord(val addr: ULong, val value: ULong)

/** One line of the disassembly listing: an instruction and its bytes. */
class CodeLine(val insn: Instruction, val bytes: ByteArray) {
    val addr: ULong get() = insn.addr
    val end: ULong get() = insn.addr + insn.len.toULong()
}

enum class TargetState { Detached, Running, Stopped, Exited }

/** The address range the hex view scrolls over. */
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
    var notice by mutableStateOf<String?>(null)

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
    /** Symbols of addresses shown outside the listing; null where none is known. */
    val names = mutableStateMapOf<ULong, SymbolRef?>()
    private var codeEpoch = 0
    private var extending = false
    private var codeStartReached = false
    private var codeEndReached = false
    /** Counts stops, so a reply can tell whether one overtook it. */
    private var stopCount = 0

    // Search
    var searchKind by mutableStateOf(PatternKind.Hex)
    var searchInput by mutableStateOf("")
    var searchWritableOnly by mutableStateOf(true)
    var searching by mutableStateOf(false)
        private set
    var searchHits by mutableStateOf<List<SearchHit>?>(null)
        private set
    var searchTruncated by mutableStateOf(false)
        private set
    var searchError by mutableStateOf<String?>(null)
        private set
    /** The bytes the last search looked for: what every hit holds. */
    var searchPattern by mutableStateOf<ByteArray?>(null)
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
        }
    }

    /** Drops everything that only an attached target has. */
    private fun forgetThreads() {
        threads = emptyList()
        registers = null
        breakpoints = emptyList()
        watchpoints = emptyList()
        frames = emptyList()
        stackWords = emptyList()
        editedRegister = null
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
            notice = e.message
        } catch (e: IOException) {
            notice = "Lost the connection to the daemon."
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
        threads = client.request<Reply.Threads>(Command.Attach(pid)).threads
        target = TargetState.Stopped
        lastStop = null
        exitStatus = null
        selectedTid = threads.firstOrNull { it.tid == pid }?.tid ?: threads.firstOrNull()?.tid
        changedRegisters = emptySet()
        forgetThreads()
        threads = client.request<Reply.Threads>(Command.Threads(pid)).threads
        stepsSinceStop = 0
        afterStop()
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
            notice = "\"${registerInput.trim()}\" is not a hex number."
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
            notice = "Attach to the process to use watchpoints."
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
                if (existing == null) {
                    val set = watchpointAt(addr)
                    notice = "Watching ${set?.len ?: 0} bytes at ${addr.hex()}. The process stops when they are written."
                }
            }
        }
    }

    fun toggleBreakpoint(addr: ULong) {
        if (!attached) {
            notice = "Attach to the process to use breakpoints."
            return
        }
        viewModelScope.launch {
            guarded {
                val change = if (addr in breakpoints) Command.RemoveBreakpoint(pid, addr) else Command.SetBreakpoint(pid, addr)
                breakpoints = client.request<Reply.Breakpoints>(change).addrs
                name(breakpoints)
            }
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
        symbolHits = null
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
                if (epoch == codeEpoch && tab == SessionTab.Code) notice = "No code at ${addr.hex()}."
            } catch (e: IOException) {
                notice = "Lost the connection to the daemon."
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
            MemoryRange(start, base + UNMAPPED_WINDOW, "unmapped", "----")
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
            notice = "\"${addressInput.trim()}\" is not a hex address."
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

    fun search() {
        if (searching) return
        val pattern = encodePattern(searchKind, searchInput)
        if (pattern == null) {
            searchError = "Not a valid ${searchKind.label} value."
            return
        }
        searching = true
        searchError = null
        viewModelScope.launch {
            try {
                if (regions.isEmpty()) useRegions(client.request<Reply.Maps>(Command.Maps(pid)).regions)
                val started = SystemClock.elapsedRealtime()
                val found = client.request<Reply.Matches>(
                    Command.Scan(pid, writableOnly = searchWritableOnly, maxMatches = MAX_MATCHES),
                    pattern,
                )
                searchMillis = SystemClock.elapsedRealtime() - started
                searchPattern = pattern
                searchHits = found.addrs.map { SearchHit(it, regionAt(it)) }
                searchTruncated = found.truncated
            } catch (e: DaemonException) {
                searchError = e.message
            } catch (e: IOException) {
                searchError = "Lost the connection to the daemon."
            }
            searching = false
        }
    }

    /** The regions a search covers with the current settings, and their size. */
    val searchScope: Pair<Int, ULong>
        get() {
            val covered = regions.filter { it.readable && (!searchWritableOnly || it.writable) }
            return covered.size to covered.fold(0uL) { sum, r -> sum + r.size }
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

    companion object {
        const val PAGE_SIZE = 1024
        const val PAGE_MASK: ULong = 1023u
        private const val MAX_CACHED_PAGES = 512
        private const val MAX_MATCHES = 2000
        /** Instructions loaded before and from an address the listing opens at. */
        private const val CODE_BEFORE = 48
        private const val CODE_CHUNK = 160
        private const val MAX_CODE_LINES = 1600
        private const val MAX_SYMBOLS = 200
        /** How much of the stack is shown, in 8-byte words. */
        private const val STACK_WORDS = 96
        private val UNMAPPED_WINDOW: ULong = 0x10000u
    }
}
