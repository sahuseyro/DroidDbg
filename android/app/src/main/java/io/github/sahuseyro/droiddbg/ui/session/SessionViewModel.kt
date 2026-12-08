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
import io.github.sahuseyro.droiddbg.proto.MapRegion
import io.github.sahuseyro.droiddbg.proto.Registers
import io.github.sahuseyro.droiddbg.proto.Reply
import io.github.sahuseyro.droiddbg.proto.StopInfo
import io.github.sahuseyro.droiddbg.proto.ThreadInfo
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

enum class SessionTab(val label: String) { Maps("Map"), Memory("Memory"), Registers("Registers"), Search("Search") }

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
                target = TargetState.Stopped
                lastStop = event.stop
                selectedTid = event.stop.tid
                stepsSinceStop = 0
                guarded {
                    refreshThreads()
                    loadRegisters()
                }
            }
            is Event.Exited -> {
                target = TargetState.Exited
                exitStatus = event.status
                threads = emptyList()
                registers = null
            }
        }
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
        registers = null
        stepsSinceStop = 0
        loadRegisters()
    }

    fun detach() = command {
        client.request<Reply.Done>(Command.Detach(pid))
        target = TargetState.Detached
        lastStop = null
        threads = emptyList()
        registers = null
    }

    fun pause() = command {
        client.request<Reply.Done>(Command.Interrupt(pid))
        target = TargetState.Stopped
        lastStop = null
        stepsSinceStop = 0
        refreshThreads()
        loadRegisters()
    }

    fun resume() = command {
        client.request<Reply.Done>(Command.Continue(pid))
        target = TargetState.Running
        lastStop = null
        refreshThreads()
    }

    fun step() = command {
        val tid = selectedTid ?: pid
        lastStop = client.request<Reply.Stopped>(Command.Step(pid, tid)).stop
        stepsSinceStop++
        loadRegisters()
        memoryEpoch++
        pages.clear()
        pageOrder.clear()
    }

    fun selectThread(tid: Int) {
        if (tid == selectedTid) return
        selectedTid = tid
        registers = null
        changedRegisters = emptySet()
        if (target == TargetState.Stopped) viewModelScope.launch { guarded { loadRegisters() } }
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
            if (page != null && epoch == memoryEpoch) {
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
        threads = emptyList()
        registers = null
        // On the app scope: the view model's own may already be cancelled.
        appScope.launch { runCatching { client.call(Command.Detach(pid)) } }
    }

    override fun onCleared() = leave()

    companion object {
        const val PAGE_SIZE = 1024
        const val PAGE_MASK: ULong = 1023u
        private const val MAX_CACHED_PAGES = 512
        private const val MAX_MATCHES = 2000
        private val UNMAPPED_WINDOW: ULong = 0x10000u
    }
}
