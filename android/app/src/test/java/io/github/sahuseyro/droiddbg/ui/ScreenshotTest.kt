package io.github.sahuseyro.droiddbg.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onRoot
import com.github.takahirom.roborazzi.captureRoboImage
import io.github.sahuseyro.droiddbg.daemon.DaemonState
import io.github.sahuseyro.droiddbg.daemon.FailReason
import io.github.sahuseyro.droiddbg.proto.Command
import io.github.sahuseyro.droiddbg.proto.DaemonClient
import io.github.sahuseyro.droiddbg.proto.InstructionKind
import io.github.sahuseyro.droiddbg.proto.Refers
import io.github.sahuseyro.droiddbg.proto.Reply
import io.github.sahuseyro.droiddbg.proto.ScanFilter
import io.github.sahuseyro.droiddbg.proto.StopReason
import io.github.sahuseyro.droiddbg.ui.session.NoteField
import io.github.sahuseyro.droiddbg.ui.session.SearchMode
import io.github.sahuseyro.droiddbg.daemon.RemoteAssistant
import io.github.sahuseyro.droiddbg.daemon.RemoteState
import io.github.sahuseyro.droiddbg.ui.processes.DeviceInfo
import io.github.sahuseyro.droiddbg.ui.processes.InstalledApp
import io.github.sahuseyro.droiddbg.ui.processes.ProcessEntry
import io.github.sahuseyro.droiddbg.ui.processes.ProcessFilter
import io.github.sahuseyro.droiddbg.ui.processes.ProcessListScreen
import io.github.sahuseyro.droiddbg.ui.processes.ProcessListState
import io.github.sahuseyro.droiddbg.ui.session.SessionScreen
import io.github.sahuseyro.droiddbg.ui.session.SessionTab
import io.github.sahuseyro.droiddbg.ui.session.SessionViewModel
import io.github.sahuseyro.droiddbg.ui.session.TargetState
import io.github.sahuseyro.droiddbg.ui.session.ThreadView
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import io.github.sahuseyro.droiddbg.ui.theme.DroidDbgTheme
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import android.os.Looper
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/**
 * Renders every screen with data from a real daemon and a real target
 * process, so the pictures show what the app actually displays.
 *
 * `./gradlew recordRoborazziDebug` writes them to `build/screenshots`.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w411dp-h891dp-420dpi")
class ScreenshotTest {
    @get:Rule
    val compose = createComposeRule()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var daemon: Process
    private lateinit var client: DaemonClient
    private lateinit var target: Process
    private var targetPid = 0

    @Before
    fun start() {
        val binary = File(System.getProperty("droiddbg.daemon") ?: "")
        assumeTrue("host daemon not built: $binary", binary.canExecute())
        daemon = ProcessBuilder(binary.path, "--stdio").redirectError(File("/dev/null")).start()
        client = DaemonClient(daemon.inputStream, daemon.outputStream, scope)
        target = ProcessBuilder("sh", "-c", "while :; do :; done").start()
        targetPid = (Process::class.java.getMethod("pid").invoke(target) as Long).toInt()
        Thread.sleep(100)
    }

    @After
    fun stop() {
        if (::target.isInitialized) target.destroyForcibly()
        if (::client.isInitialized) client.close()
        if (::daemon.isInitialized) daemon.destroyForcibly()
        scope.cancel()
    }

    private fun shoot(name: String, content: @Composable () -> Unit) {
        compose.setContent {
            DroidDbgTheme { Box(Modifier.fillMaxSize().background(Dbg.Ink)) { content() } }
        }
        compose.waitForIdle()
        compose.onRoot().captureRoboImage("build/screenshots/$name.png")
    }

    /**
     * Waits for work that finishes on the main thread. Answers arrive on I/O
     * threads and resume on Robolectric's paused main looper, which only
     * runs when it is idled explicitly.
     */
    private fun waitUntil(timeoutMs: Long, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (!condition()) {
            check(System.currentTimeMillis() < deadline) { "condition not met after $timeoutMs ms" }
            Thread.sleep(10)
            shadowOf(Looper.getMainLooper()).idle()
        }
    }

    private fun session(): SessionViewModel {
        val vm = SessionViewModel(client, scope, targetPid, "sh", "sh -c while :; do :; done")
        waitUntil(5_000) { vm.regions.isNotEmpty() }
        return vm
    }

    /** The host's memory, from /proc/meminfo, standing in for the phone's. */
    private fun hostMemory(): Pair<Long, Long> {
        val info = File("/proc/meminfo").readLines().associate { line ->
            line.substringBefore(':') to (line.substringAfter(':').trim().substringBefore(' ').toLongOrNull() ?: 0L)
        }
        val total = info.getValue("MemTotal") * 1024
        return total to total - info.getValue("MemAvailable") * 1024
    }

    @Test
    fun processList() {
        val hello = runBlocking { client.request<Reply.Hello>(Command.Hello) }
        val processes = runBlocking { client.request<Reply.Processes>(Command.ListProcesses).processes }
        // The build machine's own sandbox tooling says nothing about the app.
        val sandbox = listOf("claude", "sbx-", "environment-man", "process_api")
        val entries = processes
            .filter { p -> sandbox.none { p.name.startsWith(it) || p.cmdline.contains(it) } }
            .map { ProcessEntry(it.pid, it.uid, it.name, it.cmdline, it.rssKb) }
        val (total, used) = hostMemory()
        shoot("process-list") {
            ProcessListScreen(
                state = ProcessListState(all = entries, filter = ProcessFilter.All),
                device = DeviceInfo("Test host", hello.arch, hello.kernel, hello.selinux, total, used),
                onQuery = {},
                onFilter = {},
                onToggleSort = {},
                onRefresh = {},
                onOpen = {},
                icon = { null },
            )
        }
    }

    @Test
    fun startSuspended() {
        val apps = listOf(
            InstalledApp("com.android.calculator2", "Calculator"),
            InstalledApp("com.android.chrome", "Chrome"),
            InstalledApp("com.android.deskclock", "Clock"),
            InstalledApp("org.example.game", "Example Game"),
            InstalledApp("com.android.settings", "Settings"),
        )
        shoot("start-suspended") {
            ProcessListScreen(
                state = ProcessListState(picking = true, installed = apps, starting = "org.example.game"),
                device = DeviceInfo("Test host", "aarch64", "6.1.0", "enforcing", 8L shl 30, 5L shl 30),
                onQuery = {},
                onFilter = {},
                onToggleSort = {},
                onRefresh = {},
                onOpen = {},
                icon = { null },
            )
        }
    }

    @Test
    fun remoteAssistant() {
        shoot("remote-assistant") {
            RemoteScreen(
                state = RemoteState.Connected,
                line = "203.0.113.7:7333#5f1c0a9e4b7d2c38a6e1f0b9d4c7a2e85b3f6d1c9a0e7b4d2f8c5a1e3b6d9f0c",
                onLine = {},
                allowWrites = false,
                onAllowWrites = {},
                onStart = {},
                onStop = {},
                onBack = {},
            )
        }
    }

    @Test
    fun anAddressLineIsFoundHoweverItWasPasted() {
        val key = "5f1c0a9e4b7d2c38a6e1f0b9d4c7a2e85b3f6d1c9a0e7b4d2f8c5a1e3b6d9f0c"
        val line = "203.0.113.7:7333#$key"
        assertEquals(line, RemoteAssistant.pairingIn(line))
        assertEquals(line, RemoteAssistant.pairingIn("  $line\n"))
        // Broken in two by a terminal, with the indent of the second half.
        assertEquals(line, RemoteAssistant.pairingIn("203.0.113.7:7333#${key.take(30)}\n  ${key.drop(30)}"))
        assertEquals(line, RemoteAssistant.pairingIn("Paste this: `$line` and tap Connect"))
        assertEquals("vps.example.org:7333#$key", RemoteAssistant.pairingIn("vps.example.org:7333#$key"))
        assertEquals(null, RemoteAssistant.pairingIn("203.0.113.7:7333"))
        assertEquals(null, RemoteAssistant.pairingIn("203.0.113.7:7333#${key.take(40)}"))
        assertTrue("40 of 64" in RemoteAssistant.whyNot("203.0.113.7:7333#${key.take(40)}"))
        assertTrue("no key" in RemoteAssistant.whyNot("203.0.113.7:7333"))
    }

    @Test
    fun whatTheRemoteDaemonSaysIsUnderstood() {
        assertEquals(RemoteState.Connected, RemoteAssistant.report("droiddbgd: remote: connected to 203.0.113.7:7333"))
        assertEquals(
            RemoteState.Reaching("Connection refused (os error 111)"),
            RemoteAssistant.report("droiddbgd: remote: cannot reach 203.0.113.7:7333: connection refused (os error 111)"),
        )
        assertTrue(RemoteAssistant.report("droiddbgd: remote: disconnected") is RemoteState.Reaching)
        val wrongKey = RemoteAssistant.report("droiddbgd: remote: refused: the other side does not have the same key")
        assertTrue(wrongKey is RemoteState.Failed && "different key" in wrongKey.detail)
        assertEquals(null, RemoteAssistant.report("droiddbgd: warning: not running as root"))
    }

    private fun SessionViewModel.openShell(offset: UInt = 0x12u) {
        val code = regions.first { (it.path.endsWith("/dash") || it.path.endsWith("/sh")) && it.executable }
        goTo(code.start + offset)
    }

    @Test
    fun maps() {
        val vm = session()
        vm.expandedModule = vm.regions.first { it.path.endsWith("/dash") || it.path.endsWith("/sh") }.path
        shoot("session-maps") { SessionScreen(vm, onBack = {}) }
    }

    @Test
    fun memoryWithInspector() {
        val vm = session()
        vm.openShell()
        compose.setContent {
            DroidDbgTheme { Box(Modifier.fillMaxSize().background(Dbg.Ink)) { SessionScreen(vm, onBack = {}) } }
        }
        waitUntil(5_000) { vm.pages.isNotEmpty() }
        compose.waitForIdle()
        compose.onRoot().captureRoboImage("build/screenshots/session-memory.png")
    }

    @Test
    fun memoryWithKeypad() {
        val vm = session()
        vm.openShell()
        vm.editing = true
        vm.typeNibble(0x4)
        compose.setContent {
            DroidDbgTheme { Box(Modifier.fillMaxSize().background(Dbg.Ink)) { SessionScreen(vm, onBack = {}) } }
        }
        waitUntil(5_000) { vm.pages.isNotEmpty() }
        compose.waitForIdle()
        compose.onRoot().captureRoboImage("build/screenshots/session-memory-edit.png")
    }

    @Test
    fun searchResults() {
        val vm = session()
        vm.tab = SessionTab.Search
        vm.searchMode = SearchMode.Text
        vm.searchInput = "while"
        vm.searchWritableOnly = false
        vm.search()
        waitUntil(10_000) { vm.searchHits != null }
        shoot("session-search") { SessionScreen(vm, onBack = {}) }
    }

    /** Swaps the target for a program that holds a number and raises it when told to. */
    private fun counter(flag: File): SessionViewModel {
        target.destroyForcibly()
        val program = "import ctypes, os, time\n" +
            "score = ctypes.c_int(133742)\n" +
            "while True:\n" +
            "    if os.path.exists('${flag.path}'):\n" +
            "        score.value += 58\n" +
            "        os.remove('${flag.path}')\n" +
            "    time.sleep(0.01)\n"
        target = ProcessBuilder("python3", "-c", program).start()
        targetPid = (Process::class.java.getMethod("pid").invoke(target) as Long).toInt()
        Thread.sleep(400)
        val vm = SessionViewModel(client, scope, targetPid, "game", "python3 game.py")
        waitUntil(5_000) { vm.regions.isNotEmpty() }
        return vm
    }

    /** Finds a number, lets it change and keeps only the places that followed it. */
    private fun refinedNumber(): SessionViewModel {
        val flag = File.createTempFile("droiddbg", ".flag").apply { delete() }
        val vm = counter(flag)
        vm.tab = SessionTab.Search
        vm.searchMode = SearchMode.Number
        vm.searchInput = "133742"
        vm.search()
        waitUntil(20_000) { vm.valueSearch != null && !vm.searching }
        check(vm.valueSearch!!.count >= 1) { "the number was not found" }
        flag.writeText("")
        waitUntil(5_000) { !flag.exists() }
        Thread.sleep(50)
        vm.refineValues(ScanFilter.Increased)
        waitUntil(20_000) { vm.valueSearch?.rounds == 2 && !vm.searching }
        val left = vm.valueSearch!!
        check(left.count >= 1 && left.hits.any { it.value == "133800" }) { "lost the number: $left" }
        return vm
    }

    @Test
    fun numberSearch() {
        val vm = refinedNumber()
        shoot("session-search-number") { SessionScreen(vm, onBack = {}) }
    }

    @Test
    @Config(qualifiers = "w320dp-h640dp-320dpi")
    fun numberSearchOnANarrowScreen() {
        // A number found in many places, so the ways to narrow it are offered.
        val vm = counter(File.createTempFile("droiddbg", ".flag").apply { delete() })
        vm.tab = SessionTab.Search
        vm.searchMode = SearchMode.Number
        vm.searchInput = "1"
        vm.search()
        waitUntil(20_000) { vm.valueSearch != null && !vm.searching }
        check(vm.valueSearch!!.count > 1)
        shoot("check-narrow-number") {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale = 1.15f)) {
                SessionScreen(vm, onBack = {})
            }
        }
    }

    private fun listedStrings(): SessionViewModel {
        val vm = session()
        vm.tab = SessionTab.Search
        vm.searchMode = SearchMode.Strings
        vm.stringsModule = "dash"
        vm.searchInput = "Bad"
        vm.search()
        waitUntil(20_000) { vm.strings != null && !vm.searching }
        check(vm.strings!!.any { it.text.contains("Bad substitution") }) { "strings: ${vm.strings}" }
        return vm
    }

    @Test
    fun stringList() {
        val vm = listedStrings()
        shoot("session-strings") { SessionScreen(vm, onBack = {}) }
    }

    /** From a string to the code that uses it. */
    @Test
    fun referencesToAString() {
        val vm = listedStrings()
        vm.findReferences(vm.strings!!.first { it.text.contains("Bad substitution") }.addr)
        waitUntil(30_000) { vm.references != null && !vm.referencesLoading }
        check(vm.references!!.refs.isNotEmpty()) { "nothing refers to the string" }
        check(vm.tab == SessionTab.Code)
        shoot("session-references") { SessionScreen(vm, onBack = {}) }
    }

    /** Code that uses strings and calls other libraries, with a jump's path drawn. */
    @Test
    fun codeThatNamesWhatItUses() {
        val vm = listedStrings()
        vm.findReferences(vm.strings!!.first { it.text.contains("Bad substitution") }.addr)
        waitUntil(30_000) { vm.references != null && !vm.referencesLoading }
        val use = vm.references!!.refs.first()
        vm.openReference(use)
        waitUntil(10_000) { !vm.codeLoading && vm.code.any { it.addr == use.addr } }
        val line = vm.code.first { it.addr == use.addr }
        check((line.insn.refers as? Refers.Text)?.text == "Bad substitution") { "refers: ${line.insn}" }
        // A jump close by whose landing place is on screen as well.
        val near = vm.code.dropWhile { it.addr < use.addr }.take(14)
        val shown = near.map { it.addr }.toSet()
        vm.codeSelected = near.firstOrNull {
            (it.insn.kind == InstructionKind.Branch || it.insn.kind == InstructionKind.Jump) &&
                it.insn.target in shown && it.insn.target != it.addr
        }?.addr
        shoot("session-code-strings") { SessionScreen(vm, onBack = {}) }
    }

    /** The function that uses a string, read back as C: of a shell that has no symbols of its own. */
    @Test
    fun functionAsC() {
        val vm = listedStrings()
        vm.findReferences(vm.strings!!.first { it.text.contains("Bad substitution") }.addr)
        waitUntil(30_000) { vm.references != null && !vm.referencesLoading }
        vm.decompile(vm.references!!.refs.first().addr)
        waitUntil(30_000) { !vm.decompiling }
        val shown = checkNotNull(vm.pseudocode) { "notice: ${vm.notice}" }
        check("\"Bad substitution\"" in shown.text) { shown.text }
        check(shown.lines.size > 5 && shown.lines.last() == "}") { shown.text }
        shoot("session-code-pseudocode") { SessionScreen(vm, onBack = {}) }
    }

    /** A short jump, with the place it lands on in view, to look at its path. */
    @Test
    fun jumpPath() {
        val vm = session()
        vm.tab = SessionTab.Code
        vm.codeInput = "malloc"
        vm.submitCodeInput()
        waitUntil(20_000) { vm.symbolHits != null }
        vm.openCode(vm.symbolHits!!.first().addr)
        waitUntil(5_000) { vm.code.size > 100 && !vm.codeLoading }
        vm.codeInput = ""
        val index = vm.code.withIndex().first { (i, line) ->
            val to = vm.code.indexOfFirst { it.addr == line.insn.target }
            i >= 2 && (line.insn.kind == InstructionKind.Branch || line.insn.kind == InstructionKind.Jump) && to - i in 3..9
        }.index
        vm.openCode(vm.code[index - 2].addr)
        vm.codeSelected = vm.code[index].addr
        shoot("check-jump-path") { SessionScreen(vm, onBack = {}) }
    }

    @Test
    fun patchList() {
        val vm = session()
        vm.openShell()
        vm.editing = true
        listOf(0x9, 0x0, 0x9, 0x0, 0xc, 0x3).forEach { nibble ->
            val before = vm.edited.size
            vm.typeNibble(nibble)
            if (vm.pendingNibble == null) waitUntil(5_000) { vm.edited.size > before }
        }
        vm.editing = false
        vm.openPatches()
        waitUntil(5_000) { vm.patches != null }
        check(vm.patches!!.sumOf { it.current.size } == 3) { "patches: ${vm.patches}" }
        shoot("session-patches") { SessionScreen(vm, onBack = {}) }
        vm.revertPatch(null)
        waitUntil(5_000) { vm.patches?.isEmpty() == true && vm.edited.isEmpty() }
    }

    /** A shell that keeps opening a file, logged and then paused. */
    private fun loggedCalls(): SessionViewModel {
        target.destroyForcibly()
        target = ProcessBuilder("sh", "-c", "while :; do read line < /proc/sys/kernel/ostype; done").start()
        targetPid = (Process::class.java.getMethod("pid").invoke(target) as Long).toInt()
        Thread.sleep(150)
        val vm = SessionViewModel(client, scope, targetPid, "sh", "sh -c while :; do read line < /proc/sys/kernel/ostype; done")
        waitUntil(5_000) { vm.regions.isNotEmpty() }
        vm.tab = SessionTab.Registers
        vm.attach()
        waitUntil(5_000) { vm.registers != null && !vm.busy }
        vm.traceCalls(true)
        waitUntil(5_000) { vm.tracing }
        vm.resume()
        // Pausing is refused while the resume is still being answered.
        waitUntil(10_000) { vm.calls.size > 40 && !vm.busy }
        vm.pause()
        waitUntil(10_000) { vm.target == TargetState.Stopped && vm.registers != null && !vm.busy }
        vm.traceCalls(false)
        waitUntil(5_000) { !vm.tracing }
        check(vm.calls.any { it.name == "openat" && it.path == "/proc/sys/kernel/ostype" }) { "calls: ${vm.calls.take(8)}" }
        vm.threadView = ThreadView.Syscalls
        return vm
    }

    @Test
    fun systemCalls() {
        val vm = loggedCalls()
        shoot("session-syscalls") { SessionScreen(vm, onBack = {}) }
    }

    @Test
    @Config(qualifiers = "w320dp-h640dp-320dpi")
    fun systemCallsOnANarrowScreen() {
        val vm = loggedCalls()
        shoot("check-narrow-syscalls") {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale = 1.15f)) {
                SessionScreen(vm, onBack = {})
            }
        }
    }

    /** A listing with the user's own names and remarks in it. */
    @Test
    fun labelsAndComments() {
        val (vm, _) = annotated()
        shoot("session-notes") { SessionScreen(vm, onBack = {}) }
    }

    @Test
    fun noteEditor() {
        val (vm, line) = annotated()
        vm.editNote(line, NoteField.Label)
        shoot("check-note-editor") { SessionScreen(vm, onBack = {}) }
    }

    private fun annotated(): Pair<SessionViewModel, ULong> {
        val vm = session()
        vm.tab = SessionTab.Code
        vm.codeInput = "malloc"
        vm.submitCodeInput()
        waitUntil(20_000) { vm.symbolHits != null }
        val malloc = vm.symbolHits!!.first().addr
        vm.openCode(malloc)
        waitUntil(5_000) { vm.code.isNotEmpty() && !vm.codeLoading }
        vm.codeInput = ""
        val branch = vm.code.first { it.addr > malloc && it.insn.kind == InstructionKind.Branch && it.insn.target != null }
        vm.editNote(branch.insn.target, NoteField.Label)
        vm.noteInput = "slow path"
        vm.submitNote()
        vm.editNote(branch.addr, NoteField.Comment)
        vm.noteInput = "taken when the size is too large for a bin"
        vm.submitNote()
        check(vm.labelAt(branch.insn.target!!) == "slow_path")
        vm.codeSelected = branch.addr
        return vm to branch.addr
    }

    @Test
    fun threadsAndRegisters() {
        val vm = session()
        vm.tab = SessionTab.Registers
        vm.attach()
        waitUntil(5_000) { vm.registers != null && !vm.busy }
        vm.step()
        waitUntil(5_000) { vm.lastStop != null && !vm.busy }
        shoot("session-threads") { SessionScreen(vm, onBack = {}) }
        check(vm.target == TargetState.Stopped)
    }

    /** Attaches, then runs to the entry of a libc function the shell keeps calling. */
    private fun stoppedInLibc(): SessionViewModel {
        // A shell that starts programs spends its time in fork and wait,
        // which gives a call stack with names in it.
        target.destroyForcibly()
        target = ProcessBuilder("sh", "-c", "while :; do /bin/true; done").start()
        targetPid = (Process::class.java.getMethod("pid").invoke(target) as Long).toInt()
        Thread.sleep(150)
        val vm = SessionViewModel(client, scope, targetPid, "sh", "sh -c while :; do /bin/true; done")
        waitUntil(5_000) { vm.regions.isNotEmpty() }
        vm.attach()
        waitUntil(5_000) { vm.registers != null && !vm.busy }
        vm.codeInput = "wait4"
        vm.submitCodeInput()
        waitUntil(20_000) { vm.symbolHits != null }
        val wait = vm.symbolHits!!.first { it.name == "wait4" }.addr
        vm.closeSymbolHits()
        vm.codeInput = ""
        vm.runTo(wait)
        waitUntil(10_000) { vm.lastStop != null && vm.registers?.pc == wait && !vm.busy && vm.stackWords.isNotEmpty() }
        return vm
    }

    @Test
    fun callStack() {
        val vm = stoppedInLibc()
        vm.tab = SessionTab.Registers
        vm.threadView = ThreadView.Calls
        check(vm.frames.size > 2) { "expected callers, got ${vm.frames}" }
        shoot("session-calls") { SessionScreen(vm, onBack = {}) }
    }

    @Test
    fun stackWords() {
        val vm = stoppedInLibc()
        vm.tab = SessionTab.Registers
        vm.threadView = ThreadView.Stack
        shoot("session-stack") { SessionScreen(vm, onBack = {}) }
    }

    @Test
    fun registerEditor() {
        val vm = stoppedInLibc()
        vm.tab = SessionTab.Registers
        val scratch = vm.registers!!.values.first { it.name == "r15" || it.name == "x19" }
        vm.editRegister(scratch.name)
        vm.registerInput = "1f40"
        vm.submitRegister()
        waitUntil(5_000) { !vm.busy && vm.editedRegister == null }
        check(vm.registers!!.values.first { it.name == scratch.name }.value == 0x1f40uL)
        vm.editRegister(scratch.name)
        shoot("session-register-edit") { SessionScreen(vm, onBack = {}) }
    }

    /** Watches the stack slot the next push or call writes, and runs into it. */
    private fun stoppedAtWatchpoint(): Pair<SessionViewModel, ULong> {
        val vm = stoppedInLibc()
        val slot = (vm.registers!!.sp - 8uL) and 7uL.inv()
        vm.toggleWatchpoint(slot)
        waitUntil(5_000) { vm.watchpoints.isNotEmpty() }
        vm.notice = null
        vm.resume()
        waitUntil(10_000) { vm.lastStop?.reason == StopReason.Watchpoint && !vm.busy && !vm.codeLoading }
        check(vm.lastStop!!.addr == slot)
        return vm to slot
    }

    @Test
    fun watchpointHit() {
        val (vm, _) = stoppedAtWatchpoint()
        vm.tab = SessionTab.Code
        shoot("session-watchpoint") { SessionScreen(vm, onBack = {}) }
    }

    @Test
    fun watchedMemory() {
        val (vm, slot) = stoppedAtWatchpoint()
        vm.goTo(slot)
        compose.setContent {
            DroidDbgTheme { Box(Modifier.fillMaxSize().background(Dbg.Ink)) { SessionScreen(vm, onBack = {}) } }
        }
        waitUntil(20_000) { vm.pages.isNotEmpty() }
        compose.waitForIdle()
        compose.onRoot().captureRoboImage("build/screenshots/session-watch-memory.png")
    }

    @Test
    fun codeAtBreakpoint() {
        val vm = codeWithSelection()
        shoot("session-code") { SessionScreen(vm, onBack = {}) }
    }

    /**
     * A small phone with enlarged text: the tightest the layout has to fit.
     * Kept out of the documentation; it exists to be looked at when rows of
     * buttons change.
     */
    @Test
    @Config(qualifiers = "w320dp-h640dp-320dpi")
    fun codeOnANarrowScreen() {
        val vm = codeWithSelection()
        shoot("check-narrow-code") {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale = 1.15f)) {
                SessionScreen(vm, onBack = {})
            }
        }
    }

    private fun codeWithSelection(): SessionViewModel {
        val vm = session()
        vm.tab = SessionTab.Code
        vm.attach()
        waitUntil(5_000) { vm.registers != null && vm.code.isNotEmpty() && !vm.busy }
        // The shell loops, so a breakpoint where it is now is reached again.
        val here = vm.registers!!.pc
        vm.toggleBreakpoint(here)
        waitUntil(5_000) { here in vm.breakpoints }
        repeat(3) {
            vm.step()
            waitUntil(5_000) { !vm.busy }
        }
        vm.resume()
        waitUntil(10_000) {
            vm.lastStop?.reason == StopReason.Breakpoint && !vm.busy && vm.registers?.pc == here &&
                !vm.codeLoading && vm.code.any { it.addr == here }
        }
        // Select an instruction a little further on, to show what can be done with one.
        val after = vm.code.dropWhile { it.addr != here }.take(9)
        vm.codeSelected = (after.drop(1).firstOrNull { it.insn.kind != InstructionKind.Other } ?: after[3]).addr
        return vm
    }

    @Test
    fun codeSymbolSearch() {
        val vm = session()
        vm.tab = SessionTab.Code
        vm.codeInput = "malloc"
        vm.submitCodeInput()
        waitUntil(20_000) { vm.symbolHits != null }
        shoot("session-symbols") { SessionScreen(vm, onBack = {}) }
    }

    /** A library function: code with names, as most of a real app's is. */
    @Test
    fun codeOfAFunction() {
        val vm = session()
        vm.tab = SessionTab.Code
        vm.codeInput = "malloc"
        vm.submitCodeInput()
        waitUntil(20_000) { vm.symbolHits != null }
        val malloc = vm.symbolHits!!.first().addr
        vm.openCode(malloc)
        waitUntil(5_000) { vm.code.isNotEmpty() && !vm.codeLoading }
        vm.codeSelected = vm.code.first { it.addr > malloc && it.insn.kind == InstructionKind.Branch }.addr
        vm.codeInput = ""
        shoot("session-function") { SessionScreen(vm, onBack = {}) }
    }

    @Test
    fun connectStarting() {
        shoot("connect-starting") { ConnectScreen(DaemonState.Starting, onRetry = {}) }
    }

    @Test
    fun connectFailure() {
        shoot("connect-denied") {
            ConnectScreen(
                DaemonState.Failed(FailReason.RootDenied, "The daemon exited before answering."),
                onRetry = {},
            )
        }
    }
}
