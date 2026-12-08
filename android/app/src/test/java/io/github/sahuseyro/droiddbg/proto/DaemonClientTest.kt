package io.github.sahuseyro.droiddbg.proto

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Runs the Kotlin client against the real Rust daemon in `--stdio` mode,
 * the same transport the app uses on a device. Build the daemon first with
 * `cargo build -p droiddbgd`; the tests are skipped when it is missing.
 */
class DaemonClientTest {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var daemon: Process
    private lateinit var client: DaemonClient
    private var target: Process? = null

    @Before
    fun startDaemon() {
        val binary = File(System.getProperty("droiddbg.daemon") ?: "")
        assumeTrue("host daemon not built: $binary", binary.canExecute())
        daemon = ProcessBuilder(binary.path, "--stdio").redirectError(File("/dev/null")).start()
        client = DaemonClient(daemon.inputStream, daemon.outputStream, scope)
    }

    @After
    fun tearDown() {
        target?.destroyForcibly()
        if (::client.isInitialized) client.close()
        if (::daemon.isInitialized) daemon.destroyForcibly()
        scope.cancel()
    }

    private fun spawnBusyTarget(): Int {
        val process = ProcessBuilder("sh", "-c", "while :; do :; done").start()
        target = process
        Thread.sleep(100)
        return process.pidCompat()
    }

    // Unit tests compile against android.jar, which predates Process.pid().
    private fun Process.pidCompat(): Int =
        (Process::class.java.getMethod("pid").invoke(this) as Long).toInt()

    private fun ownPid(): Int = File("/proc/self").canonicalFile.name.toInt()

    private fun test(block: suspend () -> Unit) = runBlocking { withTimeout(20_000) { block() } }

    @Test
    fun handshakeAndProcessList() = test {
        val hello = client.request<Reply.Hello>(Command.Hello)
        assertEquals(4, hello.protocol)
        assertEquals(daemon.pidCompat(), hello.pid)

        val me = ownPid()
        val processes = client.request<Reply.Processes>(Command.ListProcesses).processes
        assertTrue(processes.any { it.pid == me })
    }

    @Test
    fun memoryMapReadWriteAndSearch() = test {
        val pid = spawnBusyTarget()
        val regions = client.request<Reply.Maps>(Command.Maps(pid)).regions
        val stack = regions.first { it.path == "[stack]" }
        assertTrue(stack.readable && stack.writable && !stack.executable)

        // Write a marker into unused stack space, read it back, find it.
        val marker = "DroidDbg-kotlin-client".encodeToByteArray()
        val addr = stack.start + 64u
        assertEquals(marker.size, client.request<Reply.Written>(Command.WriteMem(pid, addr), marker).len)

        val read = client.call(Command.ReadMem(pid, addr, marker.size))
        assertEquals(Reply.Data(addr), read.reply)
        assertTrue(marker.contentEquals(read.payload))

        val found = client.request<Reply.Matches>(Command.Scan(pid, writableOnly = true), marker)
        assertTrue(addr in found.addrs)
        assertFalse(found.truncated)
    }

    @Test
    fun errorsCarryTheDaemonsCode() = test {
        val pid = spawnBusyTarget()
        try {
            client.call(Command.ReadMem(pid, 0x10u, 8))
            fail("reading an unmapped address must fail")
        } catch (e: DaemonException) {
            assertEquals(ErrorCodes.MEMORY_FAULT, e.code)
        }
        try {
            client.call(Command.Regs(pid, pid))
            fail("registers need an attached session")
        } catch (e: DaemonException) {
            assertEquals(ErrorCodes.NOT_ATTACHED, e.code)
        }
    }

    @Test
    fun debugSessionWithEvents() = test {
        val pid = spawnBusyTarget()
        val threads = client.request<Reply.Threads>(Command.Attach(pid)).threads
        assertEquals(listOf(pid), threads.map { it.tid })
        assertTrue(threads.single().stopped)

        val regs = client.request<Reply.Regs>(Command.Regs(pid, pid)).regs
        assertNotEquals(0uL, regs.pc)
        assertTrue(regs.values.any { it.value == regs.pc })

        val stop = client.request<Reply.Stopped>(Command.Step(pid, pid)).stop
        assertEquals(StopReason.Trap, stop.reason)

        client.request<Reply.Done>(Command.Continue(pid))
        val exited = scope.async { client.events.first() }
        target!!.destroyForcibly()
        assertEquals(Event.Exited(pid, ExitStatus("signal", 9)), exited.await())
    }

    @Test
    fun concurrentRequestsAreMatchedById() = test {
        val pid = spawnBusyTarget()
        val stack = client.request<Reply.Maps>(Command.Maps(pid)).regions.first { it.path == "[stack]" }
        val answers = (0 until 32).map { i ->
            val addr = stack.start + (i * 16).toULong()
            scope.async { addr to client.request<Reply.Data>(Command.ReadMem(pid, addr, 16)).addr }
        }
        answers.forEach { deferred ->
            val (asked, answered) = deferred.await()
            assertEquals(asked, answered)
        }
    }

    @Test
    fun closingTheClientStopsTheDaemon() = test {
        client.request<Reply.Hello>(Command.Hello)
        client.close()
        assertTrue(daemon.waitFor(5, TimeUnit.SECONDS))
        assertTrue(client.closed.value)
        try {
            client.call(Command.Hello)
            fail("calls on a closed client must fail")
        } catch (_: ConnectionClosedException) {
        }
    }
}
