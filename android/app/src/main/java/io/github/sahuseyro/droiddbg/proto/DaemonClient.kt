package io.github.sahuseyro.droiddbg.proto

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/** The daemon answered a request with an error. */
class DaemonException(val code: String, message: String) : Exception(message)

/** The connection to the daemon is gone. */
class ConnectionClosedException : IOException("connection to the daemon closed")

class Answer(val reply: Reply, val payload: ByteArray)

/**
 * Speaks the DroidDbg protocol over a pair of streams: the stdio pipes of
 * the daemon the app started, or anything else that carries bytes.
 *
 * Requests may be issued concurrently; responses are matched by id and
 * unsolicited events are published on [events].
 */
class DaemonClient(
    private val input: InputStream,
    private val output: OutputStream,
    scope: CoroutineScope,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : Closeable {
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }
    private val nextId = AtomicLong(1)
    private val pending = ConcurrentHashMap<Long, CompletableDeferred<Answer>>()
    private val writeLock = Mutex()

    private val _events = MutableSharedFlow<Event>(extraBufferCapacity = 64)
    val events: SharedFlow<Event> = _events.asSharedFlow()

    private val _closed = MutableStateFlow(false)
    /** Becomes true once the daemon is unreachable; it never recovers. */
    val closed: StateFlow<Boolean> = _closed.asStateFlow()

    init {
        scope.launch(io) {
            try {
                while (true) {
                    val frame = input.readFrame() ?: break
                    route(frame)
                }
            } catch (_: IOException) {
                // Handled below: every outcome of this loop means "closed".
            } finally {
                shutdown()
            }
        }
    }

    private suspend fun route(frame: Frame) {
        val message = json.parseToJsonElement(frame.json.decodeToString()).jsonObject
        if ("event" in message) {
            // An event of a kind this build does not know is passed over.
            val event = try {
                json.decodeFromJsonElement<Event>(message)
            } catch (e: SerializationException) {
                return
            }
            _events.emit(event)
            return
        }
        val id = message["id"]?.jsonPrimitive?.long ?: return
        val waiter = pending.remove(id) ?: return
        val error = message["error"]?.takeIf { it is JsonObject }
        val result = message["result"]?.takeIf { it is JsonObject }
        when {
            error != null -> {
                val info = json.decodeFromJsonElement<ErrorInfo>(error)
                waiter.completeExceptionally(DaemonException(info.code, info.message))
            }
            result != null -> {
                val reply = try {
                    json.decodeFromJsonElement<Reply>(result)
                } catch (e: SerializationException) {
                    waiter.completeExceptionally(IOException("the daemon answered in a way this app does not know"))
                    return
                }
                waiter.complete(Answer(reply, frame.payload))
            }
            else -> waiter.completeExceptionally(IOException("response without result or error"))
        }
    }

    /** Sends [command] and suspends until the daemon answers. */
    suspend fun call(command: Command, payload: ByteArray = EMPTY): Answer {
        val id = nextId.getAndIncrement()
        val waiter = CompletableDeferred<Answer>()
        pending[id] = waiter
        try {
            if (_closed.value) throw ConnectionClosedException()
            val encoded = json.encodeToJsonElement(Command.serializer(), command).jsonObject
            val request = JsonObject(encoded + ("id" to JsonPrimitive(id)))
            writeLock.withLock {
                withContext(io) {
                    try {
                        output.writeFrame(request.toString().encodeToByteArray(), payload)
                    } catch (e: IOException) {
                        shutdown()
                        throw ConnectionClosedException()
                    }
                }
            }
            return waiter.await()
        } finally {
            pending.remove(id)
        }
    }

    /** [call] for the common case where exactly one reply type is valid. */
    suspend inline fun <reified T : Reply> request(command: Command, payload: ByteArray = EMPTY): T {
        val answer = call(command, payload)
        return answer.reply as? T ?: throw IOException("unexpected reply ${answer.reply}")
    }

    private fun shutdown() {
        _closed.value = true
        pending.keys.toList().forEach { id ->
            pending.remove(id)?.completeExceptionally(ConnectionClosedException())
        }
    }

    override fun close() {
        // Closing the daemon's stdin is what tells it to exit.
        runCatching { output.close() }
        runCatching { input.close() }
        shutdown()
    }

    companion object {
        val EMPTY = ByteArray(0)
    }
}
