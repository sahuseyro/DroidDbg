package io.github.sahuseyro.droiddbg.proto

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

// Frame layout, shared with crates/proto/src/frame.rs:
// [u32 LE json_len][u32 LE payload_len][json][payload]

const val MAX_JSON_LEN = 4 * 1024 * 1024
const val MAX_PAYLOAD_LEN = 64 * 1024 * 1024

class Frame(val json: ByteArray, val payload: ByteArray)

fun OutputStream.writeFrame(json: ByteArray, payload: ByteArray) {
    val buffer = ByteArray(8 + json.size + payload.size)
    putIntLe(buffer, 0, json.size)
    putIntLe(buffer, 4, payload.size)
    json.copyInto(buffer, 8)
    payload.copyInto(buffer, 8 + json.size)
    write(buffer)
    flush()
}

/** Reads one frame, or returns null on a clean end of stream. */
fun InputStream.readFrame(): Frame? {
    val header = ByteArray(8)
    if (!readFully(header, eofAllowed = true)) return null
    val jsonLen = getIntLe(header, 0)
    val payloadLen = getIntLe(header, 4)
    if (jsonLen !in 0..MAX_JSON_LEN || payloadLen !in 0..MAX_PAYLOAD_LEN) {
        throw IOException("frame too large: json=$jsonLen payload=$payloadLen")
    }
    val json = ByteArray(jsonLen)
    readFully(json, eofAllowed = false)
    val payload = ByteArray(payloadLen)
    readFully(payload, eofAllowed = false)
    return Frame(json, payload)
}

private fun InputStream.readFully(buffer: ByteArray, eofAllowed: Boolean): Boolean {
    var done = 0
    while (done < buffer.size) {
        val n = read(buffer, done, buffer.size - done)
        if (n < 0) {
            if (done == 0 && eofAllowed) return false
            throw EOFException("stream ended inside a frame")
        }
        done += n
    }
    return true
}

private fun putIntLe(buffer: ByteArray, offset: Int, value: Int) {
    for (i in 0..3) buffer[offset + i] = (value ushr (8 * i)).toByte()
}

private fun getIntLe(buffer: ByteArray, offset: Int): Int =
    (0..3).fold(0) { acc, i -> acc or ((buffer[offset + i].toInt() and 0xFF) shl (8 * i)) }
