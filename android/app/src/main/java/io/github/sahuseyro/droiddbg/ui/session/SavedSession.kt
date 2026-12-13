package io.github.sahuseyro.droiddbg.ui.session

import io.github.sahuseyro.droiddbg.proto.BreakRule
import io.github.sahuseyro.droiddbg.proto.MapRegion
import io.github.sahuseyro.droiddbg.proto.WatchAccess
import io.github.sahuseyro.droiddbg.ui.AddressBook
import kotlinx.serialization.Serializable

/**
 * A place in a file, which stays the same from one run of a program to the
 * next while its address in memory does not: the file and the offset in it.
 * [code] says the place was in code, for a file that is mapped more than
 * once over the same bytes, as an app's APK is.
 */
@Serializable
data class Place(val path: String, val offset: ULong, val code: Boolean = false)

@Serializable
data class SavedBreakpoint(val place: Place, val rule: BreakRule = BreakRule())

@Serializable
data class SavedWatchpoint(val place: Place, val len: Int, val access: WatchAccess)

/** A change to memory: the bytes the file had there, and those put in their place, in hex. */
@Serializable
data class SavedPatch(val place: Place, val original: String, val current: String)

/**
 * What the user had set in a program when they last left it, set again the
 * next time they attach to it.
 */
@Serializable
data class SavedSession(
    val breakpoints: List<SavedBreakpoint> = emptyList(),
    val watchpoints: List<SavedWatchpoint> = emptyList(),
    val patches: List<SavedPatch> = emptyList(),
) {
    val isEmpty: Boolean get() = breakpoints.isEmpty() && watchpoints.isEmpty() && patches.isEmpty()
    val size: Int get() = breakpoints.size + watchpoints.size + patches.size

    companion object {
        val Empty = SavedSession()
    }
}

/** Where [addr] is in its file, or null in memory that belongs to no file. */
fun AddressBook.placeOf(addr: ULong): Place? {
    val region = regionAt(addr) ?: return null
    if (!region.path.startsWith("/")) return null
    return Place(region.path, region.offset + (addr - region.start), region.executable)
}

/**
 * Where [place] is in memory now, or null while its file is not loaded.
 *
 * A file found under another folder counts if no other file of its name is
 * loaded: an app's files move to a new folder each time it is installed.
 */
fun AddressBook.addressOf(place: Place): ULong? {
    var files = regions.filter { it.path == place.path }
    if (files.isEmpty()) {
        val name = place.path.substringAfterLast('/')
        files = regions.filter { it.path.startsWith("/") && it.path.substringAfterLast('/') == name }
        if (files.mapTo(HashSet()) { it.path }.size != 1) return null
    }
    val holding = files.filter { place.offset >= it.offset && place.offset - it.offset < it.size }
    val region: MapRegion = holding.firstOrNull { it.executable == place.code } ?: holding.firstOrNull() ?: return null
    return region.start + (place.offset - region.offset)
}

/** "1 patch", "3 patches"; null for none. */
fun counted(count: Int, one: String, many: String = "${one}s"): String? = when (count) {
    0 -> null
    1 -> "1 $one"
    else -> "$count $many"
}

fun ByteArray.toHexString(): String = joinToString("") { "%02x".format(it.toInt() and 0xFF) }

fun String.hexBytes(): ByteArray? {
    if (length % 2 != 0) return null
    return ByteArray(length / 2) { i -> substring(i * 2, i * 2 + 2).toIntOrNull(16)?.toByte() ?: return null }
}
