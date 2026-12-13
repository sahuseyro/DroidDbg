package io.github.sahuseyro.droiddbg.ui

import androidx.annotation.StringRes
import androidx.compose.ui.graphics.Color
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.proto.MapRegion
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import kotlin.math.ln
import kotlin.math.sqrt

/** What a region holds, as far as its permissions and name tell. */
enum class MemoryKind(@StringRes val labelRes: Int, val color: Color) {
    Code(R.string.kind_code, Dbg.Code),
    Data(R.string.kind_data, Dbg.Copper),
    Heap(R.string.kind_heap, Dbg.Heap),
    Stack(R.string.kind_stack, Dbg.Stack),
    Other(R.string.kind_other, Dbg.OtherMemory),
}

private val HeapMarkers = listOf("malloc", "scudo", "jemalloc", "dalvik", "heap", "gralloc")

fun MapRegion.kind(): MemoryKind = when {
    path.startsWith("[stack") || path.startsWith("[anon:stack") -> MemoryKind.Stack
    executable -> MemoryKind.Code
    path.startsWith("[") && HeapMarkers.any { path.contains(it, ignoreCase = true) } -> MemoryKind.Heap
    path.startsWith("/") -> MemoryKind.Data
    else -> MemoryKind.Other
}

/** Short name of a region: the file name, the kernel's name, or "anonymous". */
fun MapRegion.shortName(): String = when {
    path.isEmpty() -> "anonymous"
    path.startsWith("/") -> path.substringAfterLast('/')
    else -> path
}

/** An address placed in the map: which region, and how far into its module. */
data class Location(val region: MapRegion, val name: String, val offset: ULong) {
    val label: String get() = "$name+0x${offset.toString(16)}"
}

/**
 * Answers "where does this address point?" for a sorted memory map.
 * Offsets are from the module's load base, the lowest mapping of the same
 * file, which is how `libc.so+0x…` is usually written.
 */
class AddressBook(val regions: List<MapRegion>) {
    private val bases: Map<String, ULong> = buildMap {
        for (region in regions) {
            if (region.path.isNotEmpty() && region.path !in this) put(region.path, region.start)
        }
    }

    fun regionAt(addr: ULong): MapRegion? {
        val index = regions.binarySearch { region ->
            when {
                addr < region.start -> 1
                addr >= region.end -> -1
                else -> 0
            }
        }
        return regions.getOrNull(index)
    }

    fun locate(addr: ULong): Location? {
        val region = regionAt(addr) ?: return null
        val base = if (region.path.isEmpty()) region.start else bases[region.path] ?: region.start
        return Location(region, region.shortName(), addr - base)
    }

    companion object {
        val Empty = AddressBook(emptyList())
    }
}

/** One file, or one kind of anonymous memory, with all its regions. */
data class Module(
    val path: String,
    val name: String,
    val detail: UiText,
    val regions: List<MapRegion>,
) {
    val start: ULong get() = regions.first().start
    val size: ULong = regions.fold(0uL) { sum, r -> sum + r.size }

    /** Bytes per kind, in map order, for the small composition bar. */
    val parts: List<Pair<MemoryKind, ULong>> = buildList {
        for (region in regions) {
            val kind = region.kind()
            val last = lastOrNull()
            if (last != null && last.first == kind) set(lastIndex, kind to last.second + region.size)
            else add(kind to region.size)
        }
    }

    fun matches(needle: String): Boolean {
        if (needle.isEmpty()) return true
        if (path.contains(needle, ignoreCase = true)) return true
        val addr = parseAddress(needle)
        if (needle.length >= 4 && addr != null && regions.any { addr in it }) return true
        return regions.any { it.perms == needle }
    }
}

/** Groups a memory map by backing file, in the order modules first appear. */
fun groupModules(regions: List<MapRegion>): List<Module> {
    val groups = LinkedHashMap<String, MutableList<MapRegion>>()
    for (region in regions) groups.getOrPut(region.path) { ArrayList() } += region
    return groups.map { (path, list) ->
        val detail = when {
            path.startsWith("/") -> UiText.Plain(path.substringBeforeLast('/').ifEmpty { "/" })
            path.isEmpty() -> UiText.of(R.string.module_no_file, list.size)
            path.startsWith("[stack") -> UiText.of(R.string.module_main_stack)
            path.startsWith("[anon:") -> UiText.of(R.string.module_named_anonymous)
            else -> UiText.of(R.string.module_kernel)
        }
        Module(path, list.first().shortName(), detail, list)
    }
}

data class StripSegment(val weight: Float, val height: Float, val kind: MemoryKind)

/**
 * Condenses the whole map into [count] bars in address order. Widths and
 * heights follow the bytes in each bar on a compressed scale, or one huge
 * heap would leave nothing else visible.
 */
fun addressStrip(regions: List<MapRegion>, count: Int = 28): List<StripSegment> {
    if (regions.isEmpty()) return emptyList()
    val per = (regions.size + count - 1) / count
    val chunks = regions.chunked(per)
    val bytes = chunks.map { chunk -> chunk.fold(0.0) { s, r -> s + r.size.toDouble() } }
    val maxLog = bytes.maxOf { ln(it + 1.0) }.coerceAtLeast(1.0)
    return chunks.mapIndexed { i, chunk ->
        val kind = chunk.groupBy { it.kind() }
            .maxBy { (_, list) -> list.fold(0.0) { s, r -> s + r.size.toDouble() } }.key
        StripSegment(
            weight = sqrt(bytes[i]).toFloat().coerceAtLeast(1f),
            height = (0.35 + 0.65 * ln(bytes[i] + 1.0) / maxLog).toFloat(),
            kind = kind,
        )
    }
}

/** Total bytes per kind, for the legend under the strip. */
fun bytesByKind(regions: List<MapRegion>): Map<MemoryKind, ULong> {
    val totals = MemoryKind.entries.associateWith { 0uL }.toMutableMap()
    for (region in regions) totals[region.kind()] = totals.getValue(region.kind()) + region.size
    return totals
}
