package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.ui.graphics.Color
import io.github.sahuseyro.droiddbg.proto.FoundString
import io.github.sahuseyro.droiddbg.proto.ScanFilter
import io.github.sahuseyro.droiddbg.ui.ButtonStyle
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.ui.Button
import io.github.sahuseyro.droiddbg.ui.Chip
import io.github.sahuseyro.droiddbg.ui.PatternKind
import io.github.sahuseyro.droiddbg.ui.TextInput
import io.github.sahuseyro.droiddbg.ui.formatSize
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.permsColor
import io.github.sahuseyro.droiddbg.ui.rememberEntrance
import io.github.sahuseyro.droiddbg.ui.rise
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import java.util.Locale

private const val CELLS = 32

@Composable
fun SearchTab(vm: SessionViewModel, modifier: Modifier = Modifier) {
    val mode = vm.searchMode
    val hits = vm.searchHits
    val values = vm.valueSearch
    val strings = vm.strings
    val entrance = rememberEntrance(mode, hits, values, strings)
    LazyColumn(modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = DockClearance)) {
        item(key = "form") { SearchForm(vm) }
        item(key = "progress") { ScanStrip(vm) }
        val error = vm.searchError
        when {
            error != null -> item(key = "error") { Message("Search failed", error) }
            vm.searching -> {}
            mode == SearchMode.Number -> when {
                values == null -> item(key = "intro") {
                    Message(
                        "Find where a number is kept",
                        "Search for the value it has now. Let it change in the program, then keep only the places " +
                            "that changed the same way. A few rounds leave the one that matters.",
                    )
                }
                else -> {
                    item(key = "refine") { RefineBar(vm, values) }
                    itemsIndexed(values.hits, key = { _, hit -> hit.addr.toLong() }) { index, hit ->
                        val location = vm.locate(hit.addr)
                        HitRow(
                            addr = hit.addr.hex(),
                            where = location?.let { "${it.name} +0x${it.offset.toString(16)}" } ?: "not mapped",
                            perms = location?.region?.perms ?: "",
                            bytes = hit.value,
                            bytesColor = Dbg.CopperLight,
                            onClick = { vm.goTo(hit.addr) },
                            modifier = Modifier.rise(entrance, hit.addr.toLong(), index),
                        )
                    }
                    if (values.count > values.hits.size) {
                        item(key = "more") { Footnote("${values.count - values.hits.size} more places are not listed. Narrow the search down to see them.") }
                    }
                }
            }
            mode == SearchMode.Strings -> when {
                strings == null -> item(key = "intro") {
                    Message(
                        "List the text in memory",
                        "Finds UTF-8 and UTF-16 strings that contain what you type, in the files you name or in all " +
                            "of memory. From a string, References leads to the code that uses it.",
                    )
                }
                strings.isEmpty() -> item(key = "none") { Message("No string found", "Nothing in the searched memory contains that text.") }
                else -> {
                    itemsIndexed(strings, key = { _, s -> s.addr.toLong() }) { index, found ->
                        StringRow(vm, found, Modifier.rise(entrance, found.addr.toLong(), index))
                    }
                    if (vm.stringsTruncated) {
                        item(key = "more") { Footnote("Showing the first ${strings.size} strings. Type more of the text to narrow them.") }
                    }
                }
            }
            hits == null -> item(key = "intro") {
                if (mode == SearchMode.Hex) {
                    Message(
                        "Find bytes in memory",
                        "Every place the bytes occur is listed. Write ?? for a byte that may be anything: with the " +
                            "addresses inside its instructions left open, a function is found again in another " +
                            "build of the program. Code is not writable, so switch that off to look for it.",
                    )
                } else {
                    Message(
                        "Find a text in memory",
                        "Every place the exact text occurs is listed. Writable regions hold what changes; " +
                            "code and read-only data rarely do.",
                    )
                }
            }
            hits.isEmpty() -> item(key = "none") {
                Message(
                    "No match",
                    if (vm.searchPattern?.exact == false) {
                        "Nothing in the searched memory fits. A signature that is too exact misses other builds: " +
                            "leave open every byte that holds an address or an offset."
                    } else {
                        "The pattern does not occur in the searched memory."
                    },
                )
            }
            else -> {
                val preview = vm.searchPattern?.preview(4) ?: ""
                itemsIndexed(hits, key = { _, hit -> hit.addr.toLong() }) { index, hit ->
                    val location = vm.locate(hit.addr)
                    HitRow(
                        addr = hit.addr.hex(),
                        where = location?.let { "${it.name} +0x${it.offset.toString(16)}" } ?: "not mapped",
                        perms = hit.region?.perms ?: "",
                        bytes = preview,
                        onClick = { vm.goTo(hit.addr) },
                        modifier = Modifier.rise(entrance, hit.addr.toLong(), index),
                    )
                }
                if (vm.searchTruncated) {
                    item(key = "more") { Footnote("Showing the first ${hits.size} matches. Search for a longer pattern to narrow them.") }
                }
            }
        }
    }
}

@Composable
private fun Footnote(text: String) {
    Text(text, style = Dbg.Caption, modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp))
}

/** The ways to narrow a number search down, once the value has changed. */
@Composable
private fun RefineBar(vm: SessionViewModel, search: ValueSearch) {
    Column(Modifier.padding(top = 2.dp, bottom = 6.dp)) {
        Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                when (search.count) {
                    0L -> "Nothing left"
                    1L -> "One place left"
                    else -> "Keep the places whose value is now"
                },
                style = Dbg.Small,
                color = if (search.count == 1L) Dbg.CopperLight else Dbg.TextDim,
                modifier = Modifier.weight(1f),
            )
            Text("round ${search.rounds}", style = Dbg.DataTiny)
        }
        if (search.count > 1L) {
            Row(
                Modifier.horizontalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, top = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                listOf(ScanFilter.Changed, ScanFilter.Unchanged, ScanFilter.Increased, ScanFilter.Decreased, ScanFilter.Equal).forEach { filter ->
                    Button(
                        filter.label,
                        onClick = { vm.refineValues(filter) },
                        style = ButtonStyle.Soft,
                        height = 36.dp,
                    )
                }
            }
        } else if (search.count == 0L) {
            Text(
                "No place passed. Search again for the value it has now.",
                style = Dbg.Caption,
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 4.dp),
            )
        } else {
            Text(
                "Open it to edit the value, or watch it there to find the code that changes it.",
                style = Dbg.Caption,
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 4.dp),
            )
        }
    }
}

@Composable
private fun StringRow(vm: SessionViewModel, found: FoundString, modifier: Modifier) {
    val location = vm.locate(found.addr)
    Row(
        modifier
            .fillMaxWidth()
            .clickable { vm.goTo(found.addr) }
            .padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(found.text, style = Dbg.Data, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Row(Modifier.padding(top = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(found.addr.hex(), style = Dbg.DataTiny, color = Dbg.Address)
                Spacer(Modifier.width(8.dp))
                Text(
                    location?.let { "${it.name} +0x${it.offset.toString(16)}" } ?: "not mapped",
                    style = Dbg.DataTiny,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (found.wide) {
                    Spacer(Modifier.width(8.dp))
                    Text("UTF-16", style = Dbg.DataTiny, color = Dbg.Stack)
                }
            }
        }
        Spacer(Modifier.width(8.dp))
        Button("Refs", onClick = { vm.findReferences(found.addr) }, style = ButtonStyle.Soft, height = 34.dp)
    }
}

@Composable
private fun SearchForm(vm: SessionViewModel) {
    Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 14.dp)) {
        val mode = vm.searchMode
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            SearchMode.entries.forEach { option ->
                Chip(
                    label = option.label,
                    selected = option == mode,
                    onClick = { vm.searchMode = option },
                    shape = RoundedCornerShape(10.dp),
                    horizontalPadding = 0.dp,
                    modifier = Modifier.weight(1f),
                )
            }
        }
        // What only one kind of search asks: the number's type, or the files to read.
        AnimatedContent(
            mode == SearchMode.Number,
            transitionSpec = { (fadeIn(tween(180)) + expandVertically(tween(220))) togetherWith (fadeOut(tween(100)) + shrinkVertically(tween(180))) },
            label = "searchExtra",
        ) { number ->
            when (number) {
                true -> Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(PatternKind.Int32, PatternKind.Int64, PatternKind.Float, PatternKind.Double).forEach { kind ->
                        Chip(
                            label = kind.label,
                            selected = kind == vm.numberKind,
                            onClick = { vm.numberKind = kind },
                            mono = true,
                            shape = RoundedCornerShape(10.dp),
                            horizontalPadding = 0.dp,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
                // Bytes, a text and strings can be looked for in one file alone.
                false -> TextInput(
                    value = vm.stringsModule,
                    onValueChange = { vm.stringsModule = it },
                    placeholder = "all memory, or part of a file name",
                    label = "In",
                    mono = true,
                    height = 44.dp,
                    modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                )
            }
        }
        val kind = when (mode) {
            SearchMode.Hex -> PatternKind.Hex
            SearchMode.Number -> vm.numberKind
            else -> PatternKind.Text
        }
        Row(Modifier.padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            TextInput(
                value = vm.searchInput,
                onValueChange = { vm.searchInput = it },
                placeholder = if (mode == SearchMode.Strings) "any text, or part of it" else kind.hint,
                label = if (mode == SearchMode.Strings) "Contains" else kind.field,
                mono = true,
                keyboardType = when (kind) {
                    PatternKind.Int32, PatternKind.Int64 -> KeyboardType.Number
                    PatternKind.Float, PatternKind.Double -> KeyboardType.Decimal
                    else -> KeyboardType.Ascii
                },
                imeAction = ImeAction.Search,
                onSubmit = vm::search,
                height = 48.dp,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            Button(
                label = when {
                    vm.searching -> "Scanning"
                    mode == SearchMode.Number && vm.valueSearch != null -> "New"
                    mode == SearchMode.Strings -> "List"
                    else -> "Search"
                },
                onClick = vm::search,
                // A string search may ask for every string there is.
                enabled = !vm.searching && (mode == SearchMode.Strings || vm.searchInput.isNotBlank()),
            )
        }
        val (count, bytes) = vm.searchScope
        if (mode == SearchMode.Strings) {
            Row(Modifier.fillMaxWidth().padding(top = 4.dp).height(40.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    (if (vm.stringsModule.isBlank()) "All readable memory" else "Matching files") +
                        " · $count regions · ${formatSize(bytes)}",
                    style = Dbg.Caption,
                )
            }
        } else {
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(top = 4.dp)
                    .height(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .clickable(role = Role.Switch) { vm.searchWritableOnly = !vm.searchWritableOnly }
                    .semantics { stateDescription = if (vm.searchWritableOnly) "on" else "off" },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val named = mode != SearchMode.Number && vm.stringsModule.isNotBlank()
                Text(
                    when {
                        named && vm.searchWritableOnly -> "Writable regions of matching files"
                        named -> "Matching files"
                        vm.searchWritableOnly -> "Writable regions only"
                        else -> "All readable regions"
                    } + " · $count regions · ${formatSize(bytes)}",
                    style = Dbg.Caption,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Toggle(vm.searchWritableOnly)
            }
        }
    }
}

@Composable
private fun Toggle(on: Boolean) {
    val track by animateColorAsState(if (on) Dbg.Copper else Dbg.Line, tween(200), label = "track")
    val knob by animateDpAsState(if (on) 18.dp else 2.dp, spring(stiffness = 700f), label = "knob")
    Box(Modifier.width(38.dp).height(22.dp).clip(RoundedCornerShape(11.dp)).background(track)) {
        Box(
            Modifier
                .offset(x = knob, y = 2.dp)
                .size(18.dp)
                .clip(RoundedCornerShape(9.dp))
                .background(if (on) Dbg.Ink else Dbg.TextDim),
        )
    }
}

/**
 * The scan as a row of cells. The daemon answers in one go, so while it
 * works a lit head sweeps the row; when it is done every cell settles.
 */
@Composable
private fun ScanStrip(vm: SessionViewModel) {
    val head = if (vm.searching) {
        val sweep = rememberInfiniteTransition(label = "scan")
        sweep.animateFloat(
            -4f,
            CELLS + 4f,
            infiniteRepeatable(tween(1800, easing = LinearEasing), RepeatMode.Restart),
            label = "head",
        ).value
    } else {
        null
    }
    val found = vm.searchCount
    val done = found != null && !vm.searching
    Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 6.dp)) {
        Row(
            Modifier
                .fillMaxWidth()
                .height(14.dp)
                .semantics { contentDescription = if (vm.searching) "Scanning memory" else "Scan idle" },
            horizontalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            repeat(CELLS) { i ->
                val target = when {
                    head != null -> {
                        val d = head - i
                        when {
                            d in 0f..1.5f -> Dbg.Copper
                            d > 1.5f -> Dbg.CopperDim
                            else -> Dbg.Line
                        }
                    }
                    done -> Dbg.CopperDim
                    else -> Dbg.Line
                }
                val color by animateColorAsState(
                    target,
                    tween(if (head != null) 160 else 300, delayMillis = if (head == null && done) i * 15 else 0),
                    label = "cell",
                )
                Box(Modifier.weight(1f).fillMaxHeight().clip(RoundedCornerShape(2.dp)).background(color))
            }
        }
        Row(Modifier.padding(top = 8.dp, bottom = 6.dp)) {
            Text(
                when {
                    vm.searching -> "Scanning…"
                    done -> "Done in ${"%.2f".format(Locale.ROOT, vm.searchMillis / 1000.0)} s"
                    else -> "Ready"
                },
                style = Dbg.DataSmall,
                modifier = Modifier.weight(1f),
            )
            if (done && found != null) {
                val (one, many) = when (vm.searchMode) {
                    SearchMode.Number -> "place" to "places"
                    SearchMode.Strings -> "string" to "strings"
                    else -> "hit" to "hits"
                }
                val more = when (vm.searchMode) {
                    SearchMode.Number -> vm.valueSearch?.truncated == true
                    SearchMode.Strings -> vm.stringsTruncated
                    else -> vm.searchTruncated
                }
                Text(
                    if (found == 1L) "1 $one" else "$found${if (more) "+" else ""} $many",
                    style = Dbg.DataSmall,
                    color = Dbg.CopperLight,
                )
            }
        }
    }
}

@Composable
private fun Message(title: String, body: String) {
    Column(Modifier.padding(horizontal = 16.dp, vertical = 20.dp)) {
        Text(title, style = Dbg.Heading)
        Spacer(Modifier.height(6.dp))
        Text(body, style = Dbg.Small.copy(fontSize = 14.sp, lineHeight = 20.sp))
    }
}

@Composable
private fun HitRow(
    addr: String,
    where: String,
    perms: String,
    bytes: String,
    onClick: () -> Unit,
    modifier: Modifier,
    bytesColor: Color = Dbg.TextFaint,
) {
    Row(
        modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Row {
                Text(addr, style = Dbg.Data.copy(fontWeight = FontWeight.Medium), modifier = Modifier.weight(1f))
                Text(perms, style = Dbg.DataSmall, color = permsColor(perms))
            }
            Row(Modifier.padding(top = 2.dp)) {
                Text(where, style = Dbg.DataSmall, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                Spacer(Modifier.width(8.dp))
                Text(bytes, style = Dbg.DataSmall, color = bytesColor, maxLines = 1)
            }
        }
        Spacer(Modifier.width(8.dp))
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = Dbg.TextFaint, modifier = Modifier.size(16.dp))
    }
}
