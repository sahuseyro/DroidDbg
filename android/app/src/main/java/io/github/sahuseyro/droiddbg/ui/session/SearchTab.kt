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
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.ui.Button
import io.github.sahuseyro.droiddbg.ui.Chip
import io.github.sahuseyro.droiddbg.ui.PatternKind
import io.github.sahuseyro.droiddbg.ui.TextInput
import io.github.sahuseyro.droiddbg.ui.formatSize
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.permsColor
import io.github.sahuseyro.droiddbg.ui.rememberEntrance
import io.github.sahuseyro.droiddbg.ui.resolve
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
            error != null -> item(key = "error") { Message(stringResource(R.string.search_failed), error.resolve()) }
            vm.searching -> {}
            mode == SearchMode.Number -> when {
                values == null -> item(key = "intro") {
                    Message(stringResource(R.string.number_intro), stringResource(R.string.number_intro_body))
                }
                else -> {
                    item(key = "refine") { RefineBar(vm, values) }
                    itemsIndexed(values.hits, key = { _, hit -> hit.addr.toLong() }) { index, hit ->
                        val location = vm.locate(hit.addr)
                        HitRow(
                            addr = hit.addr.hex(),
                            where = location?.let { "${it.name} +0x${it.offset.toString(16)}" } ?: stringResource(R.string.not_mapped),
                            perms = location?.region?.perms ?: "",
                            bytes = hit.value,
                            bytesColor = Dbg.CopperLight,
                            onClick = { vm.goTo(hit.addr) },
                            modifier = Modifier.rise(entrance, hit.addr.toLong(), index),
                        )
                    }
                    if (values.count > values.hits.size) {
                        item(key = "more") { Footnote(stringResource(R.string.number_more, values.count - values.hits.size)) }
                    }
                }
            }
            mode == SearchMode.Strings -> when {
                strings == null -> item(key = "intro") {
                    Message(stringResource(R.string.strings_intro), stringResource(R.string.strings_intro_body))
                }
                strings.isEmpty() -> item(key = "none") {
                    Message(stringResource(R.string.strings_none), stringResource(R.string.strings_none_body))
                }
                else -> {
                    itemsIndexed(strings, key = { _, s -> s.addr.toLong() }) { index, found ->
                        StringRow(vm, found, Modifier.rise(entrance, found.addr.toLong(), index))
                    }
                    if (vm.stringsTruncated) {
                        item(key = "more") { Footnote(stringResource(R.string.strings_more, strings.size)) }
                    }
                }
            }
            hits == null -> item(key = "intro") {
                if (mode == SearchMode.Hex) {
                    Message(stringResource(R.string.hex_intro), stringResource(R.string.hex_intro_body))
                } else {
                    Message(stringResource(R.string.text_intro), stringResource(R.string.text_intro_body))
                }
            }
            hits.isEmpty() -> item(key = "none") {
                Message(
                    stringResource(R.string.no_match),
                    stringResource(if (vm.searchPattern?.exact == false) R.string.no_match_signature_body else R.string.no_match_body),
                )
            }
            else -> {
                val preview = vm.searchPattern?.preview(4) ?: ""
                itemsIndexed(hits, key = { _, hit -> hit.addr.toLong() }) { index, hit ->
                    val location = vm.locate(hit.addr)
                    HitRow(
                        addr = hit.addr.hex(),
                        where = location?.let { "${it.name} +0x${it.offset.toString(16)}" } ?: stringResource(R.string.not_mapped),
                        perms = hit.region?.perms ?: "",
                        bytes = preview,
                        onClick = { vm.goTo(hit.addr) },
                        modifier = Modifier.rise(entrance, hit.addr.toLong(), index),
                    )
                }
                if (vm.searchTruncated) {
                    item(key = "more") { Footnote(stringResource(R.string.matches_more, hits.size)) }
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
                stringResource(
                    when (search.count) {
                        0L -> R.string.refine_nothing_left
                        1L -> R.string.refine_one_left
                        else -> R.string.refine_keep
                    },
                ),
                style = Dbg.Small,
                color = if (search.count == 1L) Dbg.CopperLight else Dbg.TextDim,
                modifier = Modifier.weight(1f),
            )
            Text(stringResource(R.string.refine_round, search.rounds), style = Dbg.DataTiny)
        }
        if (search.count > 1L) {
            Row(
                Modifier.horizontalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, top = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                listOf(ScanFilter.Changed, ScanFilter.Unchanged, ScanFilter.Increased, ScanFilter.Decreased, ScanFilter.Equal).forEach { filter ->
                    Button(
                        stringResource(filter.labelRes),
                        onClick = { vm.refineValues(filter) },
                        style = ButtonStyle.Soft,
                        height = 36.dp,
                    )
                }
            }
        } else if (search.count == 0L) {
            Text(
                stringResource(R.string.refine_none_passed),
                style = Dbg.Caption,
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 4.dp),
            )
        } else {
            Text(
                stringResource(R.string.refine_one_body),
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
                    location?.let { "${it.name} +0x${it.offset.toString(16)}" } ?: stringResource(R.string.not_mapped),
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
        Button(stringResource(R.string.refs), onClick = { vm.findReferences(found.addr) }, style = ButtonStyle.Soft, height = 34.dp)
    }
}

@Composable
private fun SearchForm(vm: SessionViewModel) {
    Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 14.dp)) {
        val mode = vm.searchMode
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            SearchMode.entries.forEach { option ->
                Chip(
                    label = stringResource(option.labelRes),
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
                            label = stringResource(kind.labelRes),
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
                    placeholder = stringResource(R.string.search_in_hint),
                    label = stringResource(R.string.search_in),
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
                placeholder = stringResource(if (mode == SearchMode.Strings) R.string.search_contains_hint else kind.hintRes),
                label = stringResource(if (mode == SearchMode.Strings) R.string.search_contains else kind.fieldRes),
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
                label = stringResource(
                    when {
                        vm.searching -> R.string.search_scanning_button
                        mode == SearchMode.Number && vm.valueSearch != null -> R.string.search_new
                        mode == SearchMode.Strings -> R.string.search_list
                        else -> R.string.search
                    },
                ),
                onClick = vm::search,
                // A string search may ask for every string there is.
                enabled = !vm.searching && (mode == SearchMode.Strings || vm.searchInput.isNotBlank()),
            )
        }
        val (count, bytes) = vm.searchScope
        if (mode == SearchMode.Strings) {
            Row(Modifier.fillMaxWidth().padding(top = 4.dp).height(40.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    stringResource(
                        R.string.scope_summary,
                        stringResource(if (vm.stringsModule.isBlank()) R.string.scope_all_readable_memory else R.string.scope_matching_files),
                        count,
                        formatSize(bytes),
                    ),
                    style = Dbg.Caption,
                )
            }
        } else {
            val switched = stringResource(if (vm.searchWritableOnly) R.string.switch_on else R.string.switch_off)
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(top = 4.dp)
                    .height(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .clickable(role = Role.Switch) { vm.searchWritableOnly = !vm.searchWritableOnly }
                    .semantics { stateDescription = switched },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val named = mode != SearchMode.Number && vm.stringsModule.isNotBlank()
                val scope = when {
                    named && vm.searchWritableOnly -> R.string.scope_writable_matching
                    named -> R.string.scope_matching_files
                    vm.searchWritableOnly -> R.string.scope_writable_only
                    else -> R.string.scope_all_readable_regions
                }
                Text(
                    stringResource(R.string.scope_summary, stringResource(scope), count, formatSize(bytes)),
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
    val described = stringResource(if (vm.searching) R.string.scan_running_description else R.string.scan_idle_description)
    Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 6.dp)) {
        Row(
            Modifier
                .fillMaxWidth()
                .height(14.dp)
                .semantics { contentDescription = described },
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
                    vm.searching -> stringResource(R.string.scan_running)
                    done -> stringResource(R.string.scan_done, "%.2f".format(Locale.ROOT, vm.searchMillis / 1000.0))
                    else -> stringResource(R.string.scan_ready)
                },
                style = Dbg.DataSmall,
                modifier = Modifier.weight(1f),
            )
            if (done && found != null) {
                val counted = when (vm.searchMode) {
                    SearchMode.Number -> R.plurals.found_places
                    SearchMode.Strings -> R.plurals.found_strings
                    else -> R.plurals.found_hits
                }
                val more = when (vm.searchMode) {
                    SearchMode.Number -> vm.valueSearch?.truncated == true
                    SearchMode.Strings -> vm.stringsTruncated
                    else -> vm.searchTruncated
                }
                Text(
                    pluralStringResource(
                        counted,
                        found.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                        if (found == 1L) "1" else "$found${if (more) "+" else ""}",
                    ),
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
