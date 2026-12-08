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
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import io.github.sahuseyro.droiddbg.ui.previewHex
import io.github.sahuseyro.droiddbg.ui.rememberEntrance
import io.github.sahuseyro.droiddbg.ui.rise
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import java.util.Locale

private const val CELLS = 32

@Composable
fun SearchTab(vm: SessionViewModel, modifier: Modifier = Modifier) {
    val hits = vm.searchHits
    val entrance = rememberEntrance(hits)
    LazyColumn(modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = DockClearance)) {
        item(key = "form") { SearchForm(vm) }
        item(key = "progress") { ScanStrip(vm) }
        val error = vm.searchError
        when {
            error != null -> item(key = "error") { Message("Search failed", error) }
            hits == null && !vm.searching -> item(key = "intro") {
                Message(
                    "Find bytes in memory",
                    "Numbers are matched little-endian. Writable regions hold the values that change; " +
                        "code and read-only data rarely do.",
                )
            }
            hits != null && hits.isEmpty() && !vm.searching -> item(key = "none") {
                Message("No match", "The pattern does not occur in the searched memory.")
            }
            hits != null && !vm.searching -> {
                val preview = vm.searchPattern?.let { previewHex(it, 4) } ?: ""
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
                    item(key = "more") {
                        Text(
                            "Showing the first ${hits.size} matches. Search for a longer pattern to narrow them.",
                            style = Dbg.Caption,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SearchForm(vm: SessionViewModel) {
    Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 14.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            PatternKind.entries.forEach { kind ->
                Chip(
                    label = kind.label,
                    selected = kind == vm.searchKind,
                    onClick = { vm.searchKind = kind },
                    shape = RoundedCornerShape(10.dp),
                    horizontalPadding = 0.dp,
                    modifier = Modifier.weight(1f),
                )
            }
        }
        Row(Modifier.padding(top = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            TextInput(
                value = vm.searchInput,
                onValueChange = { vm.searchInput = it },
                placeholder = vm.searchKind.hint,
                label = vm.searchKind.field,
                mono = true,
                keyboardType = when (vm.searchKind) {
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
                label = if (vm.searching) "Scanning" else "Search",
                onClick = vm::search,
                enabled = !vm.searching && vm.searchInput.isNotBlank(),
            )
        }
        val (count, bytes) = vm.searchScope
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
            Text(
                (if (vm.searchWritableOnly) "Writable regions only" else "All readable regions") +
                    " · $count regions · ${formatSize(bytes)}",
                style = Dbg.Caption,
                modifier = Modifier.weight(1f),
            )
            Toggle(vm.searchWritableOnly)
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
    val done = vm.searchHits != null && !vm.searching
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
            val hits = vm.searchHits
            if (done && hits != null) {
                Text(
                    if (hits.size == 1) "1 hit" else "${hits.size}${if (vm.searchTruncated) "+" else ""} hits",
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
private fun HitRow(addr: String, where: String, perms: String, bytes: String, onClick: () -> Unit, modifier: Modifier) {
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
                Text(bytes, style = Dbg.DataSmall, color = Dbg.TextFaint, maxLines = 1)
            }
        }
        Spacer(Modifier.width(8.dp))
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = Dbg.TextFaint, modifier = Modifier.size(16.dp))
    }
}
