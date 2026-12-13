package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.ui.Button
import io.github.sahuseyro.droiddbg.ui.ButtonStyle
import io.github.sahuseyro.droiddbg.ui.CardShape
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.IconButton
import io.github.sahuseyro.droiddbg.ui.Settle
import io.github.sahuseyro.droiddbg.ui.TextInput
import io.github.sahuseyro.droiddbg.ui.addressDigits
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.hexPadded
import androidx.compose.ui.graphics.Color
import io.github.sahuseyro.droiddbg.ui.permsColor
import io.github.sahuseyro.droiddbg.ui.previewHex
import io.github.sahuseyro.droiddbg.ui.pressable
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import kotlin.math.abs

private val HexStyle = Dbg.Data.copy(fontSize = 13.sp, lineHeight = 24.sp)
private val RowHeight = 24.dp
private val SidePadding = 12.dp

@Composable
fun MemoryTab(vm: SessionViewModel, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxSize().padding(bottom = DockClearance)) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            TextInput(
                value = vm.addressInput,
                onValueChange = { vm.addressInput = it },
                placeholder = stringResource(R.string.address_hint),
                label = stringResource(R.string.go_to),
                mono = true,
                imeAction = ImeAction.Go,
                onSubmit = vm::submitAddress,
                height = 44.dp,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            IconButton(
                Icons.Filled.Refresh,
                stringResource(R.string.reload_memory),
                onClick = vm::refreshMemory,
                size = 44.dp,
                background = Dbg.Surface,
                bordered = true,
            )
            // Offered once something has been written, to see it and take it back.
            if (vm.edited.isNotEmpty() || vm.patches != null) {
                Spacer(Modifier.width(8.dp))
                Button(
                    stringResource(R.string.patches),
                    onClick = { if (vm.patches == null) vm.openPatches() else vm.closePatches() },
                    style = if (vm.patches == null) ButtonStyle.Soft else ButtonStyle.Light,
                    height = 44.dp,
                )
            }
        }

        val patches = vm.patches
        if (patches != null) {
            PatchList(vm, patches, Modifier.weight(1f))
            return@Column
        }

        val range = vm.range
        if (range == null) {
            EmptyState(stringResource(R.string.memory_none), stringResource(R.string.memory_none_body))
            return@Column
        }

        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(range.perms, style = Dbg.DataSmall, color = permsColor(range.perms))
            Spacer(Modifier.width(8.dp))
            Text(
                range.label.substringAfterLast('/').ifEmpty { stringResource(R.string.unmapped) },
                style = Dbg.DataSmall,
                color = Dbg.Text,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Text("${range.start.hex()}–${range.end.hex()}", style = Dbg.DataTiny)
        }

        HexGrid(vm, range, Modifier.weight(1f))

        val cursor = vm.cursor
        if (cursor != null) {
            AnimatedContent(
                targetState = vm.editing,
                transitionSpec = {
                    (fadeIn(tween(200)) + slideInVertically(tween(300, easing = Settle)) { it / 4 })
                        .togetherWith(fadeOut(tween(120)))
                },
                modifier = Modifier.padding(start = 12.dp, end = 12.dp, top = 8.dp),
                label = "panel",
            ) { editing ->
                if (editing) Keypad(vm, cursor) else Inspector(vm, cursor)
            }
        }
    }
}

/** Every change made to memory that is still in place, each with its way back. */
@Composable
private fun PatchList(vm: SessionViewModel, patches: List<PatchEntry>, modifier: Modifier) {
    if (patches.isEmpty()) {
        EmptyState(stringResource(R.string.patches_none), stringResource(R.string.patches_none_body), modifier)
        return
    }
    Column(modifier) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            val bytes = patches.sumOf { it.current.size }
            Column(Modifier.weight(1f)) {
                Text(
                    pluralStringResource(R.plurals.patches_count, patches.size, patches.size),
                    style = Dbg.Small,
                    fontWeight = FontWeight.SemiBold,
                    color = Dbg.Text,
                )
                Text(pluralStringResource(R.plurals.bytes_changed, bytes, bytes), style = Dbg.Caption)
            }
            Button(stringResource(R.string.revert_all), onClick = { vm.revertPatch(null) }, style = ButtonStyle.Soft, enabled = !vm.busy, height = 36.dp)
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
        LazyColumn(Modifier.fillMaxSize()) {
            items(count = patches.size, key = { patches[it].addr.toLong() }) { index ->
                val patch = patches[index]
                Row(
                    Modifier
                        .fillMaxWidth()
                        .clickable {
                            vm.closePatches()
                            vm.goTo(patch.addr)
                        }
                        .padding(start = 16.dp, end = 16.dp, top = 10.dp, bottom = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(patch.addr.hex(), style = Dbg.DataSmall, color = Dbg.Address)
                            Spacer(Modifier.width(8.dp))
                            Text(
                                vm.locate(patch.addr)?.label ?: stringResource(R.string.not_mapped),
                                style = Dbg.DataTiny,
                                color = Dbg.TextDim,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        PatchBytes(stringResource(R.string.patch_was), patch.original, Dbg.TextDim)
                        PatchBytes(stringResource(R.string.patch_now), patch.current, Dbg.CopperLight)
                    }
                    Spacer(Modifier.width(8.dp))
                    Button(stringResource(R.string.revert), onClick = { vm.revertPatch(patch.addr) }, style = ButtonStyle.Soft, enabled = !vm.busy, height = 34.dp)
                }
            }
        }
    }
}

@Composable
private fun PatchBytes(tag: String, bytes: ByteArray, color: Color) {
    Row(Modifier.padding(top = 3.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(tag, style = Dbg.DataTiny, color = Dbg.TextFaint, modifier = Modifier.width(30.dp))
        Text(previewHex(bytes, 12), style = Dbg.DataSmall, color = color, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** Decides how many bytes fit on a row and where each column starts. */
private class HexLayout(val bytesPerRow: Int, val addrDigits: Int) {
    val hexStart = addrDigits + 2
    val asciiStart = hexStart + bytesPerRow * 3 + 1
    val columns = asciiStart + bytesPerRow

    /** Byte index for a tap in character column [column], or -1. */
    fun byteAt(column: Int): Int = when (column) {
        in hexStart until hexStart + bytesPerRow * 3 -> (column - hexStart) / 3
        in asciiStart until asciiStart + bytesPerRow -> column - asciiStart
        else -> -1
    }

    companion object {
        fun fit(availableColumns: Int, addrDigits: Int): HexLayout =
            listOf(16, 8, 4).map { HexLayout(it, addrDigits) }.firstOrNull { it.columns <= availableColumns }
                ?: HexLayout(4, addrDigits)
    }
}

@Composable
private fun HexGrid(vm: SessionViewModel, range: MemoryRange, modifier: Modifier = Modifier) {
    val measurer = rememberTextMeasurer()
    val charWidth = remember(measurer) { measurer.measure("0", HexStyle).size.width.toFloat() }
    val sidePx = with(LocalDensity.current) { SidePadding.toPx() }

    BoxWithConstraints(modifier.fillMaxWidth()) {
        val available = ((constraints.maxWidth - 2 * sidePx) / charWidth).toInt()
        val layout = remember(available, range) { HexLayout.fit(available, addressDigits(range.end)) }
        val perRow = layout.bytesPerRow.toULong()
        val rowCount = ((range.end - range.start + perRow - 1uL) / perRow).coerceAtMost(Int.MAX_VALUE.toULong()).toInt()
        val listState = rememberLazyListState()

        LaunchedEffect(vm.jump, layout.bytesPerRow, range) {
            val target = vm.jump?.addr ?: return@LaunchedEffect
            if (target < range.start || target >= range.end) return@LaunchedEffect
            val row = ((target - range.start) / perRow).toInt()
            val visible = listState.layoutInfo.visibleItemsInfo
            // Keep the view still when the address is already comfortably on screen.
            if (visible.isEmpty() || row <= visible.first().index || row >= visible.last().index - 1) {
                listState.scrollToItem((row - 3).coerceAtLeast(0))
            }
        }

        LazyColumn(state = listState, modifier = Modifier.fillMaxSize()) {
            items(count = rowCount, key = { it }) { row ->
                val rowAddr = range.start + row.toULong() * perRow
                val pageBase = rowAddr and SessionViewModel.PAGE_MASK.inv()
                LaunchedEffect(pageBase, vm.memoryEpoch) { vm.ensurePage(pageBase) }
                val text = hexRow(
                    rowAddr = rowAddr,
                    range = range,
                    layout = layout,
                    page = vm.pages[pageBase],
                    pageBase = pageBase,
                    cursor = vm.cursor,
                    pendingNibble = vm.pendingNibble,
                    isEdited = { it in vm.edited },
                )

                // The byte just written glows copper and fades.
                val write = vm.lastWrite
                val writtenIndex = if (write != null && write.first >= rowAddr && write.first < rowAddr + perRow) {
                    (write.first - rowAddr).toInt()
                } else {
                    -1
                }
                val glow = remember { Animatable(0f) }
                LaunchedEffect(if (writtenIndex >= 0) write else null) {
                    if (writtenIndex >= 0) {
                        glow.snapTo(0.9f)
                        glow.animateTo(0f, tween(900))
                    }
                }

                BasicText(
                    text,
                    style = HexStyle,
                    maxLines = 1,
                    softWrap = false,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(RowHeight)
                        .drawBehind {
                            if (writtenIndex >= 0 && glow.value > 0f) {
                                val x = sidePx + (layout.hexStart + writtenIndex * 3) * charWidth
                                drawRoundRect(
                                    Dbg.Copper.copy(alpha = glow.value),
                                    topLeft = Offset(x - 3f, 2f),
                                    size = Size(charWidth * 2 + 6f, size.height - 4f),
                                    cornerRadius = CornerRadius(5.dp.toPx()),
                                )
                            }
                        }
                        .pointerInput(rowAddr, layout) {
                            detectTapGestures { offset ->
                                val index = layout.byteAt(((offset.x - sidePx) / charWidth).toInt())
                                val addr = rowAddr + index.coerceAtLeast(0).toULong()
                                if (index >= 0 && addr < range.end) vm.select(addr)
                            }
                        }
                        .padding(horizontal = SidePadding),
                )
            }
        }
    }
}

private val AddrSpan = SpanStyle(color = Dbg.Address)
private val ZeroSpan = SpanStyle(color = Dbg.TextGhost)
private val ByteSpan = SpanStyle(color = Dbg.Text)
private val AsciiSpan = SpanStyle(color = Dbg.TextDim)
private val EditedSpan = SpanStyle(color = Dbg.CopperLight, fontWeight = FontWeight.SemiBold)
private val CursorSpan = SpanStyle(color = Dbg.Ink, background = Dbg.Copper, fontWeight = FontWeight.SemiBold)
private const val HEX = "0123456789abcdef"

private fun hexRow(
    rowAddr: ULong,
    range: MemoryRange,
    layout: HexLayout,
    page: MemoryPage?,
    pageBase: ULong,
    cursor: ULong?,
    pendingNibble: Int?,
    isEdited: (ULong) -> Boolean,
): AnnotatedString = buildAnnotatedString {
    withStyle(AddrSpan) { append(rowAddr.hexPadded(layout.addrDigits)) }
    append("  ")

    val ascii = StringBuilder(layout.bytesPerRow)
    val asciiStyles = ArrayList<SpanStyle>(layout.bytesPerRow)
    for (i in 0 until layout.bytesPerRow) {
        val addr = rowAddr + i.toULong()
        if (addr >= range.end) {
            append("   ")
            ascii.append(' ')
            asciiStyles += ZeroSpan
            continue
        }
        val offset = (addr - pageBase).toInt()
        val value = if (page != null && offset < page.valid) page.bytes[offset].toInt() and 0xFF else -1
        val printable = value in 0x20..0x7E
        val style = when {
            addr == cursor -> CursorSpan
            isEdited(addr) -> EditedSpan
            value <= 0 -> ZeroSpan
            else -> ByteSpan
        }
        val cell = when {
            addr == cursor && pendingNibble != null -> "${HEX[pendingNibble]}_"
            page == null -> "··"
            value < 0 -> "??"
            else -> "${HEX[value ushr 4]}${HEX[value and 15]}"
        }
        withStyle(style) { append(cell) }
        append(' ')
        ascii.append(if (printable) value.toChar() else '.')
        asciiStyles += if (addr == cursor) CursorSpan else if (printable) AsciiSpan else ZeroSpan
    }
    append(' ')
    ascii.forEachIndexed { i, c -> withStyle(asciiStyles[i]) { append(c) } }
}

@Composable
private fun Panel(content: @Composable () -> Unit) {
    Box(
        Modifier
            .fillMaxWidth()
            .clip(CardShape)
            .background(Dbg.Surface)
            .border(1.dp, Dbg.Line, CardShape)
            .padding(horizontal = 14.dp, vertical = 12.dp),
    ) { content() }
}

/** What the bytes at the cursor mean when read as each common type. */
@Composable
private fun Inspector(vm: SessionViewModel, cursor: ULong) {
    val bytes = vm.bytesAt(cursor, 8)
    val buffer = ByteBuffer.wrap(bytes.copyOf(8)).order(ByteOrder.LITTLE_ENDIAN)
    fun need(n: Int, read: () -> String) = if (bytes.size >= n) read() else "—"
    val u64 = buffer.getLong(0).toULong()
    val values = listOf(
        "u8" to need(1) { (bytes[0].toInt() and 0xFF).toString() },
        "i16" to need(2) { buffer.getShort(0).toString() },
        "i32" to need(4) { buffer.getInt(0).toString() },
        "f32" to need(4) { formatFloat(buffer.getFloat(0).toDouble()) },
        "u64" to need(8) { u64.hex() },
        "f64" to need(8) { formatFloat(buffer.getDouble(0)) },
    )
    val pointee = if (bytes.size >= 8) vm.locate(u64) else null

    Panel {
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(cursor.hex(), style = Dbg.Data, color = Dbg.TextDim, modifier = Modifier.weight(1f))
                // Stops the process when something writes here: the way to
                // find the code that changes a value.
                val watched = vm.watchpointAt(cursor) != null
                Button(
                    stringResource(if (watched) R.string.unwatch else R.string.watch),
                    onClick = { vm.toggleWatchpoint(cursor) },
                    height = 34.dp,
                    style = ButtonStyle.Soft,
                )
                Spacer(Modifier.width(8.dp))
                Button(stringResource(R.string.edit_byte), onClick = { vm.editing = true }, height = 34.dp, style = ButtonStyle.Light)
            }
            Spacer(Modifier.height(6.dp))
            values.chunked(2).forEach { pair ->
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    pair.forEach { (name, value) ->
                        Row(Modifier.weight(1f).height(24.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text(name, style = Dbg.Small, modifier = Modifier.weight(1f))
                            Text(value, style = Dbg.Data, maxLines = 1)
                        }
                    }
                }
            }
            Box(Modifier.padding(top = 6.dp).fillMaxWidth().height(1.dp).background(Dbg.Line))
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(top = 4.dp)
                    .height(32.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .clickable(enabled = pointee != null) { vm.goTo(u64) },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.points_to), style = Dbg.Small, modifier = Modifier.weight(1f))
                Text(
                    when {
                        bytes.size < 8 -> "—"
                        pointee == null -> stringResource(R.string.not_mapped)
                        else -> "${pointee.label} ${pointee.region.perms.take(3)}"
                    },
                    style = Dbg.Data,
                    color = pointee?.let { permsColor(it.region.perms) } ?: Dbg.TextFaint,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

private fun formatFloat(value: Double): String = when {
    value.isNaN() -> "NaN"
    value.isInfinite() -> if (value > 0) "∞" else "-∞"
    value == 0.0 -> "0"
    abs(value) >= 1e9 || abs(value) < 1e-6 -> "%.2e".format(Locale.ROOT, value)
    else -> "%.4f".format(Locale.ROOT, value).trimEnd('0').trimEnd('.')
}

/** Sixteen keys are all a hex editor needs; the system keyboard stays away. */
@Composable
private fun Keypad(vm: SessionViewModel, cursor: ULong) {
    Panel {
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.editing), style = Dbg.Small, fontWeight = FontWeight.SemiBold, color = Dbg.CopperLight)
                Spacer(Modifier.width(8.dp))
                Text(cursor.hex(), style = Dbg.Data, color = Dbg.TextDim, modifier = Modifier.weight(1f))
                IconButton(
                    Icons.AutoMirrored.Filled.KeyboardArrowLeft,
                    stringResource(R.string.previous_byte),
                    onClick = { vm.moveCursor(-1) },
                    size = 36.dp,
                )
                Spacer(Modifier.width(6.dp))
                IconButton(
                    Icons.AutoMirrored.Filled.KeyboardArrowRight,
                    stringResource(R.string.next_byte),
                    onClick = { vm.moveCursor(1) },
                    size = 36.dp,
                )
                Spacer(Modifier.width(6.dp))
                Button(stringResource(R.string.done), onClick = { vm.editing = false }, style = ButtonStyle.Soft, height = 36.dp)
            }
            Spacer(Modifier.height(10.dp))
            for (rowStart in listOf(0, 8)) {
                Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    for (nibble in rowStart until rowStart + 8) {
                        val described = stringResource(R.string.hex_digit, HEX[nibble].toString())
                        Box(
                            Modifier
                                .weight(1f)
                                .height(44.dp)
                                .pressable(role = Role.Button) { vm.typeNibble(nibble) }
                                .clip(RoundedCornerShape(10.dp))
                                .background(Dbg.Raised)
                                .semantics { contentDescription = described },
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(HEX[nibble].uppercase(), style = Dbg.Data.copy(fontSize = 17.sp), fontWeight = FontWeight.Medium)
                        }
                    }
                }
            }
        }
    }
}
