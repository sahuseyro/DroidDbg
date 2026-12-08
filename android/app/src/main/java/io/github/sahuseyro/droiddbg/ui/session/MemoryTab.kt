package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.ui.ActionButton
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.Hairline
import io.github.sahuseyro.droiddbg.ui.InputField
import io.github.sahuseyro.droiddbg.ui.PermsText
import io.github.sahuseyro.droiddbg.ui.addressDigits
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.hexPadded
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

private val HexStyle = Dbg.Data.copy(fontSize = 13.sp, lineHeight = 22.sp)
private val RowHeight = 22.dp
private val SidePadding = 12.dp

@Composable
fun MemoryTab(vm: SessionViewModel, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(start = 12.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            InputField(
                value = vm.addressInput,
                onValueChange = { vm.addressInput = it },
                placeholder = "address",
                prefix = "GO",
                imeAction = ImeAction.Go,
                onSubmit = vm::submitAddress,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            ActionButton("OPEN", onClick = vm::submitAddress, enabled = vm.addressInput.isNotBlank())
            Icon(
                Icons.Filled.Refresh,
                contentDescription = "Reload memory",
                tint = Dbg.Text,
                modifier = Modifier
                    .size(44.dp)
                    .clip(RoundedCornerShape(22.dp))
                    .clickable(onClick = vm::refreshMemory)
                    .padding(11.dp),
            )
        }

        val range = vm.range
        if (range == null) {
            EmptyState(
                "NO ADDRESS OPEN",
                "Type an address above, or pick a region in MAPS, a hit in SEARCH or a register in THREADS.",
            )
            return@Column
        }

        Row(
            Modifier.fillMaxWidth().padding(horizontal = SidePadding, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            PermsText(range.perms)
            Spacer(Modifier.width(8.dp))
            Text(
                range.label.substringAfterLast('/'),
                style = Dbg.DataSmall,
                color = Dbg.TextDim,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Text("${range.start.hex()} – ${range.end.hex()}", style = Dbg.DataSmall, color = Dbg.TextFaint)
        }
        Hairline()

        HexGrid(vm, range, Modifier.weight(1f))

        if (vm.cursor != null) {
            Hairline()
            HexKeypad(vm)
        }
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
                val page = vm.pages[pageBase]
                val cursor = vm.cursor
                val text = hexRow(
                    rowAddr = rowAddr,
                    range = range,
                    layout = layout,
                    page = page,
                    pageBase = pageBase,
                    cursor = cursor,
                    pendingNibble = vm.pendingNibble,
                    isEdited = { it in vm.edited },
                )
                BasicText(
                    text,
                    style = HexStyle,
                    maxLines = 1,
                    softWrap = false,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(RowHeight)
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

private val AddrSpan = SpanStyle(color = Dbg.Cyan.copy(alpha = 0.75f))
private val ZeroSpan = SpanStyle(color = Dbg.TextFaint)
private val ByteSpan = SpanStyle(color = Dbg.TextDim)
private val PrintableSpan = SpanStyle(color = Dbg.Text)
private val EditedSpan = SpanStyle(color = Dbg.Amber, fontWeight = FontWeight.Bold)
private val CursorSpan = SpanStyle(color = Dbg.Ink, background = Dbg.Amber, fontWeight = FontWeight.Bold)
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
        val base = when {
            addr == cursor -> CursorSpan
            isEdited(addr) -> EditedSpan
            value <= 0 -> ZeroSpan
            printable -> PrintableSpan
            else -> ByteSpan
        }
        val cell = when {
            addr == cursor && pendingNibble != null -> "${HEX[pendingNibble]}_"
            page == null -> "··"
            value < 0 -> "??"
            else -> "${HEX[value ushr 4]}${HEX[value and 15]}"
        }
        withStyle(base) { append(cell) }
        append(' ')
        ascii.append(if (printable) value.toChar() else '.')
        asciiStyles += if (addr == cursor) CursorSpan else if (printable) base else ZeroSpan
    }
    append(' ')
    ascii.forEachIndexed { i, c -> withStyle(asciiStyles[i]) { append(c) } }
}

/** Sixteen keys are all a hex editor needs; the system keyboard stays away. */
@Composable
private fun HexKeypad(vm: SessionViewModel) {
    val cursor = vm.cursor ?: return
    Column(Modifier.fillMaxWidth().background(Dbg.Surface).padding(horizontal = 8.dp, vertical = 6.dp)) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("EDIT", style = Dbg.Label, color = Dbg.Amber)
            Spacer(Modifier.width(8.dp))
            Text(cursor.hex(), style = Dbg.DataSmall, color = Dbg.Text, modifier = Modifier.weight(1f))
            KeypadIcon(Icons.AutoMirrored.Filled.KeyboardArrowLeft, "Previous byte") { vm.moveCursor(-1) }
            KeypadIcon(Icons.AutoMirrored.Filled.KeyboardArrowRight, "Next byte") { vm.moveCursor(1) }
            KeypadIcon(Icons.Filled.Close, "Stop editing") { vm.select(null) }
        }
        for (rowStart in listOf(0, 8)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                for (nibble in rowStart until rowStart + 8) {
                    Box(
                        Modifier
                            .weight(1f)
                            .padding(vertical = 2.dp)
                            .height(44.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(Dbg.Raised)
                            .clickable(role = Role.Button) { vm.typeNibble(nibble) },
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            HEX[nibble].uppercase(),
                            style = Dbg.Data,
                            fontSize = 17.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun KeypadIcon(icon: ImageVector, description: String, onClick: () -> Unit) {
    Icon(
        icon,
        contentDescription = description,
        tint = Dbg.Text,
        modifier = Modifier
            .size(40.dp)
            .clip(RoundedCornerShape(20.dp))
            .clickable(onClick = onClick)
            .padding(8.dp),
    )
}
