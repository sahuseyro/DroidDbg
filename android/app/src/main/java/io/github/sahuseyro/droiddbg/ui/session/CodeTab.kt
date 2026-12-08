package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.MyLocation
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.proto.Instruction
import io.github.sahuseyro.droiddbg.proto.InstructionKind
import io.github.sahuseyro.droiddbg.proto.RefKind
import io.github.sahuseyro.droiddbg.proto.SymbolInfo
import io.github.sahuseyro.droiddbg.proto.SymbolRef
import io.github.sahuseyro.droiddbg.ui.Button
import io.github.sahuseyro.droiddbg.ui.ButtonStyle
import io.github.sahuseyro.droiddbg.ui.CardShape
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.IconButton
import io.github.sahuseyro.droiddbg.ui.Settle
import io.github.sahuseyro.droiddbg.ui.TextInput
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.pressable
import io.github.sahuseyro.droiddbg.ui.twoTone
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import kotlinx.coroutines.flow.distinctUntilChanged

private val LineHeight = 30.dp
private val GutterWidth = 34.dp
private val CodeStyle = Dbg.Data.copy(fontSize = 13.sp, lineHeight = 18.sp)

/** How close to an end of the loaded listing the view gets before more is fetched. */
private const val EXTEND_MARGIN = 40

/** Colour of an instruction's mnemonic: what kind of step it is. */
private fun InstructionKind.color(): Color = when (this) {
    InstructionKind.Call -> Dbg.CopperLight
    InstructionKind.Jump, InstructionKind.Branch -> Dbg.Stack
    InstructionKind.Return -> Dbg.CodeText
    InstructionKind.Invalid -> Dbg.TextGhost
    InstructionKind.Other -> Dbg.Text
}

private val Instruction.branches: Boolean
    get() = kind == InstructionKind.Call || kind == InstructionKind.Jump || kind == InstructionKind.Branch

/**
 * The instruction as it is listed: the mnemonic in its kind's colour, and a
 * branch target that has a name shown by that name instead of as a number.
 */
private fun Instruction.listing(targetLabel: String? = null): AnnotatedString = buildAnnotatedString {
    val mnemonic = text.substringBefore(' ')
    var operands = text.substring(mnemonic.length).trim()
    val destination = targetSymbol
    var named: String? = null
    if ((destination != null || targetLabel != null) && target != null && branches) {
        val number = target.hex()
        if (operands.endsWith(number)) {
            operands = operands.removeSuffix(number)
            named = when {
                // The user's own name for the place comes before any other.
                targetLabel != null -> targetLabel
                destination == null -> number
                // Within the same function only the direction and distance matter.
                symbol != null && destination.name == symbol.name && destination.module == symbol.module ->
                    (if (target > addr) "↓ " else "↑ ") + "+0x" + destination.offset.toString(16)
                else -> destination.label
            }
        }
    }
    withStyle(SpanStyle(color = kind.color(), fontWeight = FontWeight.Medium)) { append(mnemonic.padEnd(6)) }
    append(' ')
    withStyle(SpanStyle(color = if (kind == InstructionKind.Invalid) Dbg.TextGhost else Dbg.TextDim)) { append(operands) }
    if (named != null) {
        withStyle(SpanStyle(color = kind.color())) { append(named) }
    } else if ((destination != null || targetLabel != null) && !branches) {
        withStyle(SpanStyle(color = Dbg.TextFaint)) { append("  ; ${targetLabel ?: destination?.label}") }
    }
}

/** The name and the remark the user gave a line, above it in the listing. */
@Composable
private fun NoteLines(note: Note) {
    Column(Modifier.fillMaxWidth().padding(start = GutterWidth, end = 16.dp, top = 4.dp)) {
        if (note.label.isNotEmpty()) {
            Text(
                twoTone(note.label, ":", Dbg.CopperLight, Dbg.TextFaint),
                style = CodeStyle,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (note.comment.isNotEmpty()) {
            Text(
                "; ${note.comment}",
                style = CodeStyle,
                fontStyle = FontStyle.Italic,
                color = Dbg.TextDim,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

/** Where a label or a comment for one address is typed. */
@Composable
private fun NoteEditor(vm: SessionViewModel, addr: ULong, field: NoteField) {
    Column(
        Modifier
            .fillMaxWidth()
            .padding(start = 12.dp, end = 12.dp, top = 12.dp)
            .clip(CardShape)
            .background(Dbg.Surface)
            .border(1.dp, Dbg.Line, CardShape)
            .padding(horizontal = 14.dp, vertical = 12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(field.title, style = Dbg.Small, fontWeight = FontWeight.SemiBold, color = Dbg.Text)
            Spacer(Modifier.width(8.dp))
            Text(
                vm.locate(addr)?.label ?: addr.hex(),
                style = Dbg.DataTiny,
                color = Dbg.TextDim,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
        }
        Row(Modifier.padding(top = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            TextInput(
                value = vm.noteInput,
                onValueChange = { vm.noteInput = it },
                placeholder = field.hint,
                mono = true,
                imeAction = ImeAction.Done,
                onSubmit = vm::submitNote,
                height = 44.dp,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            Button("Save", onClick = vm::submitNote, height = 44.dp)
            Spacer(Modifier.width(4.dp))
            IconButton(Icons.Filled.Close, "Cancel", onClick = { vm.editNote(null) }, size = 40.dp, background = Color.Transparent)
        }
        Text(
            if (vm.noteAt(addr)?.let { if (field == NoteField.Label) it.label else it.comment }.isNullOrEmpty()) {
                "Kept with this program and shown again the next time it is opened."
            } else {
                "Save it empty to remove it."
            },
            style = Dbg.Caption,
            modifier = Modifier.padding(top = 8.dp),
        )
    }
}

/** Everything that refers to one address: tap a line to go there. */
@Composable
private fun ReferenceResults(vm: SessionViewModel, found: References, modifier: Modifier) {
    Column(modifier) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp).height(52.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    when (found.refs.size) {
                        0 -> "Nothing refers to it"
                        1 -> "1 reference"
                        else -> "${found.refs.size}${if (found.truncated) "+" else ""} references"
                    },
                    style = Dbg.Small,
                    fontWeight = FontWeight.SemiBold,
                    color = Dbg.Text,
                )
                Text(
                    "to " + (vm.labelAt(found.target) ?: vm.names[found.target]?.label ?: vm.locate(found.target)?.label ?: found.target.hex()),
                    style = Dbg.DataTiny,
                    color = Dbg.TextDim,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            IconButton(Icons.Filled.Close, "Back to the listing", onClick = vm::closeReferences, size = 36.dp, background = Color.Transparent)
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
        if (found.refs.isEmpty()) {
            EmptyState(
                "No reference found",
                "No loaded code calls or computes this address, and no pointer to it is stored in memory. " +
                    "Code can still reach it through a register.",
            )
            return
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(found.refs, key = { it.addr.toLong() }) { reference ->
                Row(
                    Modifier
                        .fillMaxWidth()
                        .clickable { vm.openReference(reference) }
                        .padding(horizontal = 16.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        reference.kind.label,
                        style = Dbg.DataSmall,
                        fontWeight = FontWeight.Medium,
                        color = when (reference.kind) {
                            RefKind.Call -> Dbg.CopperLight
                            RefKind.Jump, RefKind.Branch -> Dbg.Stack
                            RefKind.Address -> Dbg.Heap
                            RefKind.Pointer -> Dbg.Address
                        },
                        modifier = Modifier.width(62.dp),
                    )
                    Column(Modifier.weight(1f)) {
                        Text(
                            vm.labelAt(reference.addr) ?: reference.symbol?.label ?: vm.locate(reference.addr)?.label ?: "unmapped",
                            style = CodeStyle,
                            color = Dbg.Text,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            reference.symbol?.module ?: vm.locate(reference.addr)?.name ?: "",
                            style = Dbg.Caption,
                            color = Dbg.TextFaint,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Text(reference.addr.hex(), style = Dbg.DataTiny, color = Dbg.Address)
                }
            }
        }
    }
}

@Composable
fun CodeTab(vm: SessionViewModel, modifier: Modifier = Modifier) {
    // Open on the pc, or on the program's own code when not attached.
    LaunchedEffect(vm.regions, vm.registers) { vm.ensureCode() }

    val pc = vm.registers?.pc?.takeIf { vm.target == TargetState.Stopped }
    Column(modifier.fillMaxSize().padding(bottom = DockClearance)) {
        // A label or comment is typed up here, where the keyboard cannot cover it.
        val note = vm.noteTarget
        if (note != null) {
            NoteEditor(vm, note.first, note.second)
        } else Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            TextInput(
                value = vm.codeInput,
                onValueChange = { vm.codeInput = it },
                placeholder = "0x address or function",
                label = "Go to",
                mono = true,
                imeAction = ImeAction.Go,
                onSubmit = vm::submitCodeInput,
                height = 44.dp,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            IconButton(
                Icons.Filled.MyLocation,
                "Show the program counter",
                onClick = { pc?.let(vm::openCode) },
                enabled = pc != null,
                size = 44.dp,
                background = Dbg.Surface,
                bordered = true,
            )
        }

        AnimatedVisibility(
            visible = vm.breakpoints.isNotEmpty() || vm.watchpoints.isNotEmpty(),
            enter = fadeIn(tween(200)) + expandVertically(tween(260, easing = Settle)),
            exit = fadeOut(tween(120)) + shrinkVertically(tween(200)),
        ) {
            BreakpointStrip(vm)
        }

        val hits = vm.symbolHits
        val references = vm.references
        when {
            references != null -> ReferenceResults(vm, references, Modifier.weight(1f))
            vm.referencesLoading -> EmptyState(
                "Looking for references",
                "Reading the code of every loaded file for what calls, jumps to or points at the address.",
            )
            hits != null -> SymbolResults(vm, hits, Modifier.weight(1f))
            vm.symbolSearching -> EmptyState("Searching symbols", "Reading the symbol tables of every loaded library. The first search takes longest.")
            vm.code.isEmpty() && vm.codeLoading -> EmptyState("Reading code", "")
            vm.code.isEmpty() -> EmptyState(
                "No code open",
                "Type an address or part of a function's name, or attach to follow the program counter.",
            )
            else -> Listing(vm, pc, Modifier.weight(1f))
        }
    }
}

/** The breakpoints that are set, each a tap away. */
@Composable
private fun BreakpointStrip(vm: SessionViewModel) {
    LazyRow(
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 10.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        items(vm.breakpoints, key = { it.toLong() }) { addr ->
            val shape = RoundedCornerShape(15.dp)
            Row(
                Modifier
                    .height(30.dp)
                    .clip(shape)
                    .border(1.dp, Dbg.Line, shape)
                    .pressable { vm.openCode(addr) }
                    .padding(start = 10.dp, end = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(Modifier.size(8.dp).clip(CircleShape).background(Dbg.Code))
                Spacer(Modifier.width(8.dp))
                Text(
                    vm.labelAt(addr) ?: vm.names[addr]?.label ?: vm.locate(addr)?.label ?: addr.hex(),
                    style = Dbg.DataSmall,
                    color = Dbg.Text,
                    maxLines = 1,
                )
            }
        }
        // Watchpoints stop the program too; theirs is a place in memory.
        items(vm.watchpoints, key = { "w${it.addr}" }) { watch ->
            val shape = RoundedCornerShape(15.dp)
            Row(
                Modifier
                    .height(30.dp)
                    .clip(shape)
                    .border(1.dp, Dbg.Line, shape)
                    .pressable { vm.goTo(watch.addr) }
                    .padding(start = 10.dp, end = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(Modifier.size(8.dp).clip(RoundedCornerShape(2.dp)).background(Dbg.Address))
                Spacer(Modifier.width(8.dp))
                Text(
                    twoTone(vm.locate(watch.addr)?.label ?: watch.addr.hex(), "  ${watch.len} B"),
                    style = Dbg.DataSmall,
                    maxLines = 1,
                )
            }
        }
    }
}

@Composable
private fun Listing(vm: SessionViewModel, pc: ULong?, modifier: Modifier) {
    val state = rememberLazyListState()
    val lines = vm.code

    // Bring a requested address into view, without moving when it already is.
    val jump = vm.codeJump
    LaunchedEffect(jump, lines.firstOrNull()?.addr) {
        val index = lines.indexOfFirst { it.addr == jump?.addr }
        if (index < 0) return@LaunchedEffect
        val visible = state.layoutInfo.visibleItemsInfo
        val first = visible.firstOrNull()?.index ?: 0
        val last = visible.lastOrNull()?.index ?: 0
        if (index in (first + 1)..(last - 2)) return@LaunchedEffect
        val top = (index - 3).coerceAtLeast(0)
        if (visible.isNotEmpty() && index in (first - 30)..(last + 30)) state.animateScrollToItem(top) else state.scrollToItem(top)
    }

    // Fetch more before the view runs into either end of what is loaded.
    LaunchedEffect(state) {
        snapshotFlow {
            val visible = state.layoutInfo.visibleItemsInfo
            Triple(visible.firstOrNull()?.index ?: 0, visible.lastOrNull()?.index ?: 0, state.layoutInfo.totalItemsCount)
        }.distinctUntilChanged().collect { (first, last, total) ->
            if (total == 0) return@collect
            if (last >= total - EXTEND_MARGIN) vm.extendCode(forward = true)
            if (first <= EXTEND_MARGIN / 2) vm.extendCode(forward = false)
        }
    }

    val selected = lines.firstOrNull { it.addr == vm.codeSelected }
    Column(modifier) {
        WhereBar(vm, lines, state)
        LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = state) {
            items(lines, key = { it.addr.toLong() }) { line ->
                Column {
                    val symbol = line.insn.symbol
                    if (symbol != null && symbol.offset == 0uL) FunctionLabel(symbol)
                    val note = vm.noteAt(line.addr)
                    if (note != null) NoteLines(note)
                    CodeRow(
                        line = line,
                        targetLabel = line.insn.target?.let(vm::labelAt),
                        atPc = line.addr == pc,
                        breakpoint = line.addr in vm.breakpoints,
                        selected = line.addr == vm.codeSelected,
                        onSelect = { vm.codeSelected = if (vm.codeSelected == line.addr) null else line.addr },
                        onToggleBreakpoint = { vm.toggleBreakpoint(line.addr) },
                    )
                }
            }
        }
        AnimatedVisibility(
            visible = selected != null,
            enter = fadeIn(tween(200)) + slideInVertically(tween(300, easing = Settle)) { it / 4 },
            exit = fadeOut(tween(120)),
            modifier = Modifier.padding(start = 12.dp, end = 12.dp, top = 8.dp),
        ) {
            // Keeps showing the last selection while the panel fades out.
            val shown = remember { arrayOfNulls<CodeLine>(1) }
            if (selected != null) shown[0] = selected
            shown[0]?.let { ActionPanel(vm, it) }
        }
    }
}

/**
 * Names the function at the top of the view, where its own label has
 * scrolled away. Code without symbols is placed by module and offset.
 */
@Composable
private fun WhereBar(vm: SessionViewModel, lines: List<CodeLine>, state: LazyListState) {
    val top by remember(lines) {
        derivedStateOf { lines.getOrNull(state.firstVisibleItemIndex)?.insn }
    }
    val symbol = top?.symbol
    val module = symbol?.module ?: top?.let { vm.locate(it.addr)?.name }
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp).height(34.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            symbol?.name ?: module ?: "unmapped",
            style = Dbg.Small,
            fontWeight = FontWeight.SemiBold,
            color = Dbg.Text,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f, fill = false),
        )
        if (module != null) {
            Spacer(Modifier.width(8.dp))
            Text(if (symbol != null) module else "no symbols here", style = Dbg.Caption, color = Dbg.TextFaint, maxLines = 1)
        }
        Spacer(Modifier.weight(1f))
        Text(top?.addr?.hex() ?: "", style = Dbg.DataTiny)
    }
    Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
}

/** Marks where a function starts inside the listing. */
@Composable
private fun FunctionLabel(symbol: SymbolRef) {
    Row(
        Modifier.fillMaxWidth().padding(start = GutterWidth, end = 16.dp, top = 12.dp, bottom = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            symbol.name,
            style = CodeStyle,
            fontWeight = FontWeight.SemiBold,
            color = Dbg.Heap,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f, fill = false),
        )
        Text(":", style = CodeStyle, color = Dbg.TextFaint)
    }
}

@Composable
private fun CodeRow(
    line: CodeLine,
    targetLabel: String?,
    atPc: Boolean,
    breakpoint: Boolean,
    selected: Boolean,
    onSelect: () -> Unit,
    onToggleBreakpoint: () -> Unit,
) {
    val background by animateColorAsState(
        when {
            atPc -> Dbg.Copper.copy(alpha = 0.16f)
            selected -> Dbg.Raised
            else -> Color.Transparent
        },
        tween(160),
        label = "row",
    )
    Row(
        Modifier
            .fillMaxWidth()
            .height(LineHeight)
            .drawBehind {
                drawRect(background)
                // The pc's row carries a bar on its edge as well as the tint.
                if (atPc) drawRect(Dbg.Copper, size = Size(3.dp.toPx(), size.height))
            }
            .clickable(onClick = onSelect),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Gutter(atPc, breakpoint, onToggleBreakpoint)
        Text(addressText(line.addr), style = Dbg.DataSmall, maxLines = 1)
        Spacer(Modifier.width(12.dp))
        Text(
            remember(line, targetLabel) { line.insn.listing(targetLabel) },
            style = CodeStyle,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f).padding(end = 12.dp),
        )
    }
}

/** The address with the digits that change from line to line brought out. */
private fun addressText(addr: ULong): AnnotatedString = buildAnnotatedString {
    val digits = addr.toString(16)
    val split = (digits.length - 4).coerceAtLeast(0)
    withStyle(SpanStyle(color = Dbg.TextGhost)) { append(digits.substring(0, split)) }
    withStyle(SpanStyle(color = Dbg.Address)) { append(digits.substring(split)) }
}

/** The margin of a line: its breakpoint, and the pc's arrow. Tapping it sets or clears the breakpoint. */
@Composable
private fun Gutter(atPc: Boolean, breakpoint: Boolean, onToggle: () -> Unit) {
    val dot by animateFloatAsState(if (breakpoint) 1f else 0f, tween(180, easing = Settle), label = "breakpoint")
    Box(
        Modifier
            .width(GutterWidth)
            .fillMaxHeight()
            .clickable(role = Role.Switch, onClickLabel = "Toggle breakpoint", onClick = onToggle)
            .drawBehind {
                val centre = Offset(size.width / 2 + 1.dp.toPx(), size.height / 2)
                if (dot > 0f) {
                    drawCircle(Dbg.Code.copy(alpha = 0.22f * dot), radius = 9.dp.toPx() * dot, center = centre)
                    drawCircle(Dbg.Code, radius = 5.dp.toPx() * dot, center = centre)
                } else {
                    // A faint ring shows where a breakpoint would go.
                    drawCircle(Dbg.Line, radius = 3.dp.toPx(), center = centre, style = Stroke(1.dp.toPx()))
                }
                if (atPc) {
                    val arrow = Path().apply {
                        moveTo(centre.x - 3.dp.toPx(), centre.y - 4.dp.toPx())
                        lineTo(centre.x + 4.dp.toPx(), centre.y)
                        lineTo(centre.x - 3.dp.toPx(), centre.y + 4.dp.toPx())
                        close()
                    }
                    drawPath(arrow, if (dot > 0f) Dbg.Ink else Dbg.Copper)
                }
            },
    )
}

/** What can be done with the selected instruction. */
@Composable
private fun ActionPanel(vm: SessionViewModel, line: CodeLine) {
    val insn = line.insn
    val stopped = vm.target == TargetState.Stopped
    val hasBreakpoint = line.addr in vm.breakpoints
    Column(
        Modifier
            .fillMaxWidth()
            .clip(CardShape)
            .background(Dbg.Surface)
            .border(1.dp, Dbg.Line, CardShape)
            .padding(horizontal = 14.dp, vertical = 12.dp),
    ) {
        Text(insn.text, style = CodeStyle, color = Dbg.Text, maxLines = 2, overflow = TextOverflow.Ellipsis)
        Row(Modifier.padding(top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                insn.symbol?.let { "${it.module} · ${it.label}" } ?: vm.locate(line.addr)?.label ?: line.addr.hex(),
                style = Dbg.DataTiny,
                color = Dbg.TextDim,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(10.dp))
            Text(line.bytes.joinToString(" ") { "%02x".format(it) }, style = Dbg.DataTiny, maxLines = 1)
        }
        Row(Modifier.padding(top = 10.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                if (hasBreakpoint) "Clear" else "Break",
                onClick = { vm.toggleBreakpoint(line.addr) },
                style = if (hasBreakpoint) ButtonStyle.Soft else ButtonStyle.Light,
                height = 36.dp,
                modifier = Modifier.weight(1f),
            )
            Button(
                "Run to",
                onClick = { vm.runTo(line.addr) },
                style = ButtonStyle.Soft,
                enabled = stopped && !vm.busy,
                height = 36.dp,
                modifier = Modifier.weight(1.1f),
            )
            Button(
                "Follow",
                onClick = { insn.target?.let(vm::openCode) },
                style = ButtonStyle.Soft,
                enabled = insn.target != null && insn.branches,
                height = 36.dp,
                modifier = Modifier.weight(1.1f),
            )
            Button(
                "Hex",
                onClick = { vm.goTo(if (insn.branches) line.addr else insn.target ?: line.addr) },
                style = ButtonStyle.Soft,
                height = 36.dp,
                modifier = Modifier.weight(0.8f),
            )
        }
        Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                "Refs",
                onClick = { vm.findReferences(line.addr) },
                style = ButtonStyle.Soft,
                enabled = !vm.referencesLoading,
                height = 36.dp,
                modifier = Modifier.weight(0.8f),
            )
            Button(
                "Label",
                onClick = { vm.editNote(line.addr, NoteField.Label) },
                style = ButtonStyle.Soft,
                height = 36.dp,
                modifier = Modifier.weight(0.9f),
            )
            Button(
                "Comment",
                onClick = { vm.editNote(line.addr, NoteField.Comment) },
                style = ButtonStyle.Soft,
                height = 36.dp,
                modifier = Modifier.weight(1.3f),
            )
        }
    }
}

@Composable
private fun SymbolResults(vm: SessionViewModel, hits: List<SymbolInfo>, modifier: Modifier) {
    Column(modifier) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp).height(44.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                when (hits.size) {
                    0 -> "No symbol matches"
                    1 -> "1 symbol"
                    else -> "${hits.size} symbols"
                },
                style = Dbg.Small,
                fontWeight = FontWeight.SemiBold,
                color = Dbg.Text,
                modifier = Modifier.weight(1f),
            )
            IconButton(Icons.Filled.Close, "Back to the listing", onClick = vm::closeSymbolHits, size = 36.dp, background = Color.Transparent)
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
        LazyColumn(Modifier.fillMaxSize()) {
            items(hits, key = { it.addr.toLong() }) { symbol ->
                Column(
                    Modifier
                        .fillMaxWidth()
                        .clickable { vm.openCode(symbol.addr) }
                        .padding(horizontal = 16.dp, vertical = 9.dp),
                ) {
                    Text(symbol.name, style = CodeStyle, color = Dbg.Text, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    Row(Modifier.padding(top = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(symbol.module, style = Dbg.Caption, color = Dbg.TextFaint, maxLines = 1, modifier = Modifier.weight(1f))
                        Text(symbol.addr.hex(), style = Dbg.DataTiny, color = Dbg.Address)
                    }
                }
            }
        }
    }
}
