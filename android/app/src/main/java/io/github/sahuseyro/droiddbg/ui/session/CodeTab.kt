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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.StrokeCap
import io.github.sahuseyro.droiddbg.proto.Refers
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
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.proto.BreakRule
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
import io.github.sahuseyro.droiddbg.ui.grouped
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
 * Where a branch written into the code goes. One made through memory or a
 * register names no destination of its own.
 */
private val Instruction.directTarget: ULong?
    get() = target?.takeIf { branches && '[' !in text }

/** A jump whose line is drawn in the margin, from the instruction to where it goes. */
private class JumpLine(val from: ULong, val to: ULong, val color: Color) {
    val down: Boolean get() = to > from
}

private enum class JumpPart { Source, Target, Between }

/**
 * The instruction as it is listed: the mnemonic in its kind's colour, and a
 * branch target that has a name shown by that name instead of as a number.
 */
private val RipOperand = Regex("""([a-z]+ )?\[rip [+-] 0x[0-9a-f]+]""")

/**
 * [targetLabel] is the user's name for the target, [pointee] the name of
 * what a pointer stored at the target leads to, and [place] the target as
 * a module and an offset.
 */
private fun Instruction.listing(
    targetLabel: String? = null,
    pointee: String? = null,
    place: String? = null,
): AnnotatedString = buildAnnotatedString {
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
    val plain = SpanStyle(color = if (kind == InstructionKind.Invalid) Dbg.TextGhost else Dbg.TextDim)
    val told = refers
    fun quoted(text: Refers.Text) = withStyle(SpanStyle(color = Dbg.Quoted)) {
        if (text.wide) append('u')
        append('"')
        append(text.text)
        if (text.cut) append('…')
        append('"')
    }

    // An x86 operand counted from the instruction pointer is written as
    // what it stands for: the text, the function, or the place by name.
    val relative = if (named == null && target != null) RipOperand.find(operands) else null
    val name = targetLabel ?: destination?.label ?: place
    if (relative != null && (told is Refers.Text || pointee != null || name != null)) {
        withStyle(plain) { append(operands.substring(0, relative.range.first)) }
        // How much is read or written there still matters; for a text or
        // a call it does not.
        val size = relative.groupValues[1]
        when {
            told is Refers.Text -> quoted(told)
            branches && pointee != null -> withStyle(SpanStyle(color = kind.color())) { append("→ $pointee") }
            name != null -> {
                withStyle(plain) { append(size) }
                withStyle(SpanStyle(color = Dbg.Text)) { append("[$name]") }
            }
            else -> {
                withStyle(plain) { append(size) }
                withStyle(SpanStyle(color = Dbg.Text)) { append("[→ $pointee]") }
            }
        }
        withStyle(plain) { append(operands.substring(relative.range.last + 1)) }
        if (!branches && pointee != null && name != null) {
            withStyle(SpanStyle(color = Dbg.TextFaint)) { append("  → $pointee") }
        }
        return@buildAnnotatedString
    }

    withStyle(plain) { append(operands) }
    if (named != null) {
        withStyle(SpanStyle(color = kind.color())) { append(named) }
    } else if (told is Refers.Text) {
        // The text the line uses says more than the address it sits at.
        append("  ")
        quoted(told)
    } else if (pointee != null) {
        // Through a pointer: where it leads, not where it is kept.
        withStyle(SpanStyle(color = if (branches) kind.color() else Dbg.TextFaint)) { append("  → $pointee") }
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

/** Where the name and the remark for one address are typed. */
@Composable
private fun NoteEditor(vm: SessionViewModel, addr: ULong) {
    Column(
        Modifier
            .fillMaxWidth()
            .padding(start = 12.dp, end = 12.dp, top = 12.dp)
            .clip(CardShape)
            .background(Dbg.Surface)
            .border(1.dp, Dbg.Line, CardShape)
            .padding(start = 14.dp, end = 10.dp, top = 6.dp, bottom = 12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.note_title), style = Dbg.Small, fontWeight = FontWeight.SemiBold, color = Dbg.Text)
            Spacer(Modifier.width(8.dp))
            Text(
                vm.locate(addr)?.label ?: addr.hex(),
                style = Dbg.DataTiny,
                color = Dbg.TextDim,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            IconButton(Icons.Filled.Close, stringResource(R.string.cancel), onClick = { vm.editNote(null) }, size = 36.dp, background = Color.Transparent)
        }
        Column(Modifier.padding(end = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            TextInput(
                value = vm.noteLabel,
                onValueChange = { vm.noteLabel = it },
                placeholder = stringResource(R.string.note_label_hint),
                label = stringResource(R.string.note_label),
                mono = true,
                imeAction = ImeAction.Next,
                height = 44.dp,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                TextInput(
                    value = vm.noteComment,
                    onValueChange = { vm.noteComment = it },
                    placeholder = stringResource(R.string.note_remark_hint),
                    label = stringResource(R.string.note_remark),
                    mono = true,
                    imeAction = ImeAction.Done,
                    onSubmit = vm::submitNote,
                    height = 44.dp,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                Button(stringResource(R.string.save), onClick = vm::submitNote, height = 44.dp)
            }
            Text(
                stringResource(if (vm.noteAt(addr) == null) R.string.note_new_help else R.string.note_edit_help),
                style = Dbg.Caption,
            )
        }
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
                    when (val count = found.refs.size) {
                        0 -> stringResource(R.string.refs_none_to_it)
                        else -> pluralStringResource(
                            R.plurals.refs_count,
                            count,
                            "$count${if (found.truncated && count > 1) "+" else ""}",
                        )
                    },
                    style = Dbg.Small,
                    fontWeight = FontWeight.SemiBold,
                    color = Dbg.Text,
                )
                Text(
                    stringResource(
                        R.string.refs_to,
                        vm.labelAt(found.target) ?: vm.names[found.target]?.label ?: vm.locate(found.target)?.label ?: found.target.hex(),
                    ),
                    style = Dbg.DataTiny,
                    color = Dbg.TextDim,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            IconButton(
                Icons.Filled.Close,
                stringResource(R.string.back_to_listing),
                onClick = vm::closeReferences,
                size = 36.dp,
                background = Color.Transparent,
            )
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
        if (found.refs.isEmpty()) {
            EmptyState(stringResource(R.string.refs_none), stringResource(R.string.refs_none_body))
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
                        stringResource(reference.kind.labelRes),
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
                            vm.labelAt(reference.addr) ?: reference.symbol?.label ?: vm.locate(reference.addr)?.label
                                ?: stringResource(R.string.unmapped),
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
        // A breakpoint's rule has the tab to itself while it is written:
        // with the keyboard open there is room for little else.
        val ruled = vm.ruleTarget
        if (ruled != null) {
            RuleEditor(vm, ruled, Modifier.weight(1f))
            return@Column
        }
        // A label or comment is typed up here, where the keyboard cannot cover it.
        val note = vm.noteTarget
        if (note != null) {
            NoteEditor(vm, note)
        } else Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            TextInput(
                value = vm.codeInput,
                onValueChange = { vm.codeInput = it },
                placeholder = stringResource(R.string.code_goto_hint),
                label = stringResource(R.string.go_to),
                mono = true,
                imeAction = ImeAction.Go,
                onSubmit = vm::submitCodeInput,
                height = 44.dp,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            IconButton(
                Icons.Filled.MyLocation,
                stringResource(R.string.show_pc),
                onClick = { pc?.let(vm::openCode) },
                enabled = pc != null,
                size = 44.dp,
                background = Dbg.Surface,
                bordered = true,
            )
        }

        AnimatedVisibility(
            // What a breakpoint noted stays to be read after the breakpoint has gone.
            visible = vm.breakpoints.isNotEmpty() || vm.watchpoints.isNotEmpty() || vm.arrivalCount > 0,
            enter = fadeIn(tween(200)) + expandVertically(tween(260, easing = Settle)),
            exit = fadeOut(tween(120)) + shrinkVertically(tween(200)),
        ) {
            BreakpointStrip(vm)
        }

        val hits = vm.symbolHits
        val references = vm.references
        val pseudocode = vm.pseudocode
        when {
            vm.traceOpen -> TraceLog(vm, Modifier.weight(1f))
            pseudocode != null -> PseudocodeView(vm, pseudocode, Modifier.weight(1f))
            vm.decompiling -> EmptyState(stringResource(R.string.code_decompiling), stringResource(R.string.code_decompiling_body))
            references != null -> ReferenceResults(vm, references, Modifier.weight(1f))
            vm.referencesLoading -> EmptyState(stringResource(R.string.refs_loading), stringResource(R.string.refs_loading_body))
            hits != null -> SymbolResults(vm, hits, Modifier.weight(1f))
            vm.symbolSearching -> EmptyState(stringResource(R.string.symbols_searching), stringResource(R.string.symbols_searching_body))
            vm.code.isEmpty() && vm.codeLoading -> EmptyState(stringResource(R.string.code_reading), "")
            vm.code.isEmpty() -> EmptyState(stringResource(R.string.code_none), stringResource(R.string.code_none_body))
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
        // What the breakpoints noted, as soon as one can note anything.
        if (vm.arrivalCount > 0 || vm.breakInfo.values.any { !it.rule.isPlain }) {
            item(key = "trace") {
                val shape = RoundedCornerShape(15.dp)
                Row(
                    Modifier
                        .height(30.dp)
                        .clip(shape)
                        .background(if (vm.traceOpen) Dbg.Raised else Color.Transparent)
                        .border(1.dp, Dbg.CopperDim, shape)
                        .pressable { if (vm.traceOpen) vm.closeTrace() else vm.openTrace() }
                        .padding(horizontal = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(stringResource(R.string.trace), style = Dbg.Small, fontWeight = FontWeight.SemiBold, color = Dbg.CopperLight, maxLines = 1)
                    if (vm.arrivalCount > 0) {
                        Spacer(Modifier.width(7.dp))
                        Text(grouped(vm.arrivalCount), style = Dbg.DataSmall, maxLines = 1)
                    }
                }
            }
        }
        items(vm.breakpoints, key = { it.toLong() }) { addr ->
            val shape = RoundedCornerShape(15.dp)
            val rule = vm.ruleAt(addr)
            Row(
                Modifier
                    .height(30.dp)
                    .clip(shape)
                    .border(1.dp, Dbg.Line, shape)
                    .pressable { vm.openCode(addr) }
                    .padding(start = 10.dp, end = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BreakMarker(rule)
                Spacer(Modifier.width(8.dp))
                Text(vm.placeName(addr), style = Dbg.DataSmall, color = Dbg.Text, maxLines = 1)
                // How often one with a rule has been reached says whether the rule is right.
                val count = vm.reached[addr] ?: 0L
                if (rule?.isPlain == false && count > 0) {
                    Spacer(Modifier.width(7.dp))
                    Text(grouped(count), style = Dbg.DataTiny, maxLines = 1)
                }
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
        // The jump that is drawn: the selected line's, or else the one the
        // program is about to make.
        val jump = (selected ?: lines.firstOrNull { it.addr == pc })?.insn
            ?.takeIf { it.kind == InstructionKind.Jump || it.kind == InstructionKind.Branch }
            ?.let { insn -> insn.directTarget?.let { JumpLine(insn.addr, it, insn.kind.color()) } }
        LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = state) {
            itemsIndexed(lines, key = { _, line -> line.addr.toLong() }) { index, line ->
                val part = when {
                    jump == null -> null
                    line.addr == jump.from -> JumpPart.Source
                    line.addr == jump.to -> JumpPart.Target
                    line.addr > minOf(jump.from, jump.to) && line.addr < maxOf(jump.from, jump.to) -> JumpPart.Between
                    else -> null
                }
                Column(if (part != null && jump != null) Modifier.jumpLine(jump, part) else Modifier) {
                    val symbol = line.insn.symbol
                    val starts = symbol != null && symbol.offset == 0uL
                    // Nothing runs on from a return or a jump into the next
                    // line: what follows is another piece of code.
                    val before = lines.getOrNull(index - 1)?.insn?.kind
                    if (!starts && (before == InstructionKind.Return || before == InstructionKind.Jump)) BlockBreak()
                    if (symbol != null && starts) FunctionLabel(symbol)
                    val note = vm.noteAt(line.addr)
                    if (note != null) NoteLines(note)
                    val pointer = line.insn.refers as? Refers.Pointer
                    CodeRow(
                        line = line,
                        pointee = pointer?.let { vm.labelAt(it.addr) ?: it.symbol?.label ?: vm.locate(it.addr)?.label },
                        // Only an operand that is not a branch is written by its place.
                        // Memory that belongs to no file has only its address.
                        place = line.insn.target?.takeIf { line.insn.directTarget == null }?.let { target ->
                            vm.locate(target)?.takeIf { it.region.path.startsWith("/") }?.label ?: target.hex()
                        },
                        targetLabel = line.insn.target?.let(vm::labelAt),
                        atPc = line.addr == pc,
                        rule = vm.ruleAt(line.addr),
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
    val unmapped = stringResource(R.string.unmapped)
    val noSymbols = stringResource(R.string.no_symbols_here)
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp).height(34.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            buildAnnotatedString {
                withStyle(SpanStyle(color = Dbg.Text, fontWeight = FontWeight.SemiBold)) {
                    append(symbol?.name ?: module ?: unmapped)
                }
                if (module != null) {
                    withStyle(SpanStyle(color = Dbg.TextFaint, fontSize = Dbg.Caption.fontSize)) {
                        append(if (symbol != null) "  $module" else "  $noSymbols")
                    }
                }
            },
            style = Dbg.Small,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        // The function in view, read back as C.
        val shape = RoundedCornerShape(11.dp)
        Text(
            stringResource(R.string.as_c),
            style = Dbg.Caption,
            fontWeight = FontWeight.Medium,
            color = if (top != null && !vm.decompiling) Dbg.Text else Dbg.TextGhost,
            modifier = Modifier
                .padding(start = 10.dp)
                .clip(shape)
                .border(1.dp, Dbg.Line, shape)
                .pressable(enabled = top != null && !vm.decompiling) { top?.let { vm.decompile(it.addr) } }
                .padding(horizontal = 9.dp, vertical = 3.dp),
        )
    }
    Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
}

/** A gap with a faint rule, where one run of code ends and another begins. */
@Composable
private fun BlockBreak() {
    Box(Modifier.fillMaxWidth().height(11.dp).padding(start = GutterWidth, end = 16.dp), contentAlignment = Alignment.Center) {
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line.copy(alpha = 0.6f)))
    }
}

/**
 * Draws this line's share of a jump's path down the margin: out of the
 * instruction that jumps, past the lines between, into the one it lands on.
 * The instruction itself is the last thing in each item, so its middle is
 * half a line above the item's bottom edge.
 */
private fun Modifier.jumpLine(jump: JumpLine, part: JumpPart): Modifier = drawWithContent {
    drawContent()
    val x = 5.dp.toPx()
    val reach = 10.dp.toPx()
    val middle = size.height - LineHeight.toPx() / 2
    val stroke = 1.5.dp.toPx()
    val color = jump.color.copy(alpha = 0.85f)
    fun line(from: Offset, to: Offset) = drawLine(color, from, to, stroke, cap = StrokeCap.Round)
    when (part) {
        JumpPart.Between -> line(Offset(x, 0f), Offset(x, size.height))
        JumpPart.Source -> {
            line(Offset(reach, middle), Offset(x, middle))
            line(Offset(x, middle), Offset(x, if (jump.down) size.height else 0f))
        }
        JumpPart.Target -> {
            line(Offset(x, if (jump.down) 0f else size.height), Offset(x, middle))
            line(Offset(x, middle), Offset(reach, middle))
            val head = 3.dp.toPx()
            drawPath(
                Path().apply {
                    moveTo(reach + head, middle)
                    lineTo(reach - head / 2, middle - head)
                    lineTo(reach - head / 2, middle + head)
                    close()
                },
                color,
            )
        }
    }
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
    pointee: String?,
    place: String?,
    targetLabel: String?,
    atPc: Boolean,
    /** What the breakpoint on this line does, if it has one. */
    rule: BreakRule?,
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
        Gutter(atPc, rule, onToggleBreakpoint)
        Text(addressText(line.addr), style = Dbg.DataSmall, maxLines = 1)
        Spacer(Modifier.width(12.dp))
        Text(
            remember(line, targetLabel, pointee, place) { line.insn.listing(targetLabel, pointee, place) },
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

/**
 * The margin of a line: its breakpoint, and the pc's arrow. Tapping it sets
 * or clears the breakpoint. One that stops is round, one that notes the
 * arrival and runs on a diamond, and one that waits for something to hold
 * has a hollow middle.
 */
@Composable
private fun Gutter(atPc: Boolean, rule: BreakRule?, onToggle: () -> Unit) {
    val dot by animateFloatAsState(if (rule != null) 1f else 0f, tween(180, easing = Settle), label = "breakpoint")
    // The mark keeps its shape while it shrinks away.
    val last = remember { arrayOfNulls<BreakRule>(1) }
    if (rule != null) last[0] = rule
    val traces = last[0]?.log == true
    val waits = last[0]?.condition?.isNotEmpty() == true
    Box(
        Modifier
            .width(GutterWidth)
            .fillMaxHeight()
            .clickable(role = Role.Switch, onClickLabel = stringResource(R.string.toggle_breakpoint), onClick = onToggle)
            .drawBehind {
                val centre = Offset(size.width / 2 + 1.dp.toPx(), size.height / 2)
                if (dot > 0f) {
                    if (traces) {
                        fun diamond(reach: Float) = Path().apply {
                            moveTo(centre.x, centre.y - reach)
                            lineTo(centre.x + reach, centre.y)
                            lineTo(centre.x, centre.y + reach)
                            lineTo(centre.x - reach, centre.y)
                            close()
                        }
                        drawPath(diamond(10.dp.toPx() * dot), Dbg.Code.copy(alpha = 0.22f * dot))
                        drawPath(diamond(6.dp.toPx() * dot), Dbg.Code)
                    } else {
                        drawCircle(Dbg.Code.copy(alpha = 0.22f * dot), radius = 9.dp.toPx() * dot, center = centre)
                        drawCircle(Dbg.Code, radius = 5.dp.toPx() * dot, center = centre)
                    }
                    if (waits && !atPc) drawCircle(Dbg.Ink, radius = 1.8.dp.toPx() * dot, center = centre)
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
    val rule = vm.ruleAt(line.addr)
    // A branch leads to its target; a pointer to code leads where it points,
    // which is how calls into other libraries are made.
    val follow = insn.directTarget
        ?: (insn.refers as? Refers.Pointer)?.addr?.takeIf { vm.locate(it)?.region?.executable == true }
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
        // What the operand leads to, in full: the listing has one line for it.
        when (val told = insn.refers) {
            is Refers.Text -> Text(
                (if (told.wide) "u\"" else "\"") + told.text + (if (told.cut) "…\"" else "\""),
                style = Dbg.DataSmall,
                color = Dbg.Quoted,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 6.dp),
            )
            is Refers.Pointer -> Text(
                twoTone(
                    "→ " + (vm.labelAt(told.addr) ?: told.symbol?.label ?: vm.locate(told.addr)?.label ?: told.addr.hex()),
                    told.symbol?.let { "  ${it.module}" } ?: "",
                    Dbg.Text,
                    Dbg.TextFaint,
                ),
                style = Dbg.DataSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 6.dp),
            )
            null -> {}
        }
        // What the breakpoint on this line does, and how often it has been reached.
        if (rule != null) {
            Row(Modifier.padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                BreakMarker(rule)
                Spacer(Modifier.width(8.dp))
                Text(
                    rule.summary(),
                    style = Dbg.DataSmall,
                    color = Dbg.Text,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                val count = vm.reached[line.addr] ?: 0L
                if (count > 0) {
                    Spacer(Modifier.width(10.dp))
                    Text("${grouped(count)}×", style = Dbg.DataTiny, maxLines = 1)
                }
            }
            val info = vm.breakInfo[line.addr]
            if (info != null && info.failed > 0) {
                Text(
                    info.failure?.let { stringResource(R.string.condition_failed_why, grouped(info.failed), it) }
                        ?: stringResource(R.string.condition_failed, grouped(info.failed)),
                    style = Dbg.Caption,
                    color = Dbg.Danger,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
        }
        Row(Modifier.padding(top = 10.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                stringResource(if (rule != null) R.string.code_clear_breakpoint else R.string.code_break),
                onClick = { vm.toggleBreakpoint(line.addr) },
                style = if (rule != null) ButtonStyle.Soft else ButtonStyle.Light,
                height = 36.dp,
                modifier = Modifier.weight(1f),
            )
            // A breakpoint that notes each arrival and lets the program run
            // on; for one that is set, whatever it is to do instead.
            Button(
                stringResource(if (rule != null) R.string.code_edit_rule else R.string.code_trace),
                onClick = { vm.editRule(line.addr, trace = true) },
                style = ButtonStyle.Soft,
                height = 36.dp,
                modifier = Modifier.weight(1f),
            )
            Button(
                stringResource(R.string.code_run_to),
                onClick = { vm.runTo(line.addr) },
                style = ButtonStyle.Soft,
                enabled = stopped && !vm.busy,
                height = 36.dp,
                modifier = Modifier.weight(1.1f),
            )
            Button(
                stringResource(R.string.code_follow),
                onClick = { follow?.let(vm::openCode) },
                style = ButtonStyle.Soft,
                enabled = follow != null,
                height = 36.dp,
                modifier = Modifier.weight(1.1f),
            )
        }
        Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                stringResource(R.string.hex),
                onClick = { vm.goTo(if (insn.branches) line.addr else insn.target ?: line.addr) },
                style = ButtonStyle.Soft,
                height = 36.dp,
                modifier = Modifier.weight(1f),
            )
            Button(
                stringResource(R.string.refs),
                onClick = { vm.findReferences(line.addr) },
                style = ButtonStyle.Soft,
                enabled = !vm.referencesLoading,
                height = 36.dp,
                modifier = Modifier.weight(1f),
            )
            Button(
                stringResource(R.string.code_note),
                onClick = { vm.editNote(line.addr) },
                style = ButtonStyle.Soft,
                height = 36.dp,
                modifier = Modifier.weight(1f),
            )
            Button(
                stringResource(R.string.code_as_c),
                onClick = { vm.decompile(line.addr) },
                style = ButtonStyle.Soft,
                enabled = !vm.decompiling,
                height = 36.dp,
                modifier = Modifier.weight(1f),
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
                if (hits.isEmpty()) {
                    stringResource(R.string.symbols_none)
                } else {
                    pluralStringResource(R.plurals.symbols_count, hits.size, hits.size)
                },
                style = Dbg.Small,
                fontWeight = FontWeight.SemiBold,
                color = Dbg.Text,
                modifier = Modifier.weight(1f),
            )
            IconButton(
                Icons.Filled.Close,
                stringResource(R.string.back_to_listing),
                onClick = vm::closeSymbolHits,
                size = 36.dp,
                background = Color.Transparent,
            )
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
