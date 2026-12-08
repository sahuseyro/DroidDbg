package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.proto.Register
import io.github.sahuseyro.droiddbg.proto.Registers
import io.github.sahuseyro.droiddbg.ui.Button
import io.github.sahuseyro.droiddbg.ui.ButtonStyle
import io.github.sahuseyro.droiddbg.ui.Card
import io.github.sahuseyro.droiddbg.ui.Chip
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.IconButton
import io.github.sahuseyro.droiddbg.ui.Location
import io.github.sahuseyro.droiddbg.ui.MemoryKind
import io.github.sahuseyro.droiddbg.ui.TextInput
import io.github.sahuseyro.droiddbg.ui.flash
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.hexPadded
import io.github.sahuseyro.droiddbg.ui.kind
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

/** Registers that hold flags rather than values or addresses. */
private val FlagRegisters = setOf("pstate", "cpsr", "eflags")

/** Registers shown on the program counter card instead of the grid. */
private val PcRegisters = setOf("pc", "rip")

private val Aliases = mapOf("x29" to "fp", "x30" to "lr")

@Composable
fun RegistersTab(vm: SessionViewModel, modifier: Modifier = Modifier) {
    when (vm.target) {
        TargetState.Detached -> EmptyState(
            "Not attached",
            "Attaching stops the process so its threads and registers can be read. " +
                "It runs again as soon as you resume or detach.",
            modifier.padding(bottom = DockClearance),
        ) { Button("Attach", onClick = vm::attach, style = ButtonStyle.Accent, enabled = !vm.busy) }

        TargetState.Exited -> EmptyState("Process exited", "There are no threads left to inspect.", modifier)

        TargetState.Running -> EmptyState(
            "Running",
            "Registers change too fast to read while the process runs. Pause it to look.",
            modifier.padding(bottom = DockClearance),
        ) { Button("Pause", onClick = vm::pause, style = ButtonStyle.Accent, icon = Icons.Filled.Pause, enabled = !vm.busy) }

        TargetState.Stopped -> Stopped(vm, modifier)
    }
}

@Composable
private fun Stopped(vm: SessionViewModel, modifier: Modifier) {
    Column(modifier.fillMaxSize()) {
        LazyRow(
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            items(vm.threads, key = { it.tid }) { thread ->
                Chip(
                    label = thread.tid.toString(),
                    detail = thread.name.ifEmpty { null },
                    mono = true,
                    selected = thread.tid == vm.selectedTid,
                    onClick = { vm.selectThread(thread.tid) },
                )
            }
        }

        val registers = vm.registers
        if (registers == null) {
            EmptyState("Reading registers", "Thread ${vm.selectedTid ?: vm.pid}", Modifier.padding(bottom = DockClearance))
            return@Column
        }

        // The card at the top is the program counter, until a register is
        // picked for editing; up here the keyboard does not cover it.
        AnimatedContent(
            vm.editedRegister,
            transitionSpec = { fadeIn(tween(180)) togetherWith fadeOut(tween(100)) },
            label = "threadCard",
        ) { edited ->
            val register = registers.values.firstOrNull { it.name == edited }
            if (register != null) RegisterEditor(vm, register) else PcCard(vm, registers)
        }

        Row(
            Modifier.padding(start = 16.dp, end = 16.dp, top = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ThreadView.entries.forEach { view ->
                Chip(
                    label = view.label,
                    detail = vm.frames.size.takeIf { view == ThreadView.Calls && it > 0 }?.toString(),
                    selected = view == vm.threadView,
                    onClick = { vm.threadView = view },
                )
            }
        }

        when (vm.threadView) {
            ThreadView.Registers -> RegisterGrid(vm, registers)
            ThreadView.Calls -> CallStack(vm)
            ThreadView.Stack -> StackWords(vm, registers)
        }
    }
}

@Composable
private fun PcCard(vm: SessionViewModel, registers: Registers) {
    val changedKey = vm.registerSerial.takeIf { vm.changedRegisters.isNotEmpty() }
    val pcLocation = vm.locate(registers.pc)
    val pcName = registers.values.firstOrNull { it.name in PcRegisters }?.name
    Card(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp)) {
        Row(verticalAlignment = Alignment.Bottom) {
            Text("Program counter", style = Dbg.Small, modifier = Modifier.weight(1f))
            Text(
                when (val steps = vm.stepsSinceStop) {
                    0 -> "stopped"
                    1 -> "1 step since stop"
                    else -> "$steps steps since stop"
                },
                style = Dbg.Caption,
                color = Dbg.TextFaint,
            )
        }
        Row(Modifier.padding(top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                registers.pc.hex(),
                style = Dbg.Data.copy(fontSize = 20.sp, lineHeight = 26.sp),
                modifier = Modifier
                    .flash(changedKey?.takeIf { vm.stepsSinceStop > 0 })
                    .clip(RoundedCornerShape(8.dp))
                    .clickable { vm.openCode(registers.pc) }
                    .padding(horizontal = 6.dp, vertical = 2.dp),
            )
            if (pcName != null) {
                IconButton(
                    Icons.Filled.Edit,
                    "Change the program counter",
                    onClick = { vm.editRegister(pcName) },
                    size = 32.dp,
                    background = Color.Transparent,
                    tint = Dbg.TextFaint,
                )
            }
            Spacer(Modifier.weight(1f))
            Text(
                // The function it is in, when the library names it.
                vm.names[registers.pc]?.label
                    ?: pcLocation?.let { "${it.label} ${it.region.perms.take(3)}" }
                    ?: "not mapped",
                style = Dbg.Data,
                color = pcLocation?.let { locationColor(it) } ?: Dbg.TextFaint,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

/** The card for giving one register a new value. */
@Composable
private fun RegisterEditor(vm: SessionViewModel, register: Register) {
    val location = vm.locate(register.value)
    Card(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Set", style = Dbg.Small)
            Spacer(Modifier.width(6.dp))
            Text(
                Aliases[register.name]?.let { "${register.name} ($it)" } ?: register.name,
                style = Dbg.Data,
                fontWeight = FontWeight.SemiBold,
                color = Dbg.CopperLight,
            )
            Spacer(Modifier.width(10.dp))
            Text(
                "now ${register.value.hex()}" + (location?.let { "  → ${it.label}" } ?: ""),
                style = Dbg.DataTiny,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            IconButton(
                Icons.Filled.Close,
                "Stop editing",
                onClick = { vm.editRegister(null) },
                size = 32.dp,
                background = Color.Transparent,
                tint = Dbg.TextDim,
            )
        }
        Row(Modifier.padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            TextInput(
                value = vm.registerInput,
                onValueChange = { vm.registerInput = it },
                placeholder = "hex value",
                label = "0x",
                mono = true,
                imeAction = ImeAction.Done,
                onSubmit = vm::submitRegister,
                height = 42.dp,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            Button("Set", onClick = vm::submitRegister, style = ButtonStyle.Accent, enabled = !vm.busy, height = 42.dp)
            if (location != null) {
                Spacer(Modifier.width(8.dp))
                Button(
                    if (location.region.executable) "Code" else "Hex",
                    onClick = { if (location.region.executable) vm.openCode(register.value) else vm.goTo(register.value) },
                    style = ButtonStyle.Soft,
                    height = 42.dp,
                )
            }
        }
    }
}

@Composable
private fun RegisterGrid(vm: SessionViewModel, registers: Registers) {
    val shown = registers.values.filter { it.name !in PcRegisters }
    // Wide enough for the longest name, so none of them wraps (x86 has orig_rax).
    val nameWidth = (shown.maxOf { (Aliases[it.name] ?: it.name).length } * 7 + 10).coerceAtLeast(40).dp
    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 8.dp, end = 8.dp, top = 8.dp, bottom = DockClearance),
    ) {
        items(shown.chunked(2), key = { it.first().name }) { pair ->
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                pair.forEach { register ->
                    RegisterCell(
                        register = register,
                        location = vm.locate(register.value),
                        nameWidth = nameWidth,
                        flashKey = if (register.name in vm.changedRegisters) vm.registerSerial else null,
                        selected = register.name == vm.editedRegister,
                        onOpen = { vm.editRegister(register.name.takeIf { it != vm.editedRegister }) },
                        modifier = Modifier.weight(1f),
                    )
                }
                if (pair.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}

/** Who called whom to get here, innermost call first. */
@Composable
private fun CallStack(vm: SessionViewModel) {
    val frames = vm.frames
    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(top = 8.dp, bottom = DockClearance),
    ) {
        itemsIndexed(frames) { index, frame ->
            val location = vm.locate(frame.pc)
            Row(
                Modifier
                    .fillMaxWidth()
                    .clickable { vm.openCode(frame.pc) }
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    index.toString(),
                    style = Dbg.DataSmall,
                    color = if (index == 0) Dbg.Copper else Dbg.TextGhost,
                    modifier = Modifier.width(28.dp),
                )
                Column(Modifier.weight(1f)) {
                    Text(
                        frame.symbol?.label ?: location?.label ?: frame.pc.hex(),
                        style = Dbg.Data,
                        color = if (frame.symbol != null) Dbg.Text else Dbg.TextDim,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        frame.symbol?.module ?: location?.name ?: "not mapped",
                        style = Dbg.Caption,
                        color = Dbg.TextFaint,
                        maxLines = 1,
                    )
                }
                Spacer(Modifier.width(10.dp))
                Text(frame.pc.hexPadded(1), style = Dbg.DataTiny, color = Dbg.Address)
            }
        }
        if (frames.size <= 1) {
            item {
                Text(
                    "Only the current function could be found. This code keeps no frame pointers, " +
                        "so its callers cannot be traced; the Stack view still shows the return addresses.",
                    style = Dbg.Small,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                )
            }
        }
    }
}

/** The stack from the stack pointer up, with what each word points at. */
@Composable
private fun StackWords(vm: SessionViewModel, registers: Registers) {
    val words = vm.stackWords
    if (words.isEmpty()) {
        EmptyState("Stack not readable", "Nothing could be read at ${registers.sp.hex()}.", Modifier.padding(bottom = DockClearance))
        return
    }
    val returns = vm.frames.drop(1).mapTo(HashSet()) { it.pc }
    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(top = 8.dp, bottom = DockClearance),
    ) {
        items(words, key = { it.addr.toLong() }) { word ->
            val location = vm.locate(word.value)
            val code = location?.region?.executable == true
            Row(
                Modifier
                    .fillMaxWidth()
                    .height(30.dp)
                    .clickable(enabled = location != null) { if (code) vm.openCode(word.value) else vm.goTo(word.value) }
                    .padding(horizontal = 16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "+" + (word.addr - registers.sp).toString(16).padStart(3, '0'),
                    style = Dbg.DataTiny,
                    color = Dbg.TextGhost,
                    modifier = Modifier.width(44.dp),
                )
                Text(
                    word.value.hexPadded(16),
                    style = Dbg.Data,
                    color = if (word.value == 0uL) Dbg.TextGhost else Dbg.Text,
                )
                Spacer(Modifier.width(12.dp))
                val note = when {
                    location == null -> ""
                    code -> vm.names[word.value]?.label ?: location.label
                    else -> location.label
                }
                if (word.value in returns) {
                    Text("ret", style = Dbg.DataTiny, fontWeight = FontWeight.SemiBold, color = Dbg.Copper)
                    Spacer(Modifier.width(6.dp))
                }
                Text(
                    note,
                    style = Dbg.DataSmall,
                    color = location?.let { locationColor(it) } ?: Dbg.TextFaint,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

private fun locationColor(location: Location): Color = when (location.region.kind()) {
    MemoryKind.Code -> Dbg.CodeText
    MemoryKind.Stack -> Dbg.Stack
    MemoryKind.Heap -> Dbg.Heap
    MemoryKind.Data -> if (location.region.writable) Dbg.CopperLight else Dbg.TextDim
    MemoryKind.Other -> Dbg.TextDim
}

private fun flags(value: ULong, name: String): String {
    val set = if (name == "eflags") {
        listOf("CF" to 0, "ZF" to 6, "SF" to 7, "OF" to 11).filter { (value shr it.second) and 1uL == 1uL }.map { it.first }
    } else {
        listOf("N" to 31, "Z" to 30, "C" to 29, "V" to 28).filter { (value shr it.second) and 1uL == 1uL }.map { it.first }
    }
    return set.joinToString(" ").ifEmpty { "no flags" }
}

@Composable
private fun RegisterCell(
    register: Register,
    location: Location?,
    nameWidth: Dp,
    flashKey: Int?,
    selected: Boolean,
    onOpen: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val value = register.value
    val (note, noteColor) = when {
        register.name in FlagRegisters -> flags(value, register.name) to Dbg.TextFaint
        location != null -> "→ ${location.label}" to locationColor(location)
        value in 0x20uL..0x7EuL -> "'${value.toInt().toChar()}'" to Dbg.TextFaint
        else -> "" to Dbg.TextFaint
    }
    Column(
        modifier
            .flash(flashKey)
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) Dbg.Raised else Color.Transparent)
            .clickable(onClickLabel = "Edit ${register.name}", onClick = onOpen)
            .height(40.dp)
            .padding(horizontal = 8.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        val text = value.hex()
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                Aliases[register.name] ?: register.name,
                style = Dbg.DataSmall,
                color = Dbg.TextFaint,
                maxLines = 1,
                modifier = Modifier.width(nameWidth),
            )
            Text(
                text,
                // A full 64-bit value would not fit beside its name at the usual size.
                style = if (text.length > 14) Dbg.DataSmall.copy(color = Dbg.Text) else Dbg.Data,
                color = if (value == 0uL) Dbg.TextGhost else Dbg.Text,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (note.isNotEmpty()) {
            Text(
                note,
                style = Dbg.DataTiny,
                color = noteColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = nameWidth),
            )
        }
    }
}
