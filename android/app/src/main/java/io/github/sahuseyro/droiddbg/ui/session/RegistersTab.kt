package io.github.sahuseyro.droiddbg.ui.session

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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.proto.Register
import io.github.sahuseyro.droiddbg.ui.Button
import io.github.sahuseyro.droiddbg.ui.ButtonStyle
import io.github.sahuseyro.droiddbg.ui.Card
import io.github.sahuseyro.droiddbg.ui.Chip
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.Location
import io.github.sahuseyro.droiddbg.ui.MemoryKind
import io.github.sahuseyro.droiddbg.ui.flash
import io.github.sahuseyro.droiddbg.ui.hex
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

        val changedKey = vm.registerSerial.takeIf { vm.changedRegisters.isNotEmpty() }
        val pcLocation = vm.locate(registers.pc)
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

        val shown = registers.values.filter { it.name !in PcRegisters }
        // Wide enough for the longest name, so none of them wraps (x86 has orig_rax).
        val nameWidth = (shown.maxOf { (Aliases[it.name] ?: it.name).length } * 7 + 10).coerceAtLeast(40).dp
        LazyColumn(
            Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 8.dp, end = 8.dp, top = 10.dp, bottom = DockClearance),
        ) {
            items(shown.chunked(2), key = { it.first().name }) { pair ->
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    pair.forEach { register ->
                        RegisterCell(
                            register = register,
                            location = vm.locate(register.value),
                            nameWidth = nameWidth,
                            flashKey = if (register.name in vm.changedRegisters) vm.registerSerial else null,
                            onOpen = { vm.goTo(register.value) },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    if (pair.size == 1) Spacer(Modifier.weight(1f))
                }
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
            .clickable(enabled = location != null, onClick = onOpen)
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
