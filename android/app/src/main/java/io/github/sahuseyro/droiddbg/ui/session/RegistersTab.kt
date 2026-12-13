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
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.horizontalScroll
import io.github.sahuseyro.droiddbg.R
import androidx.compose.foundation.rememberScrollState
import io.github.sahuseyro.droiddbg.proto.Register
import io.github.sahuseyro.droiddbg.proto.StopInfo
import io.github.sahuseyro.droiddbg.proto.StopReason
import io.github.sahuseyro.droiddbg.proto.SyscallRecord
import io.github.sahuseyro.droiddbg.ui.ChoosableSignals
import io.github.sahuseyro.droiddbg.ui.isSyscallError
import io.github.sahuseyro.droiddbg.ui.signalMeaning
import io.github.sahuseyro.droiddbg.ui.signalName
import io.github.sahuseyro.droiddbg.ui.syscallArgs
import io.github.sahuseyro.droiddbg.ui.syscallResult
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
            stringResource(R.string.not_attached),
            stringResource(R.string.registers_detached_body),
            modifier.padding(bottom = DockClearance),
        ) { Button(stringResource(R.string.attach), onClick = vm::attach, style = ButtonStyle.Accent, enabled = !vm.busy) }

        TargetState.Exited -> EmptyState(stringResource(R.string.process_exited), stringResource(R.string.process_exited_body), modifier)

        // A running program has no registers to show, but its system calls
        // can be followed as they happen.
        TargetState.Running -> if (vm.tracing || vm.calls.isNotEmpty()) {
            Column(modifier.fillMaxSize()) {
                Row(
                    Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(stringResource(R.string.running), style = Dbg.Small, fontWeight = FontWeight.SemiBold, color = Dbg.Text)
                        Text(stringResource(R.string.pause_to_read), style = Dbg.Caption)
                    }
                    Button(
                        stringResource(R.string.pause),
                        onClick = vm::pause,
                        style = ButtonStyle.Accent,
                        icon = Icons.Filled.Pause,
                        enabled = !vm.busy,
                        height = 40.dp,
                    )
                }
                SyscallLog(vm)
            }
        } else {
            EmptyState(
                stringResource(R.string.running),
                stringResource(R.string.registers_running_body),
                modifier.padding(bottom = DockClearance),
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(stringResource(R.string.pause), onClick = vm::pause, style = ButtonStyle.Accent, icon = Icons.Filled.Pause, enabled = !vm.busy)
                    Button(stringResource(R.string.log_syscalls), onClick = { vm.traceCalls(true) }, style = ButtonStyle.Soft, enabled = !vm.busy)
                }
            }
        }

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
            EmptyState(
                stringResource(R.string.registers_reading),
                stringResource(R.string.thread_number, vm.selectedTid ?: vm.pid),
                Modifier.padding(bottom = DockClearance),
            )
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

        // A stop for a signal says which, and leaves what becomes of it to choose.
        val stop = vm.lastStop
        if (stop != null && stop.reason == StopReason.Signal) SignalCard(vm, stop)

        // Five views side by side. Where the screen is too narrow for them
        // the row scrolls, and brings the chosen one into sight.
        val views = rememberScrollState()
        LaunchedEffect(vm.threadView, views.maxValue) {
            if (views.maxValue in 1 until Int.MAX_VALUE) {
                views.animateScrollTo(views.maxValue * vm.threadView.ordinal / ThreadView.entries.lastIndex)
            }
        }
        Row(
            Modifier.horizontalScroll(views).padding(start = 16.dp, end = 16.dp, top = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            ThreadView.entries.forEach { view ->
                Chip(
                    label = stringResource(view.labelRes),
                    detail = vm.frames.size.takeIf { view == ThreadView.Calls && it > 0 }?.toString(),
                    selected = view == vm.threadView,
                    onClick = { vm.threadView = view },
                    horizontalPadding = 10.dp,
                )
            }
        }

        when (vm.threadView) {
            ThreadView.Registers -> RegisterGrid(vm, registers)
            ThreadView.Calls -> CallStack(vm)
            ThreadView.Stack -> StackWords(vm, registers)
            ThreadView.Syscalls -> SyscallLog(vm)
            ThreadView.Signals -> SignalChoice(vm)
        }
    }
}

/** The signal the process stopped for, what it says went wrong, and a way to keep it from the program. */
@Composable
private fun SignalCard(vm: SessionViewModel, stop: StopInfo) {
    val dropped = vm.signalDropped
    Card(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    if (stop.tid != vm.selectedTid) {
                        stringResource(R.string.signal_in_thread, signalName(stop.signal), stop.tid)
                    } else {
                        signalName(stop.signal)
                    },
                    style = Dbg.Data,
                    fontWeight = FontWeight.SemiBold,
                    color = Dbg.Danger,
                    maxLines = 1,
                )
                val told = listOfNotNull(
                    signalMeaning(stop.signal)?.let { stringResource(it) },
                    stop.addr?.let { addr ->
                        val at = vm.locate(addr)
                        if (at != null) {
                            stringResource(R.string.signal_address_at, addr.hex(), at.label)
                        } else {
                            stringResource(R.string.signal_address, addr.hex())
                        }
                    },
                    stop.sender?.let {
                        if (it == vm.pid) stringResource(R.string.signal_from_self) else stringResource(R.string.signal_from_process, it)
                    },
                )
                if (told.isNotEmpty()) Text(told.joinToString(" "), style = Dbg.Caption, modifier = Modifier.padding(top = 2.dp))
            }
            Spacer(Modifier.width(10.dp))
            Button(
                stringResource(if (dropped) R.string.signal_dropped else R.string.signal_drop),
                onClick = vm::dropSignal,
                style = ButtonStyle.Soft,
                enabled = !dropped && !vm.busy,
                height = 36.dp,
            )
        }
        Text(
            stringResource(if (dropped) R.string.signal_dropped_body else R.string.signal_pending_body),
            style = Dbg.Caption,
            color = Dbg.TextFaint,
            modifier = Modifier.padding(top = 6.dp),
        )
    }
}

/** Which signals stop the process before the program gets them. */
@Composable
private fun SignalChoice(vm: SessionViewModel) {
    LazyVerticalGrid(
        columns = GridCells.Adaptive(104.dp),
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = DockClearance),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item(span = { GridItemSpan(maxLineSpan) }) {
            Column(Modifier.padding(bottom = 2.dp)) {
                Text(
                    stringResource(R.string.signals_help),
                    style = Dbg.Small,
                )
                Text(
                    stringResource(R.string.signals_segv_note),
                    style = Dbg.Caption,
                    color = Dbg.TextFaint,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
        }
        items(ChoosableSignals, key = { it }) { signal ->
            Chip(
                label = signalName(signal).removePrefix("SIG"),
                detail = signal.toString(),
                mono = true,
                selected = signal in vm.stopsOn,
                onClick = { vm.toggleSignal(signal) },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

/**
 * The system calls the program makes, newest first: what it asked the
 * kernel for, the file it named and what came back.
 */
@Composable
private fun SyscallLog(vm: SessionViewModel) {
    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            TextInput(
                value = vm.syscallFilter,
                onValueChange = { vm.syscallFilter = it },
                placeholder = stringResource(R.string.syscall_filter_hint),
                label = stringResource(R.string.syscall_only),
                mono = true,
                imeAction = ImeAction.Done,
                onSubmit = { vm.traceCalls(true) },
                height = 44.dp,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            Button(
                stringResource(if (vm.tracing) R.string.syscall_stop else R.string.syscall_log),
                onClick = { vm.traceCalls(!vm.tracing) },
                style = if (vm.tracing) ButtonStyle.Light else ButtonStyle.Accent,
                enabled = !vm.busy,
                height = 44.dp,
            )
        }
        val calls = vm.calls
        if (calls.isEmpty()) {
            EmptyState(
                stringResource(if (vm.tracing) R.string.syscall_waiting else R.string.syscalls),
                stringResource(if (vm.tracing) R.string.syscall_waiting_body else R.string.syscalls_body),
                Modifier.padding(bottom = DockClearance),
            )
            return@Column
        }
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 4.dp).height(36.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                pluralStringResource(R.plurals.syscall_count, vm.callCount.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), vm.callCount),
                style = Dbg.DataSmall,
                color = if (vm.tracing) Dbg.CopperLight else Dbg.TextDim,
            )
            if (vm.callCount > calls.size) {
                Spacer(Modifier.width(8.dp))
                Text(stringResource(R.string.newest_kept, calls.size.toString()), style = Dbg.DataTiny)
            }
            Spacer(Modifier.weight(1f))
            Button(stringResource(R.string.clear), onClick = vm::clearCalls, style = ButtonStyle.Soft, height = 30.dp)
            Spacer(Modifier.width(8.dp))
        }
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = DockClearance)) {
            items(calls.size) { index ->
                SyscallRow(calls[calls.size - 1 - index], several = vm.threads.size > 1)
            }
        }
    }
}

@Composable
private fun SyscallRow(call: SyscallRecord, several: Boolean) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 5.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(call.name, style = Dbg.DataSmall, fontWeight = FontWeight.Medium, color = Dbg.Text, maxLines = 1)
                if (several) {
                    Spacer(Modifier.width(8.dp))
                    Text(call.tid.toString(), style = Dbg.DataTiny, color = Dbg.TextFaint)
                }
            }
            // The file it names says more than the pointer to that name.
            Text(
                call.path ?: syscallArgs(call.args).ifEmpty { stringResource(R.string.no_arguments) },
                style = Dbg.DataTiny,
                color = if (call.path != null) Dbg.Heap else Dbg.TextDim,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.width(10.dp))
        val ret = call.ret
        Text(
            if (ret == null) "…" else syscallResult(ret),
            style = Dbg.DataSmall,
            color = when {
                ret == null -> Dbg.TextFaint
                isSyscallError(ret) -> Dbg.Code
                else -> Dbg.CopperLight
            },
            maxLines = 1,
        )
    }
}

@Composable
private fun PcCard(vm: SessionViewModel, registers: Registers) {
    val changedKey = vm.registerSerial.takeIf { vm.changedRegisters.isNotEmpty() }
    val pcLocation = vm.locate(registers.pc)
    val pcName = registers.values.firstOrNull { it.name in PcRegisters }?.name
    Card(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 12.dp)) {
        Row(verticalAlignment = Alignment.Bottom) {
            Text(stringResource(R.string.program_counter), style = Dbg.Small, modifier = Modifier.weight(1f))
            Text(
                when (val steps = vm.stepsSinceStop) {
                    0 -> stringResource(R.string.pc_stopped)
                    else -> pluralStringResource(R.plurals.steps_since_stop, steps, steps)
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
                    stringResource(R.string.change_pc),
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
                    ?: stringResource(R.string.not_mapped),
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
            Text(stringResource(R.string.register_set), style = Dbg.Small)
            Spacer(Modifier.width(6.dp))
            Text(
                Aliases[register.name]?.let { "${register.name} ($it)" } ?: register.name,
                style = Dbg.Data,
                fontWeight = FontWeight.SemiBold,
                color = Dbg.CopperLight,
            )
            Spacer(Modifier.width(10.dp))
            Text(
                stringResource(R.string.register_now, register.value.hex()) + (location?.let { "  → ${it.label}" } ?: ""),
                style = Dbg.DataTiny,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            IconButton(
                Icons.Filled.Close,
                stringResource(R.string.register_stop_editing),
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
                placeholder = stringResource(R.string.register_hint),
                label = "0x",
                mono = true,
                imeAction = ImeAction.Done,
                onSubmit = vm::submitRegister,
                height = 42.dp,
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            Button(stringResource(R.string.register_apply), onClick = vm::submitRegister, style = ButtonStyle.Accent, enabled = !vm.busy, height = 42.dp)
            if (location != null) {
                Spacer(Modifier.width(8.dp))
                Button(
                    stringResource(if (location.region.executable) R.string.code else R.string.hex),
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
                        frame.symbol?.module ?: location?.name ?: stringResource(R.string.not_mapped),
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
                    stringResource(R.string.frames_only_current),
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
        EmptyState(
            stringResource(R.string.stack_unreadable),
            stringResource(R.string.stack_unreadable_body, registers.sp.hex()),
            Modifier.padding(bottom = DockClearance),
        )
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

/** The flags set in [value], or "" for none. */
private fun flags(value: ULong, name: String): String {
    val set = if (name == "eflags") {
        listOf("CF" to 0, "ZF" to 6, "SF" to 7, "OF" to 11).filter { (value shr it.second) and 1uL == 1uL }.map { it.first }
    } else {
        listOf("N" to 31, "Z" to 30, "C" to 29, "V" to 28).filter { (value shr it.second) and 1uL == 1uL }.map { it.first }
    }
    return set.joinToString(" ")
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
        register.name in FlagRegisters -> flags(value, register.name).ifEmpty { stringResource(R.string.no_flags) } to Dbg.TextFaint
        location != null -> "→ ${location.label}" to locationColor(location)
        value in 0x20uL..0x7EuL -> "'${value.toInt().toChar()}'" to Dbg.TextFaint
        else -> "" to Dbg.TextFaint
    }
    Column(
        modifier
            .flash(flashKey)
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) Dbg.Raised else Color.Transparent)
            .clickable(onClickLabel = stringResource(R.string.register_edit, register.name), onClick = onOpen)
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
