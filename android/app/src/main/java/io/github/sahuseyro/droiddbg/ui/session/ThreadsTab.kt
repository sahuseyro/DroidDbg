package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.sahuseyro.droiddbg.proto.Register
import io.github.sahuseyro.droiddbg.proto.ThreadInfo
import io.github.sahuseyro.droiddbg.ui.ActionButton
import io.github.sahuseyro.droiddbg.ui.ColumnHeader
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.Hairline
import io.github.sahuseyro.droiddbg.ui.hexPadded
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

@Composable
fun ThreadsTab(vm: SessionViewModel, modifier: Modifier = Modifier) {
    when (vm.target) {
        TargetState.Detached -> EmptyState(
            "NOT ATTACHED",
            "Attaching stops the process so its threads and registers can be read. " +
                "It keeps running again as soon as you resume or detach.",
            modifier,
        ) { ActionButton("ATTACH", onClick = vm::attach, primary = true, enabled = !vm.busy) }

        TargetState.Exited -> EmptyState("PROCESS EXITED", "There are no threads left to inspect.", modifier)

        else -> Column(modifier.fillMaxSize()) {
            val count = if (vm.threads.size == 1) "1 THREAD" else "${vm.threads.size} THREADS"
            ColumnHeader(count,if (vm.target == TargetState.Running) "RUNNING" else "STOPPED", inset = 12.dp)
            LazyRow(
                contentPadding = PaddingValues(horizontal = 12.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                items(vm.threads, key = { it.tid }) { thread ->
                    ThreadChip(thread, selected = thread.tid == vm.selectedTid) { vm.selectThread(thread.tid) }
                }
            }
            Spacer(Modifier.padding(top = 10.dp))
            Hairline()

            val registers = vm.registers
            when {
                vm.target == TargetState.Running ->
                    EmptyState("TARGET IS RUNNING", "Pause it to read registers.")
                registers == null -> EmptyState("READING REGISTERS", "Thread ${vm.selectedTid ?: vm.pid}")
                else -> {
                    ColumnHeader("REGISTERS · ${registers.arch.uppercase()}", "TAP A VALUE TO OPEN IT", inset = 12.dp)
                    // Two registers per line keeps all of aarch64 on one screen.
                    val rows = registers.values.chunked(2)
                    // Wide enough for the longest name, so none of them wraps.
                    val nameWidth = (registers.values.maxOf { it.name.length } * 7 + 8).dp
                    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 8.dp)) {
                        items(rows) { pair ->
                            Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp)) {
                                pair.forEach { register ->
                                    RegisterCell(
                                        register,
                                        nameWidth = nameWidth,
                                        changed = register.name in vm.changedRegisters,
                                        onClick = { vm.goTo(register.value) },
                                        modifier = Modifier.weight(1f),
                                    )
                                }
                                if (pair.size == 1) Spacer(Modifier.weight(1f))
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ThreadChip(thread: ThreadInfo, selected: Boolean, onClick: () -> Unit) {
    val shape = RoundedCornerShape(6.dp)
    Column(
        Modifier
            .clip(shape)
            .background(if (selected) Dbg.Raised else Color.Transparent)
            .border(1.dp, if (selected) Dbg.Amber else Dbg.Line, shape)
            .clickable(role = Role.Tab, onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 6.dp),
    ) {
        Text(thread.tid.toString(), style = Dbg.Data, color = if (selected) Dbg.Amber else Dbg.Text)
        Text(thread.name.ifEmpty { "?" }, style = Dbg.DataSmall, color = Dbg.TextDim, maxLines = 1)
    }
}

@Composable
private fun RegisterCell(
    register: Register,
    nameWidth: Dp,
    changed: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier
            .clip(RoundedCornerShape(4.dp))
            .clickable(onClick = onClick)
            .heightIn(min = 32.dp)
            .padding(horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            register.name,
            style = Dbg.DataSmall,
            color = Dbg.TextDim,
            maxLines = 1,
            modifier = Modifier.width(nameWidth),
        )
        Text(
            register.value.hexPadded(16),
            style = Dbg.DataSmall,
            color = if (changed) Dbg.Amber else Dbg.Text,
            fontWeight = if (changed) FontWeight.Bold else FontWeight.Normal,
            maxLines = 1,
        )
    }
}
