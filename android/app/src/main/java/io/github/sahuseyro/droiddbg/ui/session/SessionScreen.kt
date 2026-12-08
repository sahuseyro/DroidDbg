package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.GridOn
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.SkipNext
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.proto.StopReason
import io.github.sahuseyro.droiddbg.ui.ActionButton
import io.github.sahuseyro.droiddbg.ui.Hairline
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.signalName
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import kotlinx.coroutines.delay

@Composable
fun SessionScreen(vm: SessionViewModel, onBack: () -> Unit, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxSize().background(Dbg.Ink)) {
        SessionHeader(vm, onBack)
        Hairline()
        Box(Modifier.weight(1f)) {
            when (vm.tab) {
                SessionTab.Maps -> MapsTab(vm)
                SessionTab.Memory -> MemoryTab(vm)
                SessionTab.Search -> SearchTab(vm)
                SessionTab.Threads -> ThreadsTab(vm)
            }
            Notice(vm, Modifier.align(Alignment.BottomCenter))
        }
        Hairline()
        DebugBar(vm)
        Hairline()
        TabBar(selected = vm.tab, onSelect = { vm.tab = it })
    }
}

@Composable
private fun SessionHeader(vm: SessionViewModel, onBack: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(start = 4.dp, end = 14.dp, top = 6.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            Icons.AutoMirrored.Filled.ArrowBack,
            contentDescription = "Back to process list",
            tint = Dbg.Text,
            modifier = Modifier.size(44.dp).clip(RoundedCornerShape(22.dp)).clickable(onClick = onBack).padding(11.dp),
        )
        Column(Modifier.weight(1f).padding(horizontal = 4.dp)) {
            Text(
                vm.title,
                color = Dbg.Text,
                fontSize = 16.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                "${vm.pid} · ${vm.subtitle}",
                style = Dbg.DataSmall,
                color = Dbg.TextDim,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        StateTag(vm.target)
    }
}

/** The target's state as a word, not a light: it must read at a glance. */
@Composable
private fun StateTag(state: TargetState) {
    val (label, color) = when (state) {
        TargetState.Detached -> "DETACHED" to Dbg.TextDim
        TargetState.Running -> "RUNNING" to Dbg.Green
        TargetState.Stopped -> "STOPPED" to Dbg.Amber
        TargetState.Exited -> "EXITED" to Dbg.Red
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.width(3.dp).height(16.dp).background(color))
        Spacer(Modifier.width(7.dp))
        Text(label, style = Dbg.Label, color = color, fontWeight = FontWeight.Bold)
    }
}

/** Execution control, always within thumb reach whatever tab is open. */
@Composable
private fun DebugBar(vm: SessionViewModel) {
    Row(
        Modifier.fillMaxWidth().background(Dbg.Surface).padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        when (vm.target) {
            TargetState.Detached -> {
                StatusLine("Memory tools work without attaching.", Dbg.TextDim, Modifier.weight(1f))
                ActionButton("ATTACH", onClick = vm::attach, primary = true, enabled = !vm.busy)
            }
            TargetState.Exited -> {
                val status = vm.exitStatus
                val how = when (status?.kind) {
                    "code" -> "with code ${status.value}"
                    "signal" -> "on ${signalName(status.value ?: 0)}"
                    else -> ""
                }
                StatusLine("Process exited $how".trim() + ".", Dbg.Red, Modifier.weight(1f))
            }
            TargetState.Running -> {
                StatusLine("Running.", Dbg.Green, Modifier.weight(1f))
                ActionButton("DETACH", onClick = vm::detach, enabled = !vm.busy)
                ActionButton("PAUSE", onClick = vm::pause, icon = Icons.Filled.Pause, primary = true, enabled = !vm.busy)
            }
            TargetState.Stopped -> {
                StatusLine(stopText(vm), Dbg.Amber, Modifier.weight(1f))
                ActionButton("DETACH", onClick = vm::detach, enabled = !vm.busy)
                ActionButton("STEP", onClick = vm::step, icon = Icons.Filled.SkipNext, enabled = !vm.busy)
                ActionButton("RUN", onClick = vm::resume, icon = Icons.Filled.PlayArrow, primary = true, enabled = !vm.busy)
            }
        }
    }
}

private fun stopText(vm: SessionViewModel): String {
    val stop = vm.lastStop ?: return "Stopped."
    val why = when (stop.reason) {
        StopReason.Interrupt -> "paused"
        StopReason.Trap -> "step"
        StopReason.Signal -> signalName(stop.signal)
    }
    return "$why · ${stop.tid} · ${stop.pc.hex()}"
}

@Composable
private fun StatusLine(text: String, color: Color, modifier: Modifier = Modifier) {
    Text(text, style = Dbg.DataSmall, color = color, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = modifier)
}

@Composable
private fun TabBar(selected: SessionTab, onSelect: (SessionTab) -> Unit) {
    Row(Modifier.fillMaxWidth().background(Dbg.Ink)) {
        SessionTab.entries.forEach { tab ->
            val active = tab == selected
            val (icon, label) = tab.presentation()
            Column(
                Modifier.weight(1f).clickable(role = Role.Tab) { onSelect(tab) },
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                // The marker sits on the hairline above, tying the tab to the page.
                Box(Modifier.width(28.dp).height(2.dp).background(if (active) Dbg.Amber else Color.Transparent))
                Spacer(Modifier.height(7.dp))
                Icon(icon, contentDescription = null, tint = if (active) Dbg.Amber else Dbg.TextDim, modifier = Modifier.size(20.dp))
                Spacer(Modifier.height(3.dp))
                Text(label, style = Dbg.Label, color = if (active) Dbg.Text else Dbg.TextDim)
                Spacer(Modifier.height(8.dp))
            }
        }
    }
}

private fun SessionTab.presentation(): Pair<ImageVector, String> = when (this) {
    SessionTab.Maps -> Icons.AutoMirrored.Filled.List to "MAPS"
    SessionTab.Memory -> Icons.Filled.GridOn to "MEMORY"
    SessionTab.Search -> Icons.Filled.Search to "SEARCH"
    SessionTab.Threads -> Icons.Filled.Memory to "THREADS"
}

/** A failure message that clears itself; errors must not need dismissing. */
@Composable
private fun Notice(vm: SessionViewModel, modifier: Modifier = Modifier) {
    val message = vm.notice ?: return
    LaunchedEffect(message) {
        delay(4000)
        if (vm.notice == message) vm.notice = null
    }
    Text(
        message,
        style = Dbg.DataSmall,
        color = Dbg.Ink,
        modifier = modifier
            .padding(12.dp)
            .clip(RoundedCornerShape(6.dp))
            .background(Dbg.Red)
            .clickable { vm.notice = null }
            .padding(horizontal = 12.dp, vertical = 10.dp),
    )
}
