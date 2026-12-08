package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.material.icons.filled.LinkOff
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.SkipNext
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.proto.StopReason
import io.github.sahuseyro.droiddbg.ui.AppTile
import io.github.sahuseyro.droiddbg.ui.Button
import io.github.sahuseyro.droiddbg.ui.ButtonStyle
import io.github.sahuseyro.droiddbg.ui.IconButton
import io.github.sahuseyro.droiddbg.ui.Settle
import io.github.sahuseyro.droiddbg.ui.SlidingTabs
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.signalName
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import io.github.sahuseyro.droiddbg.ui.tileTint
import kotlinx.coroutines.delay

/** Room the floating dock takes over the bottom of every tab. */
val DockClearance = 92.dp

@Composable
fun SessionScreen(
    vm: SessionViewModel,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageBitmap? = null,
) {
    Column(modifier.fillMaxSize().background(Dbg.Ink)) {
        SessionHeader(vm, icon, onBack)
        SlidingTabs(
            options = SessionTab.entries,
            selected = vm.tab,
            label = { it.label },
            onSelect = { vm.tab = it },
            modifier = Modifier.padding(horizontal = 16.dp),
        )
        Box(Modifier.weight(1f).fillMaxWidth()) {
            AnimatedContent(
                targetState = vm.tab,
                transitionSpec = {
                    val forward = targetState.ordinal > initialState.ordinal
                    (fadeIn(tween(220, 60)) + slideInHorizontally(tween(320, easing = Settle)) { if (forward) it / 12 else -it / 12 })
                        .togetherWith(fadeOut(tween(120)))
                },
                label = "tab",
            ) { tab ->
                when (tab) {
                    SessionTab.Maps -> MapsTab(vm)
                    SessionTab.Memory -> MemoryTab(vm)
                    SessionTab.Registers -> RegistersTab(vm)
                    SessionTab.Search -> SearchTab(vm)
                }
            }
            Column(Modifier.align(Alignment.BottomCenter).padding(horizontal = 12.dp, vertical = 14.dp)) {
                Notice(vm)
                Dock(vm)
            }
        }
    }
}

@Composable
private fun SessionHeader(vm: SessionViewModel, icon: ImageBitmap?, onBack: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(start = 8.dp, end = 16.dp, top = 14.dp, bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier.size(44.dp).clip(RoundedCornerShape(22.dp)).clickable(onClick = onBack),
            contentAlignment = Alignment.Center,
        ) {
            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back to processes", tint = Dbg.Text, modifier = Modifier.size(22.dp))
        }
        Spacer(Modifier.width(6.dp))
        AppTile(icon, vm.title, tileTint(vm.subtitle, system = false), size = 38.dp)
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(vm.title, style = Dbg.Heading.copy(fontSize = 16.sp), maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text("pid ${vm.pid} · ${vm.subtitle}", style = Dbg.DataSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(8.dp))
        StatePill(vm.target)
    }
}

private fun TargetState.look(): Pair<String, Color> = when (this) {
    TargetState.Detached -> "Detached" to Dbg.TextDim
    TargetState.Running -> "Running" to Dbg.Heap
    TargetState.Stopped -> "Stopped" to Dbg.CopperLight
    TargetState.Exited -> "Exited" to Dbg.Danger
}

/** The target's state as a word on a tinted pill: it must read at a glance. */
@Composable
private fun StatePill(state: TargetState) {
    val (label, color) = state.look()
    val tint by animateColorAsState(color, tween(250), label = "pill")
    Box(
        Modifier.height(28.dp).clip(RoundedCornerShape(14.dp)).background(tint.copy(alpha = 0.16f)).padding(horizontal = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        AnimatedContent(label, transitionSpec = { fadeIn(tween(200)) togetherWith fadeOut(tween(120)) }, label = "pillText") {
            Text(it, style = Dbg.Small, fontWeight = FontWeight.SemiBold, color = tint)
        }
    }
}

/** Execution control, floating within thumb reach whatever tab is open. */
@Composable
private fun Dock(vm: SessionViewModel) {
    val shape = RoundedCornerShape(20.dp)
    Row(
        Modifier
            .fillMaxWidth()
            .height(64.dp)
            .shadow(16.dp, shape, ambientColor = Color.Black, spotColor = Color.Black)
            .clip(shape)
            .background(Dbg.Raised)
            .border(1.dp, Dbg.LineStrong, shape)
            .padding(start = 16.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        val (title, detail, color) = dockText(vm)
        AnimatedContent(
            targetState = Triple(title, detail, color),
            transitionSpec = {
                (fadeIn(tween(220)) + slideInVertically(tween(260, easing = Settle)) { it / 2 })
                    .togetherWith(fadeOut(tween(120)) + slideOutVertically(tween(160)) { -it / 2 })
            },
            modifier = Modifier.weight(1f),
            label = "dockText",
        ) { (t, d, c) ->
            Column {
                Text(t, style = Dbg.Small, fontWeight = FontWeight.SemiBold, color = c, maxLines = 1)
                if (d.isNotEmpty()) Text(d, style = Dbg.DataSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        val idle = !vm.busy
        when (vm.target) {
            TargetState.Detached -> Button("Attach", onClick = vm::attach, style = ButtonStyle.Accent, enabled = idle)
            TargetState.Running -> {
                IconButton(Icons.Filled.LinkOff, "Detach", onClick = vm::detach, enabled = idle)
                Button("Pause", onClick = vm::pause, style = ButtonStyle.Accent, icon = Icons.Filled.Pause, enabled = idle)
            }
            TargetState.Stopped -> {
                IconButton(Icons.Filled.LinkOff, "Detach", onClick = vm::detach, enabled = idle)
                IconButton(Icons.Filled.SkipNext, "Step one instruction", onClick = vm::step, enabled = idle)
                Button("Run", onClick = vm::resume, style = ButtonStyle.Accent, icon = Icons.Filled.PlayArrow, enabled = idle)
            }
            TargetState.Exited -> Unit
        }
    }
}

private fun dockText(vm: SessionViewModel): Triple<String, String, Color> = when (vm.target) {
    TargetState.Detached -> Triple("Not attached", "Memory tools work without attaching", Dbg.Text)
    TargetState.Running -> Triple("Running", "pid ${vm.pid} · ${vm.threads.size} threads", Dbg.Heap)
    TargetState.Exited -> {
        val status = vm.exitStatus
        val how = when (status?.kind) {
            "code" -> "with code ${status.value}"
            "signal" -> "on ${signalName(status.value ?: 0)}"
            else -> ""
        }
        Triple("Exited $how".trim(), "The session is closed", Dbg.Danger)
    }
    TargetState.Stopped -> {
        val stop = vm.lastStop
        val why = when (stop?.reason) {
            null -> "Paused"
            StopReason.Interrupt -> "Paused"
            StopReason.Trap -> "Stepped"
            StopReason.Signal -> "Stopped on ${signalName(stop.signal)}"
        }
        val tid = stop?.tid ?: vm.selectedTid ?: vm.pid
        val pc = stop?.pc ?: vm.registers?.pc
        Triple(why, "thread $tid" + (pc?.let { " · ${it.hex()}" } ?: ""), Dbg.CopperLight)
    }
}

/** A failure message above the dock that clears itself. */
@Composable
private fun Notice(vm: SessionViewModel) {
    val message = vm.notice
    LaunchedEffect(message) {
        if (message == null) return@LaunchedEffect
        delay(4000)
        if (vm.notice == message) vm.notice = null
    }
    AnimatedVisibility(
        visible = message != null,
        enter = fadeIn(tween(200)) + slideInVertically(tween(300, easing = Settle)) { it / 2 },
        exit = fadeOut(tween(200)),
    ) {
        Text(
            message ?: "",
            style = Dbg.Small,
            color = Dbg.Ink,
            modifier = Modifier
                .padding(bottom = 10.dp)
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(Dbg.Danger)
                .clickable { vm.notice = null }
                .padding(horizontal = 14.dp, vertical = 12.dp),
        )
    }
}
