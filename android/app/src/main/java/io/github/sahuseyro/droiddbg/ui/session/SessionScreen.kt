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
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.proto.StopReason
import io.github.sahuseyro.droiddbg.ui.AppTile
import io.github.sahuseyro.droiddbg.ui.Button
import io.github.sahuseyro.droiddbg.ui.ButtonStyle
import io.github.sahuseyro.droiddbg.ui.IconButton
import io.github.sahuseyro.droiddbg.ui.Settle
import io.github.sahuseyro.droiddbg.ui.SlidingTabs
import io.github.sahuseyro.droiddbg.ui.StepIcons
import io.github.sahuseyro.droiddbg.ui.pressable
import io.github.sahuseyro.droiddbg.ui.resolve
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
        val labels = SessionTab.entries.map { stringResource(it.labelRes) }
        SlidingTabs(
            options = SessionTab.entries,
            selected = vm.tab,
            label = { labels[it.ordinal] },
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
                    SessionTab.Code -> CodeTab(vm)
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
            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back_to_processes), tint = Dbg.Text, modifier = Modifier.size(22.dp))
        }
        Spacer(Modifier.width(6.dp))
        AppTile(icon, vm.title, tileTint(vm.subtitle, system = false), size = 38.dp)
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(vm.title, style = Dbg.Heading.copy(fontSize = 16.sp), maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text("pid ${vm.pid} · ${vm.subtitle}", style = Dbg.DataSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(8.dp))
        StatePill(vm)
    }
}

/** The target's state in a word; for a stopped target, why it stopped. */
@Composable
private fun SessionViewModel.look(): Pair<String, Color> = when (target) {
    TargetState.Detached -> stringResource(R.string.state_detached) to Dbg.TextDim
    TargetState.Running -> stringResource(R.string.running) to Dbg.Heap
    TargetState.Exited -> stringResource(R.string.state_exited) to Dbg.Danger
    TargetState.Stopped -> {
        val stop = lastStop
        when (stop?.reason) {
            null, StopReason.Interrupt -> stringResource(R.string.state_paused) to Dbg.CopperLight
            StopReason.Trap -> stringResource(R.string.state_stepped) to Dbg.CopperLight
            StopReason.Breakpoint -> stringResource(R.string.state_breakpoint) to Dbg.CodeText
            StopReason.Watchpoint -> stringResource(R.string.state_watchpoint) to Dbg.Address
            StopReason.Signal -> signalName(stop.signal) to Dbg.Danger
        }
    }
}

/** The target's state as a word on a tinted pill: it must read at a glance. */
@Composable
private fun StatePill(vm: SessionViewModel) {
    val (label, color) = vm.look()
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
            .padding(start = if (vm.target == TargetState.Stopped) 8.dp else 16.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        val idle = !vm.busy
        if (vm.target == TargetState.Stopped) {
            // A stopped target needs every control, so they take the whole
            // dock; why it stopped is on the pill in the header.
            // The step buttons share what Detach and Run leave, so that on a
            // narrow screen they give way and Run keeps its label.
            IconButton(Icons.Filled.LinkOff, stringResource(R.string.detach), onClick = vm::detach, enabled = idle, size = 44.dp)
            StepButton(
                StepIcons.Into, stringResource(R.string.step_into), stringResource(R.string.step_into_description),
                vm::step, idle, Modifier.weight(1f),
            )
            StepButton(
                StepIcons.Over, stringResource(R.string.step_over), stringResource(R.string.step_over_description),
                vm::stepOver, idle, Modifier.weight(1f),
            )
            StepButton(
                StepIcons.Out, stringResource(R.string.step_out), stringResource(R.string.step_out_description),
                vm::stepOut, idle, Modifier.weight(1f),
            )
            Button(stringResource(R.string.run), onClick = vm::resume, style = ButtonStyle.Accent, icon = Icons.Filled.PlayArrow, enabled = idle)
            return@Row
        }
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
        when (vm.target) {
            TargetState.Detached -> Button(stringResource(R.string.attach), onClick = vm::attach, style = ButtonStyle.Accent, enabled = idle)
            TargetState.Running -> {
                IconButton(Icons.Filled.LinkOff, stringResource(R.string.detach), onClick = vm::detach, enabled = idle)
                Button(stringResource(R.string.pause), onClick = vm::pause, style = ButtonStyle.Accent, icon = Icons.Filled.Pause, enabled = idle)
            }
            else -> Unit
        }
    }
}

/** One of the three ways to step: its icon over its name. */
@Composable
private fun StepButton(
    icon: ImageVector,
    label: String,
    description: String,
    onClick: () -> Unit,
    enabled: Boolean,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier
            .height(48.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(Dbg.Line)
            .pressable(enabled = enabled, onClick = onClick)
            .semantics { contentDescription = description }
            .alpha(if (enabled) 1f else 0.4f),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(icon, contentDescription = null, tint = Dbg.Text, modifier = Modifier.size(20.dp))
        Text(label, style = Dbg.Caption.copy(fontSize = 10.sp, lineHeight = 12.sp), color = Dbg.TextDim, maxLines = 1, softWrap = false)
    }
}

@Composable
private fun dockText(vm: SessionViewModel): Triple<String, String, Color> = when (vm.target) {
    TargetState.Detached -> Triple(stringResource(R.string.not_attached), stringResource(R.string.dock_not_attached_detail), Dbg.Text)
    TargetState.Running -> Triple(
        stringResource(R.string.running),
        stringResource(R.string.dock_running_detail, vm.pid, vm.threads.size),
        Dbg.Heap,
    )
    TargetState.Exited -> {
        val status = vm.exitStatus
        val title = when (status?.kind) {
            "code" -> stringResource(R.string.dock_exited_code, status.value.toString())
            "signal" -> stringResource(R.string.dock_exited_signal, signalName(status.value ?: 0))
            else -> stringResource(R.string.state_exited)
        }
        Triple(title, stringResource(R.string.dock_session_closed), Dbg.Danger)
    }
    // A stopped target's dock holds controls, not text.
    TargetState.Stopped -> Triple("", "", Dbg.CopperLight)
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
            message?.resolve() ?: "",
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
