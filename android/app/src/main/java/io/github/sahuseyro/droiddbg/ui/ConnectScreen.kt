package io.github.sahuseyro.droiddbg.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.daemon.DaemonState
import io.github.sahuseyro.droiddbg.daemon.FailReason
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import kotlinx.coroutines.delay

private enum class NodeLook { Idle, Waiting, Lit, Failed }

private data class Step(val tag: String, val title: String, val detail: String)

private val NodeSize = 44.dp
private val TokenSize = 16.dp

/**
 * Shown while the root daemon starts, and when it cannot. A token travels
 * the route the request takes, app → su → daemon, and stops where it is
 * stuck, so a failure says where it happened.
 */
@Composable
fun ConnectScreen(
    state: DaemonState,
    onRetry: () -> Unit,
    modifier: Modifier = Modifier,
    onContinue: () -> Unit = {},
) {
    val failed = state as? DaemonState.Failed
    val ready = state as? DaemonState.Ready
    val rootProblem = failed?.reason == FailReason.NoRoot || failed?.reason == FailReason.RootDenied

    // How far along the route the token is: 0 app, 0.5 su, 1 daemon.
    val target = when {
        ready != null -> 1f
        failed == null || rootProblem -> 0.5f
        else -> 1f
    }
    val progress = remember { Animatable(0f) }
    val reduced = reducedMotion()
    LaunchedEffect(target) {
        if (reduced) {
            progress.snapTo(target)
        } else {
            // A short pause on the first leg, so the screen is seen before the token moves.
            val pause = if (progress.value == 0f) 300 else 0
            progress.animateTo(target, tween(1300, delayMillis = pause, easing = Settle))
        }
    }
    if (ready != null) {
        LaunchedEffect(ready) {
            delay(1800)
            onContinue()
        }
    }

    val (heading, body) = when (failed?.reason) {
        null -> if (ready != null) {
            "Root granted" to "The daemon runs as root and answers only this app."
        } else {
            "Getting root" to
                "DroidDbg starts its daemon through su, from whichever root manager you use. If it asks, or lists DroidDbg, allow it."
        }
        FailReason.NoRoot -> "No root found" to
            "DroidDbg needs root to read and control other processes. No su binary was found on this device."
        FailReason.RootDenied -> "Root was not granted" to
            "Open your root manager, allow DroidDbg, then come back. DroidDbg tries again on its own when you return."
        FailReason.Lost -> "The daemon stopped" to
            "The connection to the daemon was lost. Any attached process was released and keeps running."
        FailReason.Other -> "Could not start" to "The daemon failed to start."
    }

    val steps = listOf(
        Step("app", "DroidDbg", "uid ${android.os.Process.myUid()} · untrusted_app"),
        Step(
            "su",
            "Your root manager",
            when (failed?.reason) {
                FailReason.NoRoot -> "no su binary found"
                FailReason.RootDenied -> "root not granted"
                else -> "${ready?.su ?: "su"} -c droiddbgd --stdio"
            },
        ),
        Step(
            "0",
            "droiddbgd",
            if (ready != null) "uid 0 · v${ready.hello.daemonVersion} · ${ready.hello.arch}"
            else "uid 0 · ptrace · /proc/pid/mem",
        ),
    )
    val looks = steps.indices.map { i ->
        val at = i / 2f
        when {
            failed != null && at == target -> NodeLook.Failed
            progress.value >= at - 0.001f && (at < target || ready != null) -> NodeLook.Lit
            progress.value >= at - 0.001f -> NodeLook.Waiting
            else -> NodeLook.Idle
        }
    }

    Column(modifier.fillMaxSize().padding(start = 28.dp, end = 28.dp, top = 56.dp, bottom = 28.dp)) {
        Text(heading, style = Dbg.Title.copy(fontSize = 32.sp, lineHeight = 34.sp))
        Spacer(Modifier.height(12.dp))
        Text(body, style = Dbg.Body.copy(fontSize = 16.sp, lineHeight = 24.sp), color = Dbg.TextDim)

        BoxWithConstraints(Modifier.padding(start = 18.dp, top = 40.dp).fillMaxWidth().weight(1f, fill = false)) {
            val height = maxHeight.coerceAtMost(380.dp).coerceAtLeast(240.dp)
            Route(steps, looks, progress.value, height, failed != null)
        }

        Spacer(Modifier.weight(1f))

        AnimatedVisibility(
            visible = ready != null && progress.value > 0.98f,
            enter = fadeIn(tween(400)) + slideInVertically(tween(400, easing = Settle)) { it / 3 },
            exit = fadeOut(),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (ready != null) {
                    Text(
                        "Daemon ${ready.hello.daemonVersion} answered in ${ready.elapsedMs} ms as uid 0.",
                        style = Dbg.Small.copy(fontSize = 14.sp),
                    )
                }
                Button("Show processes", onClick = onContinue, modifier = Modifier.fillMaxWidth(), height = 52.dp)
            }
        }
        AnimatedVisibility(
            visible = failed != null,
            enter = fadeIn(tween(300, delayMillis = 500)) + slideInVertically(tween(400, 500, Settle)) { it / 3 },
            exit = fadeOut(),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (failed != null) Text(failed.detail, style = Dbg.DataSmall)
                Button("Try again", onClick = onRetry, modifier = Modifier.fillMaxWidth(), height = 52.dp)
            }
        }
    }
}

@Composable
private fun Route(steps: List<Step>, looks: List<NodeLook>, progress: Float, height: Dp, failed: Boolean) {
    val lineX = NodeSize / 2
    val span = height - NodeSize
    Box(Modifier.fillMaxWidth().height(height)) {
        // The track, and the copper trace that follows the token.
        Box(
            Modifier
                .offset(x = lineX - 1.dp, y = NodeSize / 2)
                .width(2.dp)
                .height(span)
                .drawBehind {
                    drawRect(Dbg.Line)
                    drawRect(
                        if (failed) Dbg.CopperDeep else Dbg.Copper,
                        size = size.copy(height = size.height * progress),
                    )
                },
        )
        // The token: drawn under the nodes, so it shows on the line between
        // them and slips behind a node when it arrives.
        Box(
            Modifier
                .offset(x = lineX - TokenSize / 2, y = NodeSize / 2 - TokenSize / 2 + span * progress)
                .size(TokenSize)
                .drawBehind {
                    drawCircle(Dbg.Copper.copy(alpha = 0.18f), radius = size.minDimension / 2 + 6.dp.toPx())
                    drawCircle(if (failed) Dbg.CopperDeep else Dbg.Copper)
                },
        )
        steps.forEachIndexed { i, step ->
            Row(Modifier.offset(y = span * (i / 2f)).fillMaxWidth(), verticalAlignment = Alignment.Top) {
                Node(step.tag, looks[i])
                Spacer(Modifier.width(18.dp))
                Column(Modifier.padding(top = 2.dp)) {
                    Text(step.title, style = Dbg.Heading.copy(fontSize = 17.sp))
                    Spacer(Modifier.height(4.dp))
                    Text(step.detail, style = Dbg.Data, color = Dbg.TextDim)
                }
            }
        }
    }
}

@Composable
private fun Node(tag: String, look: NodeLook) {
    val background by animateColorAsState(
        when (look) {
            NodeLook.Lit -> Dbg.Copper
            NodeLook.Failed -> Dbg.Danger.copy(alpha = 0.16f)
            else -> Dbg.Surface
        },
        tween(300),
        label = "node",
    )
    val border by animateColorAsState(
        when (look) {
            NodeLook.Lit, NodeLook.Waiting -> Dbg.Copper
            NodeLook.Failed -> Dbg.Danger
            NodeLook.Idle -> Dbg.Line
        },
        tween(300),
        label = "nodeBorder",
    )
    val content: Color = when (look) {
        NodeLook.Lit -> Dbg.Ink
        NodeLook.Failed -> Dbg.Danger
        NodeLook.Waiting -> Dbg.CopperLight
        NodeLook.Idle -> Dbg.TextDim
    }
    val shape = RoundedCornerShape(12.dp)
    Box(
        Modifier.size(NodeSize).clip(shape).background(background).border(1.dp, border, shape),
        contentAlignment = Alignment.Center,
    ) {
        Text(tag, style = Dbg.Data, fontWeight = FontWeight.SemiBold, color = content)
    }
}
