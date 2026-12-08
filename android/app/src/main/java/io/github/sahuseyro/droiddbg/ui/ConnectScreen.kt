package io.github.sahuseyro.droiddbg.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.daemon.DaemonState
import io.github.sahuseyro.droiddbg.daemon.FailReason
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

/** Shown until the root daemon answers, and when it cannot be started. */
@Composable
fun ConnectScreen(state: DaemonState, onRetry: () -> Unit, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxSize().padding(horizontal = 24.dp, vertical = 48.dp)) {
        val failed = state as? DaemonState.Failed
        val (heading, body) = when (failed?.reason) {
            null -> "STARTING DAEMON" to
                "Waiting for root. If your root manager is asking, grant DroidDbg access."
            FailReason.NoRoot -> "ROOT NOT FOUND" to
                "DroidDbg needs a rooted device: it reads and controls other processes, " +
                "which Android only allows root to do. No su binary was found."
            FailReason.RootDenied -> "ROOT ACCESS DENIED" to
                "The daemon could not start as root. Allow DroidDbg in Magisk, KernelSU or APatch, then try again."
            FailReason.Lost -> "DAEMON STOPPED" to
                "The connection to the daemon was lost. Any attached process was released and keeps running."
            FailReason.Other -> "COULD NOT START" to "The daemon failed to start."
        }
        Text(heading, style = Dbg.Label.copy(fontSize = 13.sp), color = if (failed == null) Dbg.Amber else Dbg.Red)
        Spacer(Modifier.height(12.dp))
        Text(body, color = Dbg.Text, fontSize = 15.sp, lineHeight = 22.sp)
        if (failed != null) {
            Spacer(Modifier.height(12.dp))
            Text(failed.detail, style = Dbg.DataSmall, color = Dbg.TextDim)
            Spacer(Modifier.height(24.dp))
            ActionButton("TRY AGAIN", onClick = onRetry, primary = true)
        }
    }
}
