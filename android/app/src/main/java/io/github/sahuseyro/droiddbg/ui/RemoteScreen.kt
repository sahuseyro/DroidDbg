package io.github.sahuseyro.droiddbg.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.sahuseyro.droiddbg.daemon.RemoteState
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

/**
 * Where the user lets an assistant on another machine use the debugger:
 * one line to paste, one decision to make, and what became of it.
 */
@Composable
fun RemoteScreen(
    state: RemoteState,
    line: String,
    onLine: (String) -> Unit,
    allowWrites: Boolean,
    onAllowWrites: (Boolean) -> Unit,
    onStart: () -> Unit,
    onStop: () -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val on = state is RemoteState.Reaching || state is RemoteState.Connected
    Column(
        modifier
            .fillMaxSize()
            .background(Dbg.Ink)
            .verticalScroll(rememberScrollState())
            .padding(start = 20.dp, end = 20.dp, top = 22.dp, bottom = 24.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(
                Icons.AutoMirrored.Filled.ArrowBack,
                description = "Back",
                onClick = onBack,
                size = 44.dp,
                background = Dbg.Surface,
                bordered = true,
            )
            Spacer(Modifier.width(12.dp))
            Text("Remote assistant", style = Dbg.Title, modifier = Modifier.semantics { heading() })
        }

        Spacer(Modifier.height(16.dp))
        Text(
            "An AI assistant running on another machine can use this debugger. It gives you one " +
                "address line; paste it here and this phone connects to it. Nothing can connect to the phone.",
            style = Dbg.Small,
        )

        Spacer(Modifier.height(16.dp))
        TextInput(
            value = line,
            onValueChange = onLine,
            placeholder = "203.0.113.7:7333#key",
            mono = true,
            modifier = Modifier.fillMaxWidth(),
        )

        Spacer(Modifier.height(16.dp))
        Text("What it may do", style = Dbg.Heading)
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Chip("Look only", selected = !allowWrites, onClick = { if (!on) onAllowWrites(false) })
            Chip("Look and change", selected = allowWrites, onClick = { if (!on) onAllowWrites(true) })
        }
        Spacer(Modifier.height(8.dp))
        Text(
            if (allowWrites) {
                "It can also write to the memory and registers of apps. A wrong write can crash an app or spoil its data."
            } else {
                "It can read memory and code, set breakpoints and step through apps. It cannot write to them."
            } + " Either way it cannot touch Android's own processes, and it cannot read or delete files.",
            style = Dbg.Caption,
        )

        Spacer(Modifier.height(20.dp))
        if (on) {
            Button("Disconnect", onClick = onStop, style = ButtonStyle.Soft, modifier = Modifier.fillMaxWidth())
        } else {
            Button(
                "Connect",
                onClick = onStart,
                style = ButtonStyle.Accent,
                enabled = line.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            )
        }

        Spacer(Modifier.height(16.dp))
        Card(Modifier.fillMaxWidth()) {
            val (title, detail, color) = when (state) {
                RemoteState.Off -> Triple("Off", "No one outside this phone can use the debugger.", Dbg.TextDim)
                is RemoteState.Reaching -> Triple(
                    "Connecting",
                    state.detail ?: "Reaching the other machine.",
                    Dbg.Text,
                )
                RemoteState.Connected -> Triple(
                    "Connected",
                    "The assistant can use the debugger until you disconnect or close DroidDbg.",
                    Dbg.Copper,
                )
                is RemoteState.Failed -> Triple("Not connected", state.detail, Dbg.Danger)
            }
            Text(title, style = Dbg.Heading, color = color)
            Spacer(Modifier.height(4.dp))
            Text(detail, style = Dbg.Small)
        }

        Spacer(Modifier.height(16.dp))
        Text(
            "The line ends in a key that encrypts the connection. Treat it like a password: whoever " +
                "has it and runs the machine it names can use the debugger while this is on.",
            style = Dbg.Caption,
        )
    }
}
