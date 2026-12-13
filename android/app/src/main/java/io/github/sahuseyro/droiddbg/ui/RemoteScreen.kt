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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import io.github.sahuseyro.droiddbg.R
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
                description = stringResource(R.string.back),
                onClick = onBack,
                size = 44.dp,
                background = Dbg.Surface,
                bordered = true,
            )
            Spacer(Modifier.width(12.dp))
            Text(stringResource(R.string.remote_title), style = Dbg.Title, modifier = Modifier.semantics { heading() })
        }

        Spacer(Modifier.height(16.dp))
        Text(stringResource(R.string.remote_intro), style = Dbg.Small)

        Spacer(Modifier.height(16.dp))
        TextInput(
            value = line,
            onValueChange = onLine,
            placeholder = "203.0.113.7:7333#key",
            mono = true,
            modifier = Modifier.fillMaxWidth(),
        )

        Spacer(Modifier.height(16.dp))
        Text(stringResource(R.string.remote_may_do), style = Dbg.Heading)
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Chip(stringResource(R.string.remote_look_only), selected = !allowWrites, onClick = { if (!on) onAllowWrites(false) })
            Chip(stringResource(R.string.remote_look_and_change), selected = allowWrites, onClick = { if (!on) onAllowWrites(true) })
        }
        Spacer(Modifier.height(8.dp))
        Text(
            stringResource(if (allowWrites) R.string.remote_writes_body else R.string.remote_reads_body) +
                " " + stringResource(R.string.remote_limits),
            style = Dbg.Caption,
        )

        Spacer(Modifier.height(20.dp))
        if (on) {
            Button(stringResource(R.string.remote_disconnect), onClick = onStop, style = ButtonStyle.Soft, modifier = Modifier.fillMaxWidth())
        } else {
            Button(
                stringResource(R.string.remote_connect),
                onClick = onStart,
                style = ButtonStyle.Accent,
                enabled = line.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            )
        }

        Spacer(Modifier.height(16.dp))
        Card(Modifier.fillMaxWidth()) {
            val (title, detail, color) = when (state) {
                RemoteState.Off -> Triple(R.string.remote_off, UiText.of(R.string.remote_off_body), Dbg.TextDim)
                is RemoteState.Reaching -> Triple(
                    R.string.remote_connecting,
                    state.detail ?: UiText.of(R.string.remote_reaching),
                    Dbg.Text,
                )
                RemoteState.Connected -> Triple(R.string.remote_connected, UiText.of(R.string.remote_connected_body), Dbg.Copper)
                is RemoteState.Failed -> Triple(R.string.remote_not_connected, state.detail, Dbg.Danger)
            }
            Text(stringResource(title), style = Dbg.Heading, color = color)
            Spacer(Modifier.height(4.dp))
            Text(detail.resolve(), style = Dbg.Small)
        }

        Spacer(Modifier.height(16.dp))
        Text(stringResource(R.string.remote_key_warning), style = Dbg.Caption)
    }
}
