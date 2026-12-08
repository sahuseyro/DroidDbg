package io.github.sahuseyro.droiddbg.ui.processes

import androidx.compose.foundation.Image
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.Hairline
import io.github.sahuseyro.droiddbg.ui.InputField
import io.github.sahuseyro.droiddbg.ui.Segmented
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

/**
 * Pick the process to work on.
 *
 * @param daemonInfo short description of the daemon, e.g. `aarch64 · root`
 * @param icon resolves an app icon for a package, or null while loading
 */
@Composable
fun ProcessListScreen(
    state: ProcessListState,
    daemonInfo: String,
    onQuery: (String) -> Unit,
    onFilter: (ProcessFilter) -> Unit,
    onRefresh: () -> Unit,
    onOpen: (ProcessEntry) -> Unit,
    icon: @Composable (packageName: String) -> ImageBitmap?,
    modifier: Modifier = Modifier,
) {
    Column(modifier.fillMaxSize().background(Dbg.Ink)) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 6.dp, top = 10.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Wordmark()
            Spacer(Modifier.weight(1f))
            Text(daemonInfo, style = Dbg.Label)
            Icon(
                Icons.Filled.Refresh,
                contentDescription = "Refresh process list",
                tint = if (state.loading) Dbg.TextFaint else Dbg.Text,
                modifier = Modifier
                    .padding(start = 6.dp)
                    .size(44.dp)
                    .clip(RoundedCornerShape(22.dp))
                    .clickable(enabled = !state.loading, onClick = onRefresh)
                    .padding(11.dp),
            )
        }

        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            InputField(
                value = state.query,
                onValueChange = onQuery,
                placeholder = "name, package or pid",
                prefix = "/",
                modifier = Modifier.weight(1f),
            )
            Segmented(
                options = ProcessFilter.entries,
                selected = state.filter,
                label = {
                    when (it) {
                        ProcessFilter.Apps -> "APPS ${state.appCount}"
                        ProcessFilter.All -> "ALL ${state.all.size}"
                    }
                },
                onSelect = onFilter,
            )
        }

        Spacer(Modifier.height(10.dp))
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp)) {
            Text("PROCESS", style = Dbg.Label, modifier = Modifier.weight(1f))
            Text("PID", style = Dbg.Label)
        }
        Hairline()

        val visible = state.visible
        when {
            state.error != null -> EmptyState("COULD NOT LIST PROCESSES", state.error)
            visible.isEmpty() && state.loading -> EmptyState("READING /proc", "Asking the daemon for the process list.")
            visible.isEmpty() && state.query.isNotBlank() ->
                EmptyState("NO MATCH", "Nothing matches \"${state.query.trim()}\". Try ALL to include system processes.")
            visible.isEmpty() -> EmptyState("NO APP PROCESSES", "Switch to ALL to see system processes.")
            else -> LazyColumn(Modifier.fillMaxSize()) {
                items(visible, key = { it.pid }) { entry ->
                    ProcessRow(entry, icon, onClick = { onOpen(entry) })
                }
            }
        }
    }
}

@Composable
private fun Wordmark() {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text("[", style = Dbg.Data, fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Dbg.TextDim)
        Box(Modifier.padding(horizontal = 3.dp).size(9.dp).clip(RoundedCornerShape(5.dp)).background(Dbg.Amber))
        Text("]", style = Dbg.Data, fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Dbg.TextDim)
        Spacer(Modifier.width(10.dp))
        Text("DroidDbg", style = Dbg.Data, fontSize = 18.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun ProcessRow(
    entry: ProcessEntry,
    icon: @Composable (String) -> ImageBitmap?,
    onClick: () -> Unit,
) {
    Row(
        Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val bitmap = entry.packageName?.let { icon(it) }
        if (bitmap != null) {
            Image(bitmap, contentDescription = null, modifier = Modifier.size(36.dp).clip(RoundedCornerShape(8.dp)))
        } else {
            // System processes and apps whose icon is still loading.
            Box(
                Modifier.size(36.dp).clip(RoundedCornerShape(8.dp)).background(Dbg.Raised),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    entry.title.firstOrNull { it.isLetterOrDigit() }?.uppercase() ?: "·",
                    style = Dbg.Data,
                    fontWeight = FontWeight.Bold,
                    color = if (entry.isApp) Dbg.Text else Dbg.TextDim,
                )
            }
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(
                entry.title,
                color = Dbg.Text,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                entry.subtitle,
                style = Dbg.DataSmall,
                color = Dbg.TextDim,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.width(12.dp))
        Column(horizontalAlignment = Alignment.End) {
            Text(entry.pid.toString(), style = Dbg.Data, color = Dbg.Cyan)
            Text("u${entry.uid}", style = Dbg.DataSmall, color = Dbg.TextFaint)
        }
    }
}
