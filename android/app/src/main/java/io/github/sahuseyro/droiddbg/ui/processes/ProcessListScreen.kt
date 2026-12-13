package io.github.sahuseyro.droiddbg.ui.processes

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.SettingsRemote
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.ui.AppTile
import io.github.sahuseyro.droiddbg.ui.Card
import io.github.sahuseyro.droiddbg.ui.Chip
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.IconButton
import io.github.sahuseyro.droiddbg.ui.TextInput
import io.github.sahuseyro.droiddbg.ui.formatBytes
import io.github.sahuseyro.droiddbg.ui.formatKb
import io.github.sahuseyro.droiddbg.ui.resolve
import io.github.sahuseyro.droiddbg.ui.rememberEntrance
import io.github.sahuseyro.droiddbg.ui.rememberGrowth
import io.github.sahuseyro.droiddbg.ui.rise
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import io.github.sahuseyro.droiddbg.ui.tileTint

/** What the device card shows. Byte counts are 0 when unknown. */
data class DeviceInfo(
    val model: String,
    val arch: String,
    val kernel: String,
    val selinux: String,
    val ramTotal: Long,
    val ramUsed: Long,
)

private val TopShades = listOf(Dbg.Copper, Dbg.CopperDeep, Dbg.CopperDark)

/**
 * Pick the process to work on.
 *
 * @param icon resolves an app icon for a package, or null while loading
 */
@Composable
fun ProcessListScreen(
    state: ProcessListState,
    device: DeviceInfo,
    onQuery: (String) -> Unit,
    onFilter: (ProcessFilter) -> Unit,
    onToggleSort: () -> Unit,
    onRefresh: () -> Unit,
    onOpen: (ProcessEntry) -> Unit,
    icon: @Composable (packageName: String) -> ImageBitmap?,
    modifier: Modifier = Modifier,
    onTogglePicking: () -> Unit = {},
    onStart: (InstalledApp) -> Unit = {},
    onRemote: () -> Unit = {},
    /** An assistant on another machine is, or is being, let in. */
    remoteOn: Boolean = false,
) {
    Column(modifier.fillMaxSize().background(Dbg.Ink)) {
        Row(
            Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 22.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            LogoMark()
            Spacer(Modifier.width(12.dp))
            Text(
                stringResource(if (state.picking) R.string.start_suspended else R.string.processes),
                style = Dbg.Title,
                modifier = Modifier.weight(1f).semantics { heading() },
            )
            if (!state.picking) {
                IconButton(
                    Icons.Filled.SettingsRemote,
                    description = stringResource(if (remoteOn) R.string.remote_title_on else R.string.remote_title),
                    onClick = onRemote,
                    size = 44.dp,
                    background = Dbg.Surface,
                    tint = if (remoteOn) Dbg.Copper else Dbg.Text,
                    bordered = true,
                )
                Spacer(Modifier.width(8.dp))
            }
            IconButton(
                if (state.picking) Icons.Filled.Close else Icons.Filled.PlayArrow,
                description = stringResource(if (state.picking) R.string.back_to_running else R.string.start_app_suspended),
                onClick = onTogglePicking,
                enabled = state.starting == null,
                size = 44.dp,
                background = Dbg.Surface,
                tint = if (state.picking) Dbg.Text else Dbg.Copper,
                bordered = true,
            )
            if (!state.picking) {
                Spacer(Modifier.width(8.dp))
                RefreshButton(state.loading, onRefresh)
            }
        }

        DeviceCard(device, state, Modifier.padding(start = 20.dp, end = 20.dp, top = 16.dp))

        TextInput(
            value = state.query,
            onValueChange = onQuery,
            placeholder = stringResource(if (state.picking) R.string.app_search_hint else R.string.process_search_hint),
            searchIcon = true,
            modifier = Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 14.dp),
        )

        if (state.picking) {
            StartList(state, icon, onStart)
            return@Column
        }

        Row(
            Modifier.fillMaxWidth().padding(start = 20.dp, end = 12.dp, top = 12.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ProcessFilter.entries.forEach { filter ->
                Chip(
                    label = stringResource(filter.labelRes),
                    detail = state.count(filter).toString(),
                    selected = filter == state.filter,
                    onClick = { onFilter(filter) },
                )
            }
            Spacer(Modifier.weight(1f))
            Row(
                Modifier
                    .height(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .clickable(onClick = onToggleSort)
                    .padding(horizontal = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(state.sort.labelRes), style = Dbg.Small, fontWeight = FontWeight.Medium)
                Icon(Icons.Filled.KeyboardArrowDown, contentDescription = null, tint = Dbg.TextDim, modifier = Modifier.size(16.dp))
            }
        }

        val visible = state.visible
        when {
            state.error != null -> EmptyState(stringResource(R.string.processes_failed), state.error.resolve())
            visible.isEmpty() && state.loading ->
                EmptyState(stringResource(R.string.processes_reading), stringResource(R.string.processes_reading_body))
            visible.isEmpty() && state.query.isNotBlank() ->
                EmptyState(stringResource(R.string.no_match), stringResource(R.string.processes_no_match, state.query.trim()))
            visible.isEmpty() ->
                EmptyState(stringResource(R.string.processes_nothing), stringResource(R.string.processes_nothing_body))
            else -> {
                val entrance = rememberEntrance(state.filter, state.sort)
                val max = visible.maxOf { it.rssKb }.coerceAtLeast(1)
                val top = state.topApps
                LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(top = 4.dp, bottom = 16.dp)) {
                    itemsIndexed(visible, key = { _, it -> it.pid }) { index, entry ->
                        ProcessRow(
                            entry = entry,
                            share = entry.rssKb.toFloat() / max,
                            lit = entry.pid in top,
                            icon = icon,
                            onClick = { onOpen(entry) },
                            modifier = Modifier.rise(entrance, entry.pid, index),
                            barKey = "${entry.pid}/${state.filter}/${state.sort}",
                            barDelay = (index.coerceAtMost(12) * 40).toLong(),
                        )
                    }
                }
            }
        }
    }
}

/** The installed apps; choosing one restarts it held at its first instruction. */
@Composable
private fun StartList(
    state: ProcessListState,
    icon: @Composable (String) -> ImageBitmap?,
    onStart: (InstalledApp) -> Unit,
) {
    Text(
        state.startError?.resolve() ?: stringResource(R.string.start_help),
        style = Dbg.Caption,
        color = if (state.startError != null) Dbg.Danger else Dbg.TextDim,
        modifier = Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 12.dp, bottom = 6.dp),
    )
    val apps = state.startable
    when {
        state.installed.isEmpty() -> EmptyState(stringResource(R.string.apps_reading), stringResource(R.string.apps_reading_body))
        apps.isEmpty() -> EmptyState(stringResource(R.string.no_match), stringResource(R.string.apps_no_match, state.query.trim()))
        else -> LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(top = 4.dp, bottom = 16.dp)) {
            items(apps, key = { it.packageName }) { app ->
                val busy = state.starting != null
                val mine = state.starting == app.packageName
                Row(
                    Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !busy) { onStart(app) }
                        .graphicsLayer { alpha = if (busy && !mine) 0.45f else 1f }
                        .padding(horizontal = 20.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    AppTile(icon(app.packageName), app.label, tileTint(app.packageName, false))
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(app.label, style = Dbg.Body, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Spacer(Modifier.height(2.dp))
                        Text(app.packageName, style = Dbg.DataSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    if (mine) {
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.app_starting), style = Dbg.DataSmall, color = Dbg.Copper)
                    }
                }
            }
        }
    }
}

@Composable
private fun LogoMark() {
    Box(
        Modifier.size(30.dp).drawBehind {
            val r = CornerRadius(8.dp.toPx())
            drawRoundRect(Dbg.Surface, cornerRadius = r)
            drawRoundRect(Dbg.Line, cornerRadius = r, style = Stroke(1.dp.toPx()))
            val u = size.width / 30f
            val stroke = 2.dp.toPx()
            drawLine(Dbg.Copper, Offset(10 * u, 8 * u), Offset(10 * u, 22 * u), stroke, StrokeCap.Round)
            drawLine(Dbg.Copper, Offset(20 * u, 8 * u), Offset(20 * u, 22 * u), stroke, StrokeCap.Round)
            drawLine(Dbg.Copper, Offset(10 * u, 15 * u), Offset(20 * u, 15 * u), stroke, StrokeCap.Round)
            drawCircle(Dbg.Copper, radius = 3 * u, center = Offset(15 * u, 15 * u))
        },
    )
}

@Composable
private fun RefreshButton(loading: Boolean, onRefresh: () -> Unit) {
    val angle = if (loading) {
        val spin = rememberInfiniteTransition(label = "refresh")
        spin.animateFloat(0f, 360f, infiniteRepeatable(tween(900, easing = LinearEasing), RepeatMode.Restart), label = "spin").value
    } else {
        0f
    }
    Box(Modifier.rotate(angle)) {
        IconButton(
            Icons.Filled.Refresh,
            description = stringResource(R.string.refresh_processes),
            onClick = onRefresh,
            enabled = !loading,
            size = 44.dp,
            background = Dbg.Surface,
            bordered = true,
        )
    }
}

@Composable
private fun DeviceCard(device: DeviceInfo, state: ProcessListState, modifier: Modifier = Modifier) {
    Card(modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.Bottom) {
            Text(device.model, style = Dbg.Heading, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text("${device.arch} · root", style = Dbg.DataSmall)
        }
        val system = listOfNotNull(
            device.kernel.ifEmpty { null },
            device.selinux.ifEmpty { null }?.let { "SELinux $it" },
        ).joinToString(" · ")
        if (system.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            Text(system, style = Dbg.DataSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }

        // RAM: the three hungriest apps in copper, the rest of what is used,
        // then free memory.
        val top = state.all.filter { it.pid in state.topApps }.sortedByDescending { it.rssKb }
        val topBytes = top.map { it.rssKb * 1024 }
        val total = device.ramTotal.coerceAtLeast(1)
        val restUsed = (device.ramUsed - topBytes.sum()).coerceAtLeast(0)
        val growth by rememberGrowth(state.all.size > 0)
        Spacer(Modifier.height(14.dp))
        val inUse = stringResource(R.string.memory_in_use_description, formatBytes(device.ramUsed), formatBytes(device.ramTotal))
        Row(
            Modifier
                .fillMaxWidth()
                .height(8.dp)
                .clip(RoundedCornerShape(4.dp))
                .semantics { contentDescription = inUse },
            horizontalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            if (device.ramTotal > 0) {
                topBytes.forEachIndexed { i, bytes ->
                    if (bytes > 0) Segment(bytes.toFloat() / total, TopShades[i], growth)
                }
                if (restUsed > 0) Segment(restUsed.toFloat() / total, Dbg.LineStrong, growth)
                Box(Modifier.weight(((total - device.ramUsed).coerceAtLeast(1)).toFloat() / total).fillMaxHeight().background(Dbg.Raised))
            } else {
                Box(Modifier.fillMaxSize().background(Dbg.Raised))
            }
        }
        Spacer(Modifier.height(8.dp))
        Row {
            Text(
                if (device.ramTotal > 0) {
                    val used = stringResource(R.string.memory_in_use, formatBytes(device.ramUsed), formatBytes(device.ramTotal))
                    if (top.isNotEmpty()) stringResource(R.string.memory_top_apps, used, top.size) else used
                } else {
                    stringResource(R.string.memory_unknown)
                },
                style = Dbg.Caption,
                modifier = Modifier.weight(1f),
            )
            Text(stringResource(R.string.process_count, state.all.size), style = Dbg.DataSmall)
        }
    }
}

@Composable
private fun androidx.compose.foundation.layout.RowScope.Segment(fraction: Float, color: Color, growth: Float) {
    Box(
        Modifier
            .weight(fraction.coerceAtLeast(0.002f))
            .fillMaxHeight()
            .graphicsLayer {
                scaleX = growth
                transformOrigin = androidx.compose.ui.graphics.TransformOrigin(0f, 0.5f)
            }
            .background(color),
    )
}

@Composable
private fun ProcessRow(
    entry: ProcessEntry,
    share: Float,
    lit: Boolean,
    icon: @Composable (String) -> ImageBitmap?,
    onClick: () -> Unit,
    modifier: Modifier,
    barKey: Any,
    barDelay: Long,
) {
    Row(
        modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 20.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        AppTile(entry.packageName?.let { icon(it) }, entry.title, tileTint(entry.cmdline.ifEmpty { entry.name }, !entry.isApp))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Row {
                Text(
                    entry.title,
                    style = Dbg.Body,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                Text(formatKb(entry.rssKb), style = Dbg.Data, color = Dbg.Text)
            }
            Spacer(Modifier.height(2.dp))
            Row {
                Text(
                    entry.subtitle,
                    style = Dbg.DataSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(8.dp))
                Text(entry.pid.toString(), style = Dbg.DataSmall, color = Dbg.TextFaint)
            }
            Spacer(Modifier.height(7.dp))
            val growth by rememberGrowth(barKey, delayMs = barDelay)
            Box(Modifier.fillMaxWidth().height(3.dp).clip(RoundedCornerShape(2.dp)).background(Dbg.Raised)) {
                Box(
                    Modifier
                        .fillMaxWidth(share.coerceIn(0f, 1f) * growth)
                        .fillMaxHeight()
                        .background(if (lit) Dbg.Copper else Dbg.OtherMemory),
                )
            }
        }
    }
}
