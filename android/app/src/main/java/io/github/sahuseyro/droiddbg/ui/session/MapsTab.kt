package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.proto.MapRegion
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.MemoryKind
import io.github.sahuseyro.droiddbg.ui.Module
import io.github.sahuseyro.droiddbg.ui.TextInput
import io.github.sahuseyro.droiddbg.ui.addressStrip
import io.github.sahuseyro.droiddbg.ui.bytesByKind
import io.github.sahuseyro.droiddbg.ui.formatSize
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.permsColor
import io.github.sahuseyro.droiddbg.ui.rememberEntrance
import io.github.sahuseyro.droiddbg.ui.rememberGrowth
import io.github.sahuseyro.droiddbg.ui.resolve
import io.github.sahuseyro.droiddbg.ui.rise
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

@Composable
fun MapsTab(vm: SessionViewModel, modifier: Modifier = Modifier) {
    when {
        vm.regions.isEmpty() && vm.mapsLoading ->
            EmptyState(stringResource(R.string.maps_reading), stringResource(R.string.maps_reading_body, vm.pid), modifier)
        vm.regions.isEmpty() ->
            EmptyState(stringResource(R.string.maps_none), stringResource(R.string.maps_none_body), modifier)
        else -> {
            val modules = vm.visibleModules
            val entrance = rememberEntrance(vm.mapsFilter.isEmpty())
            LazyColumn(modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = DockClearance)) {
                item(key = "space") { AddressSpace(vm.regions) }
                item(key = "filter") {
                    TextInput(
                        value = vm.mapsFilter,
                        onValueChange = { vm.mapsFilter = it },
                        placeholder = stringResource(R.string.maps_filter_hint),
                        searchIcon = true,
                        height = 42.dp,
                        modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 6.dp),
                    )
                }
                if (modules.isEmpty()) {
                    item(key = "none") {
                        Text(
                            stringResource(R.string.maps_no_match, vm.mapsFilter.trim()),
                            style = Dbg.Small,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 24.dp),
                        )
                    }
                }
                itemsIndexed(modules, key = { _, m -> "m:" + m.path + m.start }) { index, module ->
                    ModuleRow(
                        module = module,
                        open = vm.expandedModule == module.path,
                        onToggle = { vm.toggleModule(module.path) },
                        onRegion = { vm.goTo(it.start) },
                        modifier = Modifier.rise(entrance, module.path, index),
                    )
                }
            }
        }
    }
}

private const val MAX_LISTED = 64

@Composable
private fun AddressSpace(regions: List<MapRegion>) {
    val strip = remember(regions) { addressStrip(regions) }
    val totals = remember(regions) { bytesByKind(regions) }
    val total = remember(regions) { regions.fold(0uL) { s, r -> s + r.size } }
    Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 18.dp)) {
        Row(verticalAlignment = Alignment.Bottom) {
            Text(stringResource(R.string.address_space), style = Dbg.Heading, modifier = Modifier.weight(1f))
            Text(stringResource(R.string.address_space_summary, "%,d".format(regions.size), formatSize(total)), style = Dbg.DataSmall)
        }
        val overview = stringResource(R.string.address_space_description)
        Row(
            Modifier
                .fillMaxWidth()
                .height(72.dp)
                .padding(top = 12.dp)
                .semantics { contentDescription = overview },
            verticalAlignment = Alignment.Bottom,
            horizontalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            strip.forEachIndexed { i, segment ->
                val growth by rememberGrowth(regions.size, delayMs = i * 25L, durationMs = 600)
                Box(
                    Modifier
                        .weight(segment.weight)
                        .fillMaxHeight(segment.height)
                        .graphicsLayer {
                            scaleY = growth
                            transformOrigin = TransformOrigin(0.5f, 1f)
                        }
                        .clip(RoundedCornerShape(topStart = 3.dp, topEnd = 3.dp))
                        .background(segment.kind.color),
                )
            }
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
        Row(Modifier.fillMaxWidth().padding(top = 10.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf(MemoryKind.Code, MemoryKind.Data, MemoryKind.Heap, MemoryKind.Stack).forEach { kind ->
                Column(Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(8.dp).clip(RoundedCornerShape(2.dp)).background(kind.color))
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(kind.labelRes), style = Dbg.Caption)
                    }
                    Text(formatSize(totals.getValue(kind)), style = Dbg.Data, modifier = Modifier.padding(top = 2.dp))
                }
            }
        }
    }
}

@Composable
private fun ModuleRow(
    module: Module,
    open: Boolean,
    onToggle: () -> Unit,
    onRegion: (MapRegion) -> Unit,
    modifier: Modifier = Modifier,
) {
    val state = stringResource(if (open) R.string.expanded else R.string.collapsed)
    Column(modifier.fillMaxWidth()) {
        Row(
            Modifier
                .fillMaxWidth()
                .clickable(role = Role.Button, onClick = onToggle)
                .semantics { stateDescription = state }
                .heightIn(min = 56.dp)
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(module.name, style = Dbg.Data.copy(fontWeight = FontWeight.Medium), maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(module.detail.resolve(), style = Dbg.DataSmall, color = Dbg.TextFaint, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Spacer(Modifier.width(12.dp))
            Row(Modifier.width(72.dp).height(10.dp), horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                module.parts.forEach { (kind, bytes) ->
                    Box(
                        Modifier
                            .weight(bytes.toFloat().coerceAtLeast(1f))
                            .fillMaxHeight()
                            .clip(RoundedCornerShape(2.dp))
                            .background(kind.color),
                    )
                }
            }
            Text(
                formatSize(module.size),
                style = Dbg.Data,
                maxLines = 1,
                modifier = Modifier.width(64.dp).padding(start = 8.dp),
                textAlign = androidx.compose.ui.text.style.TextAlign.End,
            )
            val turn by animateFloatAsState(if (open) 180f else 0f, tween(250), label = "chevron")
            Icon(
                Icons.Filled.KeyboardArrowDown,
                contentDescription = null,
                tint = Dbg.TextFaint,
                modifier = Modifier.padding(start = 4.dp).size(18.dp).rotate(turn),
            )
        }
        AnimatedVisibility(
            visible = open,
            enter = expandVertically(tween(260)) + fadeIn(tween(200, 60)),
            exit = shrinkVertically(tween(200)) + fadeOut(tween(120)),
        ) {
            // A huge anonymous group lists its first regions; the filter finds the rest.
            val shown = module.regions.take(MAX_LISTED)
            Row(Modifier.padding(start = 18.dp, end = 16.dp, bottom = 8.dp).height(IntrinsicSize.Min)) {
                Box(Modifier.width(2.dp).fillMaxHeight().background(Dbg.Line))
                Column(Modifier.padding(start = 12.dp)) {
                    if (module.regions.size > shown.size) {
                        Text(
                            stringResource(R.string.maps_first_regions, shown.size, module.regions.size),
                            style = Dbg.Caption,
                            modifier = Modifier.padding(4.dp),
                        )
                    }
                    shown.forEach { region ->
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .height(36.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .clickable { onRegion(region) }
                                .padding(horizontal = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(region.perms, style = Dbg.Data, color = permsColor(region.perms), modifier = Modifier.width(44.dp))
                            Text(region.start.hex(), style = Dbg.Data, modifier = Modifier.weight(1f))
                            Text(formatSize(region.size), style = Dbg.Data, color = Dbg.TextDim)
                        }
                    }
                }
            }
        }
    }
}
