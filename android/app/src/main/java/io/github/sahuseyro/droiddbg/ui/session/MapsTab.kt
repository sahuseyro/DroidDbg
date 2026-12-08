package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.sahuseyro.droiddbg.proto.MapRegion
import io.github.sahuseyro.droiddbg.ui.ColumnHeader
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.Hairline
import io.github.sahuseyro.droiddbg.ui.InputField
import io.github.sahuseyro.droiddbg.ui.PermsText
import io.github.sahuseyro.droiddbg.ui.formatSize
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

@Composable
fun MapsTab(vm: SessionViewModel, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxSize()) {
        InputField(
            value = vm.mapsFilter,
            onValueChange = { vm.mapsFilter = it },
            placeholder = "path, perms or address",
            prefix = "/",
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
        )
        val regions = vm.visibleRegions
        ColumnHeader("${regions.size} OF ${vm.regions.size} REGIONS", "SIZE", inset = 12.dp)
        Hairline()
        when {
            regions.isEmpty() && vm.mapsLoading -> EmptyState("READING MAPS", "Asking the daemon for the memory map.")
            vm.regions.isEmpty() ->
                EmptyState("NO MEMORY MAP", "The process may have exited, or its map could not be read.")
            regions.isEmpty() -> EmptyState("NO MATCH", "No region matches \"${vm.mapsFilter.trim()}\".")
            else -> LazyColumn(Modifier.fillMaxSize()) {
                items(regions, key = { it.start.toLong() }) { region ->
                    RegionRow(region, onClick = { vm.goTo(region.start) })
                }
            }
        }
    }
}

@Composable
private fun RegionRow(region: MapRegion, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 12.dp, vertical = 7.dp)) {
        Row {
            PermsText(region.perms)
            Spacer(Modifier.width(10.dp))
            Text(region.start.hex(), style = Dbg.Data, color = Dbg.Cyan, modifier = Modifier.weight(1f))
            Text(formatSize(region.size), style = Dbg.Data, color = Dbg.TextDim)
        }
        val name = region.path.substringAfterLast('/')
        val directory = region.path.substringBeforeLast('/', "")
        Row {
            Text(
                name.ifEmpty { "anonymous" },
                style = Dbg.DataSmall,
                color = if (name.isEmpty()) Dbg.TextFaint else Dbg.Text,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (directory.isNotEmpty()) {
                Spacer(Modifier.width(8.dp))
                Text(
                    directory,
                    style = Dbg.DataSmall,
                    color = Dbg.TextFaint,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}
