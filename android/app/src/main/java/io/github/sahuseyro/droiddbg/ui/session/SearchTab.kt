package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.sahuseyro.droiddbg.ui.ActionButton
import io.github.sahuseyro.droiddbg.ui.ColumnHeader
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.Hairline
import io.github.sahuseyro.droiddbg.ui.InputField
import io.github.sahuseyro.droiddbg.ui.PatternKind
import io.github.sahuseyro.droiddbg.ui.PermsText
import io.github.sahuseyro.droiddbg.ui.Segmented
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

@Composable
fun SearchTab(vm: SessionViewModel, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Segmented(
                options = PatternKind.entries,
                selected = vm.searchKind,
                label = { it.label },
                onSelect = { vm.searchKind = it },
                modifier = Modifier.horizontalScroll(rememberScrollState()),
            )
            InputField(
                value = vm.searchInput,
                onValueChange = { vm.searchInput = it },
                placeholder = vm.searchKind.hint,
                imeAction = ImeAction.Search,
                onSubmit = vm::search,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Toggle(
                    label = "WRITABLE ONLY",
                    checked = vm.searchWritableOnly,
                    onToggle = { vm.searchWritableOnly = !vm.searchWritableOnly },
                )
                Spacer(Modifier.weight(1f))
                ActionButton(
                    label = if (vm.searching) "SEARCHING" else "SEARCH",
                    onClick = vm::search,
                    primary = true,
                    enabled = !vm.searching && vm.searchInput.isNotBlank(),
                )
            }
        }

        val hits = vm.searchHits
        val error = vm.searchError
        when {
            error != null -> {
                Hairline()
                EmptyState("SEARCH FAILED", error)
            }
            vm.searching -> {
                Hairline()
                EmptyState("SCANNING MEMORY", "Large processes can take a few seconds.")
            }
            hits == null -> {
                Hairline()
                EmptyState(
                    "FIND BYTES IN MEMORY",
                    "Numbers are matched little-endian. WRITABLE ONLY skips code and read-only data, " +
                        "which is where values that change usually are not.",
                )
            }
            hits.isEmpty() -> {
                Hairline()
                EmptyState("NO MATCH", "The pattern does not occur in the searched memory.")
            }
            else -> {
                val count = if (vm.searchTruncated) "FIRST ${hits.size} MATCHES" else "${hits.size} MATCHES"
                ColumnHeader(count, "REGION", inset = 12.dp)
                Hairline()
                LazyColumn(Modifier.fillMaxSize()) {
                    items(hits, key = { it.addr.toLong() }) { hit ->
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clickable { vm.goTo(hit.addr) }
                                .heightIn(min = 44.dp)
                                .padding(horizontal = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(hit.addr.hex(), style = Dbg.Data, color = Dbg.Cyan)
                            Spacer(Modifier.width(12.dp))
                            Text(
                                hit.region?.path?.substringAfterLast('/')?.ifEmpty { "anonymous" } ?: "",
                                style = Dbg.DataSmall,
                                color = Dbg.TextDim,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            hit.region?.let { PermsText(it.perms) }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun Toggle(label: String, checked: Boolean, onToggle: () -> Unit) {
    Row(
        Modifier
            .clip(RoundedCornerShape(6.dp))
            .clickable(role = Role.Checkbox, onClick = onToggle)
            .heightIn(min = 44.dp)
            .padding(end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier
                .size(18.dp)
                .clip(RoundedCornerShape(4.dp))
                .background(if (checked) Dbg.Amber else Dbg.Surface)
                .border(1.dp, if (checked) Dbg.Amber else Dbg.Line, RoundedCornerShape(4.dp)),
        )
        Spacer(Modifier.width(10.dp))
        Text(label, style = Dbg.Label, color = if (checked) Dbg.Text else Dbg.TextDim)
    }
}
