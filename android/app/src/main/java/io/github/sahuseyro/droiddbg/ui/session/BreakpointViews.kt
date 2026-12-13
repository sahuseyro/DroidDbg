package io.github.sahuseyro.droiddbg.ui.session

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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.sahuseyro.droiddbg.proto.BreakRule
import io.github.sahuseyro.droiddbg.proto.Captured
import io.github.sahuseyro.droiddbg.ui.Button
import io.github.sahuseyro.droiddbg.ui.ButtonStyle
import io.github.sahuseyro.droiddbg.ui.Chip
import io.github.sahuseyro.droiddbg.ui.EmptyState
import io.github.sahuseyro.droiddbg.ui.IconButton
import io.github.sahuseyro.droiddbg.ui.SlidingTabs
import io.github.sahuseyro.droiddbg.ui.TextInput
import io.github.sahuseyro.droiddbg.ui.grouped
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.notedNumber
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

/** What a breakpoint does, in a line. */
fun BreakRule.summary(): String = buildString {
    if (log) {
        append(if (capture.isEmpty()) "Traces each arrival" else "Traces " + capture.joinToString(", "))
        if (returns) append(" and the return")
    } else {
        append("Stops")
        if (capture.isNotEmpty()) append(", showing " + capture.joinToString(", "))
    }
    if (condition.isNotEmpty()) append(" when $condition") else if (!log && capture.isEmpty()) append(" every time")
    if (skip > 0) append(" · not the first $skip")
    if (limit > 0) append(" · $limit time${if (limit == 1) "" else "s"}, then gone")
}

/** The mark of a breakpoint: round for one that stops, a diamond for one that runs on. */
@Composable
fun BreakMarker(rule: BreakRule?, modifier: Modifier = Modifier, size: Dp = 8.dp) {
    if (rule?.log == true) {
        Box(modifier.size(size), contentAlignment = Alignment.Center) {
            Box(Modifier.size(size * 0.82f).rotate(45f).clip(RoundedCornerShape(1.dp)).background(Dbg.Code))
        }
    } else {
        Box(modifier.size(size).clip(CircleShape).background(Dbg.Code))
    }
}

/** The name an address goes by wherever breakpoints are listed. */
internal fun SessionViewModel.placeName(addr: ULong): String =
    labelAt(addr) ?: names[addr]?.label ?: locate(addr)?.label ?: addr.hex()

/**
 * Where a breakpoint is told what to do when a thread reaches it: stop or
 * note and run on, only when something holds, and what to show of the
 * moment. It takes the place of the listing while it is open.
 */
@Composable
fun RuleEditor(vm: SessionViewModel, addr: ULong, modifier: Modifier = Modifier) {
    val set = vm.ruleAt(addr) != null
    Column(modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 6.dp).height(52.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    if (set) "Breakpoint" else "New breakpoint",
                    style = Dbg.Small,
                    fontWeight = FontWeight.SemiBold,
                    color = Dbg.Text,
                )
                Text(
                    "at " + vm.placeName(addr),
                    style = Dbg.DataTiny,
                    color = Dbg.TextDim,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            IconButton(Icons.Filled.Close, "Back to the listing", onClick = { vm.editRule(null) }, size = 36.dp, background = Color.Transparent)
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
        Column(
            Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            SlidingTabs(
                options = listOf(false, true),
                selected = vm.ruleTraces,
                label = { if (it) "Trace and run on" else "Stop here" },
                onSelect = { vm.ruleTraces = it },
            )
            Text(
                if (vm.ruleTraces) {
                    "Each time a thread gets here it is noted in the trace, and the program runs on."
                } else {
                    "The program stops when a thread gets here."
                },
                style = Dbg.Caption,
            )
            TextInput(
                value = vm.ruleCondition,
                onValueChange = { vm.ruleCondition = it },
                placeholder = "always, or arg0 == 3",
                label = "When",
                mono = true,
                imeAction = ImeAction.Next,
                height = 44.dp,
            )
            TextInput(
                value = vm.ruleCapture,
                onValueChange = { vm.ruleCapture = it },
                placeholder = "nothing, or arg0, str(arg1)",
                label = "Show",
                mono = true,
                imeAction = ImeAction.Done,
                onSubmit = vm::submitRule,
                height = 44.dp,
            )
            if (vm.ruleTraces) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Chip(
                        label = "And what it returns",
                        selected = vm.ruleReturns,
                        onClick = { vm.ruleReturns = !vm.ruleReturns },
                    )
                    Spacer(Modifier.width(10.dp))
                    Text("for a function's first line", style = Dbg.Caption, maxLines = 2, modifier = Modifier.weight(1f))
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextInput(
                    value = vm.ruleSkip,
                    onValueChange = { vm.ruleSkip = it },
                    placeholder = "none",
                    label = "Skip",
                    mono = true,
                    keyboardType = KeyboardType.Number,
                    height = 44.dp,
                    modifier = Modifier.weight(1f),
                )
                TextInput(
                    value = vm.ruleLimit,
                    onValueChange = { vm.ruleLimit = it },
                    placeholder = "any",
                    label = "Times",
                    mono = true,
                    keyboardType = KeyboardType.Number,
                    height = 44.dp,
                    modifier = Modifier.weight(1f),
                )
            }
            val error = vm.ruleError
            if (error != null) Text(error, style = Dbg.Small, color = Dbg.Danger)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    if (set) "Save" else "Set",
                    onClick = vm::submitRule,
                    style = ButtonStyle.Accent,
                    enabled = !vm.ruleSaving,
                    height = 44.dp,
                    modifier = Modifier.weight(1f),
                )
                if (set) {
                    Button(
                        "Remove",
                        onClick = {
                            vm.toggleBreakpoint(addr)
                            vm.editRule(null)
                        },
                        style = ButtonStyle.Soft,
                        height = 44.dp,
                    )
                }
            }
            Text(
                "Skip lets the first arrivals by, and after Times of them the breakpoint removes itself.\n" +
                    "arg0, arg1 … are the arguments of the function that begins here, and registers go by " +
                    "their names. [x] is what memory holds at x and str(x) the text there. " +
                    "Compare with == != < >, join with && and ||.",
                style = Dbg.Caption,
                color = Dbg.TextFaint,
            )
        }
    }
}

/** What an arrival noted, each value after the expression it is of. */
private fun Arrival.shown(): AnnotatedString = buildAnnotatedString {
    values.forEachIndexed { index, value ->
        if (index > 0) withStyle(SpanStyle(color = Dbg.TextFaint)) { append(", ") }
        names.getOrNull(index)?.let { name -> withStyle(SpanStyle(color = Dbg.TextFaint)) { append("$name ") } }
        append(value.shown())
    }
}

private fun Captured.shown(): AnnotatedString = buildAnnotatedString {
    val why = error
    val read = text
    when {
        why != null -> withStyle(SpanStyle(color = Dbg.Code)) { append("? $why") }
        read != null -> withStyle(SpanStyle(color = Dbg.Quoted)) { append("\"$read\"") }
        else -> withStyle(SpanStyle(color = Dbg.Text)) { append(notedNumber(value)) }
    }
}

/**
 * What the breakpoints noted, newest first: which arrival it was, what was
 * shown of it and what the call came back with.
 */
@Composable
fun TraceLog(vm: SessionViewModel, modifier: Modifier = Modifier) {
    val arrivals = vm.arrivals
    Column(modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp).height(52.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    when (vm.arrivalCount) {
                        0L -> "Trace"
                        1L -> "1 arrival"
                        else -> "${grouped(vm.arrivalCount)} arrivals"
                    },
                    style = Dbg.Small,
                    fontWeight = FontWeight.SemiBold,
                    color = Dbg.Text,
                )
                Text(
                    if (vm.arrivalCount > arrivals.size) "newest ${grouped(arrivals.size.toLong())} kept" else "at breakpoints with a rule",
                    style = Dbg.DataTiny,
                    color = Dbg.TextDim,
                    maxLines = 1,
                )
            }
            if (arrivals.isNotEmpty()) Button("Clear", onClick = vm::clearTrace, style = ButtonStyle.Soft, height = 30.dp)
            Spacer(Modifier.width(4.dp))
            IconButton(Icons.Filled.Close, "Back to the listing", onClick = vm::closeTrace, size = 36.dp, background = Color.Transparent)
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
        if (arrivals.isEmpty()) {
            val tracing = vm.breakInfo.values.any { it.rule.log }
            EmptyState(
                if (tracing) "Waiting for an arrival" else "Nothing traced",
                if (tracing) {
                    "Nothing has reached a tracing breakpoint yet. The list fills as the program runs."
                } else {
                    "Select a line of code and tap Trace: every time the program gets there is listed here, " +
                        "with what you ask to be shown, and the program runs on."
                },
            )
            return
        }
        val several = vm.threads.size > 1
        LazyColumn(Modifier.fillMaxSize()) {
            items(arrivals.size) { index ->
                ArrivalRow(vm, arrivals[arrivals.size - 1 - index], several)
            }
        }
    }
}

@Composable
private fun ArrivalRow(vm: SessionViewModel, arrival: Arrival, several: Boolean) {
    Row(
        Modifier
            .fillMaxWidth()
            .clickable { vm.openCode(arrival.addr) }
            .padding(horizontal = 16.dp, vertical = 6.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    vm.placeName(arrival.addr),
                    style = Dbg.DataSmall,
                    fontWeight = FontWeight.Medium,
                    color = Dbg.Text,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    "#${arrival.count}" + if (several) "  ${arrival.tid}" else "",
                    style = Dbg.DataTiny,
                    color = Dbg.TextFaint,
                    maxLines = 1,
                )
            }
            if (arrival.values.isNotEmpty()) {
                Text(arrival.shown(), style = Dbg.DataSmall, maxLines = 3, overflow = TextOverflow.Ellipsis)
            }
        }
        if (arrival.awaitsReturn) {
            Spacer(Modifier.width(10.dp))
            Text(
                if (arrival.returned) "→ ${notedNumber(arrival.ret)}" else "…",
                style = Dbg.DataSmall,
                color = if (arrival.returned) Dbg.CopperLight else Dbg.TextFaint,
                maxLines = 1,
            )
        }
    }
}
