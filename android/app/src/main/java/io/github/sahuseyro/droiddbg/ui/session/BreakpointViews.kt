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
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.sahuseyro.droiddbg.R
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
import io.github.sahuseyro.droiddbg.ui.resolve
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

/** What a breakpoint does, in a line. */
@Composable
fun BreakRule.summary(): String {
    val shown = capture.joinToString(", ")
    var text = when {
        log && capture.isEmpty() -> stringResource(if (returns) R.string.rule_traces_each_returns else R.string.rule_traces_each)
        log -> stringResource(if (returns) R.string.rule_traces_returns else R.string.rule_traces, shown)
        capture.isNotEmpty() -> stringResource(R.string.rule_stops_showing, shown)
        condition.isEmpty() -> stringResource(R.string.rule_stops_every_time)
        else -> stringResource(R.string.rule_stops)
    }
    if (set.isNotEmpty()) text = stringResource(R.string.rule_hook_sets, text, set.joinToString(", "))
    if (returnAtOnce) text = stringResource(R.string.rule_hook_at_once, text)
    if (onReturn.isNotEmpty()) text = stringResource(R.string.rule_hook_sets_on_return, text, onReturn.joinToString(", "))
    if (condition.isNotEmpty()) text = stringResource(R.string.rule_when_holds, text, condition)
    if (skip > 0) text = stringResource(R.string.rule_skips, text, skip)
    if (limit > 0) text = pluralStringResource(R.plurals.rule_limit, limit, text, limit)
    return text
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
                    stringResource(if (set) R.string.rule_breakpoint else R.string.rule_new),
                    style = Dbg.Small,
                    fontWeight = FontWeight.SemiBold,
                    color = Dbg.Text,
                )
                Text(
                    stringResource(R.string.rule_at, vm.placeName(addr)),
                    style = Dbg.DataTiny,
                    color = Dbg.TextDim,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            IconButton(
                Icons.Filled.Close,
                stringResource(R.string.back_to_listing),
                onClick = { vm.editRule(null) },
                size = 36.dp,
                background = Color.Transparent,
            )
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
        Column(
            Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            val traceLabel = stringResource(R.string.rule_trace_run_on)
            val stopLabel = stringResource(R.string.rule_stop_here)
            SlidingTabs(
                options = listOf(false, true),
                selected = vm.ruleTraces,
                label = { if (it) traceLabel else stopLabel },
                onSelect = { vm.ruleTraces = it },
            )
            Text(
                stringResource(if (vm.ruleTraces) R.string.rule_traces_help else R.string.rule_stops_help),
                style = Dbg.Caption,
            )
            TextInput(
                value = vm.ruleCondition,
                onValueChange = { vm.ruleCondition = it },
                placeholder = stringResource(R.string.rule_when_hint),
                label = stringResource(R.string.rule_when),
                mono = true,
                imeAction = ImeAction.Next,
                height = 44.dp,
            )
            TextInput(
                value = vm.ruleCapture,
                onValueChange = { vm.ruleCapture = it },
                placeholder = stringResource(R.string.rule_show_hint),
                label = stringResource(R.string.rule_show),
                mono = true,
                imeAction = ImeAction.Done,
                onSubmit = vm::submitRule,
                height = 44.dp,
            )
            if (vm.ruleTraces) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Chip(
                        label = stringResource(R.string.rule_and_returns),
                        selected = vm.ruleReturns,
                        onClick = { vm.ruleReturns = !vm.ruleReturns },
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(stringResource(R.string.rule_returns_note), style = Dbg.Caption, maxLines = 2, modifier = Modifier.weight(1f))
                }
            }
            Spacer(Modifier.height(2.dp))
            Text(
                stringResource(R.string.rule_hook),
                style = Dbg.Small,
                fontWeight = FontWeight.SemiBold,
                color = Dbg.Text,
            )
            Text(stringResource(R.string.rule_hook_help), style = Dbg.Caption)
            TextInput(
                value = vm.ruleSet,
                onValueChange = { vm.ruleSet = it },
                placeholder = stringResource(R.string.rule_change_hint),
                label = stringResource(R.string.rule_change),
                mono = true,
                imeAction = ImeAction.Next,
                height = 44.dp,
            )
            TextInput(
                value = vm.ruleOnReturn,
                onValueChange = { vm.ruleOnReturn = it },
                placeholder = stringResource(R.string.rule_change_return_hint),
                label = stringResource(R.string.rule_change_return),
                mono = true,
                imeAction = ImeAction.Done,
                onSubmit = vm::submitRule,
                height = 44.dp,
            )
            if (vm.ruleTraces) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Chip(
                        label = stringResource(R.string.rule_return_at_once),
                        selected = vm.ruleReturnAtOnce,
                        onClick = { vm.ruleReturnAtOnce = !vm.ruleReturnAtOnce },
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(stringResource(R.string.rule_return_at_once_note), style = Dbg.Caption, maxLines = 2, modifier = Modifier.weight(1f))
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextInput(
                    value = vm.ruleSkip,
                    onValueChange = { vm.ruleSkip = it },
                    placeholder = stringResource(R.string.rule_skip_hint),
                    label = stringResource(R.string.rule_skip),
                    mono = true,
                    keyboardType = KeyboardType.Number,
                    height = 44.dp,
                    modifier = Modifier.weight(1f),
                )
                TextInput(
                    value = vm.ruleLimit,
                    onValueChange = { vm.ruleLimit = it },
                    placeholder = stringResource(R.string.rule_times_hint),
                    label = stringResource(R.string.rule_times),
                    mono = true,
                    keyboardType = KeyboardType.Number,
                    height = 44.dp,
                    modifier = Modifier.weight(1f),
                )
            }
            val error = vm.ruleError
            if (error != null) Text(error.resolve(), style = Dbg.Small, color = Dbg.Danger)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    stringResource(if (set) R.string.save else R.string.rule_set),
                    onClick = vm::submitRule,
                    style = ButtonStyle.Accent,
                    enabled = !vm.ruleSaving,
                    height = 44.dp,
                    modifier = Modifier.weight(1f),
                )
                if (set) {
                    Button(
                        stringResource(R.string.rule_remove),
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
                stringResource(R.string.rule_help),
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
                    when (val count = vm.arrivalCount) {
                        0L -> stringResource(R.string.trace)
                        else -> pluralStringResource(R.plurals.trace_arrivals, count.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), grouped(count))
                    },
                    style = Dbg.Small,
                    fontWeight = FontWeight.SemiBold,
                    color = Dbg.Text,
                )
                Text(
                    if (vm.arrivalCount > arrivals.size) {
                        stringResource(R.string.newest_kept, grouped(arrivals.size.toLong()))
                    } else {
                        stringResource(R.string.trace_at_rules)
                    },
                    style = Dbg.DataTiny,
                    color = Dbg.TextDim,
                    maxLines = 1,
                )
            }
            if (arrivals.isNotEmpty()) Button(stringResource(R.string.clear), onClick = vm::clearTrace, style = ButtonStyle.Soft, height = 30.dp)
            Spacer(Modifier.width(4.dp))
            IconButton(
                Icons.Filled.Close,
                stringResource(R.string.back_to_listing),
                onClick = vm::closeTrace,
                size = 36.dp,
                background = Color.Transparent,
            )
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
        if (arrivals.isEmpty()) {
            val tracing = vm.breakInfo.values.any { it.rule.log }
            EmptyState(
                stringResource(if (tracing) R.string.trace_waiting else R.string.trace_none),
                stringResource(if (tracing) R.string.trace_waiting_body else R.string.trace_none_body),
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
