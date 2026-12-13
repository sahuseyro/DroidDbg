package io.github.sahuseyro.droiddbg.ui.session

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.Segment
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.ui.IconButton
import io.github.sahuseyro.droiddbg.ui.UiText
import io.github.sahuseyro.droiddbg.ui.hex
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

private val CStyle = Dbg.Data.copy(fontSize = 12.5.sp, lineHeight = 19.sp)

/** Declarations are folded away when there are more of them than this. */
private const val FOLD_FROM = 4

private val Keywords = setOf(
    "if", "else", "while", "do", "for", "return", "switch", "case", "default", "break", "continue", "goto",
)
private val Types = setOf(
    "void", "bool", "byte", "ushort", "uint", "ulong", "sbyte", "short", "int", "long", "float", "double",
    "float10", "float16", "code", "char", "wchar16", "wchar32", "struct", "union", "unsigned", "signed",
)

private val KeywordStyle = SpanStyle(color = Dbg.Stack)
private val TypeStyle = SpanStyle(color = Dbg.TextDim)
private val CallStyle = SpanStyle(color = Dbg.CopperLight)
private val QuoteStyle = SpanStyle(color = Dbg.Quoted)
private val NumberStyle = SpanStyle(color = Dbg.Heap)
private val RemarkStyle = SpanStyle(color = Dbg.TextFaint, fontStyle = FontStyle.Italic)

private fun namePart(c: Char) = c.isLetterOrDigit() || c == '_'

/** Where the quoted text that opens at [from] ends, past its closing quote. */
private fun quoteEnd(text: String, from: Int): Int {
    var i = from + 1
    while (i < text.length && text[i] != text[from] && text[i] != '\n') {
        if (text[i] == '\\') i++
        i++
    }
    return minOf(i + 1, text.length)
}

/**
 * Colours C as the decompiler writes it: its few keywords, the types, what
 * is called, texts, numbers and remarks. The colours carry across lines, so
 * the result can be cut into them.
 */
internal fun colourC(text: String): AnnotatedString = buildAnnotatedString {
    append(text)
    var i = 0
    while (i < text.length) {
        val c = text[i]
        val end = when {
            text.startsWith("/*", i) -> text.indexOf("*/", i + 2).let { if (it < 0) text.length else it + 2 }
            c == '"' || c == '\'' -> quoteEnd(text, i)
            c.isDigit() -> (i until text.length).firstOrNull { !namePart(text[it]) && text[it] != '.' } ?: text.length
            c.isLetter() || c == '_' -> {
                // A name may carry its namespaces: a::b::c.
                var j = i
                while (j < text.length && (namePart(text[j]) || (text.startsWith("::", j) && j + 2 < text.length && namePart(text[j + 2])))) {
                    j += if (text[j] == ':') 2 else 1
                }
                j
            }
            else -> i + 1
        }
        val style = when {
            c == '/' && end > i + 1 -> RemarkStyle
            c == '"' || c == '\'' -> QuoteStyle
            c.isDigit() -> NumberStyle
            c.isLetter() || c == '_' -> {
                val word = text.substring(i, end)
                when {
                    word in Keywords -> KeywordStyle
                    word in Types || word.startsWith("undefined") -> TypeStyle
                    text.getOrNull(end) == '(' -> CallStyle
                    else -> null
                }
            }
            else -> null
        }
        if (style != null) addStyle(style, i, end)
        i = end
    }
}

/** A function read back as C, over the listing it was asked from. */
@Composable
internal fun PseudocodeView(vm: SessionViewModel, shown: Pseudocode, modifier: Modifier) {
    val clipboard = LocalClipboardManager.current
    val name = vm.labelAt(shown.entry) ?: shown.symbol?.name ?: "FUN_${shown.entry.toString(16)}"
    Column(modifier) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp).height(52.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    name,
                    style = Dbg.Small,
                    fontWeight = FontWeight.SemiBold,
                    color = Dbg.Text,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    stringResource(
                        R.string.pseudocode_as_c,
                        shown.symbol?.module ?: vm.locate(shown.entry)?.name ?: stringResource(R.string.unmapped),
                        shown.entry.hex(),
                    ),
                    style = Dbg.DataTiny,
                    color = Dbg.TextDim,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            IconButton(
                Icons.Filled.ContentCopy,
                stringResource(R.string.pseudocode_copy),
                onClick = {
                    clipboard.setText(AnnotatedString(shown.text))
                    vm.notice = UiText.of(R.string.notice_copied, shown.lines.size)
                },
                size = 36.dp,
                background = Color.Transparent,
            )
            IconButton(
                Icons.Filled.Segment,
                stringResource(R.string.pseudocode_instructions),
                onClick = { vm.openCode(shown.entry) },
                size = 36.dp,
                background = Color.Transparent,
            )
            IconButton(
                Icons.Filled.Close,
                stringResource(R.string.back_to_listing),
                onClick = vm::closePseudocode,
                size = 36.dp,
                background = Color.Transparent,
            )
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))

        val coloured = remember(shown) { colourC(shown.text) }
        // Each line's share of the coloured text.
        val lines = remember(shown) {
            var start = 0
            shown.lines.map { line ->
                coloured.subSequence(start, start + line.length).also { start += line.length + 1 }
            }
        }
        // The variables the decompiler declares ahead of the body are many
        // and rarely what one came for: they start out folded into one line.
        val locals = remember(shown) {
            val open = shown.lines.indexOf("{")
            val end = (open + 1 until shown.lines.size).firstOrNull { shown.lines[it].isBlank() } ?: 0
            if (open >= 0 && end - open > FOLD_FROM) (open + 1) until end else IntRange.EMPTY
        }
        var unfolded by remember(shown) { mutableStateOf(false) }
        // Lines by their index, with -1 for the line that stands for the fold.
        val rows = remember(shown, unfolded) {
            shown.lines.indices.flatMap { index ->
                when {
                    index !in locals -> listOf(index)
                    index == locals.first -> if (unfolded) listOf(-1, index) else listOf(-1)
                    !unfolded -> emptyList()
                    else -> listOf(index)
                }
            }
        }
        val measurer = rememberTextMeasurer()
        val density = LocalDensity.current
        val charWidth = remember(density) { with(density) { measurer.measure("0", CStyle).size.width.toDp() } }
        val numberWidth = charWidth * shown.lines.size.toString().length + 14.dp
        val longest = shown.lines.maxOfOrNull { it.length } ?: 0

        // Long lines are not folded, which would undo the indentation: the
        // whole text moves sideways instead.
        BoxWithConstraints(Modifier.weight(1f).fillMaxWidth()) {
            val width = maxOf(maxWidth, numberWidth + charWidth * (longest + 1) + 28.dp)
            Box(Modifier.fillMaxHeight().horizontalScroll(rememberScrollState())) {
                LazyColumn(
                    Modifier.width(width).fillMaxHeight(),
                    contentPadding = PaddingValues(top = 10.dp, bottom = 12.dp),
                ) {
                    items(rows, key = { it }) { index ->
                        if (index < 0) {
                            // Stands for the folded declarations, and folds them again.
                            Row(
                                Modifier
                                    .padding(start = 12.dp)
                                    .clip(RoundedCornerShape(6.dp))
                                    .clickable { unfolded = !unfolded }
                                    .padding(end = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Box(Modifier.width(numberWidth).padding(end = 10.dp), contentAlignment = Alignment.CenterEnd) {
                                    Icon(
                                        if (unfolded) Icons.Filled.KeyboardArrowDown else Icons.AutoMirrored.Filled.KeyboardArrowRight,
                                        contentDescription = stringResource(
                                            if (unfolded) R.string.pseudocode_hide_locals else R.string.pseudocode_show_locals,
                                        ),
                                        tint = Dbg.TextFaint,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                                Text(
                                    "  " + stringResource(R.string.pseudocode_locals, locals.count()),
                                    style = CStyle,
                                    color = Dbg.TextFaint,
                                    fontStyle = FontStyle.Italic,
                                )
                            }
                        } else Row(Modifier.padding(start = 12.dp, end = 16.dp)) {
                            Text(
                                "${index + 1}",
                                style = CStyle,
                                color = Dbg.TextGhost,
                                textAlign = TextAlign.End,
                                modifier = Modifier.width(numberWidth).padding(end = 14.dp),
                            )
                            Text(lines[index], style = CStyle, softWrap = false, maxLines = 1)
                        }
                    }
                    item {
                        Text(
                            stringResource(R.string.pseudocode_note),
                            style = Dbg.Caption,
                            color = Dbg.TextFaint,
                            modifier = Modifier.padding(start = 12.dp + numberWidth, top = 14.dp),
                        )
                    }
                }
            }
        }
    }
}
