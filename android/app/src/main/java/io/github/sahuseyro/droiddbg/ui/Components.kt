package io.github.sahuseyro.droiddbg.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

val FieldShape = RoundedCornerShape(6.dp)

@Composable
fun Hairline(modifier: Modifier = Modifier) {
    Box(modifier.fillMaxWidth().height(1.dp).background(Dbg.Line))
}

/** Single-line input in the instrument style: flat, bordered, monospace. */
@Composable
fun InputField(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
    prefix: String? = null,
    mono: Boolean = true,
    imeAction: ImeAction = ImeAction.Done,
    onSubmit: () -> Unit = {},
) {
    val style = if (mono) Dbg.Data.copy(fontSize = 14.sp) else TextStyle(color = Dbg.Text, fontSize = 15.sp)
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        singleLine = true,
        textStyle = style,
        cursorBrush = SolidColor(Dbg.Amber),
        keyboardOptions = KeyboardOptions(
            capitalization = KeyboardCapitalization.None,
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Ascii,
            imeAction = imeAction,
        ),
        keyboardActions = KeyboardActions(onAny = { onSubmit() }),
        modifier = modifier,
        decorationBox = { inner ->
            Row(
                Modifier
                    .heightIn(min = 44.dp)
                    .clip(FieldShape)
                    .background(Dbg.Surface)
                    .border(1.dp, Dbg.Line, FieldShape)
                    .padding(horizontal = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (prefix != null) {
                    Text(prefix, style = style, color = Dbg.TextFaint)
                    Spacer(Modifier.width(8.dp))
                }
                Box(Modifier.weight(1f)) {
                    if (value.isEmpty()) Text(placeholder, style = style, color = Dbg.TextFaint, maxLines = 1)
                    inner()
                }
                if (value.isNotEmpty()) {
                    Icon(
                        Icons.Filled.Close,
                        contentDescription = "Clear",
                        tint = Dbg.TextDim,
                        modifier = Modifier
                            .size(28.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .clickable { onValueChange("") }
                            .padding(5.dp),
                    )
                }
            }
        },
    )
}

/** A row of mutually exclusive choices, e.g. APPS | ALL. */
@Composable
fun <T> Segmented(
    options: List<T>,
    selected: T,
    label: (T) -> String,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier
            .clip(FieldShape)
            .border(1.dp, Dbg.Line, FieldShape),
    ) {
        options.forEach { option ->
            val active = option == selected
            Text(
                label(option),
                style = Dbg.Label,
                color = if (active) Dbg.Ink else Dbg.TextDim,
                fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                modifier = Modifier
                    .background(if (active) Dbg.Amber else Color.Transparent)
                    .clickable(role = Role.Tab) { onSelect(option) }
                    .padding(horizontal = 12.dp, vertical = 9.dp),
            )
        }
    }
}

/** A labelled action, filled when it is the one thing to do next. */
@Composable
fun ActionButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    primary: Boolean = false,
    enabled: Boolean = true,
    tint: Color = Dbg.Text,
) {
    val content = when {
        !enabled -> Dbg.TextFaint
        primary -> Dbg.Ink
        else -> tint
    }
    Row(
        modifier
            .heightIn(min = 44.dp)
            .clip(FieldShape)
            .background(if (primary && enabled) Dbg.Amber else Dbg.Raised)
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .padding(horizontal = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, tint = content, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
        }
        Text(label, style = Dbg.Label.copy(fontSize = 11.sp), color = content, fontWeight = FontWeight.Bold)
    }
}

/** Centered explanation for a screen that has nothing to show yet. */
@Composable
fun EmptyState(
    title: String,
    body: String,
    modifier: Modifier = Modifier,
    action: (@Composable () -> Unit)? = null,
) {
    Box(modifier.fillMaxSize().padding(32.dp), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(title, style = Dbg.Label.copy(fontSize = 12.sp), color = Dbg.Text)
            Spacer(Modifier.height(8.dp))
            Text(body, color = Dbg.TextDim, textAlign = TextAlign.Center, fontSize = 14.sp, lineHeight = 20.sp)
            if (action != null) {
                Spacer(Modifier.height(20.dp))
                action()
            }
        }
    }
}

/** Mapping permissions such as `r-xp`, coloured by what they allow. */
@Composable
fun PermsText(perms: String, modifier: Modifier = Modifier) {
    val text = buildAnnotatedString {
        perms.forEach { flag ->
            val color = when (flag) {
                'r' -> Dbg.Green
                'w' -> Dbg.Amber
                'x' -> Dbg.Red
                else -> Dbg.TextFaint
            }
            withStyle(SpanStyle(color = color)) { append(flag) }
        }
    }
    Text(text, style = Dbg.Data, fontWeight = FontWeight.Medium, modifier = modifier)
}

/** Column heading above a list. */
@Composable
fun ColumnHeader(left: String, right: String, modifier: Modifier = Modifier, inset: Dp = 16.dp) {
    Row(modifier.fillMaxWidth().padding(horizontal = inset, vertical = 8.dp)) {
        Text(left, style = Dbg.Label, modifier = Modifier.weight(1f))
        Text(right, style = Dbg.Label)
    }
}
