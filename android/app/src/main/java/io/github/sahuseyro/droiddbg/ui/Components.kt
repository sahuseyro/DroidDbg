package io.github.sahuseyro.droiddbg.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.rememberTextMeasurer
import io.github.sahuseyro.droiddbg.R
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.ui.theme.Dbg

val CardShape = RoundedCornerShape(16.dp)
val FieldShape = RoundedCornerShape(12.dp)
val ButtonShape = RoundedCornerShape(14.dp)

/** A raised panel with a hairline border. */
@Composable
fun Card(modifier: Modifier = Modifier, padding: Dp = 14.dp, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier
            .clip(CardShape)
            .background(Dbg.Surface)
            .border(1.dp, Dbg.Line, CardShape)
            .padding(horizontal = padding, vertical = 12.dp),
        content = content,
    )
}

/** Single-line input; [label] sits inside the field, before the text. */
@Composable
fun TextInput(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
    label: String? = null,
    searchIcon: Boolean = false,
    mono: Boolean = false,
    keyboardType: KeyboardType = KeyboardType.Ascii,
    imeAction: ImeAction = ImeAction.Done,
    onSubmit: () -> Unit = {},
    height: Dp = 46.dp,
) {
    val style = if (mono) Dbg.Data.copy(fontSize = 16.sp, lineHeight = 20.sp) else Dbg.Body.copy(fontSize = 16.sp)
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        singleLine = true,
        textStyle = style,
        cursorBrush = SolidColor(Dbg.Copper),
        keyboardOptions = KeyboardOptions(
            capitalization = KeyboardCapitalization.None,
            autoCorrectEnabled = false,
            keyboardType = keyboardType,
            imeAction = imeAction,
        ),
        keyboardActions = KeyboardActions(onAny = { onSubmit() }),
        modifier = modifier.semantics { contentDescription = label ?: placeholder },
        decorationBox = { inner ->
            Row(
                Modifier
                    .height(height)
                    .clip(FieldShape)
                    .background(Dbg.Surface)
                    .border(1.dp, Dbg.Line, FieldShape)
                    .padding(start = 12.dp, end = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (searchIcon) {
                    Icon(Icons.Filled.Search, contentDescription = null, tint = Dbg.TextDim, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(10.dp))
                }
                if (label != null) {
                    Text(label, style = Dbg.Small)
                    Spacer(Modifier.width(8.dp))
                }
                Box(Modifier.weight(1f)) {
                    if (value.isEmpty()) Text(placeholder, style = style, color = Dbg.TextFaint, maxLines = 1)
                    inner()
                }
                if (value.isNotEmpty()) {
                    Icon(
                        Icons.Filled.Close,
                        contentDescription = stringResource(R.string.clear),
                        tint = Dbg.TextFaint,
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(20.dp))
                            .clickable { onValueChange("") }
                            .padding(11.dp),
                    )
                } else {
                    Spacer(Modifier.width(8.dp))
                }
            }
        },
    )
}

/** Shrinks a little under the finger, so every tap is felt. */
@Composable
fun Modifier.pressable(enabled: Boolean = true, role: Role = Role.Button, onClick: () -> Unit): Modifier {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by androidx.compose.animation.core.animateFloatAsState(
        if (pressed) 0.96f else 1f,
        spring(stiffness = 900f),
        label = "press",
    )
    return this
        .graphicsLayer { scaleX = scale; scaleY = scale }
        .clickable(interaction, indication = null, enabled = enabled, role = role, onClick = onClick)
}

enum class ButtonStyle { Accent, Light, Soft }

@Composable
fun Button(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    style: ButtonStyle = ButtonStyle.Light,
    icon: ImageVector? = null,
    enabled: Boolean = true,
    height: Dp = 48.dp,
) {
    val compact = height < 44.dp
    val (background, content) = when {
        !enabled -> Dbg.Raised to Dbg.TextGhost
        style == ButtonStyle.Accent -> Dbg.Copper to Dbg.Ink
        style == ButtonStyle.Light -> Dbg.Text to Dbg.Ink
        else -> Dbg.Line to Dbg.Text
    }
    Row(
        modifier
            .height(height)
            .pressable(enabled = enabled, onClick = onClick)
            .clip(ButtonShape)
            .background(background)
            // Short buttons sit several to a row, where width is scarce.
            .padding(horizontal = if (compact) 8.dp else 18.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, tint = content, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
        }
        Text(
            label,
            style = if (compact) Dbg.Small else Dbg.Body,
            fontWeight = FontWeight.SemiBold,
            color = content,
            maxLines = 1,
            softWrap = false,
        )
    }
}

/** A square icon-only button; [description] is what a screen reader says. */
@Composable
fun IconButton(
    icon: ImageVector,
    description: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    size: Dp = 48.dp,
    background: Color = Dbg.Line,
    tint: Color = Dbg.Text,
    bordered: Boolean = false,
) {
    val shape = RoundedCornerShape(size / 3.5f)
    Box(
        modifier
            .size(size)
            .pressable(enabled = enabled, onClick = onClick)
            .clip(shape)
            .background(background)
            .then(if (bordered) Modifier.border(1.dp, Dbg.Line, shape) else Modifier)
            .semantics { contentDescription = description },
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = null, tint = if (enabled) tint else Dbg.TextGhost, modifier = Modifier.size(20.dp))
    }
}

/** A pill in a row of mutually exclusive filters; colours glide on change. */
@Composable
fun Chip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    detail: String? = null,
    mono: Boolean = false,
    shape: RoundedCornerShape = RoundedCornerShape(18.dp),
    horizontalPadding: Dp = 12.dp,
) {
    val background by animateColorAsState(if (selected) Dbg.Text else Color.Transparent, tween(200), label = "chip")
    val content by animateColorAsState(if (selected) Dbg.Ink else Dbg.Text, tween(200), label = "chipText")
    val border by animateColorAsState(if (selected) Dbg.Text else Dbg.Line, tween(200), label = "chipBorder")
    Row(
        modifier
            .height(36.dp)
            .pressable(role = Role.Tab, onClick = onClick)
            .clip(shape)
            .background(background)
            .border(1.dp, border, shape)
            .padding(horizontal = horizontalPadding),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        Text(
            label,
            style = if (mono) Dbg.Data else Dbg.Small,
            fontWeight = FontWeight.Medium,
            color = content,
            maxLines = 1,
        )
        if (detail != null) {
            Spacer(Modifier.width(6.dp))
            Text(detail, style = Dbg.DataSmall, color = content.copy(alpha = 0.7f), maxLines = 1)
        }
    }
}

/**
 * Equal-width tabs on a track; the light marker slides to the chosen one.
 */
@Composable
fun <T> SlidingTabs(
    options: List<T>,
    selected: T,
    label: (T) -> String,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
) {
    val shape = RoundedCornerShape(14.dp)
    BoxWithConstraints(
        modifier
            .fillMaxWidth()
            .height(44.dp)
            .clip(shape)
            .background(Dbg.Surface)
            .border(1.dp, Dbg.Line, shape)
            .padding(4.dp),
    ) {
        val tabWidth = maxWidth / options.size
        // On a small screen, or with enlarged text, the longest label would
        // be cut off: shrink them all together until it fits.
        val base = Dbg.Small.copy(fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
        val measurer = rememberTextMeasurer()
        val room = with(LocalDensity.current) { (tabWidth - 6.dp).toPx() }
        val labels = options.map(label)
        val textStyle = remember(labels, room, measurer) {
            val widest = labels.maxOfOrNull { measurer.measure(it, base, softWrap = false).size.width } ?: 0
            if (widest <= room) base else base.copy(fontSize = (14f * room / widest).coerceAtLeast(9f).sp)
        }
        val index = options.indexOf(selected).coerceAtLeast(0)
        val offset by animateDpAsState(tabWidth * index, spring(dampingRatio = 0.85f, stiffness = 500f), label = "tab")
        Box(
            Modifier
                .offset(x = offset)
                .width(tabWidth)
                .fillMaxHeight()
                .clip(RoundedCornerShape(10.dp))
                .background(Dbg.Text),
        )
        Row(Modifier.fillMaxSize()) {
            options.forEach { option ->
                val active = option == selected
                val color by animateColorAsState(if (active) Dbg.Ink else Dbg.TextDim, tween(200), label = "tabText")
                Box(
                    Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(role = Role.Tab) { onSelect(option) },
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        label(option),
                        style = textStyle,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                        color = color,
                        maxLines = 1,
                        softWrap = false,
                    )
                }
            }
        }
    }
}

/** An app icon, or a coloured tile with the first letter while there is none. */
@Composable
fun AppTile(bitmap: ImageBitmap?, title: String, tint: Color, size: Dp = 42.dp) {
    val shape = RoundedCornerShape(size * 0.29f)
    if (bitmap != null) {
        Image(bitmap, contentDescription = null, modifier = Modifier.size(size).clip(shape))
        return
    }
    Box(Modifier.size(size).clip(shape).background(tint), contentAlignment = Alignment.Center) {
        Text(
            title.firstOrNull { it.isLetterOrDigit() }?.uppercase() ?: "·",
            style = Dbg.Heading.copy(fontSize = (size.value * 0.4f).sp),
            fontWeight = FontWeight.Bold,
            color = Dbg.Ink,
        )
    }
}

private val TileTints = listOf(Dbg.Copper, Color(0xFFC9D6A3), Dbg.Heap, Dbg.Stack, Color(0xFFB8C4BE))

/** A stable tile colour per name, so an app keeps its colour between visits. */
fun tileTint(key: String, system: Boolean): Color =
    if (system) Dbg.OtherMemory else TileTints[(key.hashCode() and 0x7FFFFFFF) % TileTints.size]

/** Centered explanation for a screen that has nothing to show yet. */
@Composable
fun EmptyState(
    title: String,
    body: String,
    modifier: Modifier = Modifier,
    action: (@Composable () -> Unit)? = null,
) {
    Box(modifier.fillMaxSize().padding(horizontal = 32.dp, vertical = 24.dp), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(title, style = Dbg.Heading.copy(fontSize = 17.sp), textAlign = TextAlign.Center)
            Spacer(Modifier.height(8.dp))
            Text(body, style = Dbg.Small.copy(fontSize = 14.sp, lineHeight = 20.sp), textAlign = TextAlign.Center)
            if (action != null) {
                Spacer(Modifier.height(20.dp))
                action()
            }
        }
    }
}

/** Colour for a mapping by what it allows: code, writable, read-only. */
fun permsColor(perms: String): Color = when {
    perms.getOrNull(2) == 'x' -> Dbg.CodeText
    perms.getOrNull(1) == 'w' -> Dbg.CopperLight
    perms.getOrNull(0) == 'r' -> Dbg.TextDim
    else -> Dbg.TextGhost
}

@Composable
fun PermsText(perms: String, modifier: Modifier = Modifier) {
    Text(perms, style = Dbg.Data, color = permsColor(perms), modifier = modifier)
}

/** Text with a muted part, e.g. "libc.so" + "+0x4a2b4". */
fun twoTone(strong: String, faint: String, strongColor: Color = Dbg.Text, faintColor: Color = Dbg.TextDim) =
    buildAnnotatedString {
        withStyle(SpanStyle(color = strongColor)) { append(strong) }
        withStyle(SpanStyle(color = faintColor)) { append(faint) }
    }
