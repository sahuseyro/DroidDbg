package io.github.sahuseyro.droiddbg.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import io.github.sahuseyro.droiddbg.R

/**
 * The palette is built like an instrument panel: a near-black ink ground,
 * and colour used only where it carries meaning.
 */
object Dbg {
    val Ink = Color(0xFF0D1014)
    val Surface = Color(0xFF141920)
    val Raised = Color(0xFF1B222B)
    val Line = Color(0xFF27313C)

    val Text = Color(0xFFE4E9EE)
    val TextDim = Color(0xFF8793A0)
    val TextFaint = Color(0xFF55606C)

    /** Attention: the stopped target, the selection, the primary action. */
    val Amber = Color(0xFFF5A524)
    /** The target is running; readable memory. */
    val Green = Color(0xFF6CCB5F)
    /** Faults, fatal signals, executable memory. */
    val Red = Color(0xFFF0616D)
    /** Addresses and anything you can jump to. */
    val Cyan = Color(0xFF4FC1E8)

    val Mono = FontFamily(
        Font(R.font.jetbrains_mono_regular, FontWeight.Normal),
        Font(R.font.jetbrains_mono_medium, FontWeight.Medium),
        Font(R.font.jetbrains_mono_bold, FontWeight.Bold),
    )

    /** Addresses, bytes, register values. */
    val Data = TextStyle(fontFamily = Mono, fontSize = 13.sp, lineHeight = 18.sp, color = Text)
    val DataSmall = Data.copy(fontSize = 11.sp, lineHeight = 15.sp)

    /** Small capitals that name a column or a section. */
    val Label = TextStyle(
        fontFamily = Mono,
        fontWeight = FontWeight.Medium,
        fontSize = 10.sp,
        lineHeight = 14.sp,
        letterSpacing = 0.12.em,
        color = TextDim,
    )
}

private val Colors = darkColorScheme(
    primary = Dbg.Amber,
    onPrimary = Dbg.Ink,
    secondary = Dbg.Cyan,
    onSecondary = Dbg.Ink,
    background = Dbg.Ink,
    onBackground = Dbg.Text,
    surface = Dbg.Surface,
    onSurface = Dbg.Text,
    surfaceVariant = Dbg.Raised,
    onSurfaceVariant = Dbg.TextDim,
    surfaceContainer = Dbg.Surface,
    surfaceContainerHigh = Dbg.Raised,
    surfaceContainerHighest = Dbg.Raised,
    outline = Dbg.Line,
    outlineVariant = Dbg.Line,
    error = Dbg.Red,
    onError = Dbg.Ink,
)

private val Type = Typography().run {
    copy(
        titleLarge = titleLarge.copy(fontFamily = Dbg.Mono, fontWeight = FontWeight.Bold, fontSize = 18.sp),
        titleMedium = titleMedium.copy(fontWeight = FontWeight.Medium, fontSize = 15.sp),
        bodyMedium = bodyMedium.copy(fontSize = 14.sp, lineHeight = 20.sp),
        bodySmall = bodySmall.copy(fontSize = 12.sp, lineHeight = 16.sp),
        labelLarge = labelLarge.copy(fontFamily = Dbg.Mono, fontWeight = FontWeight.Medium, fontSize = 13.sp),
    )
}

@Composable
fun DroidDbgTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = Colors, typography = Type, content = content)
}
