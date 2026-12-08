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
 * A deep green-black ground, one warm accent (copper) for whatever needs
 * the eye now, and a few memory colours that mean the same thing on every
 * screen: code, data, heap, stack.
 */
object Dbg {
    val Ink = Color(0xFF0E1714)
    val Surface = Color(0xFF15211D)
    val Raised = Color(0xFF1C2B26)
    val Line = Color(0xFF263832)
    val LineStrong = Color(0xFF2F4740)

    val Text = Color(0xFFE6EFEA)
    val TextDim = Color(0xFF9DB0A7)
    val TextFaint = Color(0xFF7A8E85)
    val TextGhost = Color(0xFF4F655C)

    /** The accent: the stopped target, the cursor, the primary action. */
    val Copper = Color(0xFFE0955A)
    val CopperLight = Color(0xFFF0B27E)
    val CopperDeep = Color(0xFFC47A44)
    val CopperDark = Color(0xFF9C6436)
    val CopperDim = Color(0xFF5B4330)

    /** Addresses in the hex view. */
    val Address = Color(0xFF5FA8C9)

    /** Text a line of code refers to. */
    val Quoted = Color(0xFFD8C690)

    // Memory kinds.
    val Code = Color(0xFFFF6B5E)
    val CodeText = Color(0xFFFF8A7F)
    val Heap = Color(0xFF6FCF97)
    val Stack = Color(0xFF8AB4F8)
    val OtherMemory = Color(0xFF3E5A51)

    val Danger = Color(0xFFFF8A7F)

    val Sans = FontFamily(
        Font(R.font.geist_regular, FontWeight.Normal),
        Font(R.font.geist_medium, FontWeight.Medium),
        Font(R.font.geist_semibold, FontWeight.SemiBold),
        Font(R.font.geist_bold, FontWeight.Bold),
    )

    val Mono = FontFamily(
        Font(R.font.geist_mono_regular, FontWeight.Normal),
        Font(R.font.geist_mono_medium, FontWeight.Medium),
        Font(R.font.geist_mono_semibold, FontWeight.SemiBold),
    )

    val Title = TextStyle(
        fontFamily = Sans,
        fontWeight = FontWeight.SemiBold,
        fontSize = 24.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.02).em,
        color = Text,
    )
    val Heading = TextStyle(fontFamily = Sans, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, lineHeight = 20.sp, color = Text)
    val Body = TextStyle(fontFamily = Sans, fontSize = 15.sp, lineHeight = 22.sp, color = Text)
    val Small = TextStyle(fontFamily = Sans, fontSize = 13.sp, lineHeight = 18.sp, color = TextDim)
    val Caption = TextStyle(fontFamily = Sans, fontSize = 12.sp, lineHeight = 16.sp, color = TextDim)

    /** Addresses, bytes, register values. */
    val Data = TextStyle(fontFamily = Mono, fontSize = 13.sp, lineHeight = 18.sp, color = Text)
    val DataSmall = TextStyle(fontFamily = Mono, fontSize = 12.sp, lineHeight = 16.sp, color = TextDim)
    val DataTiny = TextStyle(fontFamily = Mono, fontSize = 11.sp, lineHeight = 14.sp, color = TextFaint)
}

private val Colors = darkColorScheme(
    primary = Dbg.Copper,
    onPrimary = Dbg.Ink,
    secondary = Dbg.Address,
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
    error = Dbg.Danger,
    onError = Dbg.Ink,
)

private val Type = Typography().run {
    copy(
        titleLarge = titleLarge.copy(fontFamily = Dbg.Sans),
        titleMedium = titleMedium.copy(fontFamily = Dbg.Sans),
        bodyLarge = bodyLarge.copy(fontFamily = Dbg.Sans),
        bodyMedium = bodyMedium.copy(fontFamily = Dbg.Sans),
        bodySmall = bodySmall.copy(fontFamily = Dbg.Sans),
        labelLarge = labelLarge.copy(fontFamily = Dbg.Sans),
        labelMedium = labelMedium.copy(fontFamily = Dbg.Sans),
    )
}

@Composable
fun DroidDbgTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = Colors, typography = Type, content = content)
}
