package io.github.sahuseyro.droiddbg.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathBuilder
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/**
 * Icons for the three ways to step. Each is an arrow drawn against a dot
 * that stands for the current instruction: over it, into it, out of it.
 */
object StepIcons {
    private fun icon(name: String, arrow: PathBuilder.() -> Unit): ImageVector =
        ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f).apply {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
                pathBuilder = arrow,
            )
            // The instruction.
            path(fill = SolidColor(Color.Black), pathFillType = PathFillType.NonZero) {
                moveTo(12f, 17f)
                arcToRelative(2.25f, 2.25f, 0f, true, true, 0f, 4.5f)
                arcToRelative(2.25f, 2.25f, 0f, true, true, 0f, -4.5f)
                close()
            }
        }.build()

    /** An arc that jumps across the instruction. */
    val Over: ImageVector by lazy {
        icon("StepOver") {
            moveTo(4f, 13f)
            curveTo(5f, 4.5f, 17f, 4.5f, 19.5f, 11.5f)
            moveTo(20f, 6f)
            lineTo(19.7f, 12f)
            lineTo(14f, 11f)
        }
    }

    /** An arrow that goes down into the instruction. */
    val Into: ImageVector by lazy {
        icon("StepInto") {
            moveTo(12f, 2.5f)
            lineTo(12f, 12.5f)
            moveTo(7.5f, 8.5f)
            lineTo(12f, 13f)
            lineTo(16.5f, 8.5f)
        }
    }

    /** An arrow that leaves the instruction upwards. */
    val Out: ImageVector by lazy {
        icon("StepOut") {
            moveTo(12f, 13f)
            lineTo(12f, 3f)
            moveTo(7.5f, 7f)
            lineTo(12f, 2.5f)
            lineTo(16.5f, 7f)
        }
    }
}
