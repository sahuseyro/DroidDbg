package io.github.sahuseyro.droiddbg.ui

import android.os.SystemClock
import android.provider.Settings
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.tween
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import kotlinx.coroutines.delay

/** Fast start, long settle: things arrive, they do not bounce. */
val Settle = CubicBezierEasing(0.2f, 0.8f, 0.2f, 1f)

/** True when the user turned animations off in the system settings. */
@Composable
fun reducedMotion(): Boolean {
    val resolver = LocalContext.current.contentResolver
    return remember(resolver) {
        Settings.Global.getFloat(resolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
    }
}

/**
 * Decides which list items play their entrance. Only items that are on
 * screen when the list first appears do; anything scrolled into view later
 * is simply there, so scrolling never replays the intro.
 */
class Entrance internal constructor(private val enabled: Boolean) {
    private val createdAt = SystemClock.uptimeMillis()
    private val seen = HashSet<Any>()

    fun claim(key: Any): Boolean {
        val first = seen.add(key)
        return enabled && first && SystemClock.uptimeMillis() - createdAt < WINDOW_MS
    }

    private companion object {
        const val WINDOW_MS = 1_200L
    }
}

@Composable
fun rememberEntrance(vararg keys: Any?): Entrance {
    val reduced = reducedMotion()
    return remember(*keys) { Entrance(!reduced) }
}

/** Fades the item in and lifts it into place, [index] steps after the first. */
fun Modifier.rise(entrance: Entrance, key: Any, index: Int, distance: Float = 10f): Modifier = composed {
    val animate = remember(key) { entrance.claim(key) }
    val progress = remember(key) { Animatable(if (animate) 0f else 1f) }
    if (animate) {
        LaunchedEffect(key) {
            delay(index.coerceIn(0, 12) * 40L)
            progress.animateTo(1f, tween(420, easing = Settle))
        }
    }
    graphicsLayer {
        alpha = progress.value
        translationY = (1f - progress.value) * distance.dp.toPx()
    }
}

/** A 0 → 1 value that plays once per [key]: bars that fill, strips that grow. */
@Composable
fun rememberGrowth(key: Any?, delayMs: Long = 0, durationMs: Int = 900): State<Float> {
    val reduced = reducedMotion()
    val value = remember(key) { Animatable(if (reduced) 1f else 0f) }
    LaunchedEffect(key) {
        if (reduced) return@LaunchedEffect
        delay(delayMs)
        value.animateTo(1f, tween(durationMs, easing = Settle))
    }
    return value.asState()
}

/**
 * Washes the background in copper whenever [trigger] changes to a new
 * non-null value, then leaves a faint tint so the change stays findable.
 */
fun Modifier.flash(trigger: Any?, color: Color = Dbg.Copper, radius: Float = 8f): Modifier = composed {
    val alpha = remember { Animatable(0f) }
    LaunchedEffect(trigger) {
        if (trigger == null) {
            alpha.snapTo(0f)
        } else {
            alpha.snapTo(0.55f)
            alpha.animateTo(0.1f, tween(900))
        }
    }
    drawBehind {
        if (alpha.value > 0f) {
            drawRoundRect(color.copy(alpha = alpha.value), cornerRadius = CornerRadius(radius.dp.toPx()))
        }
    }
}
