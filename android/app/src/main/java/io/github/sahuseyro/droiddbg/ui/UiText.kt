package io.github.sahuseyro.droiddbg.ui

import android.content.Context
import android.content.res.Resources
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext

/**
 * A text for the user, made where there is no Context to look it up and
 * put into words in the user's language where it is shown. An argument
 * that is itself a [UiText] is put into words first.
 */
sealed interface UiText {
    /** Text that is shown as it is: what the daemon or the system said. */
    data class Plain(val text: String) : UiText

    data class Res(@StringRes val id: Int, val args: List<Any> = emptyList()) : UiText

    /** A text whose form follows [count]. */
    data class Plural(@PluralsRes val id: Int, val count: Int, val args: List<Any> = listOf(count)) : UiText

    /** Several texts in a row, such as sentences. */
    data class Joined(val parts: List<UiText>, val separator: String = " ") : UiText

    companion object {
        fun of(@StringRes id: Int, vararg args: Any): UiText = Res(id, args.toList())

        fun plural(@PluralsRes id: Int, count: Int, vararg args: Any): UiText =
            Plural(id, count, if (args.isEmpty()) listOf(count) else args.toList())
    }
}

fun UiText.resolve(resources: Resources): String = when (this) {
    is UiText.Plain -> text
    is UiText.Res -> if (args.isEmpty()) resources.getString(id) else resources.getString(id, *args.resolved(resources))
    is UiText.Plural -> resources.getQuantityString(id, count, *args.resolved(resources))
    is UiText.Joined -> parts.joinToString(separator) { it.resolve(resources) }
}

fun UiText.resolve(context: Context): String = resolve(context.resources)

@Composable
@ReadOnlyComposable
fun UiText.resolve(): String {
    // Read so that a change of language puts the text into words again.
    LocalConfiguration.current
    return resolve(LocalContext.current.resources)
}

private fun List<Any>.resolved(resources: Resources): Array<Any> =
    map { if (it is UiText) it.resolve(resources) else it }.toTypedArray()
