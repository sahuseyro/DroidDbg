package io.github.sahuseyro.droiddbg.ui

import android.content.Context
import android.content.pm.PackageManager
import android.util.LruCache
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.sahuseyro.droiddbg.DroidDbgApplication
import io.github.sahuseyro.droiddbg.daemon.DaemonState
import io.github.sahuseyro.droiddbg.proto.DaemonClient
import io.github.sahuseyro.droiddbg.ui.processes.ProcessEntry
import io.github.sahuseyro.droiddbg.ui.processes.ProcessListScreen
import io.github.sahuseyro.droiddbg.ui.processes.ProcessListViewModel
import io.github.sahuseyro.droiddbg.ui.session.SessionScreen
import io.github.sahuseyro.droiddbg.ui.session.SessionViewModel
import io.github.sahuseyro.droiddbg.ui.theme.Dbg
import io.github.sahuseyro.droiddbg.ui.theme.DroidDbgTheme
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun DroidDbgApp() {
    val app = LocalContext.current.applicationContext as DroidDbgApplication
    val daemonState by app.daemon.state.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) {
        if (app.daemon.state.value !is DaemonState.Ready) app.daemon.connect()
    }

    DroidDbgTheme {
        Box(Modifier.fillMaxSize().background(Dbg.Ink).safeDrawingPadding()) {
            when (val state = daemonState) {
                is DaemonState.Ready -> Connected(state, app.appScope)
                else -> ConnectScreen(state, onRetry = app.daemon::connect)
            }
        }
    }
}

@Composable
private fun Connected(state: DaemonState.Ready, appScope: CoroutineScope) {
    var open by remember(state.client) { mutableStateOf<ProcessEntry?>(null) }
    val processes: ProcessListViewModel = viewModel()
    LaunchedEffect(state.client) { processes.refresh(state.client) }

    val target = open
    if (target == null) {
        ProcessListScreen(
            state = processes.state,
            daemonInfo = "${state.hello.arch} · v${state.hello.daemonVersion}",
            onQuery = processes::setQuery,
            onFilter = processes::setFilter,
            onRefresh = { processes.refresh(state.client) },
            onOpen = { open = it },
            icon = { rememberAppIcon(it) },
        )
    } else {
        // Keyed by pid so each target gets its own state and its own detach.
        val session: SessionViewModel = viewModel(
            key = "session-${target.pid}",
            factory = SessionFactory(state.client, appScope, target),
        )
        val close = {
            session.leave()
            open = null
        }
        BackHandler(onBack = close)
        SessionScreen(session, onBack = close)
    }
}

private class SessionFactory(
    private val client: DaemonClient,
    private val appScope: CoroutineScope,
    private val target: ProcessEntry,
) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T =
        SessionViewModel(client, appScope, target.pid, target.title, target.subtitle) as T
}

private val iconCache = LruCache<String, ImageBitmap>(128)

/** Loads an app icon off the main thread; null until it is ready. */
@Composable
private fun rememberAppIcon(packageName: String): ImageBitmap? {
    val context = LocalContext.current
    val icon by produceState(iconCache.get(packageName), packageName) {
        if (value == null) {
            value = withContext(Dispatchers.IO) { loadIcon(context, packageName) }?.also {
                iconCache.put(packageName, it)
            }
        }
    }
    return icon
}

private fun loadIcon(context: Context, packageName: String): ImageBitmap? = try {
    context.packageManager.getApplicationIcon(packageName).toBitmap(96, 96).asImageBitmap()
} catch (_: PackageManager.NameNotFoundException) {
    null
}
