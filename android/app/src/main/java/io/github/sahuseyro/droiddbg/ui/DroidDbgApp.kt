package io.github.sahuseyro.droiddbg.ui

import android.app.ActivityManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.util.LruCache
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.togetherWith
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.sahuseyro.droiddbg.DroidDbgApplication
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.daemon.DaemonState
import io.github.sahuseyro.droiddbg.daemon.FailReason
import io.github.sahuseyro.droiddbg.daemon.RemoteAssistant
import io.github.sahuseyro.droiddbg.daemon.RemoteState
import io.github.sahuseyro.droiddbg.proto.DaemonClient
import io.github.sahuseyro.droiddbg.proto.Reply
import io.github.sahuseyro.droiddbg.ui.processes.DeviceInfo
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
import java.io.File

@Composable
fun DroidDbgApp() {
    val app = LocalContext.current.applicationContext as DroidDbgApplication
    val daemonState by app.daemon.state.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) {
        if (app.daemon.state.value !is DaemonState.Ready) app.daemon.connect()
    }

    // Coming back from the root manager after refusing is the moment to try
    // again: the user has most likely just allowed DroidDbg there.
    LifecycleResumeEffect(Unit) {
        val state = app.daemon.state.value
        if (state is DaemonState.Failed && state.reason in RetryOnReturn) app.daemon.connect()
        onPauseOrDispose {}
    }

    // The route screen stays until the user has seen root granted once.
    var entered by rememberSaveable { mutableStateOf(false) }

    DroidDbgTheme {
        Box(Modifier.fillMaxSize().background(Dbg.Ink).safeDrawingPadding()) {
            val state = daemonState
            AnimatedContent(
                targetState = state is DaemonState.Ready && entered,
                transitionSpec = { fadeIn(tween(300)) togetherWith fadeOut(tween(200)) },
                label = "root",
            ) { inside ->
                if (inside && state is DaemonState.Ready) {
                    Connected(state, app.appScope, app.remote)
                } else {
                    ConnectScreen(state, onRetry = app.daemon::connect, onContinue = { entered = true })
                }
            }
        }
    }
}

private val RetryOnReturn = setOf(FailReason.RootDenied, FailReason.NoRoot)

@Composable
private fun Connected(state: DaemonState.Ready, appScope: CoroutineScope, remote: RemoteAssistant) {
    var open by remember(state.client) { mutableStateOf<ProcessEntry?>(null) }
    // The process the daemon started itself, and so already holds stopped.
    var caught by remember(state.client) { mutableStateOf<Int?>(null) }
    val remoteState by remote.state.collectAsStateWithLifecycle()
    var remoteOpen by rememberSaveable { mutableStateOf(false) }
    var remoteLine by rememberSaveable { mutableStateOf(remote.lastLine) }
    var remoteWrites by rememberSaveable { mutableStateOf(remote.lastAllowedWrites) }
    val processes: ProcessListViewModel = viewModel()
    LaunchedEffect(state.client) { processes.refresh(state.client) }
    val context = LocalContext.current
    val device = remember(state.hello, processes.state.all) { deviceInfo(context, state.hello) }

    val target = open
    AnimatedContent(
        targetState = target,
        transitionSpec = {
            val opening = targetState != null
            (fadeIn(tween(250)) + slideInHorizontally(tween(320, easing = Settle)) { if (opening) it / 8 else -it / 8 })
                .togetherWith(fadeOut(tween(150)))
        },
        label = "screen",
    ) { shown ->
        if (shown == null && remoteOpen) {
            BackHandler { remoteOpen = false }
            RemoteScreen(
                state = remoteState,
                line = remoteLine,
                onLine = { remoteLine = it },
                allowWrites = remoteWrites,
                onAllowWrites = { remoteWrites = it },
                onStart = { remote.start(remoteLine, remoteWrites, state.su) },
                onStop = remote::stop,
                onBack = { remoteOpen = false },
            )
        } else if (shown == null) {
            BackHandler(enabled = processes.state.picking && processes.state.starting == null, onBack = processes::togglePicking)
            ProcessListScreen(
                state = processes.state,
                device = device,
                onQuery = processes::setQuery,
                onFilter = processes::setFilter,
                onToggleSort = processes::toggleSort,
                onRefresh = { processes.refresh(state.client) },
                onOpen = { open = it },
                icon = { rememberAppIcon(it) },
                onRemote = { remoteOpen = true },
                remoteOn = remoteState is RemoteState.Connected || remoteState is RemoteState.Reaching,
                onTogglePicking = processes::togglePicking,
                onStart = { app ->
                    processes.start(state.client, app) {
                        caught = it.pid
                        open = it
                    }
                },
            )
        } else {
            // Keyed by pid so each target gets its own state and its own detach.
            val session: SessionViewModel = viewModel(
                key = "session-${shown.pid}",
                factory = SessionFactory(
                    state.client, appScope, shown, File(context.filesDir, "notes"), caught == shown.pid,
                    File(context.filesDir, "sessions"),
                ),
            )
            val close = {
                session.leave()
                open = null
            }
            BackHandler(onBack = close)
            SessionScreen(session, onBack = close, icon = shown.packageName?.let { rememberAppIcon(it) })
        }
    }
}

private fun deviceInfo(context: Context, hello: Reply.Hello): DeviceInfo {
    val memory = ActivityManager.MemoryInfo()
    context.getSystemService(ActivityManager::class.java)?.getMemoryInfo(memory)
    return DeviceInfo(
        model = Build.MODEL.ifEmpty { context.getString(R.string.android_device) },
        arch = hello.arch,
        kernel = hello.kernel,
        selinux = hello.selinux,
        ramTotal = memory.totalMem,
        ramUsed = (memory.totalMem - memory.availMem).coerceAtLeast(0),
    )
}

private class SessionFactory(
    private val client: DaemonClient,
    private val appScope: CoroutineScope,
    private val target: ProcessEntry,
    private val notesDir: File,
    private val caught: Boolean,
    /** Where each program's breakpoints, watchpoints and patches are kept for the next attach. */
    private val sessionsDir: File,
) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        // Labels and comments belong to the program, whatever pid it has
        // this time: an app's package, or else the name it runs under.
        val program = (target.packageName ?: target.name).replace(Regex("[^A-Za-z0-9._-]"), "_")
        return SessionViewModel(
            client, appScope, target.pid, target.title, target.subtitle, File(notesDir, "$program.json"), caught,
            sessionFile = File(sessionsDir, "$program.json"),
        ) as T
    }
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
