package io.github.sahuseyro.droiddbg.ui.processes

import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.annotation.StringRes
import androidx.lifecycle.viewModelScope
import io.github.sahuseyro.droiddbg.R
import io.github.sahuseyro.droiddbg.proto.Command
import io.github.sahuseyro.droiddbg.proto.DaemonClient
import io.github.sahuseyro.droiddbg.proto.DaemonException
import io.github.sahuseyro.droiddbg.proto.ProcessInfo
import io.github.sahuseyro.droiddbg.proto.Reply
import io.github.sahuseyro.droiddbg.ui.UiText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException

/** One row of the process list. */
data class ProcessEntry(
    val pid: Int,
    val uid: Long,
    val name: String,
    val cmdline: String,
    val rssKb: Long = 0,
    /** Set for processes that belong to an installed app. */
    val packageName: String? = null,
    val label: String? = null,
) {
    val isApp: Boolean get() = packageName != null
    val title: String get() = label ?: name
    val subtitle: String get() = cmdline.ifEmpty { "[$name]" }
}

/** An installed app that can be started from its launcher entry. */
data class InstalledApp(val packageName: String, val label: String)

enum class ProcessFilter(@StringRes val labelRes: Int) {
    Apps(R.string.filter_apps), System(R.string.filter_system), All(R.string.filter_all)
}

enum class ProcessSort(@StringRes val labelRes: Int) { Memory(R.string.sort_memory), Name(R.string.sort_name) }

data class ProcessListState(
    val all: List<ProcessEntry> = emptyList(),
    val query: String = "",
    val filter: ProcessFilter = ProcessFilter.Apps,
    val sort: ProcessSort = ProcessSort.Memory,
    val loading: Boolean = false,
    val error: UiText? = null,
    /** The list shows installed apps to start, instead of what is running. */
    val picking: Boolean = false,
    val installed: List<InstalledApp> = emptyList(),
    /** The package being started right now. */
    val starting: String? = null,
    val startError: UiText? = null,
) {
    /** The installed apps the search box leaves. */
    val startable: List<InstalledApp>
        get() {
            val needle = query.trim()
            if (needle.isEmpty()) return installed
            return installed.filter {
                it.label.contains(needle, ignoreCase = true) || it.packageName.contains(needle, ignoreCase = true)
            }
        }

    fun count(filter: ProcessFilter): Int = when (filter) {
        ProcessFilter.Apps -> all.count { it.isApp }
        ProcessFilter.System -> all.count { !it.isApp }
        ProcessFilter.All -> all.size
    }

    val visible: List<ProcessEntry>
        get() {
            val needle = query.trim()
            val shown = all.filter { entry ->
                val kept = when (filter) {
                    ProcessFilter.Apps -> entry.isApp
                    ProcessFilter.System -> !entry.isApp
                    ProcessFilter.All -> true
                }
                kept && (needle.isEmpty() ||
                    entry.title.contains(needle, ignoreCase = true) ||
                    entry.cmdline.contains(needle, ignoreCase = true) ||
                    entry.pid.toString() == needle)
            }
            return when (sort) {
                ProcessSort.Memory -> shown.sortedWith(compareByDescending<ProcessEntry> { it.rssKb }.thenBy { it.pid })
                ProcessSort.Name -> shown.sortedWith(compareBy({ it.title.lowercase() }, { it.pid }))
            }
        }

    /** The pids of the three hungriest apps; their bars are lit. */
    val topApps: Set<Int>
        get() = all.filter { it.isApp && it.rssKb > 0 }.sortedByDescending { it.rssKb }.take(3).mapTo(HashSet()) { it.pid }
}

class ProcessListViewModel(application: Application) : AndroidViewModel(application) {
    var state by mutableStateOf(ProcessListState())
        private set

    private val labels = HashMap<String, String?>()

    fun setQuery(query: String) {
        state = state.copy(query = query)
    }

    fun setFilter(filter: ProcessFilter) {
        state = state.copy(filter = filter)
    }

    fun toggleSort() {
        state = state.copy(sort = if (state.sort == ProcessSort.Memory) ProcessSort.Name else ProcessSort.Memory)
    }

    fun refresh(client: DaemonClient) {
        if (state.loading) return
        state = state.copy(loading = true, error = null)
        viewModelScope.launch {
            state = try {
                val processes = client.request<Reply.Processes>(Command.ListProcesses).processes
                val entries = withContext(Dispatchers.Default) { processes.map(::toEntry) }
                state.copy(all = entries, loading = false)
            } catch (e: DaemonException) {
                state.copy(loading = false, error = UiText.Plain(e.message ?: e.code))
            } catch (e: IOException) {
                state.copy(loading = false, error = UiText.of(R.string.lost_connection))
            }
        }
    }

    /** Switches between what is running and what can be started. */
    fun togglePicking() {
        state = state.copy(picking = !state.picking, startError = null)
        if (!state.picking || state.installed.isNotEmpty()) return
        viewModelScope.launch {
            val apps = withContext(Dispatchers.Default) { launchable() }
            state = state.copy(installed = apps)
        }
    }

    /**
     * Starts [app] held at its first instruction; [onStarted] gets the new
     * process, which the daemon is attached to.
     */
    fun start(client: DaemonClient, app: InstalledApp, onStarted: (ProcessEntry) -> Unit) {
        if (state.starting != null) return
        state = state.copy(starting = app.packageName, startError = null)
        viewModelScope.launch {
            try {
                val pid = client.request<Reply.Launched>(Command.Launch(app.packageName)).pid
                state = state.copy(starting = null, picking = false)
                onStarted(ProcessEntry(pid, 0, app.packageName, app.packageName, packageName = app.packageName, label = app.label))
                refresh(client)
            } catch (e: DaemonException) {
                state = state.copy(starting = null, startError = UiText.Plain(e.message ?: e.code))
            } catch (e: IOException) {
                state = state.copy(starting = null, startError = UiText.of(R.string.lost_connection))
            }
        }
    }

    private fun launchable(): List<InstalledApp> {
        val application = getApplication<Application>()
        val pm = application.packageManager
        val entry = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        return pm.queryIntentActivities(entry, 0)
            .map { it.activityInfo.applicationInfo }
            .filter { it.packageName != application.packageName }
            .distinctBy { it.packageName }
            .map { InstalledApp(it.packageName, pm.getApplicationLabel(it).toString()) }
            .sortedBy { it.label.lowercase() }
    }

    private fun toEntry(info: ProcessInfo): ProcessEntry {
        val entry = ProcessEntry(info.pid, info.uid, info.name, info.cmdline, info.rssKb)
        // App processes run under per-app uids and are named after their
        // package, optionally followed by ":service".
        if (info.uid < FIRST_APP_UID) return entry
        val packageName = info.cmdline.substringBefore(':')
        val label = labels.getOrPut(packageName) { loadLabel(packageName) } ?: return entry
        val suffix = info.cmdline.substringAfter(':', "")
        return entry.copy(
            packageName = packageName,
            label = if (suffix.isEmpty()) label else "$label :$suffix",
        )
    }

    private fun loadLabel(packageName: String): String? {
        val pm = getApplication<Application>().packageManager
        return try {
            pm.getApplicationLabel(pm.getApplicationInfo(packageName, 0)).toString()
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }
    }

    private companion object {
        const val FIRST_APP_UID = 10_000L
    }
}
