package io.github.sahuseyro.droiddbg.ui.processes

import android.app.Application
import android.content.pm.PackageManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.sahuseyro.droiddbg.proto.Command
import io.github.sahuseyro.droiddbg.proto.DaemonClient
import io.github.sahuseyro.droiddbg.proto.DaemonException
import io.github.sahuseyro.droiddbg.proto.ProcessInfo
import io.github.sahuseyro.droiddbg.proto.Reply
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
    /** Set for processes that belong to an installed app. */
    val packageName: String? = null,
    val label: String? = null,
) {
    val isApp: Boolean get() = packageName != null
    val title: String get() = label ?: name
    val subtitle: String get() = cmdline.ifEmpty { "[$name]" }
}

enum class ProcessFilter { Apps, All }

data class ProcessListState(
    val all: List<ProcessEntry> = emptyList(),
    val query: String = "",
    val filter: ProcessFilter = ProcessFilter.Apps,
    val loading: Boolean = false,
    val error: String? = null,
) {
    val appCount: Int get() = all.count { it.isApp }

    val visible: List<ProcessEntry>
        get() {
            val needle = query.trim()
            return all.filter { entry ->
                (filter == ProcessFilter.All || entry.isApp) &&
                    (needle.isEmpty() ||
                        entry.title.contains(needle, ignoreCase = true) ||
                        entry.cmdline.contains(needle, ignoreCase = true) ||
                        entry.pid.toString() == needle)
            }
        }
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

    fun refresh(client: DaemonClient) {
        if (state.loading) return
        state = state.copy(loading = true, error = null)
        viewModelScope.launch {
            state = try {
                val processes = client.request<Reply.Processes>(Command.ListProcesses).processes
                val entries = withContext(Dispatchers.Default) { processes.map(::toEntry).sortedWith(ORDER) }
                state.copy(all = entries, loading = false)
            } catch (e: DaemonException) {
                state.copy(loading = false, error = e.message)
            } catch (e: IOException) {
                state.copy(loading = false, error = "Lost the connection to the daemon.")
            }
        }
    }

    private fun toEntry(info: ProcessInfo): ProcessEntry {
        val entry = ProcessEntry(info.pid, info.uid, info.name, info.cmdline)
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

        /** Apps first, alphabetically; then everything else by pid. */
        val ORDER = compareBy<ProcessEntry>({ !it.isApp }, { if (it.isApp) it.title.lowercase() else "" }, { it.pid })
    }
}
