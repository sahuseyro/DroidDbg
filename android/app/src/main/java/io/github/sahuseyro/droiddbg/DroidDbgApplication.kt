package io.github.sahuseyro.droiddbg

import android.app.Application
import io.github.sahuseyro.droiddbg.daemon.DaemonConnection
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

class DroidDbgApplication : Application() {
    /** Lives as long as the process, like the daemon it owns. */
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    val daemon: DaemonConnection by lazy { DaemonConnection(this, appScope) }
}
