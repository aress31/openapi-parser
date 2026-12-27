package swurg.parser

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.swing.Swing
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import swurg.EXTENSION_NAME
import swurg.openapi.ParsedDocument
import swurg.openapi.loadDocument
import swurg.openapi.loadExample

internal class DocumentLoader(
    lifetime: Job,
    private val onLoaded: (ParsedDocument) -> Unit,
    private val onFailure: (String, Exception) -> Unit,
) {
    private val imports = SupervisorJob(lifetime)
    private val scope = CoroutineScope(imports + Dispatchers.Swing.immediate + CoroutineName("$EXTENSION_NAME loader"))
    private val loadOrder = Mutex()

    fun loadResources(
        resources: List<String>,
        onQueued: (String) -> Unit,
    ) {
        if (resources.isEmpty()) return
        scope.launch {
            onQueued(resources.last())
            // Keep each batch together, including imports submitted from the Burp menu.
            loadOrder.withLock {
                for (resource in resources) load(resource) { loadDocument(resource) }
            }
        }
    }

    fun loadExampleIf(isEmpty: () -> Boolean) {
        scope.launch {
            loadOrder.withLock {
                if (isEmpty()) load("the bundled example", ::loadExample)
            }
        }
    }

    private suspend fun load(
        resource: String,
        read: () -> ParsedDocument,
    ) {
        val document =
            try {
                runInterruptible(Dispatchers.IO, read)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                onFailure(resource, e)
                return
            }
        onLoaded(document)
    }

    fun cancelPending() = imports.cancelChildren()
}
