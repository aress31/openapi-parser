package swurg.parser.document

import burp.api.montoya.logging.Logging
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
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
import swurg.logFailure
import swurg.openapi.DocumentLoadException
import swurg.openapi.ParsedDocument
import swurg.reportBackgroundFailure

internal class DocumentLoader(
    lifetime: Job,
    private val logging: Logging,
    private val onQueued: (String) -> Unit,
    private val onLoaded: (List<ParsedDocument>) -> Unit,
    private val onFailure: (String) -> Unit,
) {
    private val imports = SupervisorJob(lifetime)
    private val errors =
        CoroutineExceptionHandler { _, cause ->
            logging.reportBackgroundFailure("Document import stopped unexpectedly.", cause)
        }
    private val scope = CoroutineScope(imports + Dispatchers.Swing.immediate + CoroutineName("$EXTENSION_NAME loader") + errors)
    private val loadOrder = Mutex()

    fun loadResources(resources: List<DocumentSource>) {
        if (resources.isEmpty()) return
        scope.launch {
            resources.last().location?.let(onQueued)
            loadOrder.withLock { loadBatch(resources) }
        }
    }

    fun cancelPending() = imports.cancelChildren()

    private suspend fun loadBatch(resources: List<DocumentSource>) {
        val count = resources.size
        var lastError: String? = null
        val documents = mutableListOf<ParsedDocument>()
        for ((index, resource) in resources.withIndex()) {
            val label = "Document ${index + 1} of $count"
            val document =
                try {
                    runInterruptible(Dispatchers.IO, resource.load)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (e: Exception) {
                    currentCoroutineContext().ensureActive()
                    lastError = reportFailure(label, e)
                    continue
                }
            documents += document
            if (document.warningCount > 0) {
                logging.logToOutput("$label: Swagger Parser reported ${document.warningCount} validation messages.")
            }
        }
        // One table update rebuilds the filters and replacement rules for the entire selection.
        if (documents.isNotEmpty()) onLoaded(documents)
        val requests = documents.sumOf { it.entries.size }
        logging.logToOutput("Import finished. Documents loaded: ${documents.size}/$count. Requests generated: $requests.")
        val message = lastError ?: return
        val failed = count - documents.size
        onFailure(if (count == 1) message else "Could not load $failed of $count documents. See the extension's Errors tab for details.")
    }

    private fun reportFailure(
        label: String,
        cause: Exception,
    ): String {
        if (cause is DocumentLoadException) {
            logging.logToError("$label: ${cause.message}")
            return cause.message
        }
        logging.logFailure("$label: Could not generate requests.", cause)
        return "Could not generate requests. See the extension's Errors tab for details."
    }
}
