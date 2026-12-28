package swurg.parser.document

import burp.api.montoya.http.message.responses.HttpResponse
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
import swurg.openapi.encoding.parseMediaType
import swurg.openapi.encoding.textCharset
import swurg.openapi.loadDocument
import swurg.openapi.loadExample
import swurg.openapi.parseDocument
import swurg.reportBackgroundFailure

internal class DocumentSource(
    val location: String,
    private val response: HttpResponse? = null,
) {
    fun load(): ParsedDocument {
        val captured = response ?: return loadDocument(location)
        val charset = captured.headerValue("Content-Type")?.parseMediaType()?.textCharset ?: Charsets.UTF_8
        return parseDocument(captured.body().bytes.toString(charset))
    }
}

internal class DocumentLoader(
    lifetime: Job,
    private val logging: Logging,
    private val onLoaded: (ParsedDocument) -> Unit,
    private val onFailure: (String) -> Unit,
) {
    private val imports = SupervisorJob(lifetime)
    private val errors =
        CoroutineExceptionHandler { _, cause ->
            logging.reportBackgroundFailure("Document import stopped unexpectedly.", cause)
        }
    private val scope = CoroutineScope(imports + Dispatchers.Swing.immediate + CoroutineName("$EXTENSION_NAME loader") + errors)
    private val loadOrder = Mutex()

    fun loadResources(
        resources: List<DocumentSource>,
        onQueued: (String) -> Unit,
    ) {
        if (resources.isEmpty()) return
        scope.launch {
            onQueued(resources.last().location)
            loadOrder.withLock { loadBatch(resources.size) { resources[it].load() } }
        }
    }

    fun loadSample() {
        scope.launch {
            loadOrder.withLock { loadBatch(1) { loadExample() } }
        }
    }

    fun cancelPending() = imports.cancelChildren()

    private suspend fun loadBatch(
        count: Int,
        read: (Int) -> ParsedDocument,
    ) {
        var failed = 0
        var requests = 0
        var lastError: String? = null
        repeat(count) { index ->
            val label = "Document ${index + 1} of $count"
            val document =
                try {
                    runInterruptible(Dispatchers.IO) { read(index) }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (e: Exception) {
                    currentCoroutineContext().ensureActive()
                    failed++
                    lastError = reportFailure(label, e)
                    return@repeat
                }
            onLoaded(document)
            requests += document.entries.size
            if (document.warningCount > 0) {
                logging.logToOutput("$label: Swagger Parser reported ${document.warningCount} validation messages.")
            }
        }
        logging.logToOutput("Import finished. Documents loaded: ${count - failed}/$count. Requests generated: $requests.")
        val message = lastError ?: return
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
