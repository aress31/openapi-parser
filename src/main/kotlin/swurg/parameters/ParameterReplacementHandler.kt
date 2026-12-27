package swurg.parameters

import burp.api.montoya.http.handler.HttpHandler
import burp.api.montoya.http.handler.HttpRequestToBeSent
import burp.api.montoya.http.handler.HttpResponseReceived
import burp.api.montoya.http.handler.RequestToBeSentAction
import burp.api.montoya.http.handler.ResponseReceivedAction
import burp.api.montoya.logging.Logging
import swurg.reportBackgroundFailure
import java.time.Instant
import java.util.concurrent.atomic.AtomicLong

internal class ParameterReplacementHandler(
    private val replacements: ParameterReplacements,
    private val logging: Logging,
) : HttpHandler {
    private val lastErrorMinute = AtomicLong(-1)

    override fun handleHttpRequestToBeSent(request: HttpRequestToBeSent): RequestToBeSentAction {
        val outgoing =
            try {
                val tool = request.toolSource().toolType()
                val updates = with(replacements) { if (tool.isInScope) replacementsFor(request) else emptyList() }
                if (updates.isEmpty()) request else request.withUpdatedParameters(updates)
            } catch (e: Exception) {
                // A broken rule can affect every request. Report at most once per minute.
                val minute = Instant.now().epochSecond / 60
                if (lastErrorMinute.getAndSet(minute) != minute) {
                    logging.reportBackgroundFailure("Automatic replacement failed. The request was left unchanged.", e)
                }
                request
            }
        return RequestToBeSentAction.continueWith(outgoing)
    }

    override fun handleHttpResponseReceived(responseReceived: HttpResponseReceived): ResponseReceivedAction =
        ResponseReceivedAction.continueWith(responseReceived)
}
