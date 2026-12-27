package burp

import burp.api.montoya.http.handler.HttpHandler
import burp.api.montoya.http.handler.HttpRequestToBeSent
import burp.api.montoya.http.handler.HttpResponseReceived
import burp.api.montoya.http.handler.RequestToBeSentAction
import burp.api.montoya.http.handler.ResponseReceivedAction
import swurg.parameters.ParameterReplacements

internal class ParameterReplacementHandler(
    private val replacements: ParameterReplacements,
) : HttpHandler {
    override fun handleHttpRequestToBeSent(request: HttpRequestToBeSent): RequestToBeSentAction {
        val tool = request.toolSource().toolType()
        val updates =
            with(replacements) {
                if (tool.isInScope && request.hasParameters()) replacementsFor(request.parameters()) else emptyList()
            }
        return RequestToBeSentAction.continueWith(if (updates.isEmpty()) request else request.withUpdatedParameters(updates))
    }

    override fun handleHttpResponseReceived(responseReceived: HttpResponseReceived): ResponseReceivedAction =
        ResponseReceivedAction.continueWith(responseReceived)
}
