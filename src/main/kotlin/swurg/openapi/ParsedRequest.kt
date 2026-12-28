package swurg.openapi

import burp.api.montoya.http.message.requests.HttpRequest

internal class ParsedRequest(
    val request: HttpRequest,
    val description: String?,
    // The preview preserves repeated parameters. The filters use the distinct keys below.
    val parameters: List<RequestParameter>,
    val dataTypes: Map<RequestParameter, Set<String>>,
    val pathTemplate: String,
) {
    val target = request.target
    val origin =
        request
            .httpService()
            .toString()
            .lowercase()
}

internal data class ServerAddress(
    private val host: String,
    private val port: Int,
    private val secure: Boolean,
)

// A preview and an outgoing request must agree on the endpoint and body format.
internal data class RequestTarget(
    val server: ServerAddress,
    val method: String,
    val path: String,
    val contentType: String?,
)

internal val HttpRequest.target: RequestTarget
    get() {
        val server = httpService().run { ServerAddress(host().lowercase(), port(), secure()) }
        // Ignore charsets and per-request multipart boundaries.
        val mediaType =
            headerValue("Content-Type")
                ?.substringBefore(';')
                ?.trim()
                ?.lowercase()
                ?.ifEmpty { null }
        return RequestTarget(server, method(), pathWithoutQuery(), mediaType)
    }
