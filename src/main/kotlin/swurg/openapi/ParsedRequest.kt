package swurg.openapi

import burp.api.montoya.http.message.requests.HttpRequest

internal class ParsedRequest(
    val request: HttpRequest,
    val description: String?,
    // The preview preserves repeated parameters. The filters use the distinct keys below.
    val parameters: List<RequestParameter>,
    val dataTypes: Map<RequestParameter, Set<String>>,
) {
    val target = request.target
    val origin =
        request
            .httpService()
            .toString()
            .lowercase()
}

// Query parameters are matched separately from the endpoint.
internal data class RequestTarget(
    private val host: String,
    private val port: Int,
    private val secure: Boolean,
    val method: String,
    val path: String,
    val contentType: String?,
) {
    val hasUnresolvedPath get() = '{' in path || '}' in path
}

internal val HttpRequest.target: RequestTarget
    get() {
        val service = httpService()
        // Ignore charsets and per-request multipart boundaries.
        val mediaType =
            headerValue("Content-Type")
                ?.substringBefore(';')
                ?.trim()
                ?.lowercase()
                ?.ifEmpty { null }
        return RequestTarget(service.host().lowercase(), service.port(), service.secure(), method(), pathWithoutQuery(), mediaType)
    }
