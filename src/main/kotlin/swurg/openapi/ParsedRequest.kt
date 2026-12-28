package swurg.openapi

import burp.api.montoya.http.message.requests.HttpRequest

internal class ParsedRequest(
    val request: HttpRequest,
    val description: String?,
    val parameters: List<RequestParameter>,
    schemaTypes: ParameterSchemaTypes,
) {
    val target = request.target
    val origin =
        request
            .httpService()
            .toString()
            .lowercase()

    // Preserve duplicate parameters in the preview, but index each distinct parameter for filtering.
    val dataTypes = parameters.associateWith(schemaTypes::resolve)
}

// A preview and an outgoing request must agree on the endpoint and body format.
internal data class RequestTarget(
    private val host: String,
    private val port: Int,
    private val secure: Boolean,
    val method: String,
    val path: String,
    val contentType: String?,
)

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
