package swurg.openapi

import burp.api.montoya.core.ByteArray.byteArray
import burp.api.montoya.core.ByteArray.byteArrayOfLength
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.requests.HttpRequest
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.OpenAPI
import io.swagger.v3.oas.models.Operation
import io.swagger.v3.oas.models.PathItem.HttpMethod
import io.swagger.v3.oas.models.parameters.Parameter
import io.swagger.v3.oas.models.servers.Server
import swurg.openapi.encoding.RequestContent
import swurg.openapi.encoding.acceptedTypes
import swurg.openapi.encoding.encodedFields
import swurg.openapi.encoding.encodedSample
import swurg.openapi.encoding.encodedString
import swurg.openapi.encoding.headerValue
import swurg.openapi.encoding.pathValue
import swurg.openapi.encoding.sampleContents
import swurg.openapi.schema.resolve
import java.net.URI

private val headerName = Regex("[!#$%&'*+.^_`|~0-9a-z-]+")
private val fallbackServer = URI.create("https://example.com")

// OpenAPI reserves the first three. Burp manages message framing and the host.
private val reservedHeaders =
    setOf(
        "accept",
        "authorization",
        "content-type",
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "cookie",
    )

internal fun OpenAPI.buildRequests(): List<ParsedRequest> =
    buildList {
        val services = mutableMapOf<URI, HttpService>()
        val rootServers = servers.baseUrisOr(listOf(fallbackServer))
        for ((path, item) in paths.orEmpty()) {
            if (item == null) continue
            val pathServers = item.servers.baseUrisOr(rootServers)
            for ((method, operation) in item.readOperationsMap()) {
                val template = RequestTemplate(operation, method, path, item.parameters.orEmpty(), components)
                for (base in operation.servers.baseUrisOr(pathServers)) {
                    val service = services.getOrPut(base) { HttpService.httpService(base.toString()) }
                    template.appendTo(this, service, base)
                }
            }
        }
    }

private fun List<Server>?.baseUrisOr(fallback: List<URI>) = orEmpty().map(Server::baseUri).ifEmpty { fallback }

private fun Server.baseUri(): URI {
    var address = url ?: return fallbackServer
    for ((name, variable) in variables.orEmpty()) {
        variable.default?.let { address = address.replace("{$name}", it) }
    }
    val base =
        try {
            fallbackServer.resolve(address)
        } catch (_: IllegalArgumentException) {
            return fallbackServer
        }
    return base.takeIf { (it.scheme == "http" || it.scheme == "https") && it.host != null && it.userInfo == null } ?: fallbackServer
}

// Encode operation parameters once. Each server and content type gets its own request.
private class RequestTemplate(
    operation: Operation,
    private val method: HttpMethod,
    private val path: String,
    inherited: List<Parameter>,
    components: Components?,
) {
    private val description = operation.description?.takeIf(String::isNotBlank)
    private val headers = mutableListOf<HttpHeader>()
    private val cookies = mutableListOf<HttpParameter>()
    private val pathAndHeaderParameters = mutableListOf<RequestParameter>()
    private val pathAndQuery: String
    private val variants: List<Pair<RequestContent?, ParameterSchemaTypes>>

    init {
        val accepted = operation.responses?.acceptedTypes(components).orEmpty()
        if (accepted.isNotEmpty()) headers += HttpHeader.httpHeader("accept", accepted.joinToString())

        var target = path
        val query = mutableListOf<Pair<String, String>>()
        val declarations = mutableListOf<Parameter>()
        for (parameter in operation.effectiveParameters(inherited, components)) {
            val name = parameter.name
            val value = parameter.encodedSample(components) ?: continue
            when (val location = parameter.location) {
                ParameterLocation.PATH -> {
                    if ("{$name}" !in target) continue
                    val text = parameter.pathValue(value)
                    target = target.replace("{$name}", text)
                    pathAndHeaderParameters += RequestParameter(name, location, text)
                }

                ParameterLocation.QUERY -> {
                    query += parameter.encodedFields(value, allowReserved = parameter.allowReserved == true)
                }

                ParameterLocation.COOKIE -> {
                    parameter.encodedFields(value).mapTo(cookies) { (key, item) -> HttpParameter.cookieParameter(key, item) }
                }

                ParameterLocation.HEADER -> {
                    val header = name.lowercase()
                    val text = parameter.headerValue(value)
                    if (!header.matches(headerName) || header in reservedHeaders || text.any(Char::isISOControl)) continue
                    headers += HttpHeader.httpHeader(header, text)
                    pathAndHeaderParameters += RequestParameter(name, location, text)
                }

                ParameterLocation.BODY, null -> {
                    continue
                }
            }
            declarations += parameter
        }

        pathAndQuery = if (query.isEmpty()) target else "$target?${query.encodedString()}"
        variants =
            operation.requestBody.sampleContents(components).map { body ->
                body to ParameterSchemaTypes(components, declarations, body?.schema)
            }
    }

    fun appendTo(
        requests: MutableList<ParsedRequest>,
        service: HttpService,
        base: URI,
    ) {
        val basePath = base.rawPath.trimEnd('/')
        val commonHeaders =
            buildList {
                add(HttpHeader.httpHeader(":scheme", base.scheme))
                add(HttpHeader.httpHeader(":method", method.name))
                add(HttpHeader.httpHeader(":path", basePath + pathAndQuery))
                add(HttpHeader.httpHeader(":authority", base.rawAuthority))
                addAll(headers)
            }
        for ((body, types) in variants) {
            val requestHeaders =
                if (body == null) commonHeaders else commonHeaders + HttpHeader.httpHeader("content-type", body.mediaType)
            val bytes = body?.bytes?.let { byteArray(*it) } ?: byteArrayOfLength(0)
            val request = HttpRequest.http2Request(service, requestHeaders, bytes)
            val preview = if (cookies.isEmpty()) request else request.withAddedParameters(cookies)
            val parameters = pathAndHeaderParameters + preview.parameters().map(::RequestParameter)
            requests += ParsedRequest(preview, description, parameters, types.resolve(parameters), basePath + path)
        }
    }
}

// An operation overrides a path-level parameter with the same name and location.
private fun Operation.effectiveParameters(
    inherited: List<Parameter>,
    components: Components?,
): Collection<Parameter> =
    (inherited.asSequence() + parameters.orEmpty())
        .mapNotNull { it.resolve("parameters", components?.parameters) { parameter -> parameter.`$ref` } }
        .filter { !it.name.isNullOrBlank() }
        .associateBy {
            val location = it.location
            location to if (location == ParameterLocation.HEADER) it.name.lowercase() else it.name
        }.values
