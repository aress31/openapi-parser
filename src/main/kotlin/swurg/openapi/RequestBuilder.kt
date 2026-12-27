package swurg.openapi

import burp.api.montoya.core.Annotations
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
import swurg.openapi.encoding.acceptedTypes
import swurg.openapi.encoding.encodedFields
import swurg.openapi.encoding.encodedSample
import swurg.openapi.encoding.encodedString
import swurg.openapi.encoding.headerValue
import swurg.openapi.encoding.pathValue
import swurg.openapi.encoding.sampleContent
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
        val rootServers = servers.orEmpty().map(Server::baseUri).ifEmpty { listOf(fallbackServer) }
        for ((path, item) in paths.orEmpty()) {
            if (item == null) continue
            val pathServers =
                item.servers
                    .orEmpty()
                    .map(Server::baseUri)
                    .ifEmpty { rootServers }
            for ((method, operation) in item.readOperationsMap()) {
                val bases =
                    operation.servers
                        .orEmpty()
                        .map(Server::baseUri)
                        .ifEmpty { pathServers }
                for (base in bases) {
                    val service = services.getOrPut(base) { HttpService.httpService(base.toString()) }
                    add(operation.buildRequest(service, base, path, method, item.parameters.orEmpty(), components))
                }
            }
        }
    }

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

private fun Operation.buildRequest(
    service: HttpService,
    base: URI,
    path: String,
    method: HttpMethod,
    inherited: List<Parameter>,
    components: Components?,
): ParsedRequest {
    var target = base.rawPath.trimEnd('/') + path
    val types = ParameterTypes()
    val parameters = mutableListOf<RequestParameter>()
    val query = mutableListOf<Pair<String, String>>()
    val cookies = mutableListOf<HttpParameter>()
    val headers = mutableListOf<HttpHeader>()
    for (parameter in effectiveParameters(inherited, components)) {
        val name = parameter.name
        val value = parameter.encodedSample(components) ?: continue
        when (parameter.`in`) {
            "path" -> {
                if ("{$name}" !in target) continue
                val text = parameter.pathValue(value)
                target = target.replace("{$name}", text)
                parameters += RequestParameter(name, parameter.`in`, text)
            }

            "query" -> {
                query += parameter.encodedFields(value)
            }

            "cookie" -> {
                parameter.encodedFields(value).mapTo(cookies) { (key, item) -> HttpParameter.cookieParameter(key, item) }
            }

            "header" -> {
                val header = name.lowercase()
                val text = parameter.headerValue(value)
                if (!header.matches(headerName) || header in reservedHeaders || text.any(Char::isISOControl)) continue
                headers += HttpHeader.httpHeader(header, text)
                parameters += RequestParameter(name, parameter.`in`, text)
            }

            else -> {
                continue
            }
        }
        types.add(parameter, components)
    }

    if (query.isNotEmpty()) target += "?${query.encodedString()}"
    val body = requestBody?.sampleContent(components)
    types.addBody(body?.schema, components)
    val requestHeaders =
        buildList {
            add(HttpHeader.httpHeader(":scheme", base.scheme))
            add(HttpHeader.httpHeader(":method", method.name))
            add(HttpHeader.httpHeader(":path", target))
            add(HttpHeader.httpHeader(":authority", base.rawAuthority))
            val accepted = responses?.acceptedTypes(components).orEmpty()
            if (accepted.isNotEmpty()) add(HttpHeader.httpHeader("accept", accepted.joinToString()))
            addAll(headers)
            if (body != null) add(HttpHeader.httpHeader("content-type", body.mediaType))
        }
    val request = HttpRequest.http2Request(service, requestHeaders, "")
    val populated = if (cookies.isEmpty()) request else request.withAddedParameters(cookies)
    val preview = body?.bytes?.let(populated::withBody) ?: populated
    val notes = Annotations.annotations(description.orEmpty())
    preview.parameters().mapTo(parameters, ::RequestParameter)
    return ParsedRequest(preview, notes, parameters, types)
}

// An operation overrides a path-level parameter with the same name and location.
private fun Operation.effectiveParameters(
    inherited: List<Parameter>,
    components: Components?,
): Collection<Parameter> =
    (inherited.asSequence() + parameters.orEmpty())
        .mapNotNull { it.resolve("parameters", components?.parameters) { parameter -> parameter.`$ref` } }
        .filter { !it.name.isNullOrBlank() }
        .associateBy { it.`in` to if (it.`in` == "header") it.name.lowercase() else it.name }
        .values
