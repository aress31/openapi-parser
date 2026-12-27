package swurg.parser

import burp.api.montoya.core.Annotations
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.requests.HttpRequest
import io.swagger.parser.OpenAPIParser
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.OpenAPI
import io.swagger.v3.oas.models.Operation
import io.swagger.v3.oas.models.PathItem.HttpMethod
import io.swagger.v3.oas.models.media.Schema
import io.swagger.v3.oas.models.servers.Server
import io.swagger.v3.parser.core.models.SwaggerParseResult
import io.swagger.v3.parser.reference.ReferenceUtils
import java.net.URI

private val headerName = Regex("[!#$%&'*+.^_`|~0-9a-z-]+")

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

internal data class ParsedDocument(
    val metadata: String,
    val entries: List<HttpRequestResponse>,
)

internal fun loadDocument(resource: String): ParsedDocument = OpenAPIParser().readLocation(resource, null, null).parse()

internal fun loadExample(): ParsedDocument {
    val example = checkNotNull(ParsedDocument::class.java.getResource("/examples/store.yaml")) { "Missing example document" }
    return OpenAPIParser().readContents(example.readText(), null, null).parse()
}

private fun SwaggerParseResult.parse(): ParsedDocument {
    val document = requireNotNull(openAPI) { messages.orEmpty().joinToString(System.lineSeparator()) }
    return ParsedDocument(document.metadata, document.buildRequests())
}

private val OpenAPI.metadata: String
    get() =
        listOfNotNull(
            openapi?.let { "OpenAPI $it" },
            info?.title?.let { "Title: $it" },
            info?.version?.let { "Version: $it" },
            jsonSchemaDialect?.let { "JSON Schema Dialect: $it" },
            externalDocs?.url?.let { "Documentation: $it" },
        ).joinToString(" · ")

private fun OpenAPI.buildRequests(): List<HttpRequestResponse> =
    buildList {
        if (paths.isNullOrEmpty()) return@buildList
        for (server in servers.orEmpty().ifEmpty { listOf(Server()) }) {
            val url = server.url?.takeIf { it.startsWith("http://") || it.startsWith("https://") } ?: "https://example.com"
            val base = URI.create(url)
            val service = HttpService.httpService(url)
            for ((path, item) in paths) {
                if (item == null) continue
                for ((method, operation) in item.readOperationsMap()) {
                    if (method == HttpMethod.OPTIONS) continue
                    val request = operation.buildRequest(service, base, path, method, components)
                    val notes = Annotations.annotations(operation.description.orEmpty())
                    add(HttpRequestResponse.httpRequestResponse(request, null, notes))
                }
            }
        }
    }

private fun Operation.buildRequest(
    service: HttpService,
    base: URI,
    path: String,
    method: HttpMethod,
    components: Components?,
): HttpRequest {
    val headers =
        mutableListOf(
            HttpHeader.httpHeader(":scheme", base.scheme),
            HttpHeader.httpHeader(":method", method.name),
            HttpHeader.httpHeader(":path", base.path + path),
            HttpHeader.httpHeader(":authority", base.authority),
        )
    responses
        ?.get("200")
        ?.content
        ?.keys
        ?.let { headers += HttpHeader.httpHeader("accept", it.joinToString(",")) }

    val params = mutableListOf<HttpParameter>()
    for (parameter in parameters.orEmpty()) {
        val name = parameter.name?.takeIf(String::isNotBlank) ?: continue
        val value = parameter.schema.typeName
        when (parameter.`in`) {
            "header" -> {
                val header = name.lowercase()
                if (header.matches(headerName) && header !in reservedHeaders && value.none(Char::isISOControl)) {
                    headers += HttpHeader.httpHeader(header, value)
                }
            }

            "cookie" -> {
                params += HttpParameter.cookieParameter(name, value)
            }

            "query" -> {
                params += HttpParameter.urlParameter(name, value)
            }
        }
    }
    requestBody?.content?.entries?.firstOrNull()?.let { (mediaType, media) ->
        headers += HttpHeader.httpHeader("content-type", mediaType)
        media?.schema?.let { params += it.bodyParameters(components) }
    }

    val request = HttpRequest.http2Request(service, headers, "")
    if (params.isEmpty()) return request
    val populated = request.withAddedParameters(params)
    // Let Montoya calculate Content-Length for a populated body.
    return if (populated.body().length() == 0) populated else populated.withBody(populated.body())
}

private fun Schema<*>.bodyParameters(components: Components?): List<HttpParameter> {
    val ref = `$ref`
    val schema =
        when {
            ref == null -> this
            ref.startsWith("#/components/schemas/") -> components?.schemas?.get(ReferenceUtils.getRefName(ref))
            else -> null
        }
    return schema?.properties.orEmpty().map { (name, property) ->
        HttpParameter.bodyParameter(name, property.example?.toString() ?: property.typeName)
    }
}

// OpenAPI 3.1 can describe a nullable field with multiple JSON Schema types.
private val Schema<*>?.typeName: String
    get() = this?.type ?: this?.types?.firstOrNull { it != "null" }.orEmpty()
