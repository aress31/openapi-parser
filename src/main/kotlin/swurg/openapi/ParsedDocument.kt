package swurg.openapi

import burp.api.montoya.core.Annotations
import burp.api.montoya.http.message.requests.HttpRequest
import io.swagger.parser.OpenAPIParser
import io.swagger.v3.oas.models.OpenAPI
import io.swagger.v3.parser.core.models.SwaggerParseResult

internal data class ParsedDocument(
    val info: DocumentInfo,
    val entries: List<ParsedRequest>,
    val warningCount: Int,
)

internal class DocumentLoadException(
    val reason: String,
) : Exception(reason)

internal class ParsedRequest(
    val request: HttpRequest,
    val annotations: Annotations,
    val parameters: List<RequestParameter>,
    val types: ParameterTypes,
)

internal class DocumentInfo(
    val title: String,
    val version: String?,
    val metadata: String,
)

internal fun loadDocument(resource: String): ParsedDocument = OpenAPIParser().readLocation(resource, null, null).parse()

internal fun loadExample(): ParsedDocument {
    val example = checkNotNull(ParsedDocument::class.java.getResource("/examples/store.yaml")) { "Missing example document" }
    return OpenAPIParser().readContents(example.readText(), null, null).parse()
}

private fun SwaggerParseResult.parse(): ParsedDocument {
    val document =
        openAPI ?: throw DocumentLoadException(
            if (messages.orEmpty().any { it.startsWith("unable to read location", ignoreCase = true) }) {
                "Could not read the document. Check the file path or URL and your access permissions."
            } else {
                "Check that the JSON or YAML is valid and uses Swagger 2.0, OpenAPI 3.0 or OpenAPI 3.1."
            },
        )
    val entries = document.buildRequests()
    if (entries.isEmpty()) {
        throw DocumentLoadException("No operations found. Check that the document defines HTTP methods under paths.")
    }
    val title = document.info?.title?.takeIf(String::isNotBlank) ?: "API document"
    val version = document.info?.version?.takeIf(String::isNotBlank)
    val info = DocumentInfo(title, version, document.metadata)
    return ParsedDocument(info, entries, messages.orEmpty().size)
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
