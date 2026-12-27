package swurg.openapi

import burp.api.montoya.http.message.HttpRequestResponse
import io.swagger.parser.OpenAPIParser
import io.swagger.v3.oas.models.OpenAPI
import io.swagger.v3.parser.core.models.SwaggerParseResult

internal enum class DocumentSource { IMPORT, EXAMPLE }

internal data class ParsedDocument(
    val source: DocumentSource,
    val metadata: String,
    val entries: List<HttpRequestResponse>,
)

internal fun loadDocument(resource: String): ParsedDocument =
    OpenAPIParser().readLocation(resource, null, null).parse(DocumentSource.IMPORT)

internal fun loadExample(): ParsedDocument {
    val example = checkNotNull(ParsedDocument::class.java.getResource("/examples/store.yaml")) { "Missing example document" }
    return OpenAPIParser().readContents(example.readText(), null, null).parse(DocumentSource.EXAMPLE)
}

private fun SwaggerParseResult.parse(source: DocumentSource): ParsedDocument {
    val document = requireNotNull(openAPI) { messages.orEmpty().joinToString(System.lineSeparator()) }
    return ParsedDocument(source, document.metadata, document.buildRequests())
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
