package swurg.openapi

import io.swagger.parser.OpenAPIParser
import io.swagger.v3.parser.core.models.SwaggerParseResult

internal class DocumentLoadException(
    override val message: String,
) : Exception(message)

internal fun loadDocument(resource: String): ParsedDocument = OpenAPIParser().readLocation(resource, null, null).parse()

internal fun parseDocument(contents: String): ParsedDocument = OpenAPIParser().readContents(contents, null, null).parse()

internal fun loadExample(): ParsedDocument {
    val example = checkNotNull(ParsedDocument::class.java.getResource("/examples/store.yaml")) { "Missing example document" }
    return parseDocument(example.readText())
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
    return ParsedDocument(DocumentInfo(document), entries, messages.orEmpty().size)
}
