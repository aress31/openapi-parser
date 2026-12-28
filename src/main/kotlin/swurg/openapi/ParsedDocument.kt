package swurg.openapi

import io.swagger.v3.oas.models.OpenAPI

internal data class ParsedDocument(
    val info: DocumentInfo,
    val entries: List<ParsedRequest>,
    val warningCount: Int,
)

// Keep one identity per import without retaining the full Swagger model.
internal class DocumentInfo(
    document: OpenAPI,
) {
    val specification = document.openapi
    val title = document.info?.title?.takeIf(String::isNotBlank)
    val version = document.info?.version?.takeIf(String::isNotBlank)
    val schemaDialect = document.jsonSchemaDialect
    val documentationUrl = document.externalDocs?.url
}
