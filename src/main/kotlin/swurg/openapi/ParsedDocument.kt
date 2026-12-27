package swurg.openapi

import burp.api.montoya.core.Annotations
import burp.api.montoya.http.message.requests.HttpRequest
import io.swagger.v3.oas.models.OpenAPI
import swurg.openapi.encoding.mediaType

internal data class ParsedDocument(
    val info: DocumentInfo,
    val entries: List<ParsedRequest>,
    val warningCount: Int,
)

internal class ParsedRequest(
    val request: HttpRequest,
    val annotations: Annotations,
    val parameters: List<RequestParameter>,
    schemaTypes: ParameterSchemaTypes,
) {
    val contentType = request.mediaType

    // Preserve duplicate parameters in the preview, but index each distinct parameter for filtering.
    val dataTypes = parameters.associateWith(schemaTypes::resolve)
}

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
