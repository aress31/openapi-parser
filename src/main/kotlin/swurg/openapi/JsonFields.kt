package swurg.openapi

import burp.api.montoya.http.message.params.HttpParameterType.JSON
import burp.api.montoya.http.message.params.ParsedHttpParameter
import burp.api.montoya.http.message.requests.HttpRequest
import com.fasterxml.jackson.core.JsonFactory
import com.fasterxml.jackson.core.JsonPointer
import com.fasterxml.jackson.core.JsonStreamContext
import com.fasterxml.jackson.core.JsonToken
import io.swagger.v3.core.util.Json
import java.io.IOException

private val factory = JsonFactory()
private val simpleKey = Regex("[A-Za-z_][A-Za-z0-9_$-]*")

internal data class JsonField(
    val parameter: RequestParameter,
    val start: Int,
    val end: Int,
    val quoted: Boolean,
)

internal fun HttpRequest.requestParameters(): List<RequestParameter> {
    val (json, other) = parameters().partition { it.type() == JSON }
    return buildList {
        other.mapTo(this, ::RequestParameter)
        if (json.isNotEmpty()) jsonFields(body().bytes, json).mapTo(this) { it.parameter }
    }
}

// Jackson supplies the path. Only edit a scalar when Burp identifies the same byte range.
internal fun HttpRequest.jsonFields(
    bytes: ByteArray,
    parameters: List<ParsedHttpParameter>,
): List<JsonField> {
    val offset = bodyOffset()
    val byStart = parameters.associateBy { it.valueOffsets().startIndexInclusive() - offset }
    val fields = mutableListOf<JsonField>()
    val seen = hashSetOf<JsonPointer>()
    val duplicates = hashSetOf<JsonPointer>()
    try {
        factory.createParser(bytes).use { parser ->
            while (true) {
                val token = parser.nextToken() ?: break
                val context = parser.parsingContext
                if (token == JsonToken.FIELD_NAME) {
                    val pointer = context.pathAsPointer()
                    if (!seen.add(pointer)) duplicates += pointer
                }
                if (!token.isScalarValue) continue
                val quoted = token == JsonToken.VALUE_STRING
                val padding = if (quoted) 1 else 0
                val start = parser.currentTokenLocation().byteOffset.toInt() + padding
                val field = byStart[start] ?: continue
                val value = parser.text
                val end = field.valueOffsets().endIndexExclusive() - offset
                if (end != parser.currentLocation().byteOffset.toInt() - padding) continue
                val parameter = RequestParameter(context.fieldPath(), ParameterLocation.BODY, value, JSON, context.pathAsPointer())
                fields += JsonField(parameter, start, end, quoted)
            }
            if (parser.parsingContext.entryCount != 1) return emptyList()
        }
    } catch (_: IOException) {
        // Other tools can send incomplete or malformed JSON. Never apply a partial parse.
        return emptyList()
    }
    if (duplicates.isEmpty()) return fields
    // A duplicate object key makes its entire subtree ambiguous, including different children.
    return fields.map { field ->
        val ancestors = generateSequence(field.parameter.jsonPointer) { it.head() }
        if (ancestors.any { it in duplicates }) field.copy(parameter = field.parameter.copy(repeated = true)) else field
    }
}

// Bracket quoting distinguishes a literal key such as "tags[0].id" from a nested field.
private fun JsonStreamContext.fieldPath(): String =
    buildString {
        val parts = generateSequence(this@fieldPath) { it.parent }.takeWhile { !it.inRoot() }
        for (part in parts.toList().asReversed()) {
            if (part.inArray()) {
                append('[').append(part.currentIndex).append(']')
            } else if (simpleKey.matches(part.currentName)) {
                if (isNotEmpty()) append('.')
                append(part.currentName)
            } else {
                append('[').append(Json.mapper().writeValueAsString(part.currentName)).append(']')
            }
        }
        if (isEmpty()) append('$')
    }
