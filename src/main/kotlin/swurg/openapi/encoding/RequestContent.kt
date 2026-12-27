package swurg.openapi.encoding

import com.fasterxml.jackson.databind.JsonNode
import io.swagger.v3.core.util.Json
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.media.Encoding
import io.swagger.v3.oas.models.media.MediaType
import io.swagger.v3.oas.models.media.Schema
import io.swagger.v3.oas.models.parameters.RequestBody
import swurg.openapi.schema.resolve
import swurg.openapi.schema.sample
import java.io.ByteArrayOutputStream
import java.util.UUID
import com.google.common.net.MediaType as MimeType

private val json = MimeType.JSON_UTF_8.withoutParameters()
private val plainText = MimeType.PLAIN_TEXT_UTF_8.withoutParameters()
private val multipart = MimeType.create("multipart", "form-data")

internal class RequestContent(
    type: MimeType,
    val bytes: ByteArray? = null,
    val schema: Schema<*>? = null,
) {
    val mediaType = type.toString()
}

// A request without a body still needs one preview per server.
internal fun RequestBody?.sampleContents(components: Components?): List<RequestContent?> {
    val content = this?.resolve("requestBodies", components?.requestBodies) { it.`$ref` }?.content ?: return listOf(null)
    val choices =
        content
            .mapNotNull { (name, media) -> name.parseMediaType()?.let { it to media } }
            .sortedByDescending { (type, _) -> type.isJson }
    val samples = linkedMapOf<MimeType, RequestContent>()
    for ((type, media) in choices) {
        // A Swagger wildcard and an explicit JSON declaration can produce the same request.
        val concrete = type.concreteType
        val mime = concrete.withoutParameters()
        if (mime in samples) continue
        media?.encode(concrete, components)?.let { samples[mime] = it }
    }
    if (samples.isNotEmpty()) return samples.values.toList()

    // Keep a header-only preview when none of the declared formats can be encoded.
    val fallback = choices.firstOrNull()?.first ?: return listOf(null)
    return listOf(RequestContent(fallback.concreteType))
}

private val MimeType.concreteType: MimeType
    get() =
        when {
            // Swagger Parser uses a wildcard when Swagger 2.0 omits "consumes".
            this == MimeType.ANY_TYPE || this == MimeType.ANY_APPLICATION_TYPE -> json

            isJson && textCharset != Charsets.UTF_8 -> withCharset(Charsets.UTF_8)

            else -> this
        }

private fun MediaType.encode(
    type: MimeType,
    components: Components?,
): RequestContent? {
    val sample = sample(components) ?: return null
    val mime = type.withoutParameters()
    val charset = type.textCharset
    val data =
        when {
            type.isJson -> Json.mapper().writeValueAsBytes(sample)
            mime == MimeType.FORM_DATA -> formBody(sample, charset)?.encodeToByteArray()
            mime == multipart && sample.isObject -> return multipartForm(type, sample)
            mime == plainText && sample.isValueNode -> sample.asText().toByteArray(charset)
            mime.isXml -> sample.xmlExample?.toByteArray(charset)
            else -> null
        } ?: return null
    return RequestContent(type, data, schema)
}

private val JsonNode.xmlExample: String? get() = textValue()?.takeIf { it.trimStart().startsWith('<') }

private fun Encoding?.disposition(name: String): String {
    val default = "form-data; name=\"$name\""
    val header = this?.headers?.entries?.firstOrNull { it.key.equals("Content-Disposition", ignoreCase = true) }
    val example = header?.value?.example as? String ?: return default
    // Preserve attributes such as filename without changing the field name or adding header lines.
    return example.takeIf { it.startsWith("$default;") && it.none(Char::isISOControl) } ?: default
}

private fun MediaType.multipartForm(
    type: MimeType,
    sample: JsonNode,
): RequestContent? {
    val boundary = UUID.randomUUID().toString()
    val body = ByteArrayOutputStream()

    fun line(text: String = "") = body.writeBytes("$text\r\n".encodeToByteArray())

    for ((name, field) in sample.properties()) {
        if (name.any { it.isISOControl() || it == '"' || it == '\\' }) continue
        val format = encoding?.get(name)
        val declared = format?.contentType?.parseMediaType()?.concreteType
        val disposition = format.disposition(name)
        val values = if (field.isArray && declared?.isJson != true) field else listOf(field)
        for (value in values) {
            val part = declared ?: if (value.isContainerNode) json else null
            val charset = part?.textCharset ?: type.textCharset
            line("--$boundary")
            line("Content-Disposition: $disposition")
            if (part != null) line("Content-Type: $part")
            line()
            val text = if (part?.isJson == true) value.toString() else value.fieldValue
            body.writeBytes(text.toByteArray(charset))
            line()
        }
    }
    if (body.size() == 0) return null
    line("--$boundary--")
    return RequestContent(type.withParameter("boundary", boundary), body.toByteArray(), schema)
}
