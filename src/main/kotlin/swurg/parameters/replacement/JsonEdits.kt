package swurg.parameters.replacement

import burp.api.montoya.core.ByteArray.byteArray
import burp.api.montoya.http.message.params.HttpParameterType.JSON
import burp.api.montoya.http.message.requests.HttpRequest
import com.fasterxml.jackson.core.JsonFactory
import com.fasterxml.jackson.core.io.JsonStringEncoder
import swurg.openapi.RequestParameter
import swurg.openapi.jsonFields
import java.io.ByteArrayOutputStream
import java.io.IOException

private val factory = JsonFactory()

// Offsets refer to the original body. Copy untouched bytes once, in wire order.
internal fun HttpRequest.withJsonEdits(replacementFor: (RequestParameter) -> String?): HttpRequest {
    val parameters = parameters(JSON)
    if (parameters.isEmpty()) return this
    val bytes = body().bytes
    val output = ByteArrayOutputStream()
    var cursor = 0
    for (field in jsonFields(bytes, parameters)) {
        if (field.parameter.repeated) continue
        val value = replacementFor(field.parameter) ?: continue
        if (value == field.parameter.previewValue) continue
        val replacement =
            when {
                field.parameter.isJsonString -> JsonStringEncoder.getInstance().quoteAsUTF8(value)
                value.isJsonScalar() -> value.encodeToByteArray()
                else -> continue
            }
        output.write(bytes, cursor, field.start - cursor)
        output.writeBytes(replacement)
        cursor = field.end
    }
    if (cursor == 0) return this
    output.write(bytes, cursor, bytes.size - cursor)
    return withBody(byteArray(*output.toByteArray()))
}

private fun String.isJsonScalar(): Boolean =
    try {
        factory.createParser(this).use { parser ->
            parser.nextToken()?.isScalarValue == true && parser.nextToken() == null
        }
    } catch (_: IOException) {
        false
    }
