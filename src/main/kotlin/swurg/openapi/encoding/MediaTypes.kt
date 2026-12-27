package swurg.openapi.encoding

import burp.api.montoya.http.message.requests.HttpRequest
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.responses.ApiResponses
import swurg.openapi.schema.resolve
import java.nio.charset.Charset
import com.google.common.net.MediaType as MimeType

// Group requests by format regardless of charset or multipart boundary.
internal val HttpRequest.mediaType: String?
    get() =
        headerValue("Content-Type")
            ?.substringBefore(';')
            ?.trim()
            ?.lowercase()
            ?.ifEmpty { null }

internal val MimeType.isJson: Boolean
    get() = subtype() == "json" || subtype().endsWith("+json")

internal val MimeType.isXml: Boolean
    get() = subtype() == "xml" || subtype().endsWith("+xml")

internal val MimeType.textCharset: Charset
    get() = charset().or(Charsets.UTF_8)

internal fun String.parseMediaType(): MimeType? {
    if (any(Char::isISOControl)) return null
    return try {
        // Guava validates the charset lazily. Skip bad declarations before selecting a preview.
        MimeType.parse(trim()).takeIf { it.textCharset.canEncode() }
    } catch (_: IllegalArgumentException) {
        null
    } catch (_: IllegalStateException) {
        // Conflicting charset parameters.
        null
    }
}

internal fun ApiResponses.acceptedTypes(components: Components?): Set<MimeType> =
    buildSet {
        val success = filterKeys { it == "2XX" || it.toIntOrNull() in 200..299 }.values
        for (entry in success.ifEmpty { listOfNotNull(get(ApiResponses.DEFAULT)) }) {
            val response = entry.resolve("responses", components?.responses) { it.`$ref` } ?: continue
            response.content?.keys?.mapNotNullTo(this, String::parseMediaType)
        }
    }
