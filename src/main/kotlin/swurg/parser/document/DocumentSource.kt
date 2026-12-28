package swurg.parser.document

import burp.api.montoya.http.message.responses.HttpResponse
import swurg.openapi.ParsedDocument
import swurg.openapi.encoding.parseMediaType
import swurg.openapi.encoding.textCharset
import swurg.openapi.loadDocument
import swurg.openapi.parseDocument

// Defer reading files and captured bodies until the loader is on the IO dispatcher.
internal class DocumentSource private constructor(
    val location: String?,
    val load: () -> ParsedDocument,
) {
    constructor(location: String, response: HttpResponse? = null) : this(
        location,
        { if (response == null) loadDocument(location) else parseDocument(response.documentText()) },
    )

    companion object {
        val sample =
            DocumentSource(null) {
                val file = checkNotNull(DocumentSource::class.java.getResource("/examples/store.yaml")) { "Missing example document" }
                parseDocument(file.readText())
            }
    }
}

private fun HttpResponse.documentText(): String {
    val charset = headerValue("Content-Type")?.parseMediaType()?.textCharset ?: Charsets.UTF_8
    return body().bytes.toString(charset)
}
