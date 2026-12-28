package swurg.parameters.replacement

import swurg.openapi.ParsedRequest
import swurg.openapi.RequestTarget
import swurg.openapi.ServerAddress

private val placeholder = Regex("""\{[^{}?#]+}""")

// Index every loaded path, including routes with no replacement rules.
internal class EndpointPaths {
    private val literals = mutableMapOf<ServerAddress, MutableSet<String>>()
    private val templates = mutableMapOf<ServerAddress, MutableMap<String, Regex>>()

    fun register(request: ParsedRequest): RequestTarget? {
        val target = request.target
        // A placeholder left in the preview means the parser couldn't resolve it.
        if ('{' in target.path || '}' in target.path) return null
        val template = request.pathTemplate
        if ('{' in template) {
            val routes = templates.getOrPut(target.server) { mutableMapOf() }
            val pattern = routes[template] ?: template.pathPattern()
            if (pattern != null && pattern.matches(target.path)) {
                routes[template] = pattern
                return target.copy(path = template)
            }
        }
        literals.getOrPut(target.server) { mutableSetOf() } += target.path
        return target
    }

    fun resolve(target: RequestTarget): RequestTarget? {
        // Literal paths take precedence. Never guess between overlapping templates.
        if (target.path in literals[target.server].orEmpty()) return target
        val routes = templates[target.server] ?: return null
        val template = routes.entries.singleOrNull { it.value.matches(target.path) } ?: return null
        return target.copy(path = template.key)
    }
}

private fun String.pathPattern(): Regex? {
    val segments =
        split('/').map { segment ->
            val field = placeholder.find(segment) ?: return@map Regex.escape(segment)
            // Keep exact matching when a segment contains multiple placeholders.
            if (field.next() != null) return null
            val prefix = Regex.escape(segment.substring(0, field.range.first))
            val suffix = Regex.escape(segment.substring(field.range.last + 1))
            "$prefix[^/{}?#]+$suffix"
        }
    return Regex(segments.joinToString("/"))
}
