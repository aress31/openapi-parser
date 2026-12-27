package swurg.openapi

import burp.api.montoya.http.message.params.HttpParameterType
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.media.Schema
import io.swagger.v3.oas.models.parameters.Parameter
import java.net.URLDecoder

// Keep only the declared types with a preview. Wire values alone cannot distinguish "120" from 120.
internal class ParameterTypes {
    private val declarations = mutableMapOf<Pair<String, String>, MutableSet<String>>()

    operator fun get(parameter: RequestParameter): Set<String> {
        val (name, location) = parameter
        declarations[location to name]?.let { return it }
        if (location != "query" && location != "cookie" && parameter.type != HttpParameterType.BODY) return emptySet()
        val decoded = runCatching { URLDecoder.decode(name, Charsets.UTF_8) }.getOrNull() ?: return emptySet()
        return declarations[location to decoded].orEmpty()
    }

    fun add(
        parameter: Parameter,
        components: Components?,
    ) {
        val location = parameter.`in`
        val schema =
            parameter.schema ?: parameter.content
                ?.values
                ?.firstOrNull()
                ?.schema
        val resolved = schema?.requestSchema(components) ?: return
        record(location, parameter.name, resolved)
        if (location != "query" && location != "cookie") return
        if (parameter.explode == false || parameter.content != null) return
        for ((key, property) in resolved.properties.orEmpty()) {
            val name = if (parameter.style == Parameter.StyleEnum.DEEPOBJECT) "${parameter.name}[$key]" else key
            property.requestSchema(components)?.let { record(location, name, it) }
        }
    }

    fun addBody(
        schema: Schema<*>?,
        components: Components?,
    ) {
        if (schema == null) return
        val visited = schemaSet()

        fun visit(
            schema: Schema<*>?,
            depth: Int,
            name: String? = null,
        ) {
            if (depth >= MAX_DEPTH || visited.size >= MAX_NODES) return
            val node = schema?.requestSchema(components) ?: return
            // Several names may refer to one schema. Record each name, but walk its children once.
            if (name != null) record("body", name, node)
            if (!visited.add(node)) return

            for ((key, field) in node.properties.orEmpty()) visit(field, depth + 1, key)
            for (part in node.sampleParts(components)) visit(part, depth + 1)
            for (item in node.prefixItems.orEmpty().take(MAX_ARRAY_ITEMS)) visit(item, depth + 1)
            visit(node.items, depth + 1)
        }
        visit(schema, 0)
    }

    private fun record(
        location: String,
        name: String,
        schema: Schema<*>,
    ) {
        val types = declarations.getOrPut(location to name) { linkedSetOf() }
        schema.type?.let(types::add)
        types += schema.types.orEmpty()
        if (schema.nullable == true) types += "null"
    }
}
