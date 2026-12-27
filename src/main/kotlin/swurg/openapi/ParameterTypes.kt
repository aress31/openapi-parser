package swurg.openapi

import burp.api.montoya.http.message.params.HttpParameterType
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.media.Schema
import io.swagger.v3.oas.models.parameters.Parameter
import swurg.openapi.schema.forEachRequestProperty
import swurg.openapi.schema.requestSchema
import java.net.URLDecoder

// Keep only the declared types with a preview. Wire values alone cannot distinguish "120" from 120.
internal class ParameterTypes {
    private val declarations = mutableMapOf<Pair<String, String>, MutableSet<String>>()

    operator fun get(parameter: RequestParameter): Set<String> {
        val (name, location) = parameter
        declarations[location to name]?.let { return it }
        if (location != "query" && location != "cookie" && parameter.type != HttpParameterType.BODY) return emptySet()
        val decoded =
            try {
                URLDecoder.decode(name, Charsets.UTF_8)
            } catch (_: IllegalArgumentException) {
                return emptySet()
            }
        return declarations[location to decoded].orEmpty()
    }

    fun add(
        parameter: Parameter,
        components: Components?,
    ) {
        val location = parameter.`in`
        val schema =
            parameter.schema ?: parameter.content
                ?.firstEntry()
                ?.value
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
        schema?.forEachRequestProperty(components) { name, field -> record("body", name, field) }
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
