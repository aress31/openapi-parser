package swurg.openapi

import burp.api.montoya.http.message.params.HttpParameterType
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.media.Schema
import io.swagger.v3.oas.models.parameters.Parameter
import swurg.openapi.schema.forEachRequestProperty
import swurg.openapi.schema.requestSchema
import java.net.URLDecoder

private val formStyleLocations = setOf(ParameterLocation.QUERY, ParameterLocation.COOKIE)

// Wire values alone cannot distinguish a string such as "120" from an integer.
internal class ParameterSchemaTypes(
    private val components: Components?,
    parameters: List<Parameter>,
    body: Schema<*>?,
) {
    private val declarations = mutableMapOf<Pair<ParameterLocation, String>, MutableSet<String>>()

    init {
        parameters.forEach(::recordParameter)
        body?.forEachRequestProperty(components) { name, field -> record(ParameterLocation.BODY, name, field) }
    }

    fun resolve(parameter: RequestParameter): Set<String> {
        val (name, location) = parameter
        declarations[location to name]?.let { return it }
        if (location !in formStyleLocations && parameter.type != HttpParameterType.BODY) return emptySet()
        val decoded =
            try {
                URLDecoder.decode(name, Charsets.UTF_8)
            } catch (_: IllegalArgumentException) {
                return emptySet()
            }
        return declarations[location to decoded].orEmpty()
    }

    private fun recordParameter(parameter: Parameter) {
        val location = parameter.location ?: return
        val schema =
            parameter.schema ?: parameter.content
                ?.firstEntry()
                ?.value
                ?.schema
        val resolved = schema?.requestSchema(components) ?: return
        record(location, parameter.name, resolved)
        if (location !in formStyleLocations) return
        if (parameter.explode == false || parameter.content != null) return
        for ((key, property) in resolved.properties.orEmpty()) {
            val name = if (parameter.style == Parameter.StyleEnum.DEEPOBJECT) "${parameter.name}[$key]" else key
            property.requestSchema(components)?.let { record(location, name, it) }
        }
    }

    private fun record(
        location: ParameterLocation,
        name: String,
        schema: Schema<*>,
    ) {
        val types = declarations.getOrPut(location to name) { linkedSetOf() }
        schema.type?.let(types::add)
        types += schema.types.orEmpty()
        if (schema.nullable == true) types += "null"
    }
}
