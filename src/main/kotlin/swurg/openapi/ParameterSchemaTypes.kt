package swurg.openapi

import burp.api.montoya.http.message.params.HttpParameterType
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.media.Schema
import io.swagger.v3.oas.models.parameters.Parameter
import swurg.openapi.schema.declaredTypes
import swurg.openapi.schema.forEachRequestProperty
import swurg.openapi.schema.jsonTypesAt
import swurg.openapi.schema.requestSchema
import java.net.URLDecoder

// Wire values alone cannot distinguish a string such as "120" from an integer.
internal class ParameterSchemaTypes(
    private val components: Components?,
    parameters: List<Parameter>,
    private val body: Schema<*>?,
) {
    private val declarations = mutableMapOf<Pair<ParameterLocation, String>, Set<String>>()

    init {
        parameters.forEach(::recordParameter)
    }

    fun resolve(parameters: List<RequestParameter>): Map<RequestParameter, Set<String>> {
        if (parameters.any { it.location == ParameterLocation.BODY && it.type != HttpParameterType.JSON }) {
            body?.forEachRequestProperty(components) { name, field -> record(ParameterLocation.BODY, name, field) }
        }
        return parameters.associateWith(::typesFor)
    }

    private fun typesFor(parameter: RequestParameter): Set<String> {
        parameter.jsonPointer?.let { return body?.jsonTypesAt(it, components).orEmpty() }
        val (name, location) = parameter
        declarations[location to name]?.let { return it }
        if (!location.supportsFormStyle && parameter.type != HttpParameterType.BODY) return emptySet()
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
        if (!location.supportsFormStyle) return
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
        declarations.merge(location to name, schema.declaredTypes) { existing, added -> existing + added }
    }
}

private val ParameterLocation.supportsFormStyle: Boolean
    get() = this == ParameterLocation.QUERY || this == ParameterLocation.COOKIE
