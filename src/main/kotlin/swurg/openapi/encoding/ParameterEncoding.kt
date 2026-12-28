package swurg.openapi.encoding

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.node.JsonNodeType.ARRAY
import com.fasterxml.jackson.databind.node.JsonNodeType.OBJECT
import com.fasterxml.jackson.databind.node.TextNode
import com.github.fge.uritemplate.expression.ExpressionType
import com.github.fge.uritemplate.expression.TemplateExpression
import com.github.fge.uritemplate.vars.VariableMap
import com.github.fge.uritemplate.vars.specs.ExplodedVariable
import com.github.fge.uritemplate.vars.specs.SimpleVariable
import com.google.common.net.PercentEscaper
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.media.MediaType
import io.swagger.v3.oas.models.parameters.Parameter
import io.swagger.v3.oas.models.parameters.Parameter.StyleEnum
import swurg.openapi.schema.sample
import java.net.URLEncoder
import java.nio.charset.Charset
import io.swagger.v3.oas.models.media.Encoding.StyleEnum as FormStyle

private val component = PercentEscaper("-._~", false)

// With allowReserved, leave reserved characters and valid percent escapes intact, except '&', '#' and '+'.
private val dataToEncode = Regex("%(?![0-9a-fA-F]{2})|[^%:/?!$'()*,;=@]+")

internal val JsonNode.fieldValue: String get() = if (isContainerNode) toString() else asText()

// JSON content travels as one serialized value, even for arrays and objects.
internal fun Parameter.encodedSample(components: Components?): JsonNode? {
    val value = sample(components) ?: return null
    val type = content?.firstEntry()?.key?.parseMediaType()
    return if (type?.isJson == true) TextNode.valueOf(value.toString()) else value
}

internal fun Parameter.pathValue(value: JsonNode): String {
    val type =
        when (style) {
            StyleEnum.LABEL -> ExpressionType.NAME_LABELS
            StyleEnum.MATRIX -> ExpressionType.PATH_PARAMETERS
            else -> ExpressionType.SIMPLE
        }
    val key = component.escape(name)
    val variable = if (explode == true) ExplodedVariable(key) else SimpleVariable(key)
    val variables = VariableMap.newBuilder()
    when (value.nodeType) {
        ARRAY -> variables.addListValue(key, value.map { it.fieldValue })
        OBJECT -> variables.addMapValue(key, value.properties().associate { it.key to it.value.fieldValue })
        else -> variables.addScalarValue(key, value.fieldValue)
    }
    return TemplateExpression(type, listOf(variable)).expand(variables.freeze())
}

internal fun Parameter.headerValue(value: JsonNode): String {
    val separator = if (explode == true) "=" else ","
    return when (value.nodeType) {
        ARRAY -> value.joinToString(",") { it.fieldValue }
        OBJECT -> value.properties().joinToString(",") { (key, item) -> "$key$separator${item.fieldValue}" }
        else -> value.fieldValue
    }
}

internal fun Parameter.encodedFields(
    value: JsonNode,
    allowReserved: Boolean = false,
): List<Pair<String, String>> = value.fields(name, FormStyle.fromString(style?.toString()), explode, component::escape, allowReserved)

internal fun MediaType.formBody(
    sample: JsonNode,
    charset: Charset,
): String? {
    if (!sample.isObject) return sample.textValue()

    fun encode(text: String) = URLEncoder.encode(text, charset)
    return sample
        .properties()
        .flatMap { (name, value) ->
            val format = encoding?.get(name)
            val json =
                format?.contentType?.parseMediaType()?.isJson == true ||
                    (value.isObject && format?.style == null && format?.explode == null)
            if (json) {
                listOf(encode(name) to encode(value.toString()))
            } else {
                value.fields(name, format?.style, format?.explode, ::encode, format?.allowReserved == true)
            }
        }.encodedString()
}

internal fun List<Pair<String, String>>.encodedString() = joinToString("&") { (name, value) -> "$name=$value" }

// Queries and URL-encoded forms share OpenAPI styles, but encode spaces differently.
private fun JsonNode.fields(
    name: String,
    style: FormStyle?,
    explode: Boolean?,
    encoder: (String) -> String,
    allowReserved: Boolean,
): List<Pair<String, String>> {
    val key = encoder(name)
    val expanded = explode ?: (style == null || style == FormStyle.FORM)
    val separator =
        when (style) {
            FormStyle.SPACE_DELIMITED -> "%20"
            FormStyle.PIPE_DELIMITED -> "%7C"
            else -> ","
        }

    fun encode(value: String) = if (allowReserved) dataToEncode.replace(value) { encoder(it.value) } else encoder(value)

    fun singleField(value: String) = listOf(key to value)

    fun expandedObject() =
        properties().map { (field, value) ->
            val fieldName = if (style == FormStyle.DEEP_OBJECT) "$name[$field]" else field
            encoder(fieldName) to encode(value.fieldValue)
        }

    return when (nodeType) {
        ARRAY if expanded -> map { key to encode(it.fieldValue) }
        ARRAY -> singleField(joinToString(separator) { encode(it.fieldValue) })
        OBJECT if expanded || style == FormStyle.DEEP_OBJECT -> expandedObject()
        OBJECT -> singleField(properties().joinToString(separator) { (k, v) -> "${encode(k)}$separator${encode(v.fieldValue)}" })
        else -> singleField(encode(fieldValue))
    }
}
