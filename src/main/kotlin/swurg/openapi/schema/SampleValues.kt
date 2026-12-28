package swurg.openapi.schema

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.node.ObjectNode
import com.google.common.collect.Sets.newIdentityHashSet
import io.swagger.v3.core.util.Json
import io.swagger.v3.core.util.SchemaTypeUtils
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.examples.Example
import io.swagger.v3.oas.models.media.MediaType
import io.swagger.v3.oas.models.media.Schema
import io.swagger.v3.oas.models.parameters.Parameter
import io.swagger.v3.parser.util.SchemaTypeUtil.BINARY_FORMAT
import io.swagger.v3.parser.util.SchemaTypeUtil.BYTE_FORMAT
import io.swagger.v3.parser.util.SchemaTypeUtil.DATE_FORMAT
import io.swagger.v3.parser.util.SchemaTypeUtil.DATE_TIME_FORMAT
import io.swagger.v3.parser.util.SchemaTypeUtil.EMAIL_FORMAT
import io.swagger.v3.parser.util.SchemaTypeUtil.INTEGER_TYPE
import io.swagger.v3.parser.util.SchemaTypeUtil.UUID_FORMAT
import java.math.BigDecimal
import java.math.BigInteger
import java.math.RoundingMode
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.Date

private const val MAX_STRING_LENGTH = 4096
private const val MAX_DECIMAL_SCALE = 256
private val mapper = Json.mapper()

internal fun Parameter.sample(components: Components?): JsonNode? =
    example?.let(::sampleNode)
        ?: examples.firstValue(components)
        ?: schema?.let { SchemaSample(components).generate(it) }
        ?: content?.firstEntry()?.value?.sample(components)

internal fun MediaType.sample(components: Components?): JsonNode? {
    if (exampleSetFlag) return sampleNode(example)
    return examples.firstValue(components) ?: schema?.let { SchemaSample(components).generate(it) }
}

private fun Map<String, Example>?.firstValue(components: Components?): JsonNode? =
    orEmpty().values.firstNotNullOfOrNull { entry ->
        val named = entry.resolve("examples", components?.examples) { it.`$ref` }
        if (named?.valueSetFlag == true) sampleNode(named.value) else null
    }

private fun sampleNode(
    value: Any?,
    format: String? = null,
): JsonNode {
    if (value is JsonNode) return value
    // Swagger Parser represents OpenAPI 3.0 date examples as midnight UTC.
    if (value is Date && format == DATE_FORMAT) {
        val date = LocalDate.ofInstant(value.toInstant(), ZoneOffset.UTC)
        return mapper.nodeFactory.textNode(date.toString())
    }
    return mapper.valueToTree(value)
}

private class SchemaSample(
    private val components: Components?,
) {
    private val path = newIdentityHashSet<Schema<*>>()
    private var remaining = MAX_NODES

    fun generate(schema: Schema<*>): JsonNode? {
        if (path.size >= MAX_DEPTH || remaining <= 0) return null
        remaining--
        val resolved = schema.requestSchema(components) ?: return null
        // A component can occur in several sibling properties, but cannot expand into itself.
        if (!path.add(resolved)) return null
        return try {
            resolved.sample()
        } finally {
            path.remove(resolved)
        }
    }

    private fun Schema<*>.providedValue(): JsonNode? {
        val value =
            when {
                exampleSetFlag -> example
                !examples.isNullOrEmpty() -> examples.first()
                `const` != null -> `const`
                defaultSetFlag -> default
                !enum.isNullOrEmpty() -> enum.first()
                else -> return null
            }
        return sampleNode(value, format)
    }

    private fun Schema<*>.sample(): JsonNode? {
        providedValue()?.let { return it }
        if (format == BINARY_FORMAT) return null
        val parts = sampleParts(components)
        return when {
            parts.size == 1 && properties.isNullOrEmpty() -> generate(parts.first())
            SchemaTypeUtils.isArraySchema(this) || items != null || !prefixItems.isNullOrEmpty() -> sampleArray()
            SchemaTypeUtils.isObjectSchema(this) || parts.isNotEmpty() -> sampleObject(parts)
            SchemaTypeUtils.isNumberSchema(this) -> sampleNumber()
            SchemaTypeUtils.isBooleanSchema(this) -> mapper.nodeFactory.booleanNode(false)
            SchemaTypeUtils.isStringSchema(this) -> mapper.nodeFactory.textNode(sampleString())
            else -> mapper.nullNode()
        }
    }

    private fun Schema<*>.sampleObject(parts: List<Schema<*>>): ObjectNode =
        mapper.createObjectNode().apply {
            for (part in parts) {
                val fields = generate(part) as? ObjectNode ?: continue
                setAll<ObjectNode>(fields)
            }
            for ((name, property) in properties.orEmpty()) {
                generate(property)?.let { set<JsonNode>(name, it) }
            }
        }

    private fun Schema<*>.sampleArray(): JsonNode {
        val prefix = prefixItems.orEmpty()
        val limit = (maxItems ?: MAX_ARRAY_ITEMS).coerceIn(0, MAX_ARRAY_ITEMS)
        val count = maxOf(minItems ?: 1, prefix.size).coerceAtMost(limit)
        val array = mapper.createArrayNode()
        for (index in 0..<count) {
            val item = prefix.getOrNull(index) ?: items ?: break
            val value = generate(item) ?: break
            if (uniqueItems == true && value in array) {
                val schema = item.requestSchema(components) ?: break
                if (schema.`const` != null) break
                val choices = schema.enum?.take(MAX_ARRAY_ITEMS) ?: break
                val alternative = choices.firstNotNullOfOrNull { sampleNode(it, schema.format).takeUnless(array::contains) } ?: break
                array.add(alternative)
            } else {
                array.add(value)
            }
        }
        return array
    }
}

private fun Schema<*>.sampleNumber(): JsonNode {
    val integer = INTEGER_TYPE in declaredTypes
    val value = numericValue(integer)
    return if (integer) mapper.nodeFactory.numberNode(value.toBigIntegerExact()) else mapper.nodeFactory.numberNode(value)
}

private fun Schema<*>.numericValue(integer: Boolean): BigDecimal {
    val lower = listOfNotNull(minimum, exclusiveMinimumValue).maxOrNull()
    val upper = listOfNotNull(maximum, exclusiveMaximumValue).minOrNull()
    val positive = lower != null && lower.signum() >= 0
    val bound = if (positive) lower else upper?.takeIf { it.signum() <= 0 }
    val zero = if (integer) BigDecimal.ZERO else BigDecimal.ZERO.setScale(1)
    if (bound == null) return zero

    // Bound decimal expansion before rounding values from untrusted documents.
    if (bound.scale() !in -MAX_DECIMAL_SCALE..MAX_DECIMAL_SCALE) return zero
    val exclusive =
        if (positive) {
            exclusiveMinimum == true || exclusiveMinimumValue?.compareTo(bound) == 0
        } else {
            exclusiveMaximum == true || exclusiveMaximumValue?.compareTo(bound) == 0
        }
    val multiple = multipleOf?.takeIf { it.signum() > 0 && it.scale() in -MAX_DECIMAL_SCALE..MAX_DECIMAL_SCALE }
    val scale = maxOf(lower?.scale() ?: 0, upper?.scale() ?: 0).coerceIn(0, MAX_DECIMAL_SCALE)
    val step =
        when {
            multiple != null && integer -> multiple.integerStep()
            multiple != null -> multiple
            integer -> BigDecimal.ONE
            else -> BigDecimal.ONE.movePointLeft(scale + 1)
        }
    val rounded = bound.divide(step, 0, if (positive) RoundingMode.CEILING else RoundingMode.FLOOR) * step
    if (!exclusive || rounded.compareTo(bound) != 0) return rounded
    return if (positive) rounded + step else rounded - step
}

// For integer schemas, a fractional multipleOf such as 1.5 allows steps of 3.
private fun BigDecimal.integerStep(): BigDecimal {
    if (scale() <= 0) return this
    val numerator = unscaledValue()
    return (numerator / numerator.gcd(BigInteger.TEN.pow(scale()))).toBigDecimal()
}

private fun Schema<*>.sampleString(): String {
    val value =
        when (format) {
            UUID_FORMAT -> "00000000-0000-4000-8000-000000000001"
            DATE_FORMAT -> "2026-01-01"
            DATE_TIME_FORMAT -> "2026-01-01T00:00:00Z"
            EMAIL_FORMAT -> "user@example.com"
            "uri", "url" -> "https://example.com/"
            "hostname" -> "example.com"
            "ipv4" -> "192.0.2.1"
            "ipv6" -> "2001:db8::1"
            BYTE_FORMAT -> "c3RyaW5n"
            else -> "string"
        }
    val limit = (maxLength ?: MAX_STRING_LENGTH).coerceIn(0, MAX_STRING_LENGTH)
    return value.take(limit).padEnd((minLength ?: 0).coerceIn(0, limit), 'x')
}
