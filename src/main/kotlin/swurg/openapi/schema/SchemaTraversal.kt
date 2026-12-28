package swurg.openapi.schema

import com.fasterxml.jackson.core.JsonPointer
import com.google.common.collect.Sets.newIdentityHashSet
import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.media.Schema
import io.swagger.v3.parser.reference.ReferenceUtils

internal const val MAX_DEPTH = 32
internal const val MAX_NODES = 4096
internal const val MAX_ARRAY_ITEMS = 32

// Swagger exposes OpenAPI 3.0's single type and 3.1's union types separately.
internal val Schema<*>.declaredTypes: Set<String>
    get() =
        buildSet {
            type?.let(::add)
            addAll(types.orEmpty())
            if (nullable == true) add("null")
        }

// Only follow references within the document. Bound alias chains, including cycles.
internal inline fun <T : Any> T.resolve(
    section: String,
    definitions: Map<String, T>?,
    reference: (T) -> String?,
): T? {
    var ref = reference(this) ?: return this
    val prefix = "#/components/$section/"
    repeat(MAX_DEPTH) {
        if (!ref.startsWith(prefix)) return null
        val current = definitions?.get(ReferenceUtils.unescapePointer(ref.removePrefix(prefix))) ?: return null
        ref = reference(current) ?: return current
    }
    return null
}

internal fun Schema<*>.requestSchema(components: Components?): Schema<*>? {
    if (readOnly == true) return null
    return resolve("schemas", components?.schemas) { it.`$ref` }?.takeUnless { it.readOnly == true }
}

// Use the same composition branches for the generated request and its schema type labels.
internal fun Schema<*>.sampleParts(components: Components?): List<Schema<*>> {
    val parts = allOf.orEmpty()
    val alternatives = oneOf.orEmpty().ifEmpty { anyOf.orEmpty() }
    val choice = alternatives.firstNotNullOfOrNull { it.requestSchema(components) } ?: return parts
    return parts + choice
}

// Follow the actual array index or object key, including through composed schemas.
internal fun Schema<*>.jsonTypesAt(
    pointer: JsonPointer,
    components: Components?,
): Set<String> {
    val types = linkedSetOf<String>()
    var remaining = MAX_NODES

    fun visit(
        schema: Schema<*>?,
        path: JsonPointer,
        depth: Int,
    ) {
        if (depth >= MAX_DEPTH || remaining-- <= 0) return
        val node = schema?.requestSchema(components) ?: return
        if (path.matches()) {
            types += node.declaredTypes
        } else {
            val child =
                node.properties?.get(path.matchingProperty)
                    ?: node.prefixItems?.getOrNull(path.matchingIndex)
                    ?: node.items
            visit(child, path.tail(), depth + 1)
        }
        for (part in node.sampleParts(components)) visit(part, path, depth + 1)
    }
    visit(this, pointer, 0)
    return types
}

internal fun Schema<*>.forEachRequestProperty(
    components: Components?,
    action: (String, Schema<*>) -> Unit,
) {
    // Schema.equals walks the model, which may contain cycles.
    val visited = newIdentityHashSet<Schema<*>>()

    fun visit(
        schema: Schema<*>?,
        depth: Int,
        name: String? = null,
    ) {
        if (depth >= MAX_DEPTH || visited.size >= MAX_NODES) return
        val node = schema?.requestSchema(components) ?: return
        // Several names may refer to one schema. Record each name, but walk its children once.
        if (name != null) action(name, node)
        if (!visited.add(node)) return

        for ((key, field) in node.properties.orEmpty()) visit(field, depth + 1, key)
        for (part in node.sampleParts(components)) visit(part, depth + 1)
        for (item in node.prefixItems.orEmpty().take(MAX_ARRAY_ITEMS)) visit(item, depth + 1)
        visit(node.items, depth + 1)
    }
    visit(this, 0)
}
