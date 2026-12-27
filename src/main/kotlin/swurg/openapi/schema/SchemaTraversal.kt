package swurg.openapi.schema

import io.swagger.v3.oas.models.Components
import io.swagger.v3.oas.models.media.Schema
import io.swagger.v3.parser.reference.ReferenceUtils
import java.util.Collections
import java.util.IdentityHashMap

internal const val MAX_DEPTH = 32
internal const val MAX_NODES = 4096
internal const val MAX_ARRAY_ITEMS = 32

// Schema.equals walks the model. Track identities to handle recursive definitions.
internal fun schemaSet(): MutableSet<Schema<*>> = Collections.newSetFromMap(IdentityHashMap())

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

internal fun Schema<*>.forEachRequestProperty(
    components: Components?,
    action: (String, Schema<*>) -> Unit,
) {
    val visited = schemaSet()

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
