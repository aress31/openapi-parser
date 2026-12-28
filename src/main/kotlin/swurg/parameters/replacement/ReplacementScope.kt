package swurg.parameters.replacement

import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.params.HttpParameterType.BODY
import burp.api.montoya.http.message.params.HttpParameterType.COOKIE
import burp.api.montoya.http.message.params.HttpParameterType.JSON
import burp.api.montoya.http.message.params.HttpParameterType.URL
import swurg.openapi.ParameterLocation
import swurg.openapi.ParameterLocation.HEADER
import swurg.openapi.ParameterLocation.PATH
import swurg.openapi.ParsedRequest
import swurg.openapi.RequestParameter
import swurg.openapi.RequestTarget
import java.util.EnumSet
import java.util.concurrent.ConcurrentHashMap

private val replacementTypes = EnumSet.of(URL, BODY, COOKIE, JSON)

internal data class MatchOptions(
    val endpoint: Boolean = true,
    val value: Boolean = true,
)

internal enum class ReplacementBlock {
    PATH_PARAMETER,
    UNSUPPORTED_TYPE,
    UNRESOLVED_PATH,
    REPEATED_NAME,
    CONFLICTING_VALUES,
}

// Different preview values for the same parameter share one rule.
internal data class RuleKey(
    val name: String,
    val location: ParameterLocation,
    val type: HttpParameterType?,
)

internal val RequestParameter.ruleKey get() = RuleKey(if (location == HEADER) name.lowercase() else name, location, type)

// Jackson returns the same text for the number 10 and the string "10".
private data class PreviewValue(
    val text: String,
    val isJsonString: Boolean,
)

private val RequestParameter.matchValue get() = PreviewValue(previewValue, isJsonString)

private data class Preview(
    val value: PreviewValue,
    val block: ReplacementBlock?,
)

internal class ReplacementScope(
    requests: List<ParsedRequest>,
) {
    val rules = ConcurrentHashMap<RuleKey, String>()
    private val previews = mutableMapOf<RequestTarget, MutableMap<RuleKey, Preview>>()
    private val blocksByValue = mutableMapOf<RuleKey, MutableMap<PreviewValue, ReplacementBlock?>>()

    init {
        for (request in requests) {
            val target = request.target
            if (target.hasUnresolvedPath) continue
            val endpoint = previews.getOrPut(target) { mutableMapOf() }
            for ((key, fields) in request.parameters.groupBy { it.ruleKey }) {
                if (key.location != HEADER && key.type !in replacementTypes) continue
                val previous = endpoint[key]
                val value = fields.first().matchValue
                val block =
                    when {
                        fields.size > 1 || fields.first().repeated -> ReplacementBlock.REPEATED_NAME
                        previous?.block != null -> previous.block
                        previous != null && previous.value != value -> ReplacementBlock.CONFLICTING_VALUES
                        else -> null
                    }
                endpoint[key] = Preview(value, block)
            }
        }

        // Shared rows and cross-endpoint matches use the same set of eligible values.
        for (request in requests) {
            for (parameter in request.parameters) {
                val values = blocksByValue.getOrPut(parameter.ruleKey) { mutableMapOf() }
                val value = parameter.matchValue
                if (value !in values || values[value] != null) {
                    values[value] = blockFor(parameter, request)
                }
            }
        }
    }

    fun blockFor(
        parameter: RequestParameter,
        request: ParsedRequest?,
    ): ReplacementBlock? {
        if (parameter.repeated) return ReplacementBlock.REPEATED_NAME
        if (request == null) return blockFor(parameter.ruleKey, parameter.matchValue)
        if (parameter.location == PATH) return ReplacementBlock.PATH_PARAMETER
        if (request.target.hasUnresolvedPath) return ReplacementBlock.UNRESOLVED_PATH
        val preview = previews[request.target]?.get(parameter.ruleKey) ?: return ReplacementBlock.UNSUPPORTED_TYPE
        return preview.block
    }

    private fun blockFor(
        key: RuleKey,
        value: PreviewValue,
    ) = blocksByValue[key].orEmpty().getOrDefault(value, ReplacementBlock.UNSUPPORTED_TYPE)

    inner class Matcher(
        target: RequestTarget,
        private val options: MatchOptions,
    ) {
        private val endpoint = previews[target].orEmpty()
        val acceptsTarget = !target.hasUnresolvedPath && (!options.endpoint || endpoint.isNotEmpty())

        fun acceptsField(key: RuleKey): Boolean {
            val preview = endpoint[key] ?: return !options.endpoint
            return preview.block == null
        }

        fun acceptsValue(
            key: RuleKey,
            value: String,
            isJsonString: Boolean = false,
        ): Boolean {
            if (!options.value) return true
            val candidate = PreviewValue(value, isJsonString)
            return if (options.endpoint) endpoint[key]?.value == candidate else blockFor(key, candidate) == null
        }
    }
}
