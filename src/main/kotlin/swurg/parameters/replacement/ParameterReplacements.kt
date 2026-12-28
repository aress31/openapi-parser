package swurg.parameters.replacement

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.params.HttpParameterType.BODY
import burp.api.montoya.http.message.params.HttpParameterType.COOKIE
import burp.api.montoya.http.message.params.HttpParameterType.JSON
import burp.api.montoya.http.message.params.HttpParameterType.URL
import burp.api.montoya.http.message.requests.HttpRequest
import swurg.openapi.ParameterLocation
import swurg.openapi.ParameterLocation.HEADER
import swurg.openapi.ParameterLocation.PATH
import swurg.openapi.ParsedRequest
import swurg.openapi.RequestParameter
import swurg.openapi.RequestTarget
import swurg.openapi.target
import java.util.EnumSet
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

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
private data class RuleKey(
    val name: String,
    val location: ParameterLocation,
    val type: HttpParameterType?,
)

private val RequestParameter.ruleKey get() = RuleKey(if (location == HEADER) name.lowercase() else name, location, type)

private data class Preview(
    val value: String,
    val block: ReplacementBlock?,
)

private class ReplacementScope(
    requests: List<ParsedRequest>,
) {
    val rules = ConcurrentHashMap<RuleKey, String>()
    val previews = mutableMapOf<RequestTarget, MutableMap<RuleKey, Preview>>()
    private val blocksByValue = mutableMapOf<RuleKey, MutableMap<String, ReplacementBlock?>>()

    init {
        for (request in requests) {
            val target = request.target
            if (target.hasUnresolvedPath) continue
            val endpoint = previews.getOrPut(target) { mutableMapOf() }
            for ((key, fields) in request.parameters.groupBy { it.ruleKey }) {
                if (key.location != HEADER && key.type !in replacementTypes) continue
                val previous = endpoint[key]
                val value = fields.first().previewValue
                val block =
                    when {
                        fields.size > 1 -> ReplacementBlock.REPEATED_NAME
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
                val value = parameter.previewValue
                if (value !in values || values[value] != null) {
                    values[value] = blockFor(parameter, request)
                }
            }
        }
    }

    fun blockFor(
        key: RuleKey,
        value: String,
    ) = blocksByValue[key].orEmpty().getOrDefault(value, ReplacementBlock.UNSUPPORTED_TYPE)

    fun blockFor(
        parameter: RequestParameter,
        request: ParsedRequest?,
    ): ReplacementBlock? {
        if (request == null) return blockFor(parameter.ruleKey, parameter.previewValue)
        if (parameter.location == PATH) return ReplacementBlock.PATH_PARAMETER
        if (request.target.hasUnresolvedPath) return ReplacementBlock.UNRESOLVED_PATH
        val preview = previews[request.target]?.get(parameter.ruleKey) ?: return ReplacementBlock.UNSUPPORTED_TYPE
        return preview.block
    }
}

internal class ParameterReplacements {
    private val toolsInScope = CopyOnWriteArraySet<ToolType>()

    // Read one snapshot of the loaded requests and matching options per outgoing request.
    @Volatile
    private var scope = ReplacementScope(emptyList())

    @Volatile
    var matching = MatchOptions()

    val ruleCount get() = scope.rules.size

    var ToolType.isInScope: Boolean
        get() = this in toolsInScope
        set(enabled) {
            if (enabled) toolsInScope += this else toolsInScope -= this
        }

    operator fun get(parameter: RequestParameter): String? = scope.rules[parameter.ruleKey]

    operator fun set(
        parameter: RequestParameter,
        value: String?,
    ) {
        val key = parameter.ruleKey
        val active = scope
        if (value.isNullOrBlank()) {
            active.rules.remove(key)
            return
        }
        if (key.location == HEADER && value.any(Char::isISOControl)) return
        if (active.blockFor(key, parameter.previewValue) == null) active.rules[key] = value
    }

    fun blockFor(
        parameter: RequestParameter,
        request: ParsedRequest?,
    ) = scope.blockFor(parameter, request)

    fun reset(requests: List<ParsedRequest>) {
        scope = ReplacementScope(requests)
    }

    fun clearRules() = scope.rules.clear()

    fun applyTo(
        request: HttpRequest,
        tool: ToolType,
    ): HttpRequest {
        val active = scope
        if (!tool.isInScope || active.rules.isEmpty()) return request
        val options = matching
        val target = request.target
        if (target.hasUnresolvedPath) return request
        val endpoint = active.previews[target].orEmpty()
        if (options.endpoint && endpoint.isEmpty()) return request
        val parameters = mutableListOf<HttpParameter>()
        val headers = mutableListOf<HttpHeader>()
        for ((key, replacement) in active.rules) {
            val preview = endpoint[key]
            if (preview?.block != null || (options.endpoint && preview == null)) continue

            fun matches(value: String) =
                when {
                    !options.value -> true
                    options.endpoint -> value == preview?.value
                    else -> active.blockFor(key, value) == null
                }

            // Check uniqueness by name before comparing values, even if only one copy matches.
            if (key.location == HEADER) {
                val header = request.headers().singleOrNull { it.name().equals(key.name, ignoreCase = true) } ?: continue
                if (matches(header.value())) headers += HttpHeader.httpHeader(header.name(), replacement)
            } else {
                val type = key.type ?: continue
                val parameter = request.parameters(type).singleOrNull { it.name() == key.name } ?: continue
                if (matches(parameter.value())) parameters += HttpParameter.parameter(key.name, replacement, type)
            }
        }
        val updated = if (parameters.isEmpty()) request else request.withUpdatedParameters(parameters)
        return if (headers.isEmpty()) updated else updated.withUpdatedHeaders(headers)
    }
}
