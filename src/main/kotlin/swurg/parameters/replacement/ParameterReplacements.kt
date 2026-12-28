package swurg.parameters.replacement

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.params.HttpParameterType.JSON
import burp.api.montoya.http.message.requests.HttpRequest
import swurg.openapi.ParameterLocation.HEADER
import swurg.openapi.ParsedRequest
import swurg.openapi.RequestParameter
import swurg.openapi.target
import java.util.concurrent.CopyOnWriteArraySet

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
        if (active.blockFor(parameter, null) == null) active.rules[key] = value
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
        val matcher = active.Matcher(request.target, matching)
        if (!matcher.acceptsTarget) return request
        val parameters = mutableListOf<HttpParameter>()
        val headers = mutableListOf<HttpHeader>()
        val json = mutableMapOf<RuleKey, String>()

        for ((key, replacement) in active.rules) {
            if (!matcher.acceptsField(key)) continue

            when {
                key.type == JSON -> {
                    json[key] = replacement
                }

                key.location == HEADER -> {
                    val header = request.headers().singleOrNull { it.name().equals(key.name, ignoreCase = true) } ?: continue
                    if (matcher.acceptsValue(key, header.value())) headers += HttpHeader.httpHeader(header.name(), replacement)
                }

                else -> {
                    val type = key.type ?: continue
                    val parameter = request.parameters(type).singleOrNull { it.name() == key.name } ?: continue
                    if (matcher.acceptsValue(key, parameter.value())) parameters += HttpParameter.parameter(key.name, replacement, type)
                }
            }
        }
        var updated = request
        if (json.isNotEmpty()) {
            updated =
                request.withJsonEdits { field ->
                    val key = field.ruleKey
                    json[key]?.takeIf { matcher.acceptsValue(key, field.previewValue, field.isJsonString) }
                }
        }
        if (parameters.isNotEmpty()) updated = updated.withUpdatedParameters(parameters)
        return if (headers.isEmpty()) updated else updated.withUpdatedHeaders(headers)
    }
}
