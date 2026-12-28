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
import swurg.openapi.ParsedRequest
import swurg.openapi.RequestParameter
import swurg.openapi.RequestTarget
import swurg.openapi.target
import java.util.EnumSet
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

private val replacementTypes = EnumSet.of(URL, BODY, COOKIE, JSON)

// Different preview values for the same parameter share one rule.
private data class RuleKey(
    val name: String,
    val location: ParameterLocation,
    val type: HttpParameterType?,
)

private val RequestParameter.ruleKey get() = RuleKey(if (location == HEADER) name.lowercase() else name, location, type)

// Swing writes the rules and Burp reads them on HTTP threads.
internal class ParameterReplacements {
    private val toolsInScope = CopyOnWriteArraySet<ToolType>()
    private val rules = ConcurrentHashMap<RuleKey, Rule>()
    private var previews = emptyMap<RuleKey, Map<RequestTarget, String?>>()

    val ruleCount get() = rules.size

    var ToolType.isInScope: Boolean
        get() = this in toolsInScope
        set(enabled) {
            if (enabled) toolsInScope += this else toolsInScope -= this
        }

    operator fun get(parameter: RequestParameter): String? = rules[parameter.ruleKey]?.replacement

    operator fun set(
        parameter: RequestParameter,
        value: String?,
    ) {
        val key = parameter.ruleKey
        if (value.isNullOrBlank()) {
            rules.remove(key)
            return
        }
        if (key.location == HEADER && value.any(Char::isISOControl)) return
        rules[key] = Rule(value, previews.getValue(key))
    }

    fun canReplace(parameter: RequestParameter): Boolean = parameter.ruleKey in previews

    fun reset(requests: List<ParsedRequest>) {
        clearRules()
        val index = mutableMapOf<RuleKey, MutableMap<RequestTarget, String?>>()
        for (request in requests) {
            val target = request.target
            for ((key, fields) in request.parameters.groupBy { it.ruleKey }) {
                if (key.location != HEADER && key.type !in replacementTypes) continue
                val values = index.getOrPut(key) { mutableMapOf() }
                // Null marks a repeated field or conflicting previews for the same endpoint.
                val preview = fields.singleOrNull()?.previewValue
                values[target] = preview?.takeIf { target !in values || values[target] == it }
            }
        }
        previews = index.filterValues { byTarget -> byTarget.values.any { it != null } }
    }

    fun clearRules() = rules.clear()

    fun applyTo(
        request: HttpRequest,
        tool: ToolType,
    ): HttpRequest {
        if (!tool.isInScope || rules.isEmpty()) return request
        val target = request.target
        val parameters = mutableListOf<HttpParameter>()
        val headers = mutableListOf<HttpHeader>()
        for ((key, rule) in rules) {
            val preview = rule.previews[target] ?: continue
            // Check uniqueness by name before comparing values, even if only one copy matches.
            if (key.location == HEADER) {
                val header = request.headers().singleOrNull { it.name().equals(key.name, ignoreCase = true) } ?: continue
                if (header.value() == preview) headers += HttpHeader.httpHeader(header.name(), rule.replacement)
            } else {
                val type = key.type ?: continue
                val parameter = request.parameters(type).singleOrNull { it.name() == key.name } ?: continue
                if (parameter.value() == preview) parameters += HttpParameter.parameter(key.name, rule.replacement, type)
            }
        }
        val updated = if (parameters.isEmpty()) request else request.withUpdatedParameters(parameters)
        return if (headers.isEmpty()) updated else updated.withUpdatedHeaders(headers)
    }

    private class Rule(
        val replacement: String,
        val previews: Map<RequestTarget, String?>,
    )
}
