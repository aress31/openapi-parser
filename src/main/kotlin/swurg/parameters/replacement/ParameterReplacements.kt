package swurg.parameters.replacement

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.params.HttpParameterType.BODY
import burp.api.montoya.http.message.params.HttpParameterType.COOKIE
import burp.api.montoya.http.message.params.HttpParameterType.JSON
import burp.api.montoya.http.message.params.HttpParameterType.URL
import burp.api.montoya.http.message.requests.HttpRequest
import com.google.common.collect.ImmutableSetMultimap
import swurg.openapi.ParameterLocation.HEADER
import swurg.openapi.ParsedRequest
import swurg.openapi.RequestParameter
import swurg.openapi.RequestTarget
import swurg.openapi.target
import java.util.EnumSet
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

private val replacementTypes = EnumSet.of(URL, BODY, COOKIE, JSON)

// Preserve the spelling from OpenAPI in the table, but match HTTP header names case-insensitively.
private val RequestParameter.ruleKey get() = if (location == HEADER) copy(name = name.lowercase()) else this

// Swing writes the rules and Burp reads them on HTTP threads.
internal class ParameterReplacements {
    private val toolsInScope = CopyOnWriteArraySet<ToolType>()
    private val parameterRules = ConcurrentHashMap<RequestParameter, Rule<HttpParameter>>()
    private val headerRules = ConcurrentHashMap<RequestParameter, Rule<String>>()
    private var targets = ImmutableSetMultimap.of<RequestParameter, RequestTarget>()

    val ruleCount get() = parameterRules.size + headerRules.size

    var ToolType.isInScope: Boolean
        get() = this in toolsInScope
        set(enabled) {
            if (enabled) toolsInScope += this else toolsInScope -= this
        }

    operator fun get(parameter: RequestParameter): String? =
        if (parameter.location == HEADER) {
            headerRules[parameter.ruleKey]?.replacement
        } else {
            parameterRules[parameter]?.replacement?.value()
        }

    operator fun set(
        parameter: RequestParameter,
        value: String?,
    ) {
        val key = parameter.ruleKey
        if (value.isNullOrBlank()) {
            val rules = if (key.location == HEADER) headerRules else parameterRules
            rules.remove(key)
            return
        }
        val scope = targets[key]
        require(scope.isNotEmpty()) { "No loaded request supports this replacement." }
        when (key.location) {
            HEADER if value.any(Char::isISOControl) -> return
            HEADER -> headerRules[key] = Rule(value, scope)
            else -> parameterRules[key] = Rule(HttpParameter.parameter(key.name, value, requireNotNull(key.type)), scope)
        }
    }

    fun canReplace(parameter: RequestParameter): Boolean = targets.containsKey(parameter.ruleKey)

    // Filters only change the view. Each rule keeps the immutable set of loaded targets that supplied its value.
    fun reset(requests: List<ParsedRequest>) {
        clearRules()
        val index = ImmutableSetMultimap.builder<RequestParameter, RequestTarget>()
        for (request in requests) {
            for (parameter in request.parameters) {
                if (parameter.location == HEADER || parameter.type in replacementTypes) index.put(parameter.ruleKey, request.target)
            }
        }
        targets = index.build()
    }

    fun clearRules() {
        parameterRules.clear()
        headerRules.clear()
    }

    fun applyTo(
        request: HttpRequest,
        tool: ToolType,
    ): HttpRequest {
        if (!tool.isInScope || ruleCount == 0) return request
        val target = request.target
        val parameters = request.parameterUpdates(target)
        val headers = request.headerUpdates(target)
        val updated = if (parameters.isEmpty()) request else request.withUpdatedParameters(parameters)
        return if (headers.isEmpty()) updated else updated.withUpdatedHeaders(headers)
    }

    private fun HttpRequest.parameterUpdates(target: RequestTarget): List<HttpParameter> {
        if (parameterRules.isEmpty()) return emptyList()
        val seenJsonNames = mutableSetOf<String>()
        return parameters().mapNotNull { parameter ->
            // Montoya updates the first field by name, even if only a later value matches.
            if (parameter.type() == JSON && !seenJsonNames.add(parameter.name())) return@mapNotNull null
            val rule = parameterRules[RequestParameter(parameter)] ?: return@mapNotNull null
            rule.replacement.takeIf { target in rule.targets }
        }
    }

    private fun HttpRequest.headerUpdates(target: RequestTarget): List<HttpHeader> {
        if (headerRules.isEmpty()) return emptyList()
        return headerRules.mapNotNull { (key, rule) ->
            if (target !in rule.targets) return@mapNotNull null
            val original = header(key.name) ?: return@mapNotNull null
            if (original.value() != key.value) return@mapNotNull null
            // Montoya updates all headers with this name, so skip them if their values differ.
            if (headers().any { it.name().equals(key.name, ignoreCase = true) && it.value() != key.value }) return@mapNotNull null
            HttpHeader.httpHeader(original.name(), rule.replacement)
        }
    }

    private class Rule<T>(
        val replacement: T,
        val targets: Set<RequestTarget>,
    )
}
