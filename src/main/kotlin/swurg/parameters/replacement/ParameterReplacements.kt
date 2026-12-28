package swurg.parameters.replacement

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.params.HttpParameterType.BODY
import burp.api.montoya.http.message.params.HttpParameterType.COOKIE
import burp.api.montoya.http.message.params.HttpParameterType.JSON
import burp.api.montoya.http.message.params.HttpParameterType.URL
import burp.api.montoya.http.message.requests.HttpRequest
import com.google.common.collect.ImmutableSetMultimap
import swurg.openapi.ParsedRequest
import swurg.openapi.RequestParameter
import swurg.openapi.RequestTarget
import swurg.openapi.target
import java.util.EnumSet
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

private val replacementTypes = EnumSet.of(URL, BODY, COOKIE, JSON)

// Swing writes the rules and Burp reads them on HTTP threads.
internal class ParameterReplacements {
    private val toolsInScope = CopyOnWriteArraySet<ToolType>()
    private val rules = ConcurrentHashMap<RequestParameter, Rule>()
    private var targets = ImmutableSetMultimap.of<RequestParameter, RequestTarget>()

    val ruleCount get() = rules.size

    var ToolType.isInScope: Boolean
        get() = this in toolsInScope
        set(enabled) {
            if (enabled) toolsInScope += this else toolsInScope -= this
        }

    operator fun get(parameter: RequestParameter): String? = rules[parameter]?.replacement?.value()

    operator fun set(
        parameter: RequestParameter,
        value: String?,
    ) {
        if (value.isNullOrBlank()) {
            rules.remove(parameter)
            return
        }
        val scope = targets[parameter]
        require(scope.isNotEmpty()) { "No loaded request supports this replacement." }
        val replacement = HttpParameter.parameter(parameter.name, value, requireNotNull(parameter.type))
        rules[parameter] = Rule(replacement, scope)
    }

    fun canReplace(parameter: RequestParameter): Boolean = targets.containsKey(parameter)

    // Filters only change the view. Each rule keeps the immutable set of loaded targets that supplied its value.
    fun reset(requests: List<ParsedRequest>) {
        clearRules()
        val index = ImmutableSetMultimap.builder<RequestParameter, RequestTarget>()
        for (request in requests) {
            for (parameter in request.parameters) {
                if (parameter.type in replacementTypes) index.put(parameter, request.target)
            }
        }
        targets = index.build()
    }

    fun clearRules() = rules.clear()

    fun replacementsFor(
        request: HttpRequest,
        tool: ToolType,
    ): List<HttpParameter> {
        if (!tool.isInScope || rules.isEmpty()) return emptyList()
        val target = request.target
        val seenJsonNames = mutableSetOf<String>()
        return request.parameters().mapNotNull { parameter ->
            // Montoya updates the first field by name, even if only a later value matches.
            if (parameter.type() == JSON && !seenJsonNames.add(parameter.name())) return@mapNotNull null
            val rule = rules[RequestParameter(parameter)] ?: return@mapNotNull null
            rule.replacement.takeIf { target in rule.targets }
        }
    }

    private class Rule(
        val replacement: HttpParameter,
        val targets: Set<RequestTarget>,
    )
}
