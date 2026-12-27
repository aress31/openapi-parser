package swurg.parameters.replacement

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.params.HttpParameterType.BODY
import burp.api.montoya.http.message.params.HttpParameterType.COOKIE
import burp.api.montoya.http.message.params.HttpParameterType.JSON
import burp.api.montoya.http.message.params.HttpParameterType.URL
import burp.api.montoya.http.message.requests.HttpRequest
import swurg.openapi.RequestParameter
import swurg.openapi.encoding.mediaType
import java.util.EnumSet
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

private val replacementTypes = EnumSet.of(URL, BODY, COOKIE, JSON)

internal val HttpParameterType?.supportsReplacement: Boolean
    get() = this in replacementTypes

// Limit each rule to the loaded endpoints that supplied its original value.
internal data class RequestTarget(
    val host: String,
    val port: Int,
    val secure: Boolean,
    val method: String,
    val path: String,
    val contentType: String?,
)

internal val HttpRequest.target: RequestTarget
    get() {
        val service = httpService()
        return RequestTarget(service.host().lowercase(), service.port(), service.secure(), method(), pathWithoutQuery(), mediaType)
    }

// Swing writes the rules and Burp reads them on HTTP threads.
internal class ParameterReplacements {
    private val toolsInScope = CopyOnWriteArraySet<ToolType>()
    private val rules = ConcurrentHashMap<RequestParameter, Rule>()

    val ruleCount get() = rules.size

    var ToolType.isInScope: Boolean
        get() = this in toolsInScope
        set(enabled) {
            if (enabled) toolsInScope += this else toolsInScope -= this
        }

    operator fun get(parameter: RequestParameter): String? = rules[parameter]?.replacement?.value()

    fun setRule(
        parameter: RequestParameter,
        targets: Set<RequestTarget>,
        value: String?,
    ) {
        val type = requireNotNull(parameter.type)
        require(type.supportsReplacement)
        if (value.isNullOrBlank()) {
            rules.remove(parameter)
        } else {
            rules[parameter] = Rule(HttpParameter.parameter(parameter.name, value, type), targets.toSet())
        }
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
