package swurg.parameters.replacement

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.requests.HttpRequest
import swurg.openapi.RequestParameter
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

// Montoya's withUpdatedParameters only accepts these three types (PortSwigger issue #103).
internal val HttpParameterType?.supportsReplacement: Boolean
    get() = this == HttpParameterType.URL || this == HttpParameterType.COOKIE || this == HttpParameterType.BODY

// Limit each rule to the loaded endpoints that supplied its original value.
internal data class RequestTarget(
    val host: String,
    val port: Int,
    val secure: Boolean,
    val method: String,
    val path: String,
)

internal val HttpRequest.target: RequestTarget
    get() {
        val service = httpService()
        return RequestTarget(service.host().lowercase(), service.port(), service.secure(), method(), pathWithoutQuery())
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
        return request.parameters().mapNotNull { parameter ->
            val rule = rules[RequestParameter(parameter)] ?: return@mapNotNull null
            rule.replacement.takeIf { target in rule.targets }
        }
    }

    private class Rule(
        val replacement: HttpParameter,
        val targets: Set<RequestTarget>,
    )
}
