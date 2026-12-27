package swurg.parameters

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.params.ParsedHttpParameter
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

// Swing writes the rules and Burp reads them on HTTP threads.
internal class ParameterReplacements {
    private val toolsInScope = CopyOnWriteArraySet(listOf(ToolType.PROXY, ToolType.REPEATER))
    private val edits = ConcurrentHashMap<HttpParameter, HttpParameter>()

    val editCount get() = edits.size

    var ToolType.isInScope: Boolean
        get() = this in toolsInScope
        set(enabled) {
            if (enabled) toolsInScope += this else toolsInScope -= this
        }

    operator fun get(parameter: HttpParameter): String? = edits[parameter]?.value()

    operator fun set(
        parameter: HttpParameter,
        value: String?,
    ) {
        if (value.isNullOrBlank()) {
            edits.remove(parameter)
        } else {
            edits[parameter] = HttpParameter.parameter(parameter.name(), value, parameter.type())
        }
    }

    fun clearEdits() = edits.clear()

    fun replacementsFor(parsed: List<ParsedHttpParameter>): List<HttpParameter> =
        if (edits.isEmpty()) emptyList() else parsed.mapNotNull { edits[it.parameterKey()] }
}

internal fun List<HttpRequestResponse>.distinctParameters(): List<HttpParameter> =
    asSequence()
        .flatMap { it.request().parameters() }
        .map { it.parameterKey() }
        .distinct()
        .toList()

// Offsets in the original request are not part of a parameter's identity.
internal fun ParsedHttpParameter.parameterKey(): HttpParameter = HttpParameter.parameter(name(), value(), type())
