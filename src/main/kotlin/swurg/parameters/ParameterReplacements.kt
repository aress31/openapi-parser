package swurg.parameters

import burp.api.montoya.core.ToolType
import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.params.ParsedHttpParameter
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArraySet

// Swing writes the rules and Burp reads them on HTTP threads.
internal class ParameterReplacements {
    private val toolsInScope = CopyOnWriteArraySet(listOf(ToolType.PROXY, ToolType.REPEATER))
    private val replacements = ConcurrentHashMap<HttpParameter, HttpParameter>()

    fun isInScope(tool: ToolType) = tool in toolsInScope

    fun setInScope(
        tool: ToolType,
        enabled: Boolean,
    ) {
        if (enabled) toolsInScope.add(tool) else toolsInScope.remove(tool)
    }

    fun editedValue(parameter: HttpParameter): String? = replacements[parameter]?.value()

    fun setEditedValue(
        parameter: HttpParameter,
        value: String,
    ) {
        if (value.isBlank()) {
            replacements.remove(parameter)
        } else {
            replacements[parameter] = HttpParameter.parameter(parameter.name(), value, parameter.type())
        }
    }

    fun clearEdits() = replacements.clear()

    fun replacementsFor(parsed: List<ParsedHttpParameter>): List<HttpParameter> =
        if (replacements.isEmpty()) emptyList() else parsed.mapNotNull { replacements[it.parameterKey()] }
}

// Offsets in the original request are not part of a parameter's identity.
internal fun ParsedHttpParameter.parameterKey(): HttpParameter = HttpParameter.parameter(name(), value(), type())
