package swurg.parameters;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArraySet;

// One instance per extension. Swing writes the rules and Burp reads them on HTTP threads.
public final class ParameterReplacements {
    private final Set<ToolType> toolsInScope = new CopyOnWriteArraySet<>(Set.of(ToolType.PROXY, ToolType.REPEATER));
    private final Map<HttpParameter, HttpParameter> replacements = new ConcurrentHashMap<>();

    // Offsets in the original request are not part of a parameter's identity.
    public static HttpParameter parameterKey(ParsedHttpParameter parameter) {
        return HttpParameter.parameter(parameter.name(), parameter.value(), parameter.type());
    }

    public boolean isInScope(ToolType tool) {
        return toolsInScope.contains(tool);
    }

    public void setInScope(ToolType tool, boolean enabled) {
        if (enabled) toolsInScope.add(tool);
        else toolsInScope.remove(tool);
    }

    public String editedValue(HttpParameter parameter) {
        HttpParameter replacement = replacements.get(parameter);
        return replacement == null ? null : replacement.value();
    }

    public void setEditedValue(HttpParameter parameter, String value) {
        if (value.isBlank()) {
            replacements.remove(parameter);
        } else {
            replacements.put(parameter, HttpParameter.parameter(parameter.name(), value, parameter.type()));
        }
    }

    public void clearEdits() {
        replacements.clear();
    }

    public List<HttpParameter> replacementsFor(List<ParsedHttpParameter> parsed) {
        if (replacements.isEmpty()) return List.of();
        return parsed.stream()
                .map(ParameterReplacements::parameterKey)
                .map(replacements::get)
                .filter(Objects::nonNull)
                .toList();
    }
}
