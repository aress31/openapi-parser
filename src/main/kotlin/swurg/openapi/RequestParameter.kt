package swurg.openapi

import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.requests.HttpRequest
import com.fasterxml.jackson.core.JsonPointer
import io.swagger.v3.oas.models.parameters.Parameter

// Our location filter needs BODY, which Swagger's ParameterIn lacks.
internal enum class ParameterLocation {
    QUERY,
    PATH,
    HEADER,
    COOKIE,
    BODY,
    ;

    val value = name.lowercase()
}

private val locations = ParameterLocation.entries.associateBy { it.value }

internal val Parameter.location: ParameterLocation? get() = locations[`in`]

// OpenAPI path and header parameters have no corresponding Montoya parameter type.
internal data class RequestParameter(
    val name: String,
    val location: ParameterLocation,
    val previewValue: String,
    val type: HttpParameterType? = null,
    val jsonPointer: JsonPointer? = null,
    val repeated: Boolean = false,
    val isJsonString: Boolean = false,
) {
    constructor(parameter: HttpParameter) : this(
        parameter.name(),
        when (parameter.type()) {
            HttpParameterType.URL -> ParameterLocation.QUERY
            HttpParameterType.COOKIE -> ParameterLocation.COOKIE
            else -> ParameterLocation.BODY
        },
        parameter.value(),
        parameter.type(),
    )
}

internal fun HttpRequest.requestParameters(): List<RequestParameter> {
    val (json, other) = parameters().partition { it.type() == HttpParameterType.JSON }
    return buildList {
        other.mapTo(this, ::RequestParameter)
        if (json.isNotEmpty()) jsonFields(body().bytes, json).mapTo(this, JsonField::parameter)
    }
}
