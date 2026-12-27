package swurg.openapi

import burp.api.montoya.http.message.params.HttpParameter
import burp.api.montoya.http.message.params.HttpParameterType

// OpenAPI path and header parameters have no corresponding Montoya parameter type.
internal data class RequestParameter(
    val name: String,
    val location: String,
    val value: String,
    val type: HttpParameterType? = null,
) {
    constructor(parameter: HttpParameter) : this(
        parameter.name(),
        when (parameter.type()) {
            HttpParameterType.URL -> "query"
            HttpParameterType.COOKIE -> "cookie"
            else -> "body"
        },
        parameter.value(),
        parameter.type(),
    )
}
