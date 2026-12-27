package swurg

import burp.api.montoya.logging.Logging

// Parser and Burp exception messages can contain credentials, request values or document fragments.
internal fun Logging.logFailure(
    context: String,
    failure: Throwable,
) {
    logToError(
        buildString {
            append(context)
            for (cause in generateSequence(failure) { it.cause }.take(4)) {
                appendLine()
                append(cause.javaClass.name)
                cause.stackTrace.take(10).forEach { append("\n    at ").append(it) }
            }
        },
    )
}

internal fun Logging.reportBackgroundFailure(
    context: String,
    failure: Throwable,
) {
    logFailure(context, failure)
    raiseErrorEvent("$EXTENSION_NAME: $context See the extension's Errors tab.")
}
