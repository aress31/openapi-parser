package burp;

import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import swurg.parameters.ParameterReplacements;

@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
final class ParameterReplacementHandler implements HttpHandler {
    private final ParameterReplacements replacements;

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        if (!replacements.isInScope(request.toolSource().toolType()) || !request.hasParameters()) {
            return RequestToBeSentAction.continueWith(request);
        }

        var updates = replacements.replacementsFor(request.parameters());
        return RequestToBeSentAction.continueWith(updates.isEmpty() ? request : request.withUpdatedParameters(updates));
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived responseReceived) {
        return ResponseReceivedAction.continueWith(responseReceived);
    }
}
