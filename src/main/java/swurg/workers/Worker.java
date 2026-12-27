package swurg.workers;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.swagger.parser.OpenAPIParser;
import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.Operation;
import io.swagger.v3.oas.models.PathItem.HttpMethod;
import io.swagger.v3.oas.models.media.MediaType;
import io.swagger.v3.oas.models.media.Schema;
import io.swagger.v3.oas.models.parameters.Parameter;
import io.swagger.v3.oas.models.parameters.RequestBody;
import io.swagger.v3.oas.models.responses.ApiResponse;
import io.swagger.v3.oas.models.servers.Server;
import io.swagger.v3.parser.core.models.SwaggerParseResult;
import io.swagger.v3.parser.reference.ReferenceUtils;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

public class Worker {

    public OpenAPI processOpenAPI(String resource) {
        SwaggerParseResult result = new OpenAPIParser().readLocation(resource, null, null);
        if (result.getOpenAPI() == null) {
            throw new IllegalArgumentException(String.join(System.lineSeparator(), result.getMessages()));
        }
        return result.getOpenAPI();
    }

    public String parseMetadata(OpenAPI api) {
        List<String> metadata = new ArrayList<>();
        if (api.getSpecVersion() != null) metadata.add("Specification Version: " + api.getSpecVersion());
        if (api.getJsonSchemaDialect() != null) metadata.add("JSON Schema Dialect: " + api.getJsonSchemaDialect());
        if (api.getExternalDocs() != null) metadata.add("External Documentation: " + api.getExternalDocs());
        if (api.getInfo() != null) metadata.add("Information: " + api.getInfo());
        return String.join("\n", metadata);
    }

    public List<HttpRequestResponse> parseOpenAPI(OpenAPI api) {
        if (api.getPaths() == null || api.getPaths().isEmpty()) return List.of();

        List<HttpRequestResponse> entries = new ArrayList<>();
        List<Server> servers = api.getServers();
        if (servers == null || servers.isEmpty()) servers = List.of(new Server());

        for (Server server : servers) {
            URI base = URI.create(Optional.ofNullable(server.getUrl())
                    .filter(url -> url.startsWith("http://") || url.startsWith("https://"))
                    .orElse("https://example.com"));
            HttpService service = HttpService.httpService(base.toString());
            api.getPaths().forEach((path, item) -> {
                if (item == null) return;
                item.readOperationsMap().forEach((method, operation) -> {
                    if (method == HttpMethod.OPTIONS) return;
                    List<HttpHeader> headers = buildHeaders(base, path, method, operation);
                    HttpRequest request = HttpRequest.http2Request(service, headers, "")
                            .withAddedParameters(buildParameters(operation, api.getComponents()));
                    if (request.body().length() > 0) {
                        // Montoya updates Content-Length when setting the body.
                        request = request.withBody(request.body());
                    }
                    Annotations notes = Annotations.annotations(Objects.toString(operation.getDescription(), ""));
                    entries.add(HttpRequestResponse.httpRequestResponse(request, null, notes));
                });
            });
        }
        return entries;
    }

    private List<HttpHeader> buildHeaders(URI base, String path, HttpMethod method, Operation operation) {
        List<HttpHeader> headers = new ArrayList<>();
        headers.add(HttpHeader.httpHeader(":scheme", base.getScheme()));
        headers.add(HttpHeader.httpHeader(":method", method.name()));
        headers.add(HttpHeader.httpHeader(":path", base.getPath() + path));
        headers.add(HttpHeader.httpHeader(":authority", base.getAuthority()));

        Optional.ofNullable(operation.getResponses())
                .map(responses -> responses.get("200"))
                .map(ApiResponse::getContent)
                .map(content -> String.join(",", content.keySet()))
                .ifPresent(value -> headers.add(HttpHeader.httpHeader("accept", value)));

        Optional.ofNullable(operation.getRequestBody())
                .map(RequestBody::getContent)
                .flatMap(content -> content.keySet().stream().findFirst())
                .ifPresent(value -> headers.add(HttpHeader.httpHeader("content-type", value)));
        return headers;
    }

    private List<HttpParameter> buildParameters(Operation operation, Components components) {
        List<HttpParameter> parameters = new ArrayList<>();
        if (operation.getParameters() != null) {
            for (Parameter parameter : operation.getParameters()) {
                String name = parameter.getName();
                String value = Optional.ofNullable(parameter.getSchema())
                        .map(Schema::getType)
                        .orElse(null);
                if ("header".equals(parameter.getIn())) parameters.add(HttpParameter.cookieParameter(name, value));
                else if ("query".equals(parameter.getIn())) parameters.add(HttpParameter.urlParameter(name, value));
            }
        }

        if (components == null || components.getSchemas() == null) return parameters;
        Schema<?> schema = Optional.ofNullable(operation.getRequestBody())
                .map(RequestBody::getContent)
                .flatMap(content -> content.values().stream().findFirst())
                .map(MediaType::getSchema)
                .map(Schema::get$ref)
                .map(ReferenceUtils::getRefName)
                .map(components.getSchemas()::get)
                .orElse(null);
        if (schema != null && schema.getProperties() != null) {
            schema.getProperties().forEach((name, property) -> {
                String value = Objects.toString(property.getExample(), property.getType());
                parameters.add(HttpParameter.bodyParameter(name, value));
            });
        }
        return parameters;
    }
}
