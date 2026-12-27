package swurg.parser;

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
import io.swagger.v3.oas.models.media.Schema;
import io.swagger.v3.oas.models.parameters.Parameter;
import io.swagger.v3.oas.models.parameters.RequestBody;
import io.swagger.v3.oas.models.responses.ApiResponse;
import io.swagger.v3.oas.models.servers.Server;
import io.swagger.v3.parser.core.models.SwaggerParseResult;
import io.swagger.v3.parser.reference.ReferenceUtils;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

public final class OpenApiDocumentLoader {
    private static final Pattern HEADER_NAME = Pattern.compile("[!#$%&'*+.^_`|~0-9a-z-]+");
    // OpenAPI reserves the first three. Burp manages message framing and the host.
    private static final Set<String> RESERVED_HEADERS = Set.of(
            "accept",
            "authorization",
            "content-type",
            "host",
            "content-length",
            "transfer-encoding",
            "connection",
            "cookie");

    public record ParsedDocument(String metadata, List<HttpRequestResponse> entries) {
        public ParsedDocument {
            entries = List.copyOf(entries);
        }
    }

    public static ParsedDocument load(String resource) {
        return parse(new OpenAPIParser().readLocation(resource, null, null));
    }

    public static ParsedDocument loadExample() {
        try (var stream = OpenApiDocumentLoader.class.getResourceAsStream("/examples/store.yaml")) {
            if (stream == null) throw new IllegalStateException("Missing example document");
            String yaml = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
            return parse(new OpenAPIParser().readContents(yaml, null, null));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private OpenApiDocumentLoader() {}

    private static ParsedDocument parse(SwaggerParseResult result) {
        OpenAPI document = result.getOpenAPI();
        if (document == null) {
            throw new IllegalArgumentException(String.join(System.lineSeparator(), result.getMessages()));
        }
        return new ParsedDocument(parseMetadata(document), buildRequests(document));
    }

    private static String parseMetadata(OpenAPI api) {
        List<String> metadata = new ArrayList<>();
        if (api.getOpenapi() != null) metadata.add("OpenAPI " + api.getOpenapi());
        var info = api.getInfo();
        if (info != null) {
            if (info.getTitle() != null) metadata.add("Title: " + info.getTitle());
            if (info.getVersion() != null) metadata.add("Version: " + info.getVersion());
        }
        if (api.getJsonSchemaDialect() != null) metadata.add("JSON Schema Dialect: " + api.getJsonSchemaDialect());
        if (api.getExternalDocs() != null && api.getExternalDocs().getUrl() != null) {
            metadata.add("Documentation: " + api.getExternalDocs().getUrl());
        }
        return String.join(" · ", metadata);
    }

    private static List<HttpRequestResponse> buildRequests(OpenAPI api) {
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
                    HttpRequest request = buildRequest(service, base, path, method, operation, api.getComponents());
                    Annotations notes = Annotations.annotations(Objects.toString(operation.getDescription(), ""));
                    entries.add(HttpRequestResponse.httpRequestResponse(request, null, notes));
                });
            });
        }
        return entries;
    }

    private static HttpRequest buildRequest(
            HttpService service, URI base, String path, HttpMethod method, Operation operation, Components components) {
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

        List<HttpParameter> parameters = new ArrayList<>();
        if (operation.getParameters() != null) {
            for (Parameter parameter : operation.getParameters()) {
                String name = parameter.getName();
                if (name == null || name.isBlank()) continue;
                String value = schemaType(parameter.getSchema());
                switch (parameter.getIn()) {
                    case "header" -> {
                        String header = name.toLowerCase(Locale.ROOT);
                        if (HEADER_NAME.matcher(header).matches()
                                && !RESERVED_HEADERS.contains(header)
                                && value.chars().noneMatch(Character::isISOControl)) {
                            headers.add(HttpHeader.httpHeader(header, value));
                        }
                    }
                    case "cookie" -> parameters.add(HttpParameter.cookieParameter(name, value));
                    case "query" -> parameters.add(HttpParameter.urlParameter(name, value));
                    case null, default -> {
                        // Other locations do not map to Montoya parameters.
                    }
                }
            }
        }

        Optional.ofNullable(operation.getRequestBody())
                .map(RequestBody::getContent)
                .flatMap(content -> content.entrySet().stream().findFirst())
                .ifPresent(media -> {
                    headers.add(HttpHeader.httpHeader("content-type", media.getKey()));
                    if (media.getValue() != null) {
                        addBodyParameters(parameters, media.getValue().getSchema(), components);
                    }
                });

        HttpRequest request = HttpRequest.http2Request(service, headers, "");
        if (parameters.isEmpty()) return request;
        request = request.withAddedParameters(parameters);
        // Let Montoya calculate Content-Length for a populated body.
        return request.body().length() == 0 ? request : request.withBody(request.body());
    }

    private static void addBodyParameters(List<HttpParameter> parameters, Schema<?> schema, Components components) {
        if (schema == null) return;
        String ref = schema.get$ref();
        if (ref != null) {
            if (!ref.startsWith("#/components/schemas/") || components == null || components.getSchemas() == null)
                return;
            schema = components.getSchemas().get(ReferenceUtils.getRefName(ref));
        }
        if (schema == null || schema.getProperties() == null) return;
        schema.getProperties().forEach((name, property) -> {
            String value = Objects.toString(property.getExample(), schemaType(property));
            parameters.add(HttpParameter.bodyParameter(name, value));
        });
    }

    private static String schemaType(Schema<?> schema) {
        if (schema == null) return "";
        if (schema.getType() != null) return schema.getType();
        // OpenAPI 3.1 can model nullable fields with more than one JSON Schema type.
        if (schema.getTypes() == null) return "";
        return schema.getTypes().stream()
                .filter(type -> !"null".equals(type))
                .findFirst()
                .orElse("");
    }
}
