// AlertDispatcher.java — Stage: alert storage service (Java)
//
// A deliberately small service: receives alerts posted by the Ruby
// orchestrator, keeps them in memory, and serves them back filtered by
// severity. Uses only the JDK's built-in HttpServer — no frameworks, no
// build tool required.
//
// This is intentionally light — the heavy lifting in this project is
// Ruby (rule DSL + orchestration) and Rust (the detection engine).
//
// Endpoints:
//   POST /alerts           body: JSON array of alert objects -> stores them
//   GET  /alerts           -> all stored alerts
//   GET  /alerts/critical  -> only critical-severity alerts
//   GET  /alerts/high      -> only high-severity alerts
//   GET  /health           -> simple liveness check
//
// Build: javac AlertDispatcher.java
// Run:   java AlertDispatcher 8081

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

public class AlertDispatcher {

    record Alert(
            String ruleId,
            String severity,
            String description,
            String ip,
            long matchCount,
            long firstSeen,
            long lastSeen,
            String samplePath
    ) {}

    // Thread-safe in-memory store — the HttpServer default executor may
    // dispatch concurrent requests.
    static final List<Alert> STORE = new CopyOnWriteArrayList<>();

    public static void main(String[] args) throws IOException {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8081;

        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/health", AlertDispatcher::handleHealth);
        server.createContext("/alerts/critical", ex -> handleFiltered(ex, "critical"));
        server.createContext("/alerts/high", ex -> handleFiltered(ex, "high"));
        server.createContext("/alerts", AlertDispatcher::handleAlerts);
        server.setExecutor(null);
        server.start();

        System.out.println("[java-dispatcher] Listening on http://localhost:" + port);
        System.out.println("[java-dispatcher] POST alerts to /alerts, GET /alerts to read them back");
    }

    static void handleHealth(HttpExchange ex) throws IOException {
        respond(ex, 200, "{\"status\": \"ok\", \"stored\": " + STORE.size() + "}\n");
    }

    static void handleAlerts(HttpExchange ex) throws IOException {
        if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
            handleIngest(ex);
            return;
        }
        respond(ex, 200, alertsToJson(STORE));
    }

    static void handleFiltered(HttpExchange ex, String severity) throws IOException {
        List<Alert> filtered = STORE.stream()
                .filter(a -> a.severity().equalsIgnoreCase(severity))
                .collect(Collectors.toList());
        respond(ex, 200, alertsToJson(filtered));
    }

    static void handleIngest(HttpExchange ex) throws IOException {
        String body = readBody(ex.getRequestBody());
        try {
            List<Alert> incoming = parseAlerts(body);
            STORE.addAll(incoming);
            System.out.println("[java-dispatcher] Ingested " + incoming.size() + " alert(s), total stored: " + STORE.size());
            respond(ex, 201, "{\"stored\": " + incoming.size() + ", \"total\": " + STORE.size() + "}\n");
        } catch (Exception e) {
            respond(ex, 400, "{\"error\": \"" + jsonEscape(e.getMessage()) + "\"}\n");
        }
    }

    // -------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------
    static String readBody(InputStream is) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int n;
        while ((n = is.read(chunk)) != -1) buf.write(chunk, 0, n);
        return buf.toString(StandardCharsets.UTF_8);
    }

    static String alertsToJson(List<Alert> alerts) {
        StringBuilder sb = new StringBuilder();
        sb.append("[\n");
        for (int i = 0; i < alerts.size(); i++) {
            Alert a = alerts.get(i);
            sb.append("  {\n");
            sb.append("    \"rule_id\": \"").append(jsonEscape(a.ruleId())).append("\",\n");
            sb.append("    \"severity\": \"").append(a.severity()).append("\",\n");
            sb.append("    \"description\": \"").append(jsonEscape(a.description())).append("\",\n");
            sb.append("    \"ip\": \"").append(a.ip()).append("\",\n");
            sb.append("    \"match_count\": ").append(a.matchCount()).append(",\n");
            sb.append("    \"first_seen\": ").append(a.firstSeen()).append(",\n");
            sb.append("    \"last_seen\": ").append(a.lastSeen()).append(",\n");
            sb.append("    \"sample_path\": \"").append(jsonEscape(a.samplePath())).append("\"\n");
            sb.append("  }").append(i + 1 < alerts.size() ? "," : "").append("\n");
        }
        sb.append("]\n");
        return sb.toString();
    }

    static String jsonEscape(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    static void respond(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    // -------------------------------------------------------------
    // Minimal JSON array-of-flat-objects parser (matches the shape
    // written by the Rust engine's alerts.json "alerts" array).
    // -------------------------------------------------------------
    static List<Alert> parseAlerts(String text) {
        JsonParser parser = new JsonParser(text);
        Object value = parser.parseValue();
        List<Alert> result = new ArrayList<>();

        List<Object> items;
        if (value instanceof List<?> l) {
            items = new ArrayList<>(l);
        } else if (value instanceof Map<?, ?> m && m.get("alerts") instanceof List<?> l) {
            items = new ArrayList<>(l);
        } else {
            throw new IllegalArgumentException("expected a JSON array of alerts (or an object with an 'alerts' array)");
        }

        for (Object item : items) {
            @SuppressWarnings("unchecked")
            Map<String, Object> o = (Map<String, Object>) item;
            result.add(new Alert(
                    (String) o.get("rule_id"),
                    (String) o.get("severity"),
                    (String) o.get("description"),
                    (String) o.get("ip"),
                    ((Double) o.get("match_count")).longValue(),
                    ((Double) o.get("first_seen")).longValue(),
                    ((Double) o.get("last_seen")).longValue(),
                    (String) o.get("sample_path")
            ));
        }
        return result;
    }

    /** Small recursive-descent JSON parser: objects, arrays, strings, numbers. */
    static class JsonParser {
        private final String s;
        private int i = 0;

        JsonParser(String s) { this.s = s; }

        Object parseValue() {
            skipWs();
            char c = s.charAt(i);
            if (c == '{') return parseObject();
            if (c == '[') return parseArray();
            if (c == '"') return parseString();
            return parseNumber();
        }

        Map<String, Object> parseObject() {
            Map<String, Object> map = new HashMap<>();
            i++; skipWs();
            if (s.charAt(i) == '}') { i++; return map; }
            while (true) {
                skipWs();
                String key = parseString();
                skipWs();
                i++; // :
                Object val = parseValue();
                map.put(key, val);
                skipWs();
                char c = s.charAt(i);
                if (c == ',') { i++; continue; }
                if (c == '}') { i++; break; }
            }
            return map;
        }

        List<Object> parseArray() {
            List<Object> list = new ArrayList<>();
            i++; skipWs();
            if (s.charAt(i) == ']') { i++; return list; }
            while (true) {
                list.add(parseValue());
                skipWs();
                char c = s.charAt(i);
                if (c == ',') { i++; continue; }
                if (c == ']') { i++; break; }
            }
            return list;
        }

        String parseString() {
            i++;
            StringBuilder sb = new StringBuilder();
            while (s.charAt(i) != '"') {
                if (s.charAt(i) == '\\') { i++; sb.append(s.charAt(i)); }
                else sb.append(s.charAt(i));
                i++;
            }
            i++;
            return sb.toString();
        }

        Double parseNumber() {
            int start = i;
            while (i < s.length() && "-+.eE0123456789".indexOf(s.charAt(i)) >= 0) i++;
            return Double.parseDouble(s.substring(start, i));
        }

        void skipWs() {
            while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
        }
    }
}
