package com.vahid.proxyapp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal pure-Java JSON parser (objects, arrays, strings, numbers,
 * booleans, null) so Xray JSON import works identically in the app and in
 * pure-JVM unit tests without an extra dependency. Values come back as
 * Map/List/String/Double/Boolean/null. Error messages never echo input.
 */
final class MiniJson {

    static final class JsonException extends Exception {
    }

    private final String s;
    private int pos;

    private MiniJson(String s) {
        this.s = s;
    }

    static Object parse(String text) throws JsonException {
        MiniJson p = new MiniJson(text == null ? "" : text);
        p.skipWs();
        Object value = p.parseValue();
        p.skipWs();
        if (p.pos != p.s.length()) throw new JsonException();
        return value;
    }

    private void skipWs() {
        while (pos < s.length()) {
            char c = s.charAt(pos);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
            else break;
        }
    }

    private char peek() throws JsonException {
        if (pos >= s.length()) throw new JsonException();
        return s.charAt(pos);
    }

    private Object parseValue() throws JsonException {
        skipWs();
        char c = peek();
        switch (c) {
            case '{': return parseObject();
            case '[': return parseArray();
            case '"': return parseString();
            case 't': expect("true"); return Boolean.TRUE;
            case 'f': expect("false"); return Boolean.FALSE;
            case 'n': expect("null"); return null;
            default: return parseNumber();
        }
    }

    private void expect(String literal) throws JsonException {
        if (!s.startsWith(literal, pos)) throw new JsonException();
        pos += literal.length();
    }

    private Map<String, Object> parseObject() throws JsonException {
        Map<String, Object> map = new LinkedHashMap<>();
        pos++; // {
        skipWs();
        if (peek() == '}') {
            pos++;
            return map;
        }
        while (true) {
            skipWs();
            if (peek() != '"') throw new JsonException();
            String key = parseString();
            skipWs();
            if (peek() != ':') throw new JsonException();
            pos++;
            map.put(key, parseValue());
            skipWs();
            char c = peek();
            if (c == ',') {
                pos++;
            } else if (c == '}') {
                pos++;
                return map;
            } else {
                throw new JsonException();
            }
        }
    }

    private List<Object> parseArray() throws JsonException {
        List<Object> list = new ArrayList<>();
        pos++; // [
        skipWs();
        if (peek() == ']') {
            pos++;
            return list;
        }
        while (true) {
            list.add(parseValue());
            skipWs();
            char c = peek();
            if (c == ',') {
                pos++;
            } else if (c == ']') {
                pos++;
                return list;
            } else {
                throw new JsonException();
            }
        }
    }

    private String parseString() throws JsonException {
        StringBuilder sb = new StringBuilder();
        pos++; // opening quote
        while (pos < s.length()) {
            char c = s.charAt(pos++);
            if (c == '"') return sb.toString();
            if (c == '\\') {
                if (pos >= s.length()) throw new JsonException();
                char esc = s.charAt(pos++);
                switch (esc) {
                    case '"': sb.append('"'); break;
                    case '\\': sb.append('\\'); break;
                    case '/': sb.append('/'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'u': {
                        if (pos + 4 > s.length()) throw new JsonException();
                        int code;
                        try {
                            code = Integer.parseInt(s.substring(pos, pos + 4), 16);
                        } catch (NumberFormatException e) {
                            throw new JsonException();
                        }
                        pos += 4;
                        sb.append((char) code);
                        break;
                    }
                    default: throw new JsonException();
                }
            } else {
                sb.append(c);
            }
        }
        throw new JsonException();
    }

    private Double parseNumber() throws JsonException {
        int start = pos;
        if (pos < s.length() && s.charAt(pos) == '-') pos++;
        boolean any = false;
        while (pos < s.length()) {
            char c = s.charAt(pos);
            if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E'
                    || c == '+' || c == '-') {
                pos++;
                any = true;
            } else {
                break;
            }
        }
        if (!any) throw new JsonException();
        try {
            return Double.parseDouble(s.substring(start, pos));
        } catch (NumberFormatException e) {
            throw new JsonException();
        }
    }
}
