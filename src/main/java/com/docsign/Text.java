package com.docsign;

/** Small text helpers shared by the core classes. */
final class Text {

    private Text() {}

    /** Neutralises control characters before text coming from files or certificates is displayed or logged. */
    static String safe(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            sb.append(c < 0x20 || c == 0x7f ? '?' : c);
        }
        return sb.toString();
    }
}
