package com.docsign.web.web;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/** Date display used by the controllers (templates only receive ready-made text). */
final class Dates {

    private static final DateTimeFormatter FORMAT =
            DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm 'UTC'").withZone(ZoneOffset.UTC);

    private Dates() {}

    static String format(Instant t) {
        return t == null ? "" : FORMAT.format(t);
    }
}
