package com.docsign.web.domain;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/** Fixed-window request limiter (per key, e.g. per IP address), used for the public verification page. */
public final class RateLimiter {

    private static final int MAX_KEYS = 50_000;
    private final int limit;
    private final long windowMillis;
    private final Map<String, long[]> windows = new HashMap<>(); // key -> {windowStart, count}

    public RateLimiter(int limit, Duration window) {
        this.limit = limit;
        this.windowMillis = window.toMillis();
    }

    public synchronized boolean allow(String key, Instant now) {
        long t = now.toEpochMilli();
        if (windows.size() > MAX_KEYS) windows.clear();
        long[] w = windows.get(key);
        if (w == null || t - w[0] >= windowMillis) {
            windows.put(key, new long[] {t, 1});
            return true;
        }
        if (w[1] >= limit) return false;
        w[1]++;
        return true;
    }
}
