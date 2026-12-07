package com.docsign.web.domain;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Slows down password guessing. Three independent counters: per (user + address), per address, per user
 * (the last one has a higher threshold so that an attacker cannot lock a colleague out too easily).
 * In memory: it resets when the application restarts (the second factor remains the main protection).
 */
public final class LoginGuard {

    private static final int MAX_KEYS = 20_000;
    private final int maxFailures;
    private final Duration lock;
    private final Map<String, Deque<Instant>> failures = new HashMap<>();

    public LoginGuard(int maxFailures, Duration lock) {
        this.maxFailures = maxFailures;
        this.lock = lock;
    }

    public synchronized boolean isBlocked(String username, String ip, Instant now) {
        return count("ui:" + norm(username) + "|" + ip, now) >= maxFailures
                || count("i:" + ip, now) >= maxFailures * 3
                || count("u:" + norm(username), now) >= maxFailures * 4;
    }

    public synchronized void recordFailure(String username, String ip, Instant now) {
        if (failures.size() > MAX_KEYS) failures.clear(); // memory protection against floods of random names
        for (String k : new String[] {"ui:" + norm(username) + "|" + ip, "i:" + ip, "u:" + norm(username)}) {
            failures.computeIfAbsent(k, x -> new ArrayDeque<>()).addLast(now);
        }
    }

    public synchronized void recordSuccess(String username, String ip) {
        failures.remove("ui:" + norm(username) + "|" + ip);
        failures.remove("u:" + norm(username));
    }

    private int count(String key, Instant now) {
        Deque<Instant> d = failures.get(key);
        if (d == null) return 0;
        while (!d.isEmpty() && d.peekFirst().plus(lock).isBefore(now)) d.pollFirst();
        if (d.isEmpty()) failures.remove(key);
        return d.size();
    }

    private static String norm(String u) {
        String s = u == null ? "" : u.trim().toLowerCase(Locale.ROOT);
        return s.length() > 64 ? s.substring(0, 64) : s;
    }
}
