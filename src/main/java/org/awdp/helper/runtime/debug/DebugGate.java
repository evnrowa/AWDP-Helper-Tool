package org.awdp.helper.runtime.debug;

import java.util.Locale;

/**
 * DebugGate: centralized, opt-in debug logging.
 *
 * <p>Default is OFF. Enable via JVM system properties:
 * -Dawdp.debug.<key>=true
 *
 * <p>All output goes to stderr to avoid contaminating harness stdout parsing.
 */
public final class DebugGate {

    private DebugGate() {
    }

    public static boolean enabled(String key) {
        if (key == null || key.isEmpty()) {
            return false;
        }
        String v = System.getProperty("awdp.debug." + key);
        return "true".equalsIgnoreCase(v);
    }

    public static void log(String key, String msg) {
        if (!enabled(key)) {
            return;
        }
        System.err.println("[debug][" + key + "] " + (msg != null ? msg : "null"));
    }

    public static void logf(String key, String fmt, Object... args) {
        if (!enabled(key)) {
            return;
        }
        String rendered;
        try {
            rendered = String.format(Locale.ROOT, fmt, args);
        } catch (RuntimeException e) {
            rendered = fmt;
        }
        log(key, rendered);
    }
}
