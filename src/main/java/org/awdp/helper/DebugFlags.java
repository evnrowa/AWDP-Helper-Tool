package org.awdp.helper;

/**
 * Central place for debug feature flags.
 *
 * <p>All debug output must be gated behind these flags to keep the default output quiet.
 */
public final class DebugFlags {
    /**
     * Enables patch planning / ELF patching diagnostics.
     *
     * <p>Enable via: {@code -Ddangling.patch.debug=true}
     */
    public static final boolean PATCH_DEBUG = Boolean.parseBoolean(System.getProperty("dangling.patch.debug", "false"));

    private DebugFlags() {
    }
}
