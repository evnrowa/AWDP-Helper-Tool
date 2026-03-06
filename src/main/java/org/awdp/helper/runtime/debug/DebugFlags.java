package org.awdp.helper.runtime.debug;

/**
 * Central place for debug feature flags.
 *
 * <p>All debug output must be gated behind these flags to keep the default output quiet.
 */
public final class DebugFlags {
    /**
     * Enables patch planning / ELF patching diagnostics.
     *
     * <p>Enable via either:
     * <ul>
     *   <li>{@code -Dawdp.patch.debug=true} (preferred)</li>
     *   <li>{@code -Ddangling.patch.debug=true} (legacy)</li>
     * </ul>
     */
    public static final boolean PATCH_DEBUG =
        Boolean.parseBoolean(System.getProperty("awdp.patch.debug", "false")) ||
            Boolean.parseBoolean(System.getProperty("dangling.patch.debug", "false"));

    private DebugFlags() {
    }
}
