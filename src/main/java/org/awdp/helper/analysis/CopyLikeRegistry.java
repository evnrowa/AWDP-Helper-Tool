package org.awdp.helper.analysis;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import ghidra.program.model.address.Address;

/**
 * Table-driven matcher for copy-like APIs.
 *
 * <p>Hard rule: no analyzer should do string equals checks against function names.
 */
public final class CopyLikeRegistry {

    public static final class Builtin implements CopyLikeSpec {
        private final String apiName;
        private final CopyKind kind;
        private final int destIndex;
        private final Integer srcIndex;
        private final Integer lenIndex;
        private final boolean unbounded;

        Builtin(String apiName,
                CopyKind kind,
                int destIndex,
                Integer srcIndex,
                Integer lenIndex,
                boolean unbounded) {
            this.apiName = apiName;
            this.kind = kind;
            this.destIndex = destIndex;
            this.srcIndex = srcIndex;
            this.lenIndex = lenIndex;
            this.unbounded = unbounded;
        }

        @Override
        public String name() {
            return apiName;
        }

        @Override
        public CopyKind kind() {
            return kind;
        }

        @Override
        public ArgRole destRole() {
            return ArgRole.DEST;
        }

        @Override
        public Optional<ArgRole> srcRole() {
            return srcIndex != null ? Optional.of(ArgRole.SRC) : Optional.empty();
        }

        @Override
        public Optional<ArgRole> lenRole() {
            return lenIndex != null ? Optional.of(ArgRole.LEN) : Optional.empty();
        }

        @Override
        public boolean isUnbounded() {
            return unbounded;
        }

        public int argIndex(ArgRole role) {
            if (role == ArgRole.DEST) {
                return destIndex;
            }
            if (role == ArgRole.SRC) {
                return srcIndex != null ? srcIndex : -1;
            }
            if (role == ArgRole.LEN) {
                return lenIndex != null ? lenIndex : -1;
            }
            return -1;
        }
    }

    private final Map<String, Builtin> byName = new HashMap<>();

    public CopyLikeRegistry() {
        Builtin memcpy = new Builtin("memcpy", CopyKind.MEMORY, 1, 2, 3, false);
        Builtin memmove = new Builtin("memmove", CopyKind.MEMORY, 1, 2, 3, false);
        Builtin strcpy = new Builtin("strcpy", CopyKind.STRING, 1, 2, null, true);
        Builtin strncpy = new Builtin("strncpy", CopyKind.STRING, 1, 2, 3, false);
        Builtin gets = new Builtin("gets", CopyKind.STRING, 1, null, null, true);
        Builtin read = new Builtin("read", CopyKind.MEMORY, 2, null, 3, false);

        byName.put(memcpy.name(), memcpy);
        byName.put(memmove.name(), memmove);
        byName.put(strcpy.name(), strcpy);
        byName.put(strncpy.name(), strncpy);
        byName.put(gets.name(), gets);
        byName.put(read.name(), read);
    }

    public Optional<CopyLikeSpec> match(CallSite callSite) {
        if (callSite == null) {
            return Optional.empty();
        }
        String lower = callSite.calleeNameLower();
        if (lower == null || lower.isBlank()) {
            return Optional.empty();
        }
        String base = normalizeCalleeLower(lower);
        Builtin hit = byName.get(base);
        return hit != null ? Optional.of(hit) : Optional.empty();
    }

    public static String normalizeCalleeLower(String lower) {
        if (lower == null) {
            return null;
        }
        String s = lower.toLowerCase(Locale.ROOT);

        // Strip common wrappers: _foo, foo@GLIBC_2.xx, foo@plt
        while (s.startsWith("_")) {
            s = s.substring(1);
        }
        int at = s.indexOf('@');
        if (at > 0) {
            s = s.substring(0, at);
        }
        if (s.endsWith("@plt")) {
            s = s.substring(0, s.length() - "@plt".length());
        }
        return s;
    }

    static long callAddressOrUnknown(CallSite site) {
        Address a = site != null ? site.callAddress() : null;
        return a != null ? a.getOffset() : -1L;
    }
}
