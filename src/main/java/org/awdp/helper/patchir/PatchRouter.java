package org.awdp.helper.patchir;

import ghidra.program.model.listing.Program;
import org.awdp.helper.ElfBinary;

public final class PatchRouter {

    public static final class RouteResult {
        public final PatchBackend backend;
        public final ArchTraits traits;
        public final String reason;

        private RouteResult(PatchBackend backend, ArchTraits traits, String reason) {
            this.backend = backend;
            this.traits = traits;
            this.reason = reason;
        }

        public static RouteResult ok(PatchBackend backend, ArchTraits traits) {
            return new RouteResult(backend, traits, null);
        }

        public static RouteResult fail(String reason) {
            return new RouteResult(null, null, reason);
        }

        public boolean isOk() {
            return backend != null && traits != null;
        }
    }

    public RouteResult route(Program program, ElfBinary elf) {
        ArchProfile.DetectResult det = ArchProfile.detect(program, elf);
        if (det.profile == null) {
            return RouteResult.fail(det.reason != null ? det.reason : "arch detection failed");
        }

        ArchTraits traits = det.profile.traits;
        PatchBackend backend = new X64Backend();
        if (!backend.supports(traits)) {
            return RouteResult.fail("no backend for " + traits.summary());
        }
        return RouteResult.ok(backend, traits);
    }
}