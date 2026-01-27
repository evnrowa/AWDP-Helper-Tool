package org.awdp.helper.patchir;

import java.io.IOException;

public interface PatchBackend {

    String name();

    boolean supports(ArchTraits traits);

    int estimateSize(PatchIrProgram program, ArchTraits traits);

    PatchBinary emit(PatchIrProgram program, ArchTraits traits, long shellVaddr) throws IOException;
}