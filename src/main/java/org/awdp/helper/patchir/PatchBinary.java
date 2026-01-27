package org.awdp.helper.patchir;

public final class PatchBinary {

    public final byte[] body;

    public PatchBinary(byte[] body) {
        this.body = body != null ? body : new byte[0];
    }
}