package org.awdp.helper;

/**
 * Where an index expression originates from (best-effort, def-use only).
 */
public final class IndexOrigin {
    public final boolean fromParameter;
    public final Integer paramIndex;
    public final boolean fromInput;
    public final String inputSource;

    public IndexOrigin(boolean fromParameter, Integer paramIndex, boolean fromInput, String inputSource) {
        this.fromParameter = fromParameter;
        this.paramIndex = fromParameter ? (paramIndex != null ? paramIndex : -1) : null;
        this.fromInput = fromInput;
        this.inputSource = fromInput ? (inputSource != null ? inputSource : "input") : null;
    }

    public static IndexOrigin unknown() {
        return new IndexOrigin(false, null, false, null);
    }

    public static IndexOrigin param(int index) {
        return new IndexOrigin(true, index, false, null);
    }

    public static IndexOrigin input(String source) {
        return new IndexOrigin(false, null, true, source);
    }

    public IndexOrigin withInput(String source) {
        if (fromInput) {
            return this;
        }
        return new IndexOrigin(fromParameter, paramIndex, true, source);
    }

    @Override
    public String toString() {
        if (!fromParameter && !fromInput) {
            return "IndexOrigin{fromParameter=false,fromInput=false}";
        }
        StringBuilder sb = new StringBuilder("IndexOrigin{");
        sb.append("fromParameter=").append(fromParameter);
        if (fromParameter) {
            sb.append(",paramIndex=").append(paramIndex);
        }
        sb.append(",fromInput=").append(fromInput);
        if (fromInput) {
            sb.append(",inputSource=").append(inputSource);
        }
        sb.append("}");
        return sb.toString();
    }
}
