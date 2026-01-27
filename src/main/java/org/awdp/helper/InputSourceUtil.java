package org.awdp.helper;

import ghidra.program.model.pcode.PcodeOpAST;

import java.util.ArrayList;
import java.util.List;

final class InputSourceUtil {

    private InputSourceUtil() {
    }

    static boolean isInputSourceCallName(String calleeLower) {
        if (calleeLower == null) {
            return false;
        }
        String n = normalize(calleeLower);
        return n.equals("read") || n.startsWith("read@") || n.equals("read@plt") ||
                n.startsWith("read_chk") ||
                n.equals("recv") || n.startsWith("recv@") || n.equals("recv@plt") ||
                n.equals("recvfrom") || n.startsWith("recvfrom@") || n.equals("recvfrom@plt") ||
                n.equals("recvmsg") || n.startsWith("recvmsg@") || n.equals("recvmsg@plt") ||
                n.equals("fread") || n.startsWith("fread@") || n.equals("fread@plt") ||
                n.equals("gets") || n.startsWith("gets@") || n.equals("gets@plt") ||
                n.equals("scanf") || n.startsWith("scanf@") || n.equals("scanf@plt") ||
                n.equals("fscanf") || n.startsWith("fscanf@") || n.equals("fscanf@plt") ||
                n.equals("sscanf") || n.startsWith("sscanf@") || n.equals("sscanf@plt");
    }

    static boolean isScanfFamilyCallName(String calleeLower) {
        if (calleeLower == null) {
            return false;
        }
        String n = normalize(calleeLower);
        return n.equals("scanf") || n.startsWith("scanf@") || n.equals("scanf@plt") ||
                n.equals("fscanf") || n.startsWith("fscanf@") || n.equals("fscanf@plt") ||
                n.equals("sscanf") || n.startsWith("sscanf@") || n.equals("sscanf@plt");
    }

    static boolean isIntParseCallName(String calleeLower) {
        if (calleeLower == null) {
            return false;
        }
        String n = normalize(calleeLower);
        return n.equals("atoi") || n.equals("atol") || n.equals("atoll") ||
                n.equals("strtol") || n.equals("strtoul") ||
                n.equals("strtoll") || n.equals("strtoull");
    }

    static Integer inputBufferArgIndex(String calleeLower) {
        if (calleeLower == null) {
            return null;
        }
        String n = normalize(calleeLower);
        // Pcode CALL inputs: [0]=callee, [1]=arg0, [2]=arg1...
        if (n.startsWith("read")) {
            return 2;
        }
        if (n.startsWith("recvfrom")) {
            return 2;
        }
        if (n.startsWith("recvmsg")) {
            return 2;
        }
        if (n.startsWith("recv")) {
            return 2;
        }
        if (n.startsWith("fread")) {
            return 1;
        }
        if (n.startsWith("gets")) {
            return 1;
        }
        return null;
    }

    static Integer inputSizeArgIndex(String calleeLower) {
        if (calleeLower == null) {
            return null;
        }
        String n = normalize(calleeLower);
        // Indices in Pcode CALL inputs.
        if (n.startsWith("read")) {
            return 3;
        }
        if (n.startsWith("recvfrom") || n.startsWith("recvmsg") || n.startsWith("recv")) {
            return 3;
        }
        if (n.startsWith("fread")) {
            // fread(ptr, size, nmemb, stream) -> bound is size*nmemb (we conservatively accept constant nmemb and size only when small).
            // Inputs: [1]=ptr, [2]=size, [3]=nmemb, [4]=stream
            return 3;
        }
        if (n.startsWith("gets")) {
            // unbounded
            return null;
        }
        return null;
    }

    static List<Integer> inputBufferArgIndices(PcodeOpAST callOp, String calleeLower) {
        List<Integer> out = new ArrayList<>();
        String n = calleeLower != null ? normalize(calleeLower) : "";
        Integer idx = inputBufferArgIndex(n);
        if (idx != null) {
            out.add(idx);
            return out;
        }
        if (n.startsWith("scanf") || n.startsWith("fscanf") || n.startsWith("sscanf")) {
            // Variadic outputs start after format string.
            for (int i = 2; callOp != null && i < callOp.getNumInputs(); i++) {
                out.add(i);
            }
        }
        return out;
    }

    private static String normalize(String name) {
        String n = name.toLowerCase();
        while (n.startsWith("__")) {
            n = n.substring(1);
        }
        if (n.startsWith("_")) {
            n = n.substring(1);
        }
        if (n.startsWith("isoc99_")) {
            n = n.substring("isoc99_".length());
        }
        if (n.startsWith("isoc23_")) {
            n = n.substring("isoc23_".length());
        }
        return n;
    }
}
