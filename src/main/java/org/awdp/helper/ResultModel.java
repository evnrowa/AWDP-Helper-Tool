package org.awdp.helper;

import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.address.Address;

public class ResultModel {

    public static class ReadCheck {
        public String function;
        public String callAddress;
        public String section;
        public String targetSymbol;
        public String bufSummary;
        public String bufLocationKind; // GLOBAL / STACK / UNKNOWN
        public String bufAddr;         // 0x... if GLOBAL
        public Integer bufSize;
        public String bufSizeProof;
        public Long nbyte;
        public String nbyteProof;
        public String decision; // OVERFLOW / NO_OVERFLOW / REJECT
        public String reason;   // rejectReason or explanation
    }

    public static class Finding {
        public String type;
        public String function;
        public String freeAddress;
        public String callAddress;
        public String section;
        public StorageLocation storageLocation;
        public String targetSymbol;
        public String formatExpr;
        public String formatAddr;
        public String formatLocationKind;
        public String memBlockName;
        public String memPerms;
        public Boolean definite;
        public String reason;
        public String matchMode;
        public Integer bufSize;
        public Long writeSize;
        public String overflowReason;
        public String bufSizeProof;
        public String patchConfidence; // "safe" or "try"
        public String patchWarning;
        public String bufLocation;
        public boolean nullified;
        public boolean escaped;
        public boolean danglingSlot;
        public String risk;
        public PatchPlan patchPlan;
        public String patchRejectReason;

        public Finding(String function, Address freeAddr, String section, StorageLocation storageLocation,
                       boolean nullified, boolean escaped, boolean danglingSlot) {
            this.type = "DANGLING_POINTER";
            this.function = function;
            this.freeAddress = freeAddr != null ? "0x" + Long.toHexString(freeAddr.getOffset()) : "unknown";
            this.callAddress = this.freeAddress;
            this.section = section != null ? section : "unknown";
            this.storageLocation = storageLocation != null ? storageLocation : StorageLocation.unknown();
            this.targetSymbol = null;
            this.formatExpr = null;
            this.formatAddr = null;
            this.formatLocationKind = null;
            this.memBlockName = null;
            this.memPerms = null;
            this.definite = null;
            this.reason = null;
            this.matchMode = null;
            this.bufSize = null;
            this.bufLocation = null;
            this.nullified = nullified;
            this.escaped = escaped;
            this.danglingSlot = danglingSlot;
            this.risk = classify(this.storageLocation, nullified, escaped, danglingSlot);
            this.patchRejectReason = null;
        }

        public Finding(String function, String freeAddress, String section, StorageLocation storageLocation,
                       boolean nullified, boolean escaped, boolean danglingSlot) {
            this.type = "DANGLING_POINTER";
            this.function = function != null ? function : "unknown";
            this.freeAddress = freeAddress != null ? freeAddress : "unknown";
            this.callAddress = this.freeAddress;
            this.section = section != null ? section : "unknown";
            this.storageLocation = storageLocation != null ? storageLocation : StorageLocation.unknown();
            this.targetSymbol = null;
            this.formatExpr = null;
            this.formatAddr = null;
            this.formatLocationKind = null;
            this.memBlockName = null;
            this.memPerms = null;
            this.definite = null;
            this.reason = null;
            this.matchMode = null;
            this.bufSize = null;
            this.bufLocation = null;
            this.nullified = nullified;
            this.escaped = escaped;
            this.danglingSlot = danglingSlot;
            this.risk = classify(this.storageLocation, nullified, escaped, danglingSlot);
            this.patchRejectReason = null;
        }

        public static Finding formatString(String function,
                                           String callAddress,
                                           String section,
                                           String targetSymbol,
                                           String formatExpr,
                                           StorageLocation formatStorage) {
            return formatStringV2(function, callAddress, section, targetSymbol, formatExpr, formatStorage,
                    "PRINTF_1ARG_NON_CONST", "HIGH", null, null, null, null, null, true);
        }

        public static Finding formatStringV2(String function,
                                             String callAddress,
                                             String section,
                                             String targetSymbol,
                                             String formatExpr,
                                             StorageLocation formatStorage,
                                             String matchMode,
                                             String risk,
                                             String reason,
                                             String formatAddr,
                                             String formatLocationKind,
                                             String memBlockName,
                                             String memPerms,
                                             boolean definite) {
            Finding f = new Finding(function, callAddress, section, formatStorage, false, false, true);
            f.type = "FORMAT_STRING";
            f.freeAddress = callAddress;
            f.callAddress = callAddress;
            f.targetSymbol = targetSymbol;
            f.formatExpr = formatExpr;
            f.matchMode = matchMode;
            f.risk = (risk == null || risk.isBlank()) ? "HIGH" : risk;
            f.reason = reason;
            f.formatAddr = formatAddr;
            f.formatLocationKind = formatLocationKind;
            f.memBlockName = memBlockName;
            f.memPerms = memPerms;
            f.definite = definite;
            return f;
        }

        public static Finding overflow(String function,
                                       String callAddress,
                                       String section,
                                       String targetSymbol,
                                       String matchMode,
                                       StorageLocation bufStorage,
                                       Integer bufSize) {
            return overflowWithRisk(function, callAddress, section, targetSymbol, matchMode, bufStorage, bufSize, "HIGH");
        }

        public static Finding overflowWithRisk(String function,
                                               String callAddress,
                                               String section,
                                               String targetSymbol,
                                               String matchMode,
                                               StorageLocation bufStorage,
                                               Integer bufSize,
                                               String risk) {
            Finding f = new Finding(function, callAddress, section, bufStorage, false, false, true);
            f.type = "BUFFER_OVERFLOW";
            f.freeAddress = callAddress;
            f.callAddress = callAddress;
            f.targetSymbol = targetSymbol;
            f.matchMode = matchMode;
            f.bufSize = bufSize;
            f.writeSize = null;
            f.overflowReason = null;
            f.bufSizeProof = null;
            f.patchConfidence = null;
            f.patchWarning = null;
            f.bufLocation = bufStorage != null ? bufStorage.getKind().name() : "UNKNOWN";
            f.risk = (risk == null || risk.isBlank()) ? "HIGH" : risk;
            return f;
        }

        public static Finding stackOverflow(String function,
                                            String callAddress,
                                            String section,
                                            String targetSymbol,
                                            String matchMode,
                                            StorageLocation bufStorage,
                                            Integer bufSize) {
            Finding f = overflow(function, callAddress, section, targetSymbol, matchMode, bufStorage, bufSize);
            f.type = "STACK_OVERFLOW";
            return f;
        }

        private String classify(StorageLocation loc, boolean nul, boolean esc, boolean dangling) {
            if (loc == null) {
                loc = StorageLocation.unknown();
            }
            if (dangling) {
                return loc.getKind() == StorageLocation.Kind.STACK ? "MEDIUM" : "HIGH";
            }
            if (nul && !esc) {
                return "LOW";
            }
            if (loc.getKind() == StorageLocation.Kind.STACK && !esc) {
                return "MEDIUM";
            }
            return "HIGH";
        }
    }

    private final List<Finding> findings = new ArrayList<>();
    private final List<ReadCheck> readChecks = new ArrayList<>();

    public void addFinding(Finding f) {
        findings.add(f);
    }

    public List<Finding> getFindings() {
        return findings;
    }

    public void addReadCheck(ReadCheck c) {
        if (c != null) {
            readChecks.add(c);
        }
    }

    public List<ReadCheck> getReadChecks() {
        return readChecks;
    }
}
