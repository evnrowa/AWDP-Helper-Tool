package org.awdp.helper.harness;
import org.awdp.helper.evidence.*;

import org.awdp.helper.*;

/**
 * DanglingSmokeHarness: Smoke test for P4 dangling pointer nullification upgrade.
 * 
 * <p>This harness validates that the enhanced stride/storage/eligibility analysis:
 * <ul>
 *   <li>Does not break existing behavior (backward compatibility)</li>
 *   <li>Correctly handles new stride values (e.g., 24, 32, sizeof(struct))</li>
 *   <li>Properly classifies storage regions</li>
 *   <li>Makes fail-closed eligibility decisions</li>
 *   <li>Provides actionable evidence in reports</li>
 * </ul>
 * 
 * <p><strong>Usage:</strong>
 * <pre>
 * ./gradlew runDanglingSmokeHarness
 * </pre>
 * 
 * <p><strong>Exit codes:</strong>
 * <ul>
 *   <li>0 - all tests passed</li>
 *   <li>1 - one or more tests failed</li>
 *   <li>2 - setup error (missing test files, etc.)</li>
 * </ul>
 */
public final class DanglingSmokeHarness {
    
    private static final String ANSI_GREEN = "\u001B[32m";
    private static final String ANSI_RED = "\u001B[31m";
    private static final String ANSI_RESET = "\u001B[0m";
    
    private int passCount = 0;
    private int failCount = 0;
    
    public static void main(String[] args) {
        System.out.println("=== AWDP Dangling Pointer Nullification Smoke Test (P4) ===\n");
        
        DanglingSmokeHarness harness = new DanglingSmokeHarness();
        
        try {
            // Case 1: Legacy behavior (scale=8, GLOBAL_ARRAY) - must be identical
            harness.testCase1_LegacyBehavior();
            
            // Case 2: Struct array (stride=24) - new capability
            harness.testCase2_StructArray();
            
            // Case 3: IMUL/SHL stride derivation - evidence check
            harness.testCase3_StrideDerivation();
            
            // Case 4: Non-constant stride - must be rejected
            harness.testCase4_NonConstantStride();
            
            // Case 5: Heap provenance - must be rejected
            harness.testCase5_HeapProvenance();
            
            // Case 6: UNKNOWN storage - must not crash
            harness.testCase6_UnknownStorage();

            // Case 7: parent slot clear suppresses child field dangling
            harness.testCase7_ParentSlotClearSuppressesField();
            
            harness.printSummary();
            
        } catch (Exception e) {
            System.err.println(ANSI_RED + "FATAL: Smoke test setup error" + ANSI_RESET);
            e.printStackTrace();
            System.exit(2);
        }
        
        System.exit(harness.failCount > 0 ? 1 : 0);
    }
    
    /**
     * Case 1: Legacy behavior regression (scale=8, GLOBAL_ARRAY).
     * Must produce identical results to pre-P4 implementation.
     */
    private void testCase1_LegacyBehavior() {
        testStart("Case 1: Legacy behavior (scale=8, GLOBAL_ARRAY)");
        
        try {
            // Create synthetic test scenario
            AddressStrideExtractor.StrideResult strideResult = 
                AddressStrideExtractor.StrideResult.constant(8, 
                    AddressStrideExtractor.StrideResult.Derivation.CONSTANT, 
                    -1, "scale from storage");
            
            StorageRegionClassifier.RegionResult regionResult = 
                StorageRegionClassifier.RegionResult.globalArray(".data", "global_ptr_array");
            
            DanglingNullificationEligibility eligibility = new DanglingNullificationEligibility();
            DanglingNullificationEligibility.EligibilityResult eligibilityResult = 
                eligibility.determineEligibility(strideResult, regionResult, false, false);
            
            // Assertions
            assertTrue("stride should be constant", strideResult.isConstant);
            assertEquals("stride should be 8", 8L, strideResult.stride);
            assertEquals("region should be GLOBAL_ARRAY", 
                StorageRegionClassifier.RegionResult.RegionType.GLOBAL_ARRAY, 
                regionResult.type);
            assertEquals("eligibility should be CONFIRMED",
                DanglingNullificationEligibility.EligibilityResult.Level.CONFIRMED,
                eligibilityResult.level);
            assertTrue("should be patchable", eligibilityResult.canPatch);
            
            testPass();
            
        } catch (AssertionError e) {
            testFail(e.getMessage());
        } catch (Exception e) {
            testFail("Unexpected exception: " + e.getMessage());
        }
    }
    
    /**
     * Case 2: Struct array (stride=24).
     * New capability: should be CONFIRMED for global/stack arrays with non-power-of-2 stride.
     */
    private void testCase2_StructArray() {
        testStart("Case 2: Struct array (stride=24)");
        
        try {
            AddressStrideExtractor.StrideResult strideResult = 
                AddressStrideExtractor.StrideResult.constant(24, 
                    AddressStrideExtractor.StrideResult.Derivation.IMUL, 
                    0x401234L, "idx * 24");
            
            StorageRegionClassifier.RegionResult regionResult = 
                StorageRegionClassifier.RegionResult.globalArray(".bss", "struct_array");
            
            DanglingNullificationEligibility eligibility = new DanglingNullificationEligibility();
            DanglingNullificationEligibility.EligibilityResult eligibilityResult = 
                eligibility.determineEligibility(strideResult, regionResult, false, false);
            
            // Assertions
            assertTrue("stride should be constant", strideResult.isConstant);
            assertEquals("stride should be 24", 24L, strideResult.stride);
            assertEquals("derivation should be IMUL",
                AddressStrideExtractor.StrideResult.Derivation.IMUL,
                strideResult.derivation);
            assertEquals("region should be GLOBAL_ARRAY",
                StorageRegionClassifier.RegionResult.RegionType.GLOBAL_ARRAY,
                regionResult.type);
            assertEquals("eligibility should be CONFIRMED",
                DanglingNullificationEligibility.EligibilityResult.Level.CONFIRMED,
                eligibilityResult.level);
            assertTrue("should be patchable", eligibilityResult.canPatch);
            
            testPass();
            
        } catch (AssertionError e) {
            testFail(e.getMessage());
        } catch (Exception e) {
            testFail("Unexpected exception: " + e.getMessage());
        }
    }
    
    /**
     * Case 3: IMUL/SHL stride derivation.
     * Evidence must show derivation source.
     */
    private void testCase3_StrideDerivation() {
        testStart("Case 3: Stride derivation evidence");
        
        try {
            // Test IMUL
            AddressStrideExtractor.StrideResult imulResult = 
                AddressStrideExtractor.StrideResult.constant(32, 
                    AddressStrideExtractor.StrideResult.Derivation.IMUL, 
                    0x40abcdL, "idx * 32");
            
            assertEquals("IMUL derivation", 
                AddressStrideExtractor.StrideResult.Derivation.IMUL,
                imulResult.derivation);
            assertTrue("stride from IMUL should be constant", imulResult.isConstant);
            assertEquals("stride should be 32", 32L, imulResult.stride);
            
            // Test SHL
            AddressStrideExtractor.StrideResult shlResult = 
                AddressStrideExtractor.StrideResult.constant(16, 
                    AddressStrideExtractor.StrideResult.Derivation.SHL, 
                    0x40beef, "idx << 4 = stride 16");
            
            assertEquals("SHL derivation",
                AddressStrideExtractor.StrideResult.Derivation.SHL,
                shlResult.derivation);
            assertTrue("stride from SHL should be constant", shlResult.isConstant);
            assertEquals("stride should be 16", 16L, shlResult.stride);
            
            testPass();
            
        } catch (AssertionError e) {
            testFail(e.getMessage());
        } catch (Exception e) {
            testFail("Unexpected exception: " + e.getMessage());
        }
    }
    
    /**
     * Case 4: Non-constant stride.
     * Must be rejected (eligibility=DROP).
     */
    private void testCase4_NonConstantStride() {
        testStart("Case 4: Non-constant stride (must reject)");
        
        try {
            AddressStrideExtractor.StrideResult strideResult = 
                AddressStrideExtractor.StrideResult.nonConstant(0x401500L, "stride from register");
            
            StorageRegionClassifier.RegionResult regionResult = 
                StorageRegionClassifier.RegionResult.globalArray(".data", "ptr_array");
            
            DanglingNullificationEligibility eligibility = new DanglingNullificationEligibility();
            DanglingNullificationEligibility.EligibilityResult eligibilityResult = 
                eligibility.determineEligibility(strideResult, regionResult, false, false);
            
            // Assertions
            assertFalse("stride should not be constant", strideResult.isConstant);
            assertEquals("eligibility should be DROP",
                DanglingNullificationEligibility.EligibilityResult.Level.DROP,
                eligibilityResult.level);
            assertFalse("should not be patchable", eligibilityResult.canPatch);
            assertTrue("reason should mention stride",
                eligibilityResult.reason.toLowerCase().contains("stride"));
            
            testPass();
            
        } catch (AssertionError e) {
            testFail(e.getMessage());
        } catch (Exception e) {
            testFail("Unexpected exception: " + e.getMessage());
        }
    }
    
    /**
     * Case 5: Heap provenance.
     * Must be rejected (not replayable after free).
     */
    private void testCase5_HeapProvenance() {
        testStart("Case 5: Heap provenance (must reject)");
        
        try {
            AddressStrideExtractor.StrideResult strideResult = 
                AddressStrideExtractor.StrideResult.constant(8, 
                    AddressStrideExtractor.StrideResult.Derivation.CONSTANT, 
                    -1, "constant scale");
            
            StorageRegionClassifier.RegionResult regionResult = 
                StorageRegionClassifier.RegionResult.heapArray("from malloc");
            
            DanglingNullificationEligibility eligibility = new DanglingNullificationEligibility();
            DanglingNullificationEligibility.EligibilityResult eligibilityResult = 
                eligibility.determineEligibility(strideResult, regionResult, false, false);
            
            // Assertions
            assertEquals("region should be HEAP_ARRAY",
                StorageRegionClassifier.RegionResult.RegionType.HEAP_ARRAY,
                regionResult.type);
            assertEquals("eligibility should be DROP",
                DanglingNullificationEligibility.EligibilityResult.Level.DROP,
                eligibilityResult.level);
            assertFalse("should not be patchable", eligibilityResult.canPatch);
            assertTrue("reason should mention heap/replayable",
                eligibilityResult.reason.toLowerCase().contains("heap") ||
                eligibilityResult.reason.toLowerCase().contains("replayable"));
            
            testPass();
            
        } catch (AssertionError e) {
            testFail(e.getMessage());
        } catch (Exception e) {
            testFail("Unexpected exception: " + e.getMessage());
        }
    }
    
    /**
     * Case 6: UNKNOWN storage.
     * Must not crash, should reject gracefully.
     */
    private void testCase6_UnknownStorage() {
        testStart("Case 6: UNKNOWN storage (graceful rejection)");
        
        try {
            AddressStrideExtractor.StrideResult strideResult = 
                AddressStrideExtractor.StrideResult.constant(4, 
                    AddressStrideExtractor.StrideResult.Derivation.CONSTANT, 
                    -1, "constant scale");
            
            StorageRegionClassifier.RegionResult regionResult = 
                StorageRegionClassifier.RegionResult.unknown("insufficient evidence");
            
            DanglingNullificationEligibility eligibility = new DanglingNullificationEligibility();
            DanglingNullificationEligibility.EligibilityResult eligibilityResult = 
                eligibility.determineEligibility(strideResult, regionResult, false, false);
            
            // Assertions
            assertEquals("region should be UNKNOWN",
                StorageRegionClassifier.RegionResult.RegionType.UNKNOWN,
                regionResult.type);
            assertEquals("eligibility should be DROP",
                DanglingNullificationEligibility.EligibilityResult.Level.DROP,
                eligibilityResult.level);
            assertFalse("should not be patchable", eligibilityResult.canPatch);
            
            testPass();
            
        } catch (AssertionError e) {
            testFail(e.getMessage());
        } catch (Exception e) {
            testFail("Unexpected exception: " + e.getMessage());
        }
    }

    /**
     * Case 7: child field freed, but the parent persistent slot is cleared.
     * This should suppress the child dangling finding by default.
     */
    private void testCase7_ParentSlotClearSuppressesField() {
        testStart("Case 7: parent slot clear suppresses child field");

        try {
            StorageLocation field = new StorageLocation(StorageLocation.Kind.FIELD, null, 8);
            boolean suppress = DanglingPointerAnalyzer.shouldSuppressByParentSlotKill(
                    field,
                    true,
                    true,
                    false);
            boolean keepOnEscape = DanglingPointerAnalyzer.shouldSuppressByParentSlotKill(
                    field,
                    true,
                    true,
                    true);

            assertTrue("field should be suppressed when parent slot is killed", suppress);
            assertFalse("escaped field should remain visible", keepOnEscape);

            testPass();

        } catch (AssertionError e) {
            testFail(e.getMessage());
        } catch (Exception e) {
            testFail("Unexpected exception: " + e.getMessage());
        }
    }
    
    // === Test framework helpers ===
    
    private void testStart(String name) {
        System.out.print("[TEST] " + name + " ... ");
    }
    
    private void testPass() {
        System.out.println(ANSI_GREEN + "PASS" + ANSI_RESET);
        passCount++;
    }
    
    private void testFail(String reason) {
        System.out.println(ANSI_RED + "FAIL" + ANSI_RESET);
        System.out.println("  Reason: " + reason);
        failCount++;
    }
    
    private void printSummary() {
        System.out.println("\n=== Smoke Test Summary ===");
        System.out.println("Total: " + (passCount + failCount));
        System.out.println(ANSI_GREEN + "Passed: " + passCount + ANSI_RESET);
        if (failCount > 0) {
            System.out.println(ANSI_RED + "Failed: " + failCount + ANSI_RESET);
        } else {
            System.out.println("Failed: 0");
        }
        
        if (failCount == 0) {
            System.out.println("\n" + ANSI_GREEN + "✓ All smoke tests passed!" + ANSI_RESET);
        } else {
            System.out.println("\n" + ANSI_RED + "✗ Some tests failed" + ANSI_RESET);
        }
    }
    
    // Simple assertion helpers
    private void assertTrue(String message, boolean condition) {
        if (!condition) {
            throw new AssertionError(message + " (expected true, got false)");
        }
    }
    
    private void assertFalse(String message, boolean condition) {
        if (condition) {
            throw new AssertionError(message + " (expected false, got true)");
        }
    }
    
    private void assertEquals(String message, Object expected, Object actual) {
        if (expected == null && actual == null) {
            return;
        }
        if (expected == null || actual == null || !expected.equals(actual)) {
            throw new AssertionError(message + " (expected: " + expected + ", got: " + actual + ")");
        }
    }
    
    private void assertEquals(String message, long expected, long actual) {
        if (expected != actual) {
            throw new AssertionError(message + " (expected: " + expected + ", got: " + actual + ")");
        }
    }
}
