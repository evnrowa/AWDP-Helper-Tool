package org.awdp.helper;
import org.awdp.helper.evidence.*;
import org.awdp.helper.analysis.heap.PointeeFieldAccessResolver;
import org.awdp.helper.runtime.debug.DebugGate;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.TaskMonitor;
import org.awdp.helper.types.ApiKind;
import org.awdp.helper.types.LenGuardSemantics;
import org.awdp.helper.types.NullWriteKind;
import org.awdp.helper.types.NullWriteSource;
import org.awdp.helper.types.ProofResult;

import java.util.*;

/**
 * HeapRegistryRoleAnalyzer: derives heap-management roles (ALLOC/EDIT/SHOW/DELETE)
 * using HeapRegistry + shallow def-use only.
 *
 * <p>NOTE:
 * These facts are analysis-only.
 * They must NOT affect legacy detectors, reports, or smoke harness outputs.
 */
public final class HeapRegistryRoleAnalyzer {

	public static final class HeapRoleSelfCheck {
		public final boolean ok;
		public final List<String> warnings;

		HeapRoleSelfCheck(boolean ok, List<String> warnings) {
			this.ok = ok;
			this.warnings = warnings != null ? warnings : List.of();
		}
	}

	public static final class Result {
		public final List<CallsiteFact> callsiteFacts;
		public final List<FunctionRoleFacts> functionRoleFacts;
		public final List<NonRegistryWriteHit> nonRegistryWriteHits;
		public final HeapRoleSelfCheck selfCheck;

		Result(List<CallsiteFact> callsiteFacts,
		       List<FunctionRoleFacts> functionRoleFacts,
		       List<NonRegistryWriteHit> nonRegistryWriteHits,
		       HeapRoleSelfCheck selfCheck) {
			this.callsiteFacts = callsiteFacts != null ? callsiteFacts : List.of();
			this.functionRoleFacts = functionRoleFacts != null ? functionRoleFacts : List.of();
			this.nonRegistryWriteHits = nonRegistryWriteHits != null ? nonRegistryWriteHits : List.of();
			this.selfCheck = selfCheck;
		}
	}

	private final Program program;
	private final List<HeapRegistry> registries;
	private final CallsiteClassifier classifier;
	private final InputWrapperResolver inputWrapperResolver;
	private final ParamUserControlUtil paramUserControlUtil;
	private final PointeeFieldAccessResolver pointeeFieldResolver;

	public HeapRegistryRoleAnalyzer(Program program, List<HeapRegistry> registries) {
		this.program = program;
		this.registries = registries != null ? registries : List.of();
		this.classifier = new CallsiteClassifier(program);
		this.inputWrapperResolver = program != null ? new InputWrapperResolver(program) : null;
		this.paramUserControlUtil = program != null ? new ParamUserControlUtil(program, this.inputWrapperResolver) : null;
		this.pointeeFieldResolver = program != null ? new PointeeFieldAccessResolver(program) : null;
	}

	public Result analyzeAll() {
		if (program == null || registries.isEmpty()) {
			return new Result(List.of(), List.of(), List.of(), new HeapRoleSelfCheck(true, List.of()));
		}

		List<CallsiteFact> allCallsites = new ArrayList<>();
		List<FunctionRoleFacts> allFacts = new ArrayList<>();
		List<NonRegistryWriteHit> allNonRegistryHits = new ArrayList<>();
		List<String> warnings = new ArrayList<>();

		DecompInterface decomp = null;
		try {
			decomp = FunctionUtils.newDecompInterface(program);
			for (Function f : program.getFunctionManager().getFunctions(true)) {
				HighFunction hf = FunctionUtils.getHighFunction(decomp, f, TaskMonitor.DUMMY);
				if (hf == null) {
					continue;
				}

				List<CallsiteFact> callsites = classifier.classify(f, hf);
				allCallsites.addAll(callsites);

				FunctionRoleFacts fr = analyzeFunction(f, hf, callsites, allNonRegistryHits);
				if (fr != null && !fr.hits.isEmpty()) {
					// CFG sanity check is analysis-only.
					ControlFlowAnalyzer.ControlFlowSanityCheck sc = ControlFlowAnalyzer.checkHeapRoleLoopConsistency(fr);
					if (sc != null && !sc.isConsistent) {
						warnings.add("[CFG] " + (f != null ? f.getName() : "<null>") + ": " + sc.reason);
					}
					allFacts.add(fr);
				} else if (fr != null && !fr.roles.isEmpty() && fr.hits.isEmpty()) {
					warnings.add("[Role] " + (f != null ? f.getName() : "<null>") + ": roles non-empty but hits empty");
					allFacts.add(fr);
				}
			}
		} catch (Exception e) {
			warnings.add("[Analyzer] exception: " + e.getMessage());
		} finally {
			if (decomp != null) {
				decomp.dispose();
			}
			if (paramUserControlUtil != null) {
				paramUserControlUtil.close();
			}
		}

		// debug-only self-check prints (stderr-only, DebugGate-gated)
		HeapRoleSelfCheck self = runSelfCheck(allFacts, warnings);
		if (DebugGate.enabled("heap.facts")) {
			for (String w : self.warnings) {
				DebugGate.logf("heap.facts", "selfcheck %s", w);
			}
		}

		return new Result(allCallsites, allFacts, allNonRegistryHits, self);
	}

	private FunctionRoleFacts analyzeFunction(Function fn,
	                                          HighFunction hf,
	                                          List<CallsiteFact> callsites,
	                                          List<NonRegistryWriteHit> nonRegistryHits) {
		FunctionRoleFacts out = new FunctionRoleFacts(fn);
		if (fn == null || hf == null || registries.isEmpty() || callsites == null) {
			return out;
		}

		final boolean dbg = DebugGate.enabled("heap.facts");
		final boolean dbgNonReg = DebugGate.enabled("heap.nonreg");
		IdxInputTracker idxInput = new IdxInputTracker(program, fn, hf, inputWrapperResolver);

		// 0) Non-registry alloc -> write (facts-only, same function)
		if (nonRegistryHits != null && callsites != null && !callsites.isEmpty()) {
			for (CallsiteFact cs : callsites) {
				if (cs == null) {
					continue;
				}
				ResolvedWrite rw = resolveWriteMem(cs);
				WriteMemArgs wa = rw != null ? rw.args : null;
				CanonicalApi writeApi = rw != null ? rw.api : cs.canonicalApi;
				if ((wa == null || wa.dst == null || wa.len == null) && cs.canonicalApi == CanonicalApi.STRCPY) {
					ResolvedWrite inferred = resolveStrcpyWrite(hf, callsites, cs);
					if (inferred != null) {
						rw = inferred;
						wa = inferred.args;
						writeApi = inferred.api;
					}
				}
				if (rw != null) {
					rw = applyInlineReadRetNullWrite(hf, cs, rw);
					wa = rw.args;
					writeApi = rw.api;
				}
				if (dbgNonReg) {
					DebugGate.logf("heap.nonreg",
							"callsite=%s canon=%s kind=%s write=%s",
							cs.callsite,
							cs.canonicalApi,
							cs.kind,
							wa != null && wa.dst != null && wa.len != null);
				}
				if (wa == null || wa.dst == null || wa.len == null) {
					continue;
				}
				DerefMatch regMatch = DerefMatch.match(program, fn, wa.dst, registries, 2, 2);
				if (regMatch != null) {
					if (dbgNonReg) {
						DebugGate.logf("heap.nonreg",
								"skip registry write at %s registry=%s",
								cs.callsite,
								regMatch.registry != null ? regMatch.registry.baseName : "unknown");
					}
					continue;
				}
				Varnode uDst = VarnodeFlowUtil.unwrapTransparent(wa.dst, 2);
				for (CallsiteFact acs : callsites) {
					if (acs == null || acs.kind != ApiKind.ALLOC) {
						continue;
					}
					if (dbgNonReg) {
						DebugGate.logf("heap.nonreg",
								"alloc candidate callsite=%s ret=%s",
								acs.callsite,
								acs.ret);
					}
					if (acs.ret == null) {
						if (dbgNonReg) {
							DebugGate.logf("heap.nonreg",
									"alloc skip: missing ret callsite=%s raw=%s",
									acs.callsite,
									acs.rawSymbol);
						}
						continue;
					}
					Varnode uRet = VarnodeFlowUtil.unwrapTransparent(acs.ret, 2);
					if (uDst == null || uRet == null) {
						continue;
					}
					boolean flows = VarnodeFlowUtil.flowsFrom(uDst, uRet, 4);
					boolean stackFlow = !flows && stackVarPointsToAlloc(hf, wa.dst, acs.ret);
					if (dbgNonReg) {
						DebugGate.logf("heap.nonreg",
								"alloc->write check flows=%s stackFlow=%s",
								flows,
								stackFlow);
						DebugGate.logf("heap.nonreg",
								"alloc->write uDst=%s uRet=%s",
								uDst,
								uRet);
					}
					if (!flows && !stackFlow) {
						continue;
					}
					Varnode sizeExpr = allocSizeExpr(acs);
					Varnode lenExpr = normalizeLenForObn(hf, wa.len);
					InputTaintResult lenInput = idxInput != null ? idxInput.trace(lenExpr, 2) : null;
					InputTaintResult sizeInput = idxInput != null ? idxInput.trace(sizeExpr, 2) : null;
					boolean sizeGuard = hasNonZeroSizeGuard(hf, sizeExpr);
					if (cs.wrapperLenGuardSemantics == LenGuardSemantics.EXCLUDES_ZERO) {
						sizeGuard = true;
					} else if (!sizeGuard && inputWrapperResolver != null) {
						Function targetFn = resolveTargetFunction(program, cs);
						if (targetFn != null && inputWrapperResolver.isInputWrapperCandidate(targetFn)) {
							int nParams = targetFn.getParameterCount();
							int lenIdx = cs.wrapperLenParamIndex != null ? cs.wrapperLenParamIndex : (nParams >= 2 ? 1 : 0);
							if (inputWrapperResolver.hasNonZeroLenGuard(targetFn, lenIdx)) {
								sizeGuard = true;
							}
						}
					}
					if (dbgNonReg) {
						DebugGate.logf("heap.nonreg",
								"match alloc->write fn=%s alloc=%s lenCtl=%s sizeCtl=%s guard=%s",
								fn.getName(),
								acs.callsite,
								lenInput != null && lenInput.userControlled,
								sizeInput != null && sizeInput.userControlled,
								sizeGuard);
						DebugGate.logf("heap.nonreg", "nullWriteKind=%s", rw.nullWriteKind);
						DebugGate.logf("heap.nonreg", "nullWriteSource=%s", rw.nullWriteSource);
						DebugGate.logf("heap.nonreg",
								"lenExpr=%s sizeExpr=%s",
								wa.len,
								sizeExpr);
						PcodeOp lenDef = wa.len != null ? wa.len.getDef() : null;
						DebugGate.logf("heap.nonreg",
								"lenDef=%s",
								lenDef != null ? PcodeOp.getMnemonic(lenDef.getOpcode()) : "null");
						if (lenDef != null) {
							String in0 = lenDef.getNumInputs() > 0 ? String.valueOf(lenDef.getInput(0)) : "null";
							String in1 = lenDef.getNumInputs() > 1 ? String.valueOf(lenDef.getInput(1)) : "null";
							DebugGate.logf("heap.nonreg",
									"lenDef.in0=%s in1=%s",
									in0,
									in1);
						}
						PcodeOp dstDef = wa.dst != null ? wa.dst.getDef() : null;
						DebugGate.logf("heap.nonreg",
								"dstDef=%s",
								dstDef != null ? PcodeOp.getMnemonic(dstDef.getOpcode()) : "null");
						if (dstDef != null) {
							String in0 = dstDef.getNumInputs() > 0 ? String.valueOf(dstDef.getInput(0)) : "null";
							String in1 = dstDef.getNumInputs() > 1 ? String.valueOf(dstDef.getInput(1)) : "null";
							DebugGate.logf("heap.nonreg",
									"dstDef.in0=%s in1=%s",
									in0,
									in1);
						}
					}
					nonRegistryHits.add(new NonRegistryWriteHit(
							fn,
							wa.dst,
							lenExpr,
							sizeExpr,
							lenInput != null && lenInput.userControlled,
							lenInput != null ? lenInput.source : null,
							sizeInput != null && sizeInput.userControlled,
							sizeInput != null ? sizeInput.source : null,
							sizeGuard,
							writeApi,
							rw.nullWriteKind,
							rw.nullWriteSource,
							rw.nullWriteProof,
							rw.nullWriteQuality,
							cs.controlFlow,
							EvidenceQuality.strong(),
							cs.callsite));
					break;
				}
			}
		}

		// 1) ALLOC role: alloc return flows into STORE to HeapRegistry entry.
		for (CallsiteFact cs : callsites) {
			if (cs == null || cs.kind != ApiKind.ALLOC || cs.ret == null) {
				continue;
			}
			Varnode sizeExpr = allocSizeExpr(cs);
			int storesWithFlow = 0;
			int storesParsedRegistry = 0;

			Iterator<PcodeOpAST> it = hf.getPcodeOps();
			while (it != null && it.hasNext()) {
				PcodeOpAST op = it.next();
				if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
					continue;
				}
				Varnode addrVn = op.getInput(1);
				Varnode valVn = op.getInput(2);

				if (!VarnodeFlowUtil.flowsFrom(VarnodeFlowUtil.unwrapTransparent(valVn, 2), cs.ret, 2)) {
					continue;
				}
				storesWithFlow++;

				RegistryAccess acc = RegistryAccess.parse(program, fn, addrVn, registries);
				if (acc == null) {
					if (dbg) {
						ParsedAddress pa = ParsedAddress.parse(program, addrVn, 12);
						GlobalBase gb = pa != null ? GlobalBase.resolve(program, pa.baseExpr, 12) : null;
						DebugGate.logf(
								"heap.facts",
								"alloc-store-parse-fail fn=%s call@%s store@%s addr=%s parsed=%s base=%s regs=%s",
								fn.getName(),
								cs.callsite,
								op.getSeqnum() != null ? op.getSeqnum().getTarget() : "<unknown>",
								fmtVn(addrVn),
								fmtParsedAddress(pa),
								fmtGlobalBase(gb),
								fmtRegistries(registries));
					}
					continue;
				}
				storesParsedRegistry++;
				IndexOrigin idxOrigin = analyzeIdxOrigin(fn, hf, acc.idxExpr, 4, idxInput, paramUserControlUtil);
				IndexTransform idxTransform = VarnodeFlowUtil.analyzeIndexTransform(acc.idxExpr, 2);
				EvidenceQuality eq = EvidenceQuality.strong();
				InputTaintResult sizeInput = idxInput != null ? idxInput.trace(sizeExpr, 2) : null;
				boolean sizeUser = sizeInput != null && sizeInput.userControlled;
				String sizeSource = sizeInput != null ? sizeInput.source : null;
				long ptrWriteOffset = normalizeDescriptorPtrOffset(acc.registry, acc.offsetWithinEntry);
				out.add(new FunctionRoleFacts.AllocHit(acc.registry, acc.idxExpr, idxOrigin, idxTransform, cs.controlFlow, eq,
						ptrWriteOffset, sizeExpr, sizeUser, sizeSource, cs.callsite));
			}
			if (dbg && storesWithFlow == 0) {
				DebugGate.logf("heap.facts", "alloc-miss fn=%s call@%s api=%s: no STORE value flows from ret", fn.getName(), cs.callsite, cs.rawSymbol);
			} else if (dbg && storesWithFlow > 0 && storesParsedRegistry == 0) {
				DebugGate.logf("heap.facts", "alloc-miss fn=%s call@%s api=%s: STORE flow found (%d) but none parsed as registry", fn.getName(), cs.callsite, cs.rawSymbol, storesWithFlow);
			}
		}

		// 2) EDIT/SHOW/DELETE roles: deref from registry to pointer arg.
		for (CallsiteFact cs : callsites) {
			if (cs == null) {
				continue;
			}

			ResolvedWrite rw = resolveWriteMem(cs);
			rw = applyInlineReadRetNullWrite(hf, cs, rw);
			if (rw != null) {
				WriteMemArgs wa = rw.args;
				if (wa != null && wa.dst != null) {
					DerefMatch m = DerefMatch.match(program, fn, wa.dst, registries, 2, 2);
					if (m == null) {
						m = matchPointeeFieldDeref(fn, wa.dst);
					}
					if (dbg && m == null) {
						DebugGate.logf("heap.facts", "write-miss fn=%s call@%s api=%s: dst did not match registry deref", fn.getName(), cs.callsite, cs.rawSymbol);
						debugExplainDerefMiss(fn, cs, wa.dst, registries);
					}
					if (m != null) {
						IndexOrigin idxOrigin = analyzeIdxOrigin(fn, hf, m.idxExpr, 4, idxInput, paramUserControlUtil);
						IndexTransform idxTransform = VarnodeFlowUtil.analyzeIndexTransform(m.idxExpr, 2);
						InputTaintResult lenInput = idxInput != null ? idxInput.trace(wa.len, 2) : null;
						boolean lenUser = lenInput != null && lenInput.userControlled;
						String lenSource = lenInput != null ? lenInput.source : null;
						var ptrField = pointeeFieldResolver != null ? pointeeFieldResolver.resolvePtrField(fn, m.registry, wa.dst) : null;
						long dstFieldOffset = ptrField != null ? ptrField.fieldOffset : -1;
						FunctionRoleFacts.AllocLenRelation allocLenRelation =
								classifyFreshAllocInitWrite(fn, hf, wa.dst, wa.len, m.registry, cs.callsite, callsites);
						boolean freshAllocInitLike = allocLenRelation != FunctionRoleFacts.AllocLenRelation.NONE;
						out.add(new FunctionRoleFacts.EditHit(m.registry, m.idxExpr, idxOrigin, idxTransform, cs.controlFlow, m.quality,
								wa.dst, dstFieldOffset, wa.len, rw.api, rw.nullWriteKind, rw.nullWriteSource, rw.nullWriteProof, rw.nullWriteQuality,
								m.derefLevel, lenUser, lenSource, freshAllocInitLike, allocLenRelation, cs.wrapperLenNonZeroGuarded, cs.wrapperLenGuardSemantics, cs.callsite));
					}
				}
			}

			if (cs.kind == ApiKind.OUTPUT) {
				for (Varnode src : OutputArgs.sources(cs)) {
					if (src == null) {
						continue;
					}
					DerefMatch m = DerefMatch.match(program, fn, src, registries, 2, 2);
					if (m == null) {
						m = matchPointeeFieldDeref(fn, src);
					}
					if (m != null) {
						IndexOrigin idxOrigin = analyzeIdxOrigin(fn, hf, m.idxExpr, 4, idxInput, paramUserControlUtil);
						IndexTransform idxTransform = VarnodeFlowUtil.analyzeIndexTransform(m.idxExpr, 2);
						Varnode len = OutputArgs.length(cs);
						out.add(new FunctionRoleFacts.ShowHit(m.registry, m.idxExpr, idxOrigin, idxTransform, cs.controlFlow, m.quality,
								src, len, cs.canonicalApi, m.derefLevel, cs.callsite));
						break;
					}
				}
			}

			if (cs.kind == ApiKind.FREE) {
				Varnode p = cs.args.size() >= 1 ? cs.args.get(0) : null;
				if (p != null) {
					DerefMatch m = DerefMatch.match(program, fn, p, registries, 2, 2);
					if (m != null) {
						IndexOrigin idxOrigin = analyzeIdxOrigin(fn, hf, m.idxExpr, 4, idxInput, paramUserControlUtil);
						IndexTransform idxTransform = VarnodeFlowUtil.analyzeIndexTransform(m.idxExpr, 2);
						out.add(new FunctionRoleFacts.DeleteHit(m.registry, m.idxExpr, idxOrigin, idxTransform, cs.controlFlow, m.quality, p, cs.callsite));
					}
				}
			}
		}

		return out;
	}

	private FunctionRoleFacts.AllocLenRelation classifyFreshAllocInitWrite(Function fn,
	                                                                      HighFunction hf,
	                                                                      Varnode dst,
	                                                                      Varnode len,
	                                                                      HeapRegistry registry,
	                                                                      Address writeCallsite,
	                                                                      List<CallsiteFact> callsites) {
		if (fn == null || dst == null || len == null || registry == null || writeCallsite == null ||
				callsites == null || callsites.isEmpty() || pointeeFieldResolver == null || hf == null) {
			return FunctionRoleFacts.AllocLenRelation.NONE;
		}
		var ptrField = pointeeFieldResolver.resolvePtrField(fn, registry, dst);
		if (ptrField == null || ptrField.idxExpr == null || ptrField.fieldOffset < 0) {
			return FunctionRoleFacts.AllocLenRelation.NONE;
		}
		for (CallsiteFact cs : callsites) {
			if (cs == null || cs.kind != ApiKind.ALLOC || cs.callsite == null || cs.callsite.compareTo(writeCallsite) > 0) {
				continue;
			}
			if (cs.ret == null || !allocStoredIntoSamePointeeField(fn, hf, registry, ptrField, cs.ret, cs.callsite, writeCallsite)) {
				continue;
			}
			Varnode sizeExpr = allocSizeExpr(cs);
			FunctionRoleFacts.AllocLenRelation rel = classifyAllocLenRelation(len, sizeExpr);
			if (rel == FunctionRoleFacts.AllocLenRelation.NONE) {
				continue;
			}
			return rel;
		}
		return FunctionRoleFacts.AllocLenRelation.NONE;
	}

	private boolean allocStoredIntoSamePointeeField(Function fn,
	                                                HighFunction hf,
	                                                HeapRegistry registry,
	                                                PointeeFieldAccessResolver.ResolvedFieldAccess ptrField,
	                                                Varnode allocRet,
	                                                Address allocCallsite,
	                                                Address writeCallsite) {
		if (fn == null || hf == null || registry == null || ptrField == null || allocRet == null ||
				allocCallsite == null || writeCallsite == null || pointeeFieldResolver == null) {
			return false;
		}
		Iterator<PcodeOpAST> it = hf.getPcodeOps();
		while (it != null && it.hasNext()) {
			PcodeOpAST op = it.next();
			if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
				continue;
			}
			Address at = op.getSeqnum() != null ? op.getSeqnum().getTarget() : null;
			if (at == null || at.compareTo(allocCallsite) < 0 || at.compareTo(writeCallsite) > 0) {
				continue;
			}
			Varnode valVn = op.getInput(2);
			if (!VarnodeFlowUtil.flowsFrom(VarnodeFlowUtil.unwrapTransparent(valVn, 2), allocRet, 2)) {
				continue;
			}
			var storedField = pointeeFieldResolver.resolveFieldStoreAddress(fn, registry, op.getInput(1));
			if (storedField == null || storedField.idxExpr == null || storedField.fieldOffset != ptrField.fieldOffset) {
				continue;
			}
			if (relatedValue(storedField.idxExpr, ptrField.idxExpr)) {
				return true;
			}
		}
		return false;
	}

	private static boolean relatedValue(Varnode a, Varnode b) {
		if (a == null || b == null) {
			return false;
		}
		Varnode ua = VarnodeFlowUtil.unwrapTransparent(a, 4);
		Varnode ub = VarnodeFlowUtil.unwrapTransparent(b, 4);
		if (ua == null) {
			ua = a;
		}
		if (ub == null) {
			ub = b;
		}
		HighVariable ha = ua.getHigh();
		HighVariable hb = ub.getHigh();
		if (ha != null && hb != null && ha.equals(hb)) {
			return true;
		}
		return ua.equals(ub) ||
				VarnodeFlowUtil.flowsFrom(ua, ub, 4) ||
				VarnodeFlowUtil.flowsFrom(ub, ua, 4);
	}

	private static FunctionRoleFacts.AllocLenRelation classifyAllocLenRelation(Varnode lenExpr, Varnode sizeExpr) {
		if (lenExpr == null || sizeExpr == null) {
			return FunctionRoleFacts.AllocLenRelation.NONE;
		}
		if (relatedValue(lenExpr, sizeExpr)) {
			return FunctionRoleFacts.AllocLenRelation.EXACT;
		}
		Varnode uLen = VarnodeFlowUtil.unwrapTransparent(lenExpr, 4);
		if (uLen == null) {
			uLen = lenExpr;
		}
		PcodeOp def = uLen.getDef();
		if (def == null || def.getNumInputs() < 2) {
			return FunctionRoleFacts.AllocLenRelation.NONE;
		}
		Varnode in0 = VarnodeFlowUtil.unwrapTransparent(def.getInput(0), 4);
		Varnode in1 = VarnodeFlowUtil.unwrapTransparent(def.getInput(1), 4);
		if (in0 == null) {
			in0 = def.getInput(0);
		}
		if (in1 == null) {
			in1 = def.getInput(1);
		}
		switch (def.getOpcode()) {
			case PcodeOp.INT_SUB -> {
				if (relatedValue(in0, sizeExpr) && in1 != null && in1.isConstant()) {
					long c = in1.getOffset();
					if (c > 0) {
						return FunctionRoleFacts.AllocLenRelation.MINUS_CONST;
					}
				}
			}
			case PcodeOp.INT_ADD -> {
				if (relatedValue(in0, sizeExpr) && in1 != null && in1.isConstant()) {
					long c = in1.getOffset();
					if (c > 0) {
						return FunctionRoleFacts.AllocLenRelation.PLUS_CONST;
					}
					if (c < 0) {
						return FunctionRoleFacts.AllocLenRelation.MINUS_CONST;
					}
				}
				if (relatedValue(in1, sizeExpr) && in0 != null && in0.isConstant()) {
					long c = in0.getOffset();
					if (c > 0) {
						return FunctionRoleFacts.AllocLenRelation.PLUS_CONST;
					}
					if (c < 0) {
						return FunctionRoleFacts.AllocLenRelation.MINUS_CONST;
					}
				}
			}
		}
		if (VarnodeFlowUtil.flowsFrom(uLen, sizeExpr, 4) || VarnodeFlowUtil.flowsFrom(sizeExpr, uLen, 4)) {
			return FunctionRoleFacts.AllocLenRelation.UNKNOWN;
		}
		return FunctionRoleFacts.AllocLenRelation.NONE;
	}

	private static IndexOrigin analyzeIdxOrigin(Function fn,
	                                           HighFunction hf,
	                                           Varnode idxExpr,
	                                           int maxDepth,
	                                           IdxInputTracker tracker,
	                                           ParamUserControlUtil paramUserControlUtil) {
		IndexOrigin base = VarnodeFlowUtil.analyzeIndexOrigin(idxExpr, maxDepth);
		InputTaintResult input = tracker != null ? tracker.trace(idxExpr, maxDepth) : null;
		if (input != null && input.userControlled) {
			return base.withInput(input.source);
		}
		if (base != null && base.fromParameter && !base.fromInput && base.paramIndex != null &&
				paramUserControlUtil != null && fn != null &&
				paramUserControlUtil.isUserControlled(fn, base.paramIndex)) {
			return base.withInput("param_callchain_input");
		}
		return base;
	}

	private static final class InputTaintResult {
		final boolean userControlled;
		final String source;

		InputTaintResult(boolean userControlled, String source) {
			this.userControlled = userControlled;
			this.source = source;
		}

		static InputTaintResult none() {
			return new InputTaintResult(false, null);
		}

		static InputTaintResult hit(String source) {
			return new InputTaintResult(true, source);
		}
	}

	private static final class IdxInputTracker {
		private final Program program;
		private final Function function;
		private final HighFunction highFunction;
		private final PointerSliceAnalyzer sliceAnalyzer;
		private final StackLayout layout;
		private final Set<Long> taintedStackObjectStarts = new HashSet<>();
		private final Set<Long> taintedScalarStackOffsets = new HashSet<>();
		private final InputWrapperResolver wrapperResolver;
		private final boolean dbgNonReg;

		IdxInputTracker(Program program, Function function, HighFunction highFunction, InputWrapperResolver wrapperResolver) {
			this.program = program;
			this.function = function;
			this.highFunction = highFunction;
			this.sliceAnalyzer = new PointerSliceAnalyzer(program);
			this.layout = StackLayout.fromHighFunction(program, function, highFunction);
			this.wrapperResolver = wrapperResolver;
			this.dbgNonReg = DebugGate.enabled("heap.nonreg");
			buildTaintedLocals();
		}

		private void buildTaintedLocals() {
			if (highFunction == null) {
				return;
			}
			Iterator<PcodeOpAST> it = highFunction.getPcodeOps();
			while (it != null && it.hasNext()) {
				PcodeOpAST op = it.next();
				if (op == null || op.getOpcode() != PcodeOp.CALL) {
					continue;
				}
				String callee = resolveCallName(program, op);
				ScanfFormatParserBridge.Analysis scanfAnalysis = analyzeScalarScanf(op, callee);
				List<Integer> bufArgs = null;
				if (callee != null && InputSourceUtil.isInputSourceCallName(callee)) {
					bufArgs = InputSourceUtil.inputBufferArgIndices(op, callee);
				} else if (wrapperResolver != null) {
					Function targetFn = resolveTargetFunction(program, op);
					InputWrapperResolver.WrapperInfo wi = targetFn != null ? wrapperResolver.resolve(targetFn) : null;
					if (wi != null && wi.bufParamIndex != null) {
						bufArgs = List.of(wi.bufParamIndex + 1);
					}
				}
				if (bufArgs == null) {
					continue;
				}
				for (Integer idx : bufArgs) {
					if (idx == null || op.getNumInputs() <= idx) {
						continue;
					}
					Varnode buf = op.getInput(idx);
					StorageLocation loc = resolveInputStorage(op, buf);
					if (loc != null && loc.getKind() == StorageLocation.Kind.STACK) {
						long off = loc.getStackOffSigned();
						StackObject local = layout.resolveLocalByStart(off);
						if (local != null) {
							taintedStackObjectStarts.add(local.stackOffset);
						}
						if (scanfAnalysis != null && scanfAnalysis.kind == ScanfFormatParserBridge.Kind.SCALAR_SINGLE) {
							taintedScalarStackOffsets.add(off);
						}
					}
				}
			}
		}

		InputTaintResult trace(Varnode start, int maxDepth) {
			if (start == null) {
				return InputTaintResult.none();
			}
			Set<Varnode> seen = new HashSet<>();
			return traceRec(start, maxDepth, seen);
		}

		private InputTaintResult traceRec(Varnode cur, int depth, Set<Varnode> seen) {
			if (cur == null || depth < 0 || !seen.add(cur)) {
				return InputTaintResult.none();
			}
			if (cur.isConstant()) {
				return InputTaintResult.none();
			}
			StorageLocation directLoc = sliceAnalyzer.resolveStorage(cur);
			if (directLoc != null && directLoc.getKind() == StorageLocation.Kind.STACK) {
				StackObject local = layout.resolveLocalByStart(directLoc.getStackOffSigned());
				if (dbgNonReg) {
					DebugGate.logf("heap.nonreg",
							"trace direct stack off=%d localStart=%s tainted=%s",
							directLoc.getStackOffSigned(),
							local != null ? Long.toString(local.stackOffset) : "null",
							local != null && taintedStackObjectStarts.contains(local.stackOffset));
				}
				if (local != null && taintedStackObjectStarts.contains(local.stackOffset)) {
					return InputTaintResult.hit("input_mem");
				}
				if (taintedScalarStackOffsets.contains(directLoc.getStackOffSigned())) {
					return InputTaintResult.hit("input_scalar_mem");
				}
			}
			PcodeOp def = cur.getDef();
			if (def == null) {
				return InputTaintResult.none();
			}

			if (def.getOpcode() == PcodeOp.CALL && def instanceof PcodeOpAST callOp) {
				if (def.getOutput() != null && def.getOutput().equals(cur)) {
					String callee = resolveCallName(program, callOp);
					if (callee != null && InputSourceUtil.isInputSourceCallName(callee)) {
						return InputTaintResult.hit(callee);
					}
					if (wrapperResolver != null) {
						Function targetFn = resolveTargetFunction(program, callOp);
						if (targetFn != null && wrapperResolver.isInputWrapperCandidate(targetFn)) {
							if (targetFn.getParameterCount() == 0) {
								return InputTaintResult.hit("input_scalar");
							}
						}
					}
				}
			}

			if (def.getOpcode() == PcodeOp.LOAD && def.getNumInputs() >= 2) {
				Varnode addr = def.getInput(1);
				StorageLocation loc = sliceAnalyzer.identifyLocationFromAddress(addr, def);
				if (loc != null && loc.getKind() == StorageLocation.Kind.STACK) {
					StackObject local = layout.resolveLocalByStart(loc.getStackOffSigned());
					if (dbgNonReg) {
						DebugGate.logf("heap.nonreg",
								"trace load stack off=%d localStart=%s tainted=%s",
								loc.getStackOffSigned(),
								local != null ? Long.toString(local.stackOffset) : "null",
								local != null && taintedStackObjectStarts.contains(local.stackOffset));
					}
					if (local != null && taintedStackObjectStarts.contains(local.stackOffset)) {
						return InputTaintResult.hit("input_mem");
					}
					if (taintedScalarStackOffsets.contains(loc.getStackOffSigned())) {
						return InputTaintResult.hit("input_scalar_mem");
					}
				}
			}

			int opc = def.getOpcode();
			switch (opc) {
				case PcodeOp.COPY:
				case PcodeOp.CAST:
				case PcodeOp.INT_ZEXT:
				case PcodeOp.INT_SEXT:
				case PcodeOp.SUBPIECE:
					return traceRec(def.getInput(0), depth - 1, seen);
				case PcodeOp.INT_ADD:
				case PcodeOp.INT_SUB:
				case PcodeOp.INT_AND:
				case PcodeOp.INT_LEFT:
				case PcodeOp.INT_MULT:
				case PcodeOp.MULTIEQUAL: {
					for (int i = 0; i < def.getNumInputs(); i++) {
						InputTaintResult sub = traceRec(def.getInput(i), depth - 1, seen);
						if (sub.userControlled) {
							return sub;
						}
					}
					return InputTaintResult.none();
				}
				default:
					return InputTaintResult.none();
			}
		}

		private StorageLocation resolveInputStorage(PcodeOpAST op, Varnode arg) {
			if (arg == null) {
				return null;
			}
			StorageLocation loc = sliceAnalyzer.resolveStorage(arg, op);
			if (loc != null && loc.getKind() == StorageLocation.Kind.STACK) {
				return loc;
			}
			return sliceAnalyzer.identifyLocationFromAddress(arg, op);
		}

		private ScanfFormatParserBridge.Analysis analyzeScalarScanf(PcodeOpAST op, String callee) {
			if (op == null || callee == null || !InputSourceUtil.isScanfFamilyCallName(callee) || op.getNumInputs() < 2) {
				return null;
			}
			try {
				return ScanfFormatParserBridge.analyzeConstFormat(program, op.getInput(1));
			} catch (Exception ignored) {
				return null;
			}
		}
	}

	private static String resolveCallName(Program program, PcodeOpAST callOp) {
		if (program == null || callOp == null || callOp.getNumInputs() < 1) {
			return null;
		}
		Varnode t = callOp.getInput(0);
		Address a = t != null ? t.getAddress() : null;
		if (a == null) {
			return null;
		}
		Function callee = program.getFunctionManager().getFunctionAt(a);
		if (callee == null || callee.getName() == null) {
			return null;
		}
		return callee.getName().toLowerCase();
	}

	private static Function resolveTargetFunction(Program program, PcodeOpAST callOp) {
		if (program == null || callOp == null || callOp.getNumInputs() < 1) {
			return null;
		}
		Varnode t = callOp.getInput(0);
		Address a = t != null ? t.getAddress() : null;
		if (a == null) {
			return null;
		}
		return program.getFunctionManager().getFunctionAt(a);
	}

	private static Varnode allocSizeExpr(CallsiteFact cs) {
		if (cs == null) {
			return null;
		}
		Varnode v = switch (cs.canonicalApi) {
			case MALLOC -> cs.args.size() >= 1 ? cs.args.get(0) : null;
			case CALLOC -> cs.args.size() >= 1 ? cs.args.get(0) : null; // best-effort (nmemb)
			case REALLOC -> cs.args.size() >= 2 ? cs.args.get(1) : null;
			default -> null;
		};

		// Best-effort fallback: some imported allocators are not recognized as MALLOC/REALLOC,
		// but we still want a stable size-expression anchor for facts-only sidecar inference.
		if (v == null && cs.kind == ApiKind.ALLOC) {
			return cs.args.size() >= 1 ? cs.args.get(0) : null;
		}
		return v;
	}

	private static boolean hasNonZeroSizeGuard(HighFunction hf, Varnode sizeExpr) {
		if (hf == null || sizeExpr == null) {
			return false;
		}
		Varnode uSize = unwrapForGuard(sizeExpr, 3);
		boolean dbg = DebugGate.enabled("heap.nonreg");
		Iterator<PcodeOpAST> it = hf.getPcodeOps();
		while (it != null && it.hasNext()) {
			PcodeOpAST op = it.next();
			if (op == null || op.getNumInputs() < 2) {
				continue;
			}
			int opc = op.getOpcode();
			if (dbg && (opc == PcodeOp.INT_AND || opc == PcodeOp.INT_NOTEQUAL ||
					opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_SLESS ||
					opc == PcodeOp.INT_LESSEQUAL || opc == PcodeOp.INT_SLESSEQUAL)) {
				DebugGate.logf("heap.nonreg",
						"sizeGuard scan opc=%s in0=%s in1=%s relates0=%s relates1=%s",
						PcodeOp.getMnemonic(opc),
						op.getInput(0),
						op.getInput(1),
						relatesToSize(uSize, op.getInput(0)),
						relatesToSize(uSize, op.getInput(1)));
			}
			if (opc != PcodeOp.INT_NOTEQUAL && opc != PcodeOp.INT_LESS && opc != PcodeOp.INT_SLESS
					&& opc != PcodeOp.INT_LESSEQUAL && opc != PcodeOp.INT_SLESSEQUAL) {
				continue;
			}
			Varnode a = unwrapForGuard(op.getInput(0), 3);
			Varnode b = unwrapForGuard(op.getInput(1), 3);
			if (!relatesToSize(uSize, a) && !relatesToSize(uSize, b)) {
				continue;
			}
			Varnode other = relatesToSize(uSize, a) ? b : a;
			if (other == null || !other.isConstant()) {
				continue;
			}
			long c = other.getOffset();
			if (c != 0 && c != 1) {
				continue;
			}
			if (opc == PcodeOp.INT_NOTEQUAL) {
				if (c != 0) {
					continue;
				}
				return true;
			}
			if ((opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_SLESS) && other == a && relatesToSize(uSize, b)) {
				return true;
			}
			if ((opc == PcodeOp.INT_LESSEQUAL || opc == PcodeOp.INT_SLESSEQUAL) && other == b && relatesToSize(uSize, a)) {
				return true;
			}
			if ((opc == PcodeOp.INT_LESSEQUAL || opc == PcodeOp.INT_SLESSEQUAL) && other == a && relatesToSize(uSize, b)) {
				return true;
			}
			if ((opc == PcodeOp.INT_LESS || opc == PcodeOp.INT_SLESS) && c == 1 && other == b
					&& relatesToSize(uSize, a)) {
				return true;
			}
		}
		return false;
	}

	private static boolean relatesToSize(Varnode sizeExpr, Varnode cand) {
		if (sizeExpr == null || cand == null) {
			return false;
		}
		Varnode uCand = unwrapForGuard(cand, 3);
		Varnode uSize = unwrapForGuard(sizeExpr, 3);
		if (sameStorage(uSize, uCand)) {
			return true;
		}
		return VarnodeFlowUtil.flowsFrom(uCand, sizeExpr, 4) || VarnodeFlowUtil.flowsFrom(sizeExpr, uCand, 4);
	}

	private static boolean sameStorage(Varnode a, Varnode b) {
		if (a == null || b == null || a.getSize() != b.getSize()) {
			return false;
		}
		HighVariable ha = a.getHigh();
		HighVariable hb = b.getHigh();
		if (ha != null && hb != null && ha == hb) {
			return true;
		}
		Address aa = a.getAddress();
		Address bb = b.getAddress();
		if (aa == null || bb == null || aa.getAddressSpace() == null || bb.getAddressSpace() == null) {
			return false;
		}
		if (aa.equals(bb)) {
			return true;
		}
		if (aa.getAddressSpace().isStackSpace() && bb.getAddressSpace().isStackSpace()) {
			return aa.getOffset() == bb.getOffset();
		}
		return false;
	}

	private static Varnode unwrapForGuard(Varnode v, int maxDepth) {
		Varnode cur = v;
		for (int i = 0; i < maxDepth && cur != null; i++) {
			PcodeOp def = cur.getDef();
			if (def == null || def.getNumInputs() < 1) {
				return cur;
			}
			int opc = def.getOpcode();
			if (opc == PcodeOp.INT_AND && def.getNumInputs() >= 2 && def.getInput(0).equals(def.getInput(1))) {
				cur = def.getInput(0);
				continue;
			}
			if (opc == PcodeOp.COPY || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT ||
					opc == PcodeOp.CAST || opc == PcodeOp.SUBPIECE) {
				cur = def.getInput(0);
				continue;
			}
			return cur;
		}
		return cur;
	}

	private static void debugExplainDerefMiss(Function fn, CallsiteFact cs, Varnode dst, List<HeapRegistry> registries) {
		try {
			VarnodeFlowUtil.TraceResult tr = VarnodeFlowUtil.traceWithHardStops(fn != null ? fn.getProgram() : null, dst, 2, 2);
			if (tr == null) {
				DebugGate.logf("heap.facts", "write-miss-detail fn=%s call@%s dst=%s trace=<null>",
						fn != null ? fn.getName() : "<null>", cs != null ? cs.callsite : "<null>", fmtVn(dst));
				return;
			}
			if (tr.quality == null) {
				DebugGate.logf("heap.facts", "write-miss-detail fn=%s call@%s dst=%s traceQuality=<null> root=%s",
						fn != null ? fn.getName() : "<null>", cs != null ? cs.callsite : "<null>", fmtVn(dst), fmtVn(tr.root));
				return;
			}
			if (tr.quality.confidence == EvidenceQuality.Confidence.UNRESOLVED) {
				DebugGate.logf("heap.facts", "write-miss-detail fn=%s call@%s dst=%s traceQuality=UNRESOLVED root=%s",
						fn != null ? fn.getName() : "<null>", cs != null ? cs.callsite : "<null>", fmtVn(dst), fmtVn(tr.root));
				return;
			}

			Program program = fn != null ? fn.getProgram() : null;
			Varnode cur = VarnodeFlowUtil.unwrapTransparent(tr.root, 2);
			PcodeOp def = cur != null ? cur.getDef() : null;
			String defInfo = def != null ? (PcodeOp.getMnemonic(def.getOpcode()) + " inputs=" + def.getNumInputs()) : "<no-def>";
			DebugGate.logf("heap.facts", "write-miss-detail fn=%s call@%s dst=%s root=%s def=%s",
						fn != null ? fn.getName() : "<null>", cs != null ? cs.callsite : "<null>", fmtVn(dst), fmtVn(cur), defInfo);

			if (def != null && def.getOpcode() == PcodeOp.LOAD && def.getNumInputs() >= 2) {
				Varnode addr = def.getInput(1);
				ParsedAddress pa = ParsedAddress.parse(program, addr, 12);
				GlobalBase gb = pa != null ? GlobalBase.resolve(program, pa.baseExpr, 12) : null;
				RegistryAccess ra = RegistryAccess.parse(program, fn, addr, registries);
				DebugGate.logf("heap.facts", "write-miss-detail-load fn=%s call@%s addr=%s parsed=%s base=%s ra=%s regs=%s",
						fn != null ? fn.getName() : "<null>", cs != null ? cs.callsite : "<null>", fmtVn(addr),
						fmtParsedAddress(pa), fmtGlobalBase(gb), fmtRegistryAccess(ra), fmtRegistries(registries));
			}
		} catch (Exception e) {
			DebugGate.logf("heap.facts", "write-miss-detail exception=%s", e.getMessage());
		}
	}

	private static String fmtVn(Varnode vn) {
		if (vn == null) {
			return "<null>";
		}
		try {
			return vn.toString();
		} catch (Exception e) {
			return "<vn>";
		}
	}

	private static String fmtParsedAddress(ParsedAddress pa) {
		if (pa == null) {
			return "<null>";
		}
		return "{base=" + fmtVn(pa.baseExpr) + ",idx=" + fmtVn(pa.idxExpr) + ",stride=" + pa.stride + ",off=" + pa.offset + "}";
	}

	private static String fmtGlobalBase(GlobalBase gb) {
		if (gb == null) {
			return "<null>";
		}
		return "{static=" + gb.staticBase + ",dynPtrSym=" + gb.dynamicPtrSymbol + "}";
	}

	private static String fmtRegistryAccess(RegistryAccess ra) {
		if (ra == null) {
			return "<null>";
		}
		return "{base=" + (ra.registry != null ? ra.registry.baseAddress : "<null>") + ",idx=" + fmtVn(ra.idxExpr) + ",off=" + ra.offsetWithinEntry + "}";
	}

	private static String fmtRegistries(List<HeapRegistry> regs) {
		if (regs == null || regs.isEmpty()) {
			return "[]";
		}
		StringBuilder sb = new StringBuilder();
		sb.append('[');
		for (int i = 0; i < regs.size(); i++) {
			HeapRegistry r = regs.get(i);
			if (i > 0) sb.append(",");
			if (r == null) {
				sb.append("<null>");
				continue;
			}
			sb.append(r.baseName)
					.append("@")
					.append(r.baseAddress)
					.append("/")
					.append(r.baseKind)
					.append(" stride=")
					.append(r.entryStride)
					.append(" kind=")
					.append(r.entryKind);
		}
		sb.append(']');
		return sb.toString();
	}

	private static HeapRoleSelfCheck runSelfCheck(List<FunctionRoleFacts> allFacts, List<String> warnings) {
		List<String> ws = new ArrayList<>();
		if (warnings != null) {
			ws.addAll(warnings);
		}
		if (allFacts != null) {
			for (FunctionRoleFacts f : allFacts) {
				if (f == null) {
					continue;
				}
				for (FunctionRoleFacts.RoleHit h : f.hits) {
					if (h == null) {
						continue;
					}
					if (h.role() == FunctionRoleFacts.Role.ALLOC) {
						// ALLOC: must have registry.
						if (h.registry() == null) {
							ws.add("ALLOC hit missing registry in fn=" + (f.fn != null ? f.fn.getName() : "<null>"));
						}
					} else {
						// EDIT/SHOW/DELETE: must have registry deref (modeled by match producing registry)
						if (h.registry() == null) {
							ws.add(h.role() + " hit missing registry in fn=" + (f.fn != null ? f.fn.getName() : "<null>"));
						}
					}
					if (h.evidenceQuality() != null && h.evidenceQuality().confidence == EvidenceQuality.Confidence.UNRESOLVED) {
						ws.add("UNRESOLVED evidence hit in fn=" + (f.fn != null ? f.fn.getName() : "<null>") + " role=" + h.role());
					}
				}
			}
		}
		boolean ok = ws.isEmpty();
		return new HeapRoleSelfCheck(ok, ws);
	}

	/**
	 * Parameter indexing rules compatible with existing stack overflow pipelines.
	 */
	private static final class WriteMemArgs {
		final Varnode dst;
		final Varnode len;

		private WriteMemArgs(Varnode dst, Varnode len) {
			this.dst = dst;
			this.len = len;
		}

		static WriteMemArgs from(CallsiteFact cs) {
			if (cs == null) {
				return null;
			}
			if (cs.wrapperBufParamIndex != null) {
				Varnode dst = argAt(cs, cs.wrapperBufParamIndex);
				Varnode len = cs.wrapperLenParamIndex != null ? argAt(cs, cs.wrapperLenParamIndex) : null;
				if (dst != null) {
					return new WriteMemArgs(dst, len);
				}
			}
			return switch (cs.canonicalApi) {
				case READ -> {
					// read(fd, dst, len)
					if (cs.args.size() >= 3) {
						yield new WriteMemArgs(cs.args.get(1), cs.args.get(2));
					}
					// wrapper-style: read_input(dst, len)
					if (cs.args.size() >= 2) {
						yield new WriteMemArgs(cs.args.get(0), cs.args.get(1));
					}
					yield null;
				}
				case RECV -> {
					// recv(fd, dst, len, flags)
					if (cs.args.size() >= 3) {
						yield new WriteMemArgs(cs.args.get(1), cs.args.get(2));
					}
					// wrapper-style: recv_input(dst, len)
					if (cs.args.size() >= 2) {
						yield new WriteMemArgs(cs.args.get(0), cs.args.get(1));
					}
					yield null;
				}
				case FREAD -> {
					// fread(dst, size, nmemb, stream) -> exact bound is size*nmemb.
					// For the common wrapper/direct cases where one factor is 1, collapse
					// to the other factor so downstream sink proofs can close the size relation.
					if (cs.args.size() >= 3) {
						Varnode dst = cs.args.get(0);
						Varnode size = cs.args.get(1);
						Varnode nmemb = cs.args.get(2);
						Varnode len = freadEffectiveLen(size, nmemb);
						yield dst != null ? new WriteMemArgs(dst, len) : null;
					}
					yield null;
				}
				case FGETS -> cs.args.size() >= 2 ? new WriteMemArgs(cs.args.get(0), cs.args.get(1)) : null;
				case GETS -> cs.args.size() >= 1 ? new WriteMemArgs(cs.args.get(0), null) : null;
				case GETLINE -> null;
				case SCANF -> cs.args.size() >= 2 ? new WriteMemArgs(cs.args.get(1), null) : null;
				case MEMCPY, MEMMOVE, STRNCPY -> cs.args.size() >= 3 ? new WriteMemArgs(cs.args.get(0), cs.args.get(2)) : null;
				case STRCPY -> cs.args.size() >= 1 ? new WriteMemArgs(cs.args.get(0), null) : null;
				default -> null;
			};
		}

		private static Varnode argAt(CallsiteFact cs, int idx) {
			if (cs == null || cs.args == null || idx < 0 || cs.args.size() <= idx) {
				return null;
			}
			return cs.args.get(idx);
		}

		private static Varnode freadEffectiveLen(Varnode size, Varnode nmemb) {
			if (size == null || nmemb == null) {
				return null;
			}
			if (size.isConstant() && size.getOffset() == 1) {
				return nmemb;
			}
			if (nmemb.isConstant() && nmemb.getOffset() == 1) {
				return size;
			}
			return null;
		}
	}

	private static final class ResolvedWrite {
		final WriteMemArgs args;
		final CanonicalApi api;
		final NullWriteKind nullWriteKind;
		final NullWriteSource nullWriteSource;
		final ProofResult nullWriteProof;
		final EvidenceQuality nullWriteQuality;

		ResolvedWrite(WriteMemArgs args,
		              CanonicalApi api,
		              NullWriteKind nullWriteKind,
		              NullWriteSource nullWriteSource,
		              ProofResult nullWriteProof,
		              EvidenceQuality nullWriteQuality) {
			this.args = args;
			this.api = api;
			this.nullWriteKind = nullWriteKind != null ? nullWriteKind : NullWriteKind.NONE;
			this.nullWriteSource = nullWriteSource != null ? nullWriteSource : NullWriteSource.UNKNOWN;
			this.nullWriteProof = nullWriteProof != null ? nullWriteProof : ProofResult.UNKNOWN;
			this.nullWriteQuality = nullWriteQuality != null ? nullWriteQuality : EvidenceQuality.unresolved();
		}
	}

	private static final class InlineNullWriteEvidence {
		final NullWriteKind kind;
		final NullWriteSource source;
		final ProofResult proof;
		final EvidenceQuality quality;

		InlineNullWriteEvidence(NullWriteKind kind,
		                        NullWriteSource source,
		                        ProofResult proof,
		                        EvidenceQuality quality) {
			this.kind = kind != null ? kind : NullWriteKind.NONE;
			this.source = source != null ? source : NullWriteSource.UNKNOWN;
			this.proof = proof != null ? proof : ProofResult.UNKNOWN;
			this.quality = quality != null ? quality : EvidenceQuality.unresolved();
		}
	}

	private ResolvedWrite resolveWriteMem(CallsiteFact cs) {
		if (cs == null) {
			return null;
		}
		if (DebugGate.enabled("heap.nonreg")) {
			DebugGate.logf("heap.nonreg",
					"resolveWriteMem enter fn=%s callsite=%s raw=%s kind=%s canon=%s",
					cs.caller != null ? cs.caller.getName() : "<null>",
					cs.callsite,
					cs.rawSymbol,
					cs.kind,
					cs.canonicalApi);
		}
		if (cs.kind == ApiKind.WRITE_MEM) {
			WriteMemArgs wa = WriteMemArgs.from(cs);
			NullWriteKind nw = NullWriteKind.NONE;
			NullWriteSource src = NullWriteSource.UNKNOWN;
			ProofResult proof = ProofResult.UNKNOWN;
			EvidenceQuality qual = EvidenceQuality.unresolved();
			if (inputWrapperResolver != null) {
				Function targetFn = resolveTargetFunction(program, cs);
				if (targetFn == null && cs.rawSymbol != null) {
					targetFn = resolveFunctionByName(program, cs.rawSymbol);
				}
				InputWrapperResolver.WrapperInfo wi = targetFn != null ? inputWrapperResolver.resolve(targetFn) : null;
				if (wi != null) {
					nw = wi.nullWriteKind;
					src = wi.nullWriteSource;
					proof = wi.nullWriteProof;
					qual = wi.nullWriteQuality;
				}
			}
			return wa != null ? new ResolvedWrite(wa, cs.canonicalApi, nw, src, proof, qual) : null;
		}
		if (inputWrapperResolver != null) {
			Function targetFn = resolveTargetFunction(program, cs);
			if (targetFn == null && cs.rawSymbol != null) {
				targetFn = resolveFunctionByName(program, cs.rawSymbol);
			}
			InputWrapperResolver.WrapperInfo wi = targetFn != null ? inputWrapperResolver.resolve(targetFn) : null;
			if (DebugGate.enabled("heap.nonreg")) {
				DebugGate.logf("heap.nonreg",
						"resolveWriteMem fn=%s callsite=%s target=%s wi=%s kind=%s",
						cs.caller != null ? cs.caller.getName() : "<null>",
						cs.callsite,
						targetFn != null ? targetFn.getName() : "<null>",
						wi != null ? wi.canonicalApi : null,
						wi != null ? wi.nullWriteKind : null);
			}
			if (wi != null && wi.bufParamIndex != null) {
				Varnode dst = argAt(cs, wi.bufParamIndex);
				Varnode len = wi.lenParamIndex != null ? argAt(cs, wi.lenParamIndex) : null;
				if (dst != null) {
					return new ResolvedWrite(new WriteMemArgs(dst, len),
						wi.canonicalApi,
						wi.nullWriteKind,
						wi.nullWriteSource,
						wi.nullWriteProof,
						wi.nullWriteQuality);
				}
			}
			if (targetFn != null && inputWrapperResolver.isInputWrapperCandidate(targetFn)) {
				Varnode dst = argAt(cs, 0);
				Varnode len = argAt(cs, 1);
				if (dst != null) {
					if (DebugGate.enabled("heap.nonreg")) {
						DebugGate.logf("heap.nonreg",
								"wrapperCandidate fn=%s callsite=%s",
								targetFn.getName(),
								cs.callsite);
					}
					return new ResolvedWrite(new WriteMemArgs(dst, len),
						CanonicalApi.READ,
						NullWriteKind.NONE,
						NullWriteSource.UNKNOWN,
						ProofResult.UNKNOWN,
						EvidenceQuality.unresolved());
				}
			}
		}
		return null;
	}

	private ResolvedWrite applyInlineReadRetNullWrite(HighFunction hf, CallsiteFact cs, ResolvedWrite rw) {
		if (rw == null || rw.args == null || rw.args.dst == null) {
			return rw;
		}
		if (rw.nullWriteKind != NullWriteKind.NONE) {
			return rw;
		}
		if (rw.api != CanonicalApi.READ && rw.api != CanonicalApi.RECV) {
			return rw;
		}
		InlineNullWriteEvidence ev = detectInlineReadRetNullWrite(hf, cs, rw.args.dst);
		if (ev == null || ev.kind == NullWriteKind.NONE) {
			return rw;
		}
		if (DebugGate.enabled("heap.nonreg")) {
			DebugGate.logf("heap.nonreg",
					"inline read-ret null write detected fn=%s callsite=%s kind=%s",
					hf != null && hf.getFunction() != null ? hf.getFunction().getName() : "<null>",
					cs != null ? cs.callsite : "<null>",
					ev.kind);
		}
		return new ResolvedWrite(rw.args, rw.api, ev.kind, ev.source, ev.proof, ev.quality);
	}

	private ResolvedWrite resolveStrcpyWrite(HighFunction hf, List<CallsiteFact> callsites, CallsiteFact cs) {
		if (hf == null || cs == null || callsites == null || cs.args == null || cs.args.size() < 2) {
			return null;
		}
		Varnode dst = cs.args.get(0);
		Varnode src = cs.args.get(1);
		if (dst == null || src == null) {
			return null;
		}
		Varnode uSrc = VarnodeFlowUtil.unwrapTransparent(src, 2);
		for (CallsiteFact other : callsites) {
			if (other == null || other == cs) {
				continue;
			}
			ResolvedWrite rw = resolveWriteMem(other);
			if (rw == null || rw.args == null || rw.args.dst == null || rw.args.len == null) {
				continue;
			}
			Varnode uDst = VarnodeFlowUtil.unwrapTransparent(rw.args.dst, 2);
			if (uSrc == null || uDst == null) {
				continue;
			}
			if (!VarnodeFlowUtil.flowsFrom(uSrc, uDst, 3)
					&& !VarnodeFlowUtil.flowsFrom(uDst, uSrc, 3)
					&& !sameIndexRoot(uSrc, uDst)
					&& !sameStackStorage(uSrc, uDst)) {
				continue;
			}
			NullWriteKind kind = rw.nullWriteKind;
			NullWriteSource source = rw.nullWriteSource;
			ProofResult proof = rw.nullWriteProof;
			EvidenceQuality quality = rw.nullWriteQuality;
			ZeroFillEvidence zf = detectZeroFillForBuffer(hf, callsites, rw.args.dst, rw.args.len);
			if (zf != null && (kind == NullWriteKind.NONE
					|| kind == NullWriteKind.AT_LEN_MINUS1
					|| kind == zf.kind)) {
				kind = zf.kind;
				source = zf.source;
				proof = zf.proof;
				quality = zf.quality;
			}
			Varnode lenExpr = normalizeLenForObn(hf, rw.args.len);
			return new ResolvedWrite(new WriteMemArgs(dst, lenExpr),
					CanonicalApi.STRCPY,
					kind,
					source,
					proof,
					quality);
		}
		return null;
	}

	private Varnode normalizeLenForObn(HighFunction hf, Varnode lenExpr) {
		if (hf == null || lenExpr == null) {
			return lenExpr;
		}
		PcodeOp def = lenExpr.getDef();
		if (def == null || def.getOpcode() != PcodeOp.INT_AND || def.getNumInputs() < 2) {
			return lenExpr;
		}
		Varnode in0 = def.getInput(0);
		Varnode in1 = def.getInput(1);
		Long c0 = constSigned(VarnodeFlowUtil.unwrapTransparent(in0, 1));
		Long c1 = constSigned(VarnodeFlowUtil.unwrapTransparent(in1, 1));
		Varnode var = c0 != null ? in1 : (c1 != null ? in0 : null);
		Long mask = c0 != null ? c0 : c1;
		if (var == null || mask == null || mask <= 0) {
			return lenExpr;
		}
		if (!hasUpperBoundConst(hf, var, mask)) {
			return lenExpr;
		}
		return VarnodeFlowUtil.unwrapTransparent(var, 2);
	}

	private InlineNullWriteEvidence detectInlineReadRetNullWrite(HighFunction hf, CallsiteFact cs, Varnode dst) {
		if (hf == null || cs == null || dst == null) {
			return null;
		}
		if (cs.ret == null) {
			return null;
		}
		Varnode uDst = VarnodeFlowUtil.unwrapTransparent(dst, 2);
		Varnode uRet = VarnodeFlowUtil.unwrapTransparent(cs.ret, 2);
		if (uDst == null || uRet == null) {
			return null;
		}
		Iterator<PcodeOpAST> it = hf.getPcodeOps();
		while (it != null && it.hasNext()) {
			PcodeOpAST op = it.next();
			if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
				continue;
			}
			Varnode addr = op.getInput(1);
			Varnode val = op.getInput(2);
			if (!isConstZero(val)) {
				continue;
			}
			NullWriteKind kind = matchBufPlusVar(addr, uDst, uRet);
			if (kind == NullWriteKind.NONE) {
				Varnode uAddr = VarnodeFlowUtil.unwrapTransparent(addr, 3);
				boolean usesDst = exprContainsVar(uAddr, uDst, 4);
				boolean usesRet = exprContainsVar(uAddr, uRet, 4);
				if (usesDst && usesRet) {
					kind = NullWriteKind.AT_LEN;
				}
			}
			if (kind != NullWriteKind.NONE) {
				EvidenceQuality qual = EvidenceQuality.strong();
				return new InlineNullWriteEvidence(kind, NullWriteSource.READ_RET, ProofResult.UNKNOWN, qual);
			}
		}
		return null;
	}

	private NullWriteKind matchBufPlusVar(Varnode addr, Varnode buf, Varnode var) {
		if (addr == null || buf == null || var == null) {
			return NullWriteKind.NONE;
		}
		Varnode cur = VarnodeFlowUtil.unwrapTransparent(addr, 3);
		if (cur == null || cur.getDef() == null) {
			return NullWriteKind.NONE;
		}
		PcodeOp def = cur.getDef();
		int opc = def.getOpcode();
		if (opc == PcodeOp.INT_ADD && def.getNumInputs() >= 2) {
			Varnode a = def.getInput(0);
			Varnode b = def.getInput(1);
			if (exprUsesVar(a, var) && exprUsesVar(b, buf)) {
				return kindFromOffset(0L);
			}
			if (exprUsesVar(b, var) && exprUsesVar(a, buf)) {
				return kindFromOffset(0L);
			}
		}
		if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
			Varnode base = def.getInput(0);
			Varnode idx = def.getInput(1);
			Varnode scale = def.getInput(2);
			if (scale != null && scale.isConstant() && scale.getOffset() != 1) {
				return NullWriteKind.NONE;
			}
			if (exprUsesVar(base, buf) && exprUsesVar(idx, var)) {
				return NullWriteKind.AT_LEN;
			}
		}
		return NullWriteKind.NONE;
	}

	private static boolean exprUsesVar(Varnode expr, Varnode var) {
		if (expr == null || var == null) {
			return false;
		}
		return VarnodeFlowUtil.flowsFrom(expr, var, 3) || VarnodeFlowUtil.flowsFrom(var, expr, 3);
	}

	private static boolean exprContainsVar(Varnode expr, Varnode var, int depth) {
		if (expr == null || var == null || depth < 0) {
			return false;
		}
		if (expr.equals(var)) {
			return true;
		}
		PcodeOp def = expr.getDef();
		if (def == null) {
			return false;
		}
		for (int i = 0; i < def.getNumInputs(); i++) {
			if (exprContainsVar(def.getInput(i), var, depth - 1)) {
				return true;
			}
		}
		return false;
	}

	private static NullWriteKind kindFromOffset(Long off) {
		if (off == null) {
			return NullWriteKind.NONE;
		}
		if (off == 0) {
			return NullWriteKind.AT_LEN;
		}
		if (off == -1) {
			return NullWriteKind.AT_LEN_MINUS1;
		}
		if (off == 1) {
			return NullWriteKind.AT_LEN_PLUS1;
		}
		return NullWriteKind.NONE;
	}

	private boolean stackVarPointsToAlloc(HighFunction hf, Varnode dst, Varnode allocRet) {
		if (hf == null || dst == null || allocRet == null) {
			return false;
		}
		PointerSliceAnalyzer sliceAnalyzer = new PointerSliceAnalyzer(program);
		StorageLocation dstLoc = sliceAnalyzer.resolveStorage(dst);
		if (DebugGate.enabled("heap.nonreg")) {
			DebugGate.logf("heap.nonreg",
					"stackVarPointsToAlloc dstLoc=%s",
					dstLoc);
		}
		if (dstLoc == null || dstLoc.getKind() != StorageLocation.Kind.STACK) {
			return false;
		}
		long targetOff = dstLoc.getStackOffSigned();
		Varnode uRet = VarnodeFlowUtil.unwrapTransparent(allocRet, 2);
		if (DebugGate.enabled("heap.nonreg")) {
			DebugGate.logf("heap.nonreg",
					"stackVarPointsToAlloc uRet=%s",
					uRet);
		}
		Iterator<PcodeOpAST> it = hf.getPcodeOps();
		while (it != null && it.hasNext()) {
			PcodeOpAST op = it.next();
			if (op == null || op.getOutput() == null) {
				continue;
			}
			Varnode out = op.getOutput();
			StorageLocation outLoc = sliceAnalyzer.resolveStorage(out, op);
			if (outLoc == null || outLoc.getKind() != StorageLocation.Kind.STACK) {
				continue;
			}
			if (outLoc.getStackOffSigned() != targetOff) {
				continue;
			}
			if (DebugGate.enabled("heap.nonreg")) {
				DebugGate.logf("heap.nonreg",
						"stackVarPointsToAlloc consider outLoc=%s out=%s op=%s in0=%s in1=%s",
						outLoc,
						out,
						PcodeOp.getMnemonic(op.getOpcode()),
						op.getNumInputs() > 0 ? op.getInput(0) : null,
						op.getNumInputs() > 1 ? op.getInput(1) : null);
			}
			if (uRet != null && VarnodeFlowUtil.flowsFrom(out, uRet, 4)) {
				if (DebugGate.enabled("heap.nonreg")) {
					DebugGate.logf("heap.nonreg",
							"stackVarPointsToAlloc hit outLoc=%s",
							outLoc);
				}
				return true;
			}
			if (uRet != null) {
				for (int i = 0; i < op.getNumInputs(); i++) {
					Varnode in = op.getInput(i);
					if (VarnodeFlowUtil.flowsFrom(in, uRet, 4)) {
						if (DebugGate.enabled("heap.nonreg")) {
							DebugGate.logf("heap.nonreg",
									"stackVarPointsToAlloc hit outLoc=%s via in%d",
									outLoc,
									i);
						}
						return true;
					}
				}
			}
		}
		it = hf.getPcodeOps();
		while (it != null && it.hasNext()) {
			PcodeOpAST op = it.next();
			if (op == null || op.getOpcode() != PcodeOp.STORE || op.getNumInputs() < 3) {
				continue;
			}
			StorageLocation storeLoc = sliceAnalyzer.identifyLocationFromAddress(op.getInput(1), op);
			if (storeLoc == null || storeLoc.getKind() != StorageLocation.Kind.STACK) {
				continue;
			}
			if (storeLoc.getStackOffSigned() != targetOff) {
				continue;
			}
			if (DebugGate.enabled("heap.nonreg")) {
				DebugGate.logf("heap.nonreg",
						"stackVarPointsToAlloc consider storeLoc=%s val=%s",
						storeLoc,
						op.getInput(2));
			}
			Varnode val = op.getInput(2);
			if (val == null) {
				continue;
			}
			Varnode uVal = VarnodeFlowUtil.unwrapTransparent(val, 2);
			if (uRet != null && VarnodeFlowUtil.flowsFrom(uVal, uRet, 4)) {
				if (DebugGate.enabled("heap.nonreg")) {
					DebugGate.logf("heap.nonreg",
							"stackVarPointsToAlloc hit storeLoc=%s",
							storeLoc);
				}
				return true;
			}
		}
		return false;
	}

	private boolean sameStackStorage(Varnode a, Varnode b) {
		if (a == null || b == null) {
			return false;
		}
		PointerSliceAnalyzer sliceAnalyzer = new PointerSliceAnalyzer(program);
		StorageLocation la = sliceAnalyzer.resolveStorage(a);
		StorageLocation lb = sliceAnalyzer.resolveStorage(b);
		if (la == null || lb == null) {
			return false;
		}
		if (la.getKind() != StorageLocation.Kind.STACK || lb.getKind() != StorageLocation.Kind.STACK) {
			return false;
		}
		return la.getStackOffSigned() == lb.getStackOffSigned();
	}

	private static final class ZeroFillEvidence {
		final NullWriteKind kind;
		final NullWriteSource source;
		final ProofResult proof;
		final EvidenceQuality quality;

		ZeroFillEvidence(NullWriteKind kind, NullWriteSource source, ProofResult proof, EvidenceQuality quality) {
			this.kind = kind != null ? kind : NullWriteKind.NONE;
			this.source = source != null ? source : NullWriteSource.UNKNOWN;
			this.proof = proof != null ? proof : ProofResult.UNKNOWN;
			this.quality = quality != null ? quality : EvidenceQuality.unresolved();
		}
	}

	private ZeroFillEvidence detectZeroFillForBuffer(HighFunction hf,
	                                                 List<CallsiteFact> callsites,
	                                                 Varnode buf,
	                                                 Varnode lenExpr) {
		if (hf == null || callsites == null || buf == null || lenExpr == null) {
			return null;
		}
		Varnode uBuf = VarnodeFlowUtil.unwrapTransparent(buf, 2);
		for (CallsiteFact cs : callsites) {
			if (cs == null || !isMemsetCall(cs)) {
				continue;
			}
			if (cs.args.size() < 3) {
				continue;
			}
			Varnode dst = cs.args.get(0);
			Varnode val = cs.args.get(1);
			Varnode size = cs.args.get(2);
			if (dst == null || val == null || size == null) {
				continue;
			}
			if (!isConstZero(val)) {
				continue;
			}
			Varnode uDst = VarnodeFlowUtil.unwrapTransparent(dst, 2);
			if (uBuf == null || uDst == null) {
				continue;
			}
			if (!VarnodeFlowUtil.flowsFrom(uBuf, uDst, 3)
					&& !VarnodeFlowUtil.flowsFrom(uDst, uBuf, 3)
					&& !sameIndexRoot(uBuf, uDst)
					&& !sameStackStorage(uBuf, uDst)) {
				continue;
			}
			if (!memsetCoversLen(hf, size, lenExpr)) {
				Long c = constSigned(VarnodeFlowUtil.unwrapTransparent(size, 2));
				if (c == null || c <= 0) {
					continue;
				}
			}
			EvidenceQuality qual = EvidenceQuality.weak();
			return new ZeroFillEvidence(NullWriteKind.AT_LEN, NullWriteSource.MEMSET_ZERO, ProofResult.UNKNOWN, qual);
		}
		return null;
	}

	private static boolean isMemsetCall(CallsiteFact cs) {
		if (cs == null || cs.rawSymbol == null) {
			return false;
		}
		String n = normalizeSymbolName(cs.rawSymbol);
		return "memset".equals(n) || "memset_chk".equals(n);
	}

	private static String normalizeSymbolName(String name) {
		if (name == null) {
			return "";
		}
		String n = name.trim().toLowerCase(Locale.ROOT);
		while (n.startsWith("__")) {
			n = n.substring(1);
		}
		if (n.startsWith("_")) {
			n = n.substring(1);
		}
		int at = n.indexOf('@');
		if (at >= 0) {
			n = n.substring(0, at);
		}
		return n;
	}

	private static boolean memsetCoversLen(HighFunction hf, Varnode size, Varnode lenExpr) {
		if (size == null || lenExpr == null) {
			return false;
		}
		if (VarnodeFlowUtil.flowsFrom(size, lenExpr, 3) || VarnodeFlowUtil.flowsFrom(lenExpr, size, 3)) {
			return true;
		}
		Long c = constSigned(VarnodeFlowUtil.unwrapTransparent(size, 2));
		if (c == null || c <= 0) {
			return false;
		}
		return hasUpperBoundConst(hf, lenExpr, c);
	}

	private static boolean hasUpperBoundConst(HighFunction hf, Varnode lenExpr, long bound) {
		if (hf == null || lenExpr == null) {
			return false;
		}
		Varnode uLen = unwrapForGuard(lenExpr, 3);
		Iterator<PcodeOpAST> it = hf.getPcodeOps();
		while (it != null && it.hasNext()) {
			PcodeOpAST op = it.next();
			if (op == null || op.getNumInputs() < 2) {
				continue;
			}
			int opc = op.getOpcode();
			if (opc != PcodeOp.INT_LESS && opc != PcodeOp.INT_SLESS
					&& opc != PcodeOp.INT_LESSEQUAL && opc != PcodeOp.INT_SLESSEQUAL) {
				continue;
			}
			Varnode a = unwrapForGuard(op.getInput(0), 2);
			Varnode b = unwrapForGuard(op.getInput(1), 2);
			if (!relatesToSize(uLen, a) && !relatesToSize(uLen, b)) {
				continue;
			}
			Varnode other = relatesToSize(uLen, a) ? b : a;
			Long c = constSigned(VarnodeFlowUtil.unwrapTransparent(other, 2));
			if (c == null) {
				continue;
			}
			if (c <= bound) {
				return true;
			}
		}
		return false;
	}

	private static Function resolveTargetFunction(Program program, CallsiteFact cs) {
		if (program == null || cs == null || cs.callsite == null) {
			return null;
		}
		Reference[] refs = program.getReferenceManager().getReferencesFrom(cs.callsite);
		if (refs != null) {
			for (Reference r : refs) {
				if (r == null || r.getReferenceType() == null || !r.getReferenceType().isCall()) {
					continue;
				}
				Address to = r.getToAddress();
				if (to != null) {
					Function f = program.getFunctionManager().getFunctionAt(to);
					if (f != null) {
						return f;
					}
				}
			}
		}
		return null;
	}

	private static Function resolveFunctionByName(Program program, String name) {
		if (program == null || name == null || name.isBlank()) {
			return null;
		}
		try {
			SymbolTable st = program.getSymbolTable();
			if (st == null) {
				return resolveFunctionByIter(program, name);
			}
			Iterator<Symbol> it = st.getSymbols(name);
			while (it != null && it.hasNext()) {
				Symbol sym = it.next();
				if (sym == null || sym.getAddress() == null) {
					continue;
				}
				Function fn = program.getFunctionManager().getFunctionAt(sym.getAddress());
				if (fn != null) {
					return fn;
				}
			}
			return resolveFunctionByIter(program, name);
		} catch (Exception ignored) {
		}
		return null;
	}

	private static Function resolveFunctionByIter(Program program, String name) {
		try {
			Iterator<Function> it = program.getFunctionManager().getFunctions(true);
			while (it != null && it.hasNext()) {
				Function fn = it.next();
				if (fn != null && name.equals(fn.getName())) {
					return fn;
				}
			}
		} catch (Exception ignored) {
		}
		return null;
	}

	private static Varnode argAt(CallsiteFact cs, int idx) {
		if (cs == null || cs.args == null || idx < 0 || cs.args.size() <= idx) {
			return null;
		}
		return cs.args.get(idx);
	}

	private DerefMatch matchPointeeFieldDeref(Function fn, Varnode value) {
		if (pointeeFieldResolver == null || fn == null || value == null || registries == null || registries.isEmpty()) {
			return null;
		}
		for (HeapRegistry reg : registries) {
			if (reg == null || reg.entryKind != HeapRegistry.EntryKind.PTR_ARRAY) {
				continue;
			}
			PointeeFieldAccessResolver.ResolvedFieldAccess access = pointeeFieldResolver.resolvePtrField(fn, reg, value);
			if (access != null && access.idxExpr != null) {
				return new DerefMatch(reg, access.idxExpr, 2, EvidenceQuality.weak());
			}
		}
		return null;
	}

	private static final class OutputArgs {
		static List<Varnode> sources(CallsiteFact cs) {
			if (cs == null) {
				return List.of();
			}
			return switch (cs.canonicalApi) {
				case WRITE -> cs.args.size() >= 2 ? List.of(cs.args.get(1)) : List.of();
				case SEND -> cs.args.size() >= 2 ? List.of(cs.args.get(1)) : List.of();
				case FWRITE -> cs.args.size() >= 1 ? List.of(cs.args.get(0)) : List.of();
				case PUTS -> cs.args.size() >= 1 ? List.of(cs.args.get(0)) : List.of();
				case PRINTF -> cs.args.size() >= 2 ? cs.args.subList(1, cs.args.size()) : List.of();
				default -> List.of();
			};
		}

		static Varnode length(CallsiteFact cs) {
			if (cs == null) {
				return null;
			}
			return switch (cs.canonicalApi) {
				case WRITE -> cs.args.size() >= 3 ? cs.args.get(2) : null;
				case SEND -> cs.args.size() >= 3 ? cs.args.get(2) : null;
				case FWRITE -> null;
				default -> null;
			};
		}

	}

	static final class RegistryAccess {
		final HeapRegistry registry;
		final Varnode idxExpr;
		final long offsetWithinEntry;

		RegistryAccess(HeapRegistry registry, Varnode idxExpr, long offsetWithinEntry) {
			this.registry = registry;
			this.idxExpr = idxExpr;
			this.offsetWithinEntry = offsetWithinEntry;
		}

		static RegistryAccess parse(Program program, Function fn, Varnode addrVn, List<HeapRegistry> registries) {
			ParsedAddress a = ParsedAddress.parse(program, addrVn, 12);
			if (a == null || a.idxExpr == null || a.stride <= 0) {
				return null;
			}
			GlobalBase gb = GlobalBase.resolve(program, a.baseExpr, 12);
			for (HeapRegistry r : registries) {
				if (r == null) {
					continue;
				}
				if (a.stride != r.entryStride) {
					continue;
				}
				Long staticBaseDelta = staticBaseDelta(r, gb);
				if (r.baseKind == HeapRegistry.BaseKind.STATIC_GLOBAL && staticBaseDelta != null) {
					return new RegistryAccess(r, a.idxExpr, Math.floorMod(a.offset + staticBaseDelta, r.entryStride));
				}
				if (r.baseKind == HeapRegistry.BaseKind.DYNAMIC_GLOBAL_PTR && gb != null && gb.dynamicPtrSymbol != null && gb.dynamicPtrSymbol.equals(r.baseAddress)) {
					return new RegistryAccess(r, a.idxExpr, Math.floorMod(a.offset, r.entryStride));
				}
				if (r.baseKind == HeapRegistry.BaseKind.DYNAMIC_GLOBAL_PTR && gb != null && gb.staticBase != null && gb.staticBase.equals(r.baseAddress)) {
					return new RegistryAccess(r, a.idxExpr, Math.floorMod(a.offset, r.entryStride));
				}
				if (r.baseKind == HeapRegistry.BaseKind.DYNAMIC_LOCAL_PTR && HeapRegistryLocalMatcher.matches(r, fn, a.baseExpr)) {
					return new RegistryAccess(r, a.idxExpr, Math.floorMod(a.offset, r.entryStride));
				}
			}
			return null;
		}

		private static Long staticBaseDelta(HeapRegistry reg, GlobalBase gb) {
			if (reg == null || gb == null || reg.baseAddress == null || gb.staticBase == null || reg.entryStride <= 0) {
				return null;
			}
			if (!Objects.equals(reg.baseAddress.getAddressSpace(), gb.staticBase.getAddressSpace())) {
				return null;
			}
			long delta = gb.staticBase.getOffset() - reg.baseAddress.getOffset();
			if (delta < 0 || delta >= reg.entryStride) {
				return null;
			}
			return delta;
		}
	}

	private static final class DerefMatch {
		final HeapRegistry registry;
		final Varnode idxExpr;
		final int derefLevel;
		final EvidenceQuality quality;

		DerefMatch(HeapRegistry registry, Varnode idxExpr, int derefLevel, EvidenceQuality quality) {
			this.registry = registry;
			this.idxExpr = idxExpr;
			this.derefLevel = derefLevel;
			this.quality = quality;
		}

		static DerefMatch match(Program program,
								Function fn,
								Varnode value,
								List<HeapRegistry> registries,
								int maxCopyDepth,
								int maxDerefLevel) {
			// NOTE: do NOT use traceWithHardStops here; it treats LOAD as UNRESOLVED.
			// Registry deref patterns are expressed via LOAD chains and must be matched.
			Varnode cur = VarnodeFlowUtil.unwrapTransparent(value, maxCopyDepth);
			return matchRec(program, fn, cur, registries, maxCopyDepth, maxDerefLevel, 0, new HashSet<>());
		}

		private static DerefMatch matchRec(Program program,
										  Function fn,
										  Varnode cur,
										  List<HeapRegistry> registries,
										  int maxCopyDepth,
										  int maxDerefLevel,
										  int seenLoads,
										  Set<Varnode> seen) {
			if (cur == null || seenLoads > maxDerefLevel || !seen.add(cur)) {
				return null;
			}
			PcodeOp def = cur.getDef();
			if (def == null) {
				return null;
			}
			int opc = def.getOpcode();
			if (opc == PcodeOp.COPY || opc == PcodeOp.CAST || opc == PcodeOp.INT_ZEXT || opc == PcodeOp.INT_SEXT || opc == PcodeOp.SUBPIECE || opc == PcodeOp.INDIRECT) {
				return matchRec(program, fn, def.getInput(0), registries, maxCopyDepth - 1, maxDerefLevel, seenLoads, seen);
			}
			if (opc == PcodeOp.MULTIEQUAL) {
				if (def.getNumInputs() > 2) {
					return null;
				}
				for (int i = 0; i < def.getNumInputs(); i++) {
					DerefMatch m = matchRec(program, fn, def.getInput(i), registries, maxCopyDepth - 1, maxDerefLevel, seenLoads, new HashSet<>(seen));
					if (m != null) {
						// PHI makes it weaker.
						return new DerefMatch(m.registry, m.idxExpr, m.derefLevel, EvidenceQuality.weak());
					}
				}
				return null;
			}
			if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
				Varnode addr = def.getInput(1);
				RegistryAccess ra = RegistryAccess.parse(program, fn, addr, registries);
				if (ra != null) {
					return new DerefMatch(ra.registry, ra.idxExpr, seenLoads + 1, EvidenceQuality.strong());
				}
				// Descriptor: second-level load from entry field.
				if (seenLoads + 1 < maxDerefLevel) {
					ParsedAddress pa = ParsedAddress.parse(program, addr, 8);
					if (pa != null && pa.baseExpr != null) {
						DerefMatch inner = matchRec(program, fn, pa.baseExpr, registries, maxCopyDepth - 1, maxDerefLevel, seenLoads + 1, seen);
						if (inner != null) {
							return new DerefMatch(inner.registry, inner.idxExpr, inner.derefLevel, EvidenceQuality.weak());
						}
					}
				}
			}
			return null;
		}
	}

	private static final class GlobalBase {
		final ghidra.program.model.address.Address staticBase;
		final ghidra.program.model.address.Address dynamicPtrSymbol;

		private GlobalBase(ghidra.program.model.address.Address staticBase, ghidra.program.model.address.Address dynamicPtrSymbol) {
			this.staticBase = staticBase;
			this.dynamicPtrSymbol = dynamicPtrSymbol;
		}

		static GlobalBase resolve(Program program, Varnode base, int maxSteps) {
			Varnode cur = VarnodeFlowUtil.unwrapTransparent(base, maxSteps);
			if (cur == null) {
				return null;
			}
			if (cur.isConstant()) {
				ghidra.program.model.address.Address a = program.getAddressFactory().getDefaultAddressSpace().getAddress(cur.getOffset());
				return a != null ? new GlobalBase(a, null) : null;
			}
			ghidra.program.model.address.Address addr = cur.getAddress();
			if (addr != null && addr.getAddressSpace() != null && addr.getAddressSpace().isMemorySpace() &&
					!addr.getAddressSpace().isStackSpace() && !addr.getAddressSpace().isRegisterSpace() && !addr.getAddressSpace().isUniqueSpace()) {
				// In many decompiler outputs, the base of a static global array appears as a direct RAM address varnode
				// (not a constant). Treat it as a static base; dynamic global pointers are handled via LOAD below.
				return new GlobalBase(addr, null);
			}
			PcodeOp def = cur.getDef();
			if (def == null) {
				return null;
			}
			int opc = def.getOpcode();
			if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB) && def.getNumInputs() >= 2) {
				Varnode a = def.getInput(0);
				Varnode b = def.getInput(1);
				if (a != null && b != null && b.isConstant()) {
					GlobalBase inner = resolve(program, a, maxSteps - 1);
					if (inner != null && inner.staticBase != null) {
						ghidra.program.model.address.Address adj = inner.staticBase.add(b.getOffset());
						return new GlobalBase(adj, null);
					}
					return inner;
				}
				if (a != null && b != null && a.isConstant()) {
					GlobalBase inner = resolve(program, b, maxSteps - 1);
					if (inner != null && inner.staticBase != null) {
						ghidra.program.model.address.Address adj = inner.staticBase.add(a.getOffset());
						return new GlobalBase(adj, null);
					}
					return inner;
				}
			}
			if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
				Varnode baseIn = def.getInput(0);
				Varnode idx = def.getInput(1);
				if (idx != null && idx.isConstant() && idx.getOffset() == 0) {
					return resolve(program, baseIn, maxSteps - 1);
				}
			}
			if (opc == PcodeOp.LOAD && def.getNumInputs() >= 2) {
				Varnode ptrSym = def.getInput(1);
				GlobalBase gb = resolve(program, ptrSym, maxSteps - 1);
				if (gb != null && (gb.staticBase != null || gb.dynamicPtrSymbol != null)) {
					ghidra.program.model.address.Address sym = gb.dynamicPtrSymbol != null ? gb.dynamicPtrSymbol : gb.staticBase;
					return new GlobalBase(null, sym);
				}
			}
			if (opc == PcodeOp.MULTIEQUAL) {
				if (def.getNumInputs() > 2) {
					return null;
				}
				ghidra.program.model.address.Address s = null;
				ghidra.program.model.address.Address d = null;
				for (int i = 0; i < def.getNumInputs(); i++) {
					GlobalBase g = resolve(program, def.getInput(i), maxSteps - 1);
					if (g == null) {
						continue;
					}
					if (g.staticBase != null) {
						s = s == null ? g.staticBase : (s.equals(g.staticBase) ? s : null);
					}
					if (g.dynamicPtrSymbol != null) {
						d = d == null ? g.dynamicPtrSymbol : (d.equals(g.dynamicPtrSymbol) ? d : null);
					}
				}
				if (s != null) {
					return new GlobalBase(s, null);
				}
				if (d != null) {
					return new GlobalBase(null, d);
				}
			}
			return null;
		}
	}

	private static final class ParsedAddress {
		final Varnode baseExpr;
		final Varnode idxExpr;
		final long stride;
		final long offset;

		ParsedAddress(Varnode baseExpr, Varnode idxExpr, long stride, long offset) {
			this.baseExpr = baseExpr;
			this.idxExpr = idxExpr;
			this.stride = stride;
			this.offset = offset;
		}

		static ParsedAddress parse(Program program, Varnode addr, int maxSteps) {
			Varnode cur = VarnodeFlowUtil.unwrapTransparent(addr, maxSteps);
			if (cur == null) {
				return null;
			}
			PcodeOp def = cur.getDef();
			if (def == null) {
				return null;
			}
			int opc = def.getOpcode();

			if (opc == PcodeOp.PTRADD && def.getNumInputs() >= 3) {
				Varnode base = def.getInput(0);
				Varnode idx = def.getInput(1);
				Varnode es = def.getInput(2);
				long stride = es != null && es.isConstant() ? es.getOffset() : -1;
				if (stride <= 0) {
					return null;
				}

				// Common decompiler pattern for struct field access:
				//   PTRADD(base, constIndex, elemSize)
				// Treat this as a constant byte offset layered on top of an inner parsed access.
				if (idx != null && idx.isConstant()) {
					long delta = idx.getOffset() * stride;
					ParsedAddress inner = parse(program, base, maxSteps - 1);
					if (inner != null) {
						return new ParsedAddress(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + delta);
					}
				}

				// Some binaries pre-scale the index and use PTRADD with elemSize=1:
				//   PTRADD(base, (idx * 8), 1)
				// Normalize to (base, idx, stride=8) so registry matching works.
				if (stride == 1 && idx != null) {
					ScaledIndexWithOffset sio = ScaledIndexWithOffset.extract(idx);
					if (sio != null && sio.stride > 0) {
						return new ParsedAddress(base, sio.idx, sio.stride, sio.extraOffset);
					}
				}

				return new ParsedAddress(base, idx, stride, 0);
			}

			if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB) && def.getNumInputs() >= 2) {
				Varnode a = def.getInput(0);
				Varnode b = def.getInput(1);
				if (b != null && b.isConstant()) {
					ParsedAddress inner = parse(program, a, maxSteps - 1);
					if (inner != null) {
						return new ParsedAddress(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + b.getOffset());
					}
				}
				if (a != null && a.isConstant()) {
					ParsedAddress inner = parse(program, b, maxSteps - 1);
					if (inner != null) {
						return new ParsedAddress(inner.baseExpr, inner.idxExpr, inner.stride, inner.offset + a.getOffset());
					}
				}
				ScaledIndex siA = ScaledIndex.extract(a);
				if (siA != null) {
					return new ParsedAddress(b, siA.idx, siA.stride, 0);
				}
				ScaledIndex siB = ScaledIndex.extract(b);
				if (siB != null) {
					return new ParsedAddress(a, siB.idx, siB.stride, 0);
				}
			}

			return null;
		}
	}

	private static final class ScaledIndex {
		final Varnode idx;
		final long stride;

		ScaledIndex(Varnode idx, long stride) {
			this.idx = idx;
			this.stride = stride;
		}

		static ScaledIndex extract(Varnode vn) {
			return extract(vn, 6);
		}

		private static ScaledIndex extract(Varnode vn, int depth) {
			if (depth <= 0) {
				return null;
			}
			Varnode cur = unwrapIndexLike(vn, 8);
			if (cur == null) {
				return null;
			}
			PcodeOp def = cur.getDef();
			if (def == null || def.getNumInputs() < 2) {
				return null;
			}
			int opc = def.getOpcode();
			if ((opc == PcodeOp.INT_ADD || opc == PcodeOp.INT_SUB) && def.getNumInputs() >= 2) {
				ScaledIndex a = extract(def.getInput(0), depth - 1);
				ScaledIndex b = extract(def.getInput(1), depth - 1);
				if (a != null && b != null && sameIndexRoot(a.idx, b.idx)) {
					long stride = opc == PcodeOp.INT_ADD ? (a.stride + b.stride) : (a.stride - b.stride);
					if (stride > 0) {
						return new ScaledIndex(a.idx, stride);
					}
				}
			}
			if (opc == PcodeOp.INT_MULT) {
				Varnode a = def.getInput(0);
				Varnode b = def.getInput(1);
				if (a != null && a.isConstant() && b != null) {
					return new ScaledIndex(b, a.getOffset());
				}
				if (b != null && b.isConstant() && a != null) {
					return new ScaledIndex(a, b.getOffset());
				}
			}
			if (opc == PcodeOp.INT_LEFT) {
				Varnode a = def.getInput(0);
				Varnode sh = def.getInput(1);
				if (a != null && sh != null && sh.isConstant()) {
					long stride = 1L << sh.getOffset();
					return new ScaledIndex(a, stride);
				}
			}
			return null;
		}
	}

	private static final class ScaledIndexWithOffset {
		final Varnode idx;
		final long stride;
		final long extraOffset;

		private ScaledIndexWithOffset(Varnode idx, long stride, long extraOffset) {
			this.idx = idx;
			this.stride = stride;
			this.extraOffset = extraOffset;
		}

		static ScaledIndexWithOffset extract(Varnode vn) {
			return extract(vn, 6);
		}

		private static ScaledIndexWithOffset extract(Varnode vn, int depth) {
			if (depth <= 0 || vn == null) {
				return null;
			}
			Varnode cur = VarnodeFlowUtil.unwrapTransparent(vn, 8);
			if (cur == null) {
				return null;
			}
			PcodeOp def = cur.getDef();
			if (def != null && def.getNumInputs() >= 2) {
				int opc = def.getOpcode();
				if (opc == PcodeOp.INT_ADD || opc == PcodeOp.PTRSUB) {
					Varnode a = def.getInput(0);
					Varnode b = def.getInput(1);
					if (a != null && a.isConstant()) {
						ScaledIndexWithOffset inner = extract(b, depth - 1);
						if (inner != null) {
							return new ScaledIndexWithOffset(inner.idx, inner.stride, inner.extraOffset + a.getOffset());
						}
					}
					if (b != null && b.isConstant()) {
						ScaledIndexWithOffset inner = extract(a, depth - 1);
						if (inner != null) {
							long extra = opc == PcodeOp.PTRSUB ? inner.extraOffset - b.getOffset() : inner.extraOffset + b.getOffset();
							return new ScaledIndexWithOffset(inner.idx, inner.stride, extra);
						}
					}
				}
			}
			ScaledIndex si = ScaledIndex.extract(cur);
			if (si != null) {
				return new ScaledIndexWithOffset(si.idx, si.stride, 0);
			}
			return null;
		}
	}

	private static Varnode unwrapIndexLike(Varnode vn, int maxDepth) {
		Varnode cur = vn;
		int depth = 0;
		while (cur != null && depth++ < maxDepth) {
			PcodeOp def = cur.getDef();
			if (def == null) {
				return cur;
			}
			int opcode = def.getOpcode();
			switch (opcode) {
				case PcodeOp.COPY:
				case PcodeOp.CAST:
				case PcodeOp.SUBPIECE:
				case PcodeOp.INT_ZEXT:
				case PcodeOp.INT_SEXT:
					cur = def.getInput(0);
					continue;
				case PcodeOp.INT_ADD:
				case PcodeOp.INT_SUB: {
					if (def.getNumInputs() < 2) {
						return cur;
					}
					Varnode a = def.getInput(0);
					Varnode b = def.getInput(1);
					if (a != null && a.isConstant() && b != null) {
						cur = b;
						continue;
					}
					if (b != null && b.isConstant() && a != null) {
						cur = a;
						continue;
					}
					return cur;
				}
				case PcodeOp.INT_AND: {
					if (def.getNumInputs() < 2) {
						return cur;
					}
					Varnode a = def.getInput(0);
					Varnode b = def.getInput(1);
					if (a != null && a.isConstant() && b != null) {
						cur = b;
						continue;
					}
					if (b != null && b.isConstant() && a != null) {
						cur = a;
						continue;
					}
					return cur;
				}
				default:
					return cur;
			}
		}
		return cur;
	}

	private static boolean sameIndexRoot(Varnode a, Varnode b) {
		if (a == b) {
			return true;
		}
		if (a == null || b == null) {
			return false;
		}
		HighVariable ha = a.getHigh();
		HighVariable hb = b.getHigh();
		if (ha != null && hb != null && ha == hb) {
			return true;
		}
		Address aa = a.getAddress();
		Address bb = b.getAddress();
		if (aa != null && bb != null && aa.getAddressSpace() != null && bb.getAddressSpace() != null) {
			if (aa.getAddressSpace().isStackSpace() && bb.getAddressSpace().isStackSpace()) {
				return aa.getOffset() == bb.getOffset();
			}
			if (aa.getAddressSpace().isRegisterSpace() && bb.getAddressSpace().isRegisterSpace()) {
				return aa.getOffset() == bb.getOffset();
			}
		}
		return false;
	}

	private static Long constSigned(Varnode vn) {
		if (vn == null || !vn.isConstant()) {
			return null;
		}
		long raw = vn.getOffset();
		int bits = vn.getSize() * 8;
		return bits >= 64 ? raw : (raw << (64 - bits)) >> (64 - bits);
	}

	private static boolean isConstZero(Varnode vn) {
		return vn != null && vn.isConstant() && vn.getOffset() == 0;
	}

	private static long normalizeDescriptorPtrOffset(HeapRegistry reg, long parsedOffset) {
		if (reg == null || reg.entryKind != HeapRegistry.EntryKind.DESCRIPTOR_STRUCT) {
			return parsedOffset;
		}
		Long ptrHint = metadataLong(reg, HeapRegistry.META_DESCRIPTOR_PTR_OFFSET_HINT);
		Long sizeHint = metadataLong(reg, HeapRegistry.META_DESCRIPTOR_SIZE_OFFSET_HINT);
		if (ptrHint == null || parsedOffset == ptrHint.longValue()) {
			return parsedOffset;
		}
		if (parsedOffset == 0 && ptrHint.longValue() != 0 && (sizeHint == null || sizeHint.longValue() == 0)) {
			return ptrHint.longValue();
		}
		return parsedOffset;
	}

	private static Long metadataLong(HeapRegistry reg, String key) {
		if (reg == null || key == null || reg.metadata == null) {
			return null;
		}
		Object raw = reg.metadata.get(key);
		if (raw instanceof Long l) {
			return l;
		}
		if (raw instanceof Integer i) {
			return i.longValue();
		}
		if (raw instanceof Number n) {
			return n.longValue();
		}
		return null;
	}
}
