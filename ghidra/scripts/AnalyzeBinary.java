// Ghidra headless script: Full binary analysis — extracts ALL data in one pass.
//
// Usage with analyzeHeadless:
//   analyzeHeadless <project_dir> <project_name> \
//     -import <binary_path> \
//     -postScript AnalyzeBinary.java \
//     -deleteProject
//
// Outputs a single JSON object between ===ANALYSIS_START=== / ===ANALYSIS_END===
// containing: binary_info, functions, imports, exports, xrefs, disassembly,
// decompilation, and main_detection results.
//
// @category FirmwareGuard
// @author FirmwareGuard AI

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

import java.util.*;

public class AnalyzeBinary extends GhidraScript {

    private static final int MAX_FUNCTIONS = 500;
    private static final int MAX_INSTRUCTIONS_PER_FUNCTION = 500;
    private static final int MAX_XREFS_PER_FUNCTION = 100;
    private static final int MAX_DECOMPILED_FUNCTIONS = 200;
    private static final int DECOMPILE_TIMEOUT_PER_FUNC = 30; // seconds per function
    private static final long DEFAULT_DECOMPILE_BUDGET_MS = 180_000L; // total wall-clock cap

    private static final Set<String> NON_MAIN_RUNTIME_FUNCS = new HashSet<>(Arrays.asList(
        "__libc_start_main", "__libc_csu_init", "__libc_csu_fini",
        "_start", "_init", "_fini", "__do_global_dtors_aux",
        "frame_dummy", "register_tm_clones", "deregister_tm_clones",
        "__uClibc_main", "_ftext", "__start"
    ));

    @Override
    public void run() throws Exception {
        println("===ANALYSIS_START===");

        FunctionManager funcManager = currentProgram.getFunctionManager();

        // 1. Detect main across ALL functions BEFORE truncating to MAX_FUNCTIONS
        MainDetectionResult mainResult = detectMain(funcManager);

        // 2. Collect functions (sorted by size desc, capped, always including detected main)
        List<Function> allFunctions = collectFunctions(funcManager, mainResult.func);

        // Build unique JSON keys for functions (largest keeps bare name; duplicates get @addr)
        Map<Function, String> funcKeyMap = buildUniqueFunctionKeys(allFunctions);

        StringBuilder json = new StringBuilder();
        json.append("{");
        json.append("\"binary_info\":").append(buildBinaryInfo()).append(",");
        json.append("\"main_detection\":").append(mainResult.json).append(",");
        json.append("\"functions\":").append(buildFunctionsList(allFunctions)).append(",");
        json.append("\"imports\":").append(buildImports()).append(",");
        json.append("\"exports\":").append(buildExports()).append(",");
        json.append("\"xrefs\":").append(buildXrefs(allFunctions, funcKeyMap)).append(",");
        json.append("\"disassembly\":").append(buildDisassembly(allFunctions, funcKeyMap)).append(",");
        json.append("\"decompilation\":").append(buildDecompilation(allFunctions, funcKeyMap));
        json.append("}");

        println(json.toString());
        println("===ANALYSIS_END===");
    }

    private Map<Function, String> buildUniqueFunctionKeys(List<Function> functions) {
        Map<Function, String> keys = new LinkedHashMap<>();
        Set<String> used = new HashSet<>();
        for (Function f : functions) {
            String base = f.getName();
            if (!used.contains(base)) {
                used.add(base);
                keys.put(f, base);
            } else {
                String disambig = base + "@" + f.getEntryPoint().toString();
                used.add(disambig);
                keys.put(f, disambig);
            }
        }
        return keys;
    }

    // -----------------------------------------------------------------------
    // Binary Info
    // -----------------------------------------------------------------------

    private String buildBinaryInfo() {
        Language lang = currentProgram.getLanguage();
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"arch\":").append(jsonStr(lang.getProcessor().toString())).append(",");
        sb.append("\"endian\":").append(jsonStr(lang.isBigEndian() ? "big" : "little")).append(",");
        sb.append("\"bits\":").append(lang.getDefaultSpace().getSize()).append(",");
        sb.append("\"format\":").append(jsonStr(currentProgram.getExecutableFormat())).append(",");

        AddressIterator epIter = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        sb.append("\"entry_point\":").append(jsonStr(
            epIter.hasNext() ? epIter.next().toString() : "unknown"
        )).append(",");

        // Linked libraries from external manager
        sb.append("\"libraries\":[");
        try {
            String[] extLibs = currentProgram.getExternalManager().getExternalLibraryNames();
            boolean first = true;
            for (String lib : extLibs) {
                if (lib.equals("<EXTERNAL>")) continue;
                if (!first) sb.append(",");
                sb.append(jsonStr(lib));
                first = false;
            }
        } catch (Exception e) {
            // ignore
        }
        sb.append("],");

        sb.append("\"compiler\":").append(jsonStr(currentProgram.getCompiler())).append(",");
        sb.append("\"image_base\":").append(jsonStr(currentProgram.getImageBase().toString()));
        sb.append("}");
        return sb.toString();
    }

    // -----------------------------------------------------------------------
    // Function collection
    // -----------------------------------------------------------------------

    private List<Function> collectFunctions(FunctionManager funcManager, Function mainFunc) {
        List<Function> funcs = new ArrayList<>();
        FunctionIterator iter = funcManager.getFunctions(true);
        while (iter.hasNext()) {
            funcs.add(iter.next());
        }

        // Sort by body size descending
        funcs.sort((a, b) -> Long.compare(
            b.getBody().getNumAddresses(),
            a.getBody().getNumAddresses()
        ));

        // Cap at MAX_FUNCTIONS while preserving detected main
        if (funcs.size() > MAX_FUNCTIONS) {
            List<Function> capped = new ArrayList<>(funcs.subList(0, MAX_FUNCTIONS));
            if (mainFunc != null && !capped.contains(mainFunc)) {
                capped.set(capped.size() - 1, mainFunc);
            }
            return capped;
        }
        return funcs;
    }

    // -----------------------------------------------------------------------
    // Main detection
    // -----------------------------------------------------------------------

    private static class MainDetectionResult {
        final Function func;
        final String json;

        MainDetectionResult(Function func, String json) {
            this.func = func;
            this.json = json;
        }
    }

    private MainDetectionResult detectMain(FunctionManager funcManager) {
        // Strategy 1: Scan ALL functions for an existing non-thunk "main"
        FunctionIterator allIter = funcManager.getFunctions(true);
        while (allIter.hasNext()) {
            Function f = allIter.next();
            if (f.getName().equals("main") && !f.isThunk()) {
                return new MainDetectionResult(
                    f,
                    "{\"found\":true,\"address\":" + jsonStr(f.getEntryPoint().toString())
                        + ",\"method\":\"symbol_name\"}"
                );
            }
        }

        // Strategy 2: Find __libc_start_main / __uClibc_main calls and extract first arg
        try {
            SymbolTable symbolTable = currentProgram.getSymbolTable();
            for (String startSymName : new String[]{"__libc_start_main", "__uClibc_main"}) {
                for (Symbol sym : symbolTable.getSymbols(startSymName)) {
                    for (Reference ref : getReferencesTo(sym.getAddress())) {
                        Address callAddr = ref.getFromAddress();
                        Function callerFunc = funcManager.getFunctionContaining(callAddr);
                        if (callerFunc == null) continue;

                        Instruction insn = currentProgram.getListing().getInstructionAt(callAddr);
                        if (insn == null) continue;

                        // Collect candidate function references within 12 instructions before the call.
                        // Prefer an instruction that writes the first-arg register (a0/r0/x0/rdi),
                        // otherwise pick the earliest (furthest back) non-runtime candidate rather
                        // than the closest (which is usually __libc_csu_fini / init).
                        Function firstArgMatch = null;
                        Function earliestCandidate = null;
                        Instruction prev = insn;
                        for (int i = 0; i < 12 && prev != null; i++) {
                            prev = prev.getPrevious();
                            if (prev == null) break;

                            String insnText = prev.toString().toLowerCase();
                            boolean loadsArg0 = insnText.contains("rdi") || insnText.contains("a0")
                                || insnText.contains("r0") || insnText.contains("x0");

                            for (Reference prevRef : prev.getReferencesFrom()) {
                                Address targetAddr = prevRef.getToAddress();
                                Function targetFunc = funcManager.getFunctionAt(targetAddr);
                                if (targetFunc != null && !targetFunc.isThunk()
                                    && !NON_MAIN_RUNTIME_FUNCS.contains(targetFunc.getName())
                                    && !targetFunc.getEntryPoint().equals(callerFunc.getEntryPoint())) {
                                    earliestCandidate = targetFunc;
                                    if (loadsArg0 && firstArgMatch == null) {
                                        firstArgMatch = targetFunc;
                                    }
                                }
                            }
                        }

                        Function chosen = firstArgMatch != null ? firstArgMatch : earliestCandidate;
                        if (chosen != null) {
                            String mainAddr = chosen.getEntryPoint().toString();
                            // Capture original name BEFORE renaming to "main"
                            String originalName = chosen.getName();
                            if (originalName.startsWith("FUN_")) {
                                try {
                                    chosen.setName("main", SourceType.ANALYSIS);
                                } catch (Exception e) {
                                    // name conflict, keep existing name
                                }
                            }
                            return new MainDetectionResult(
                                chosen,
                                "{\"found\":true,\"address\":" + jsonStr(mainAddr)
                                    + ",\"original_name\":" + jsonStr(originalName)
                                    + ",\"method\":\"libc_start_main_arg\"}"
                            );
                        }
                    }
                }
            }
        } catch (Exception e) {
            // Heuristic failed
        }

        // Strategy 3: Check external entry point
        try {
            AddressIterator entryIter = currentProgram.getSymbolTable().getExternalEntryPointIterator();
            if (entryIter.hasNext()) {
                Address entryPoint = entryIter.next();
                Function entryFunc = funcManager.getFunctionAt(entryPoint);
                if (entryFunc != null && entryFunc.getName().equals("main")) {
                    return new MainDetectionResult(
                        entryFunc,
                        "{\"found\":true,\"address\":" + jsonStr(entryPoint.toString())
                            + ",\"method\":\"entry_point\"}"
                    );
                }
            }
        } catch (Exception e) {
            // ignore
        }

        return new MainDetectionResult(null, "{\"found\":false}");
    }

    // -----------------------------------------------------------------------
    // Functions list
    // -----------------------------------------------------------------------

    private String buildFunctionsList(List<Function> functions) {
        StringBuilder sb = new StringBuilder();
        sb.append("[");
        boolean first = true;
        for (Function f : functions) {
            if (monitor.isCancelled()) break;
            if (!first) sb.append(",");
            sb.append("{");
            sb.append("\"name\":").append(jsonStr(f.getName())).append(",");
            sb.append("\"address\":").append(jsonStr(f.getEntryPoint().toString())).append(",");
            sb.append("\"size\":").append(f.getBody().getNumAddresses()).append(",");
            sb.append("\"is_thunk\":").append(f.isThunk()).append(",");
            sb.append("\"calling_convention\":").append(
                jsonStr(f.getCallingConventionName() != null ? f.getCallingConventionName() : "unknown")
            );
            sb.append("}");
            first = false;
        }
        sb.append("]");
        return sb.toString();
    }

    // -----------------------------------------------------------------------
    // Imports
    // -----------------------------------------------------------------------

    private String buildImports() {
        StringBuilder sb = new StringBuilder();
        sb.append("[");
        boolean first = true;
        try {
            ExternalManager extManager = currentProgram.getExternalManager();
            for (String libName : extManager.getExternalLibraryNames()) {
                if (libName.equals("<EXTERNAL>")) {
                    Iterator<ExternalLocation> extIter = extManager.getExternalLocations(libName);
                    while (extIter.hasNext()) {
                        ExternalLocation extLoc = extIter.next();
                        if (extLoc.getFunction() != null || extLoc.isFunction()) {
                            if (!first) sb.append(",");
                            sb.append("{");
                            sb.append("\"name\":").append(jsonStr(extLoc.getLabel())).append(",");
                            sb.append("\"library\":null");
                            sb.append("}");
                            first = false;
                        }
                    }
                    continue;
                }
                Iterator<ExternalLocation> extIter = extManager.getExternalLocations(libName);
                while (extIter.hasNext()) {
                    ExternalLocation extLoc = extIter.next();
                    if (!first) sb.append(",");
                    sb.append("{");
                    sb.append("\"name\":").append(jsonStr(extLoc.getLabel())).append(",");
                    sb.append("\"library\":").append(jsonStr(libName));
                    sb.append("}");
                    first = false;
                }
            }
        } catch (Exception e) {
            // ignore
        }
        sb.append("]");
        return sb.toString();
    }

    // -----------------------------------------------------------------------
    // Exports
    // -----------------------------------------------------------------------

    private String buildExports() {
        StringBuilder sb = new StringBuilder();
        sb.append("[");
        boolean first = true;
        try {
            SymbolTable symbolTable = currentProgram.getSymbolTable();
            AddressIterator iter = symbolTable.getExternalEntryPointIterator();
            while (iter.hasNext()) {
                Address addr = iter.next();
                Symbol[] symbols = symbolTable.getSymbols(addr);
                String name = (symbols.length > 0) ? symbols[0].getName() : addr.toString();
                if (!first) sb.append(",");
                sb.append("{");
                sb.append("\"name\":").append(jsonStr(name)).append(",");
                sb.append("\"address\":").append(jsonStr(addr.toString()));
                sb.append("}");
                first = false;
            }
        } catch (Exception e) {
            // ignore
        }
        sb.append("]");
        return sb.toString();
    }

    // -----------------------------------------------------------------------
    // Xrefs
    // -----------------------------------------------------------------------

    private String buildXrefs(List<Function> functions, Map<Function, String> funcKeyMap) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        boolean first = true;
        ReferenceManager refManager = currentProgram.getReferenceManager();
        FunctionManager funcManager = currentProgram.getFunctionManager();

        for (Function f : functions) {
            if (monitor.isCancelled()) break;

            if (!first) sb.append(",");
            sb.append(jsonStr(funcKeyMap.get(f))).append(":{");

            // Xrefs TO this function
            sb.append("\"to\":[");
            Reference[] refsTo = getReferencesTo(f.getEntryPoint());
            int countTo = 0;
            boolean firstTo = true;
            for (Reference ref : refsTo) {
                if (countTo >= MAX_XREFS_PER_FUNCTION) break;
                if (!firstTo) sb.append(",");
                sb.append("{");
                sb.append("\"from\":").append(jsonStr(ref.getFromAddress().toString())).append(",");
                sb.append("\"type\":").append(jsonStr(ref.getReferenceType().getName()));
                Function caller = funcManager.getFunctionContaining(ref.getFromAddress());
                if (caller != null) {
                    sb.append(",\"from_func\":").append(jsonStr(caller.getName()));
                }
                sb.append("}");
                firstTo = false;
                countTo++;
            }
            sb.append("],");

            // Xrefs FROM this function
            sb.append("\"from\":[");
            Set<String> seenFrom = new HashSet<>();
            AddressSetView body = f.getBody();
            int countFrom = 0;
            boolean firstFrom = true;

            for (Address addr : body.getAddresses(true)) {
                if (countFrom >= MAX_XREFS_PER_FUNCTION) break;
                if (monitor.isCancelled()) break;

                Reference[] refsFrom = refManager.getReferencesFrom(addr);
                for (Reference ref : refsFrom) {
                    if (countFrom >= MAX_XREFS_PER_FUNCTION) break;
                    Address toAddr = ref.getToAddress();
                    String key = toAddr.toString();
                    if (seenFrom.contains(key)) continue;
                    seenFrom.add(key);

                    Function targetFunc = funcManager.getFunctionAt(toAddr);
                    if (targetFunc == null) {
                        Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(toAddr);
                        if (sym == null || sym.getSymbolType() == SymbolType.LABEL) continue;
                    }

                    if (!firstFrom) sb.append(",");
                    sb.append("{");
                    sb.append("\"from\":").append(jsonStr(addr.toString())).append(",");
                    sb.append("\"to\":").append(jsonStr(toAddr.toString())).append(",");
                    sb.append("\"type\":").append(jsonStr(ref.getReferenceType().getName()));
                    if (targetFunc != null) {
                        sb.append(",\"to_func\":").append(jsonStr(targetFunc.getName()));
                    }
                    sb.append("}");
                    firstFrom = false;
                    countFrom++;
                }
            }
            sb.append("]");

            sb.append("}");
            first = false;
        }

        sb.append("}");
        return sb.toString();
    }

    // -----------------------------------------------------------------------
    // Disassembly
    // -----------------------------------------------------------------------

    private String buildDisassembly(List<Function> functions, Map<Function, String> funcKeyMap) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        boolean first = true;
        Listing listing = currentProgram.getListing();

        for (Function f : functions) {
            if (monitor.isCancelled()) break;
            if (!first) sb.append(",");

            StringBuilder disasm = new StringBuilder();
            InstructionIterator instrIter = listing.getInstructions(f.getBody(), true);
            int count = 0;
            while (instrIter.hasNext() && count < MAX_INSTRUCTIONS_PER_FUNCTION) {
                Instruction insn = instrIter.next();
                disasm.append(insn.getAddress().toString());
                disasm.append("  ");
                disasm.append(insn.toString());
                disasm.append("\n");
                count++;
            }
            if (instrIter.hasNext()) {
                disasm.append("... (truncated at " + MAX_INSTRUCTIONS_PER_FUNCTION + " instructions)\n");
            }

            sb.append(jsonStr(funcKeyMap.get(f))).append(":").append(jsonStr(disasm.toString()));
            first = false;
        }

        sb.append("}");
        return sb.toString();
    }

    // -----------------------------------------------------------------------
    // Decompilation (bounded by total wall-clock budget)
    // -----------------------------------------------------------------------

    private long getDecompileBudgetMs() {
        String envBudget = System.getenv("FIRMWAREGUARD_DECOMPILE_BUDGET_SEC");
        if (envBudget != null && !envBudget.isEmpty()) {
            try {
                long sec = Long.parseLong(envBudget.trim());
                if (sec >= 10) return sec * 1000L;
            } catch (NumberFormatException ignored) {
                // fall back to default
            }
        }
        return DEFAULT_DECOMPILE_BUDGET_MS;
    }

    private String buildDecompilation(List<Function> functions, Map<Function, String> funcKeyMap) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");

        DecompInterface decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        decompiler.setOptions(options);

        if (!decompiler.openProgram(currentProgram)) {
            sb.append("}");
            return sb.toString();
        }

        long deadlineMs = System.currentTimeMillis() + getDecompileBudgetMs();

        try {
            boolean first = true;
            int decompCount = 0;

            for (Function f : functions) {
                if (monitor.isCancelled()) break;
                if (decompCount >= MAX_DECOMPILED_FUNCTIONS) break;

                long remainingMs = deadlineMs - System.currentTimeMillis();
                if (remainingMs <= 1000L) {
                    break;
                }

                // Skip thunks and tiny functions
                if (f.isThunk() || f.getBody().getNumAddresses() < 4) {
                    continue;
                }

                int timeoutSec = (int) Math.min(DECOMPILE_TIMEOUT_PER_FUNC, Math.max(2L, remainingMs / 1000L));
                DecompileResults results = decompiler.decompileFunction(f, timeoutSec, monitor);

                if (results.getDecompiledFunction() != null) {
                    String code = results.getDecompiledFunction().getC();
                    if (code != null && !code.isEmpty()) {
                        if (!first) sb.append(",");
                        sb.append(jsonStr(funcKeyMap.get(f))).append(":").append(jsonStr(code));
                        first = false;
                        decompCount++;
                    }
                }
            }
        } finally {
            decompiler.dispose();
        }

        sb.append("}");
        return sb.toString();
    }

    // -----------------------------------------------------------------------
    // JSON helpers
    // -----------------------------------------------------------------------

    private String jsonStr(String value) {
        if (value == null) return "null";
        StringBuilder sb = new StringBuilder();
        sb.append("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append("\"");
        return sb.toString();
    }
}
