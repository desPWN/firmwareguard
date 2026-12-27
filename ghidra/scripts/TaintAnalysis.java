// Ghidra headless script: Source-to-sink call-graph & intraprocedural path analysis.
//
// Usage with analyzeHeadless:
//   analyzeHeadless <project_dir> <project_name> \
//     -import <binary_path> \
//     -postScript TaintAnalysis.java <sources_csv> <sinks_csv> \
//     -deleteProject
//
// Outputs JSON between ===TAINT_START=== / ===TAINT_END===
//
// @category FirmwareGuard
// @author FirmwareGuard AI

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

public class TaintAnalysis extends GhidraScript {

    private static final int MAX_PATHS = 50;

    private String[] resolveScriptArgs() throws Exception {
        String argsFile = System.getenv("FIRMWAREGUARD_SCRIPT_ARGS_FILE");
        if (argsFile != null && !argsFile.isEmpty()) {
            Path p = Paths.get(argsFile);
            if (Files.isRegularFile(p)) {
                List<String> lines = Files.readAllLines(p, StandardCharsets.UTF_8);
                List<String> decoded = new ArrayList<>();
                for (String line : lines) {
                    String trimmed = line.trim();
                    if (!trimmed.isEmpty()) {
                        decoded.add(new String(
                            Base64.getDecoder().decode(trimmed),
                            StandardCharsets.UTF_8
                        ));
                    }
                }
                return decoded.toArray(new String[0]);
            }
        }
        return getScriptArgs();
    }

    private Set<String> parseCsvNames(String csv) {
        Set<String> names = new HashSet<>();
        if (csv == null) return names;
        for (String part : csv.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                names.add(trimmed);
            }
        }
        return names;
    }

    /**
     * Resolve the callee function name for a reference, handling PLT thunks,
     * EXTERNAL references, and MIPS PIC/GOT pointer references (PTR_<sym>_<addr>).
     */
    private String resolveCalleeName(Reference ref, FunctionManager funcManager, SymbolTable symTable) {
        Address targetAddr = ref.getToAddress();
        if (targetAddr == null) return null;

        Function targetFunc = funcManager.getFunctionAt(targetAddr);
        if (targetFunc != null) {
            if (targetFunc.isThunk()) {
                Function thunked = targetFunc.getThunkedFunction(true);
                if (thunked != null) {
                    return thunked.getName();
                }
            }
            return targetFunc.getName();
        }

        // Handle MIPS PIC/GOT loads (e.g., lw $t9, -0x7fb0($gp) referencing PTR_system_... or external symbol)
        Symbol sym = symTable.getPrimarySymbol(targetAddr);
        if (sym != null) {
            String sname = sym.getName();
            if (sname.startsWith("PTR_")) {
                // Ghidra names GOT pointer entries PTR_<symbol>_<addr>
                String rest = sname.substring(4);
                int lastUnderscore = rest.lastIndexOf('_');
                if (lastUnderscore > 0) {
                    return rest.substring(0, lastUnderscore);
                }
                return rest;
            }
            // Follow pointer data reference to an external/real function if defined
            Data data = currentProgram.getListing().getDefinedDataAt(targetAddr);
            if (data != null && data.isPointer()) {
                Reference[] ptrRefs = data.getReferencesFrom();
                for (Reference pr : ptrRefs) {
                    Function pointed = funcManager.getFunctionAt(pr.getToAddress());
                    if (pointed != null) {
                        return pointed.isThunk() && pointed.getThunkedFunction(true) != null
                            ? pointed.getThunkedFunction(true).getName()
                            : pointed.getName();
                    }
                    Symbol pointedSym = symTable.getPrimarySymbol(pr.getToAddress());
                    if (pointedSym != null && pointedSym.isExternal()) {
                        return pointedSym.getName();
                    }
                }
            }
            if (sym.isExternal() || sym.getSymbolType() == SymbolType.FUNCTION) {
                return sname;
            }
        }
        return null;
    }

    @Override
    public void run() throws Exception {
        String[] args = resolveScriptArgs();
        if (args.length < 2) {
            println("ERROR: Two arguments required: <sources_csv> <sinks_csv>");
            println("Usage: -postScript TaintAnalysis.java getenv,recv system,popen");
            return;
        }

        Set<String> sourceNames = parseCsvNames(args[0]);
        Set<String> sinkNames = parseCsvNames(args[1]);

        FunctionManager funcManager = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        SymbolTable symTable = currentProgram.getSymbolTable();

        Map<Function, List<CallInfo>> funcSources = new LinkedHashMap<>();
        Map<Function, List<CallInfo>> funcSinks = new LinkedHashMap<>();
        Map<Function, Set<Function>> funcCallees = new LinkedHashMap<>();

        FunctionIterator funcIter = funcManager.getFunctions(true);
        while (funcIter.hasNext()) {
            if (monitor.isCancelled()) break;
            Function func = funcIter.next();
            if (func.isThunk()) continue;

            InstructionIterator insnIter = listing.getInstructions(func.getBody(), true);
            while (insnIter.hasNext()) {
                Instruction insn = insnIter.next();
                Reference[] refs = insn.getReferencesFrom();
                for (Reference ref : refs) {
                    RefType rtype = ref.getReferenceType();
                    boolean isDirectCall = rtype.isCall();
                    boolean isDataOrRead = rtype.isRead() || rtype.isData();
                    if (!isDirectCall && !isDataOrRead) continue;

                    Address targetAddr = ref.getToAddress();
                    Function targetFunc = funcManager.getFunctionAt(targetAddr);
                    if (isDirectCall && targetFunc != null) {
                        funcCallees.computeIfAbsent(func, k -> new LinkedHashSet<>()).add(targetFunc);
                    }

                    String calleeName = resolveCalleeName(ref, funcManager, symTable);
                    if (calleeName == null) continue;

                    Address callSite = insn.getAddress();
                    if (sourceNames.contains(calleeName)) {
                        funcSources.computeIfAbsent(func, k -> new ArrayList<>())
                            .add(new CallInfo(callSite, calleeName, targetFunc));
                    }
                    if (sinkNames.contains(calleeName)) {
                        funcSinks.computeIfAbsent(func, k -> new ArrayList<>())
                            .add(new CallInfo(callSite, calleeName, targetFunc));
                    }
                }
            }
        }

        List<Map<String, Object>> paths = new ArrayList<>();
        Set<String> seenIntra = new HashSet<>();

        // Step 2: Intraprocedural — functions containing both source and sink references
        for (Map.Entry<Function, List<CallInfo>> entry : funcSources.entrySet()) {
            if (paths.size() >= MAX_PATHS) break;

            Function func = entry.getKey();
            List<CallInfo> sources = entry.getValue();
            List<CallInfo> sinks = funcSinks.get(func);
            if (sinks == null) continue;

            for (CallInfo src : sources) {
                for (CallInfo sink : sinks) {
                    if (paths.size() >= MAX_PATHS) break;
                    boolean forward = src.callSite.compareTo(sink.callSite) < 0;
                    String dedupKey = func.getEntryPoint() + "|" + src.calleeName + "|" + sink.calleeName + "|" + forward;
                    if (!seenIntra.add(dedupKey)) continue;

                    Map<String, Object> path = new LinkedHashMap<>();
                    path.put("function", func.getName());
                    path.put("function_address", func.getEntryPoint().toString());
                    path.put("source_func", src.calleeName);
                    path.put("source_call_site", src.callSite.toString());
                    path.put("sink_func", sink.calleeName);
                    path.put("sink_call_site", sink.callSite.toString());
                    path.put("interprocedural", false);
                    path.put("confidence", forward ? "high" : "medium");
                    paths.add(path);
                }
            }
        }

        // Step 3: Interprocedural — function A calls source and calls B which calls a sink
        Set<String> seenInter = new HashSet<>();
        for (Map.Entry<Function, List<CallInfo>> entry : funcSources.entrySet()) {
            if (paths.size() >= MAX_PATHS) break;

            Function callerFunc = entry.getKey();
            List<CallInfo> sources = entry.getValue();
            Set<Function> callees = funcCallees.getOrDefault(callerFunc, Collections.emptySet());

            for (Function callee : callees) {
                if (paths.size() >= MAX_PATHS) break;
                if (callee.equals(callerFunc)) continue;

                List<CallInfo> calleeSinks = funcSinks.get(callee);
                if (calleeSinks == null) continue;

                for (CallInfo src : sources) {
                    for (CallInfo sink : calleeSinks) {
                        if (paths.size() >= MAX_PATHS) break;
                        String dedupKey = callerFunc.getEntryPoint() + "|" + callee.getEntryPoint()
                            + "|" + src.calleeName + "|" + sink.calleeName;
                        if (!seenInter.add(dedupKey)) continue;

                        Map<String, Object> path = new LinkedHashMap<>();
                        path.put("function", callerFunc.getName());
                        path.put("function_address", callerFunc.getEntryPoint().toString());
                        path.put("source_func", src.calleeName);
                        path.put("source_call_site", src.callSite.toString());
                        path.put("sink_func", sink.calleeName);
                        path.put("sink_call_site", sink.callSite.toString());
                        path.put("sink_function", callee.getName());
                        path.put("interprocedural", true);
                        path.put("confidence", "medium");
                        paths.add(path);
                        break;
                    }
                    if (paths.size() >= MAX_PATHS) break;
                }
            }
        }

        println("===TAINT_START===");
        println(toJson(paths));
        println("===TAINT_END===");
    }

    private static class CallInfo {
        final Address callSite;
        final String calleeName;
        final Function targetFunc;

        CallInfo(Address callSite, String calleeName, Function targetFunc) {
            this.callSite = callSite;
            this.calleeName = calleeName;
            this.targetFunc = targetFunc;
        }
    }

    private String toJson(List<Map<String, Object>> paths) {
        StringBuilder sb = new StringBuilder();
        sb.append("[");

        for (int i = 0; i < paths.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("{");

            Map<String, Object> path = paths.get(i);
            List<String> fields = new ArrayList<>();
            for (Map.Entry<String, Object> e : path.entrySet()) {
                Object val = e.getValue();
                if (val instanceof Boolean) {
                    fields.add("\"" + e.getKey() + "\":" + val);
                } else {
                    fields.add("\"" + e.getKey() + "\":" + jsonString(val.toString()));
                }
            }
            sb.append(String.join(",", fields));
            sb.append("}");
        }

        sb.append("]");
        return sb.toString();
    }

    private String jsonString(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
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
