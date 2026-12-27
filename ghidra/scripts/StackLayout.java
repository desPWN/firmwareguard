// Ghidra headless script: Extract annotated stack frame layout for a function.
//
// Usage with analyzeHeadless:
//   analyzeHeadless <project_dir> <project_name> \
//     -import <binary_path> \
//     -postScript StackLayout.java <function_name> \
//     -deleteProject
//
// Outputs JSON between ===STACK_LAYOUT_START=== / ===STACK_LAYOUT_END===
// containing: frame_size, variables (offset/size/name/type), saved_registers,
// and overflow_distances (buffer-to-return-address distances).
//
// @category FirmwareGuard
// @author FirmwareGuard AI

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

public class StackLayout extends GhidraScript {

    private static final Set<String> MIPS_RA_NAMES = new HashSet<>(Arrays.asList(
        "ra", "$ra", "saved_ra", "local_res4", "ret_addr", "return_addr"
    ));
    private static final Set<String> ARM_LR_NAMES = new HashSet<>(Arrays.asList(
        "lr", "$lr", "saved_lr", "ret_addr", "return_addr"
    ));
    private static final Set<String> X86_RET_NAMES = new HashSet<>(Arrays.asList(
        "return_addr", "ret_addr", "saved_eip", "saved_rip"
    ));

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

    @Override
    public void run() throws Exception {
        String[] args = resolveScriptArgs();
        if (args.length < 1) {
            println("ERROR: Function name argument required");
            println("Usage: -postScript StackLayout.java <function_name>");
            return;
        }

        String targetFunction = args[0];

        FunctionManager funcManager = currentProgram.getFunctionManager();
        Function func = findFunction(funcManager, targetFunction);

        if (func == null) {
            println("ERROR: Function '" + targetFunction + "' not found");
            return;
        }

        StackFrame frame = func.getStackFrame();
        if (frame == null) {
            println("ERROR: No stack frame for function '" + targetFunction + "'");
            return;
        }

        int frameSize = frame.getFrameSize();
        int ghidraRetOffset = frame.getReturnAddressOffset();
        Variable[] stackVars = frame.getStackVariables();

        Arrays.sort(stackVars, (a, b) -> Integer.compare(
            a.getStackOffset(), b.getStackOffset()));

        List<Map<String, Object>> variables = new ArrayList<>();
        List<Map<String, Object>> savedRegisters = new ArrayList<>();
        int returnAddrOffset = Integer.MIN_VALUE;

        String arch = currentProgram.getLanguage().getProcessor().toString().toLowerCase();
        boolean isMips = arch.contains("mips");
        boolean isArm = arch.contains("arm") || arch.contains("aarch");
        boolean isX86 = arch.contains("x86") || arch.contains("386");
        int ptrSize = currentProgram.getDefaultPointerSize();

        for (Variable var : stackVars) {
            int offset = var.getStackOffset();
            int size = var.getLength();
            String name = var.getName();
            String lowerName = name.toLowerCase();
            String typeName = var.getDataType().getDisplayName();

            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("offset", offset);
            entry.put("size", size);
            entry.put("name", name);
            entry.put("type", typeName);

            boolean isRetAddr = false;
            boolean isSavedReg = false;
            String regName = "";

            if (isMips) {
                // Exact saved-RA names only — never substring-match "ra" (matches param_1, frame, array!)
                if (MIPS_RA_NAMES.contains(lowerName)) {
                    isRetAddr = true;
                    regName = "ra";
                } else if (lowerName.startsWith("saved_") || lowerName.startsWith("local_res")) {
                    isSavedReg = true;
                    regName = lowerName.replace("saved_", "").replace("local_res", "s");
                } else if (offset >= 0 && size == ptrSize && typeName.contains("undefined")
                           && !lowerName.startsWith("param_")) {
                    isSavedReg = true;
                    regName = "unknown_saved";
                }
            } else if (isArm) {
                // Exact saved-LR names only — never substring-match "lr"
                if (ARM_LR_NAMES.contains(lowerName)) {
                    isRetAddr = true;
                    regName = "lr";
                } else if (lowerName.startsWith("saved_")) {
                    isSavedReg = true;
                    regName = lowerName.replace("saved_", "");
                }
            } else if (isX86) {
                if (X86_RET_NAMES.contains(lowerName) || offset == ghidraRetOffset) {
                    isRetAddr = true;
                    regName = ptrSize == 8 ? "rip" : "eip";
                }
            }

            if (isRetAddr) {
                entry.put("is_return_addr", true);
                returnAddrOffset = offset;

                Map<String, Object> regEntry = new LinkedHashMap<>();
                regEntry.put("offset", offset);
                regEntry.put("size", size);
                regEntry.put("name", name);
                regEntry.put("register", regName);
                savedRegisters.add(regEntry);
            } else if (isSavedReg) {
                Map<String, Object> regEntry = new LinkedHashMap<>();
                regEntry.put("offset", offset);
                regEntry.put("size", size);
                regEntry.put("name", name);
                regEntry.put("register", regName);
                savedRegisters.add(regEntry);
            }

            variables.add(entry);
        }

        // Use Ghidra's native StackFrame.getReturnAddressOffset() when no explicit
        // return-address variable exists in getStackVariables() (standard on x86/x86_64)
        if (returnAddrOffset == Integer.MIN_VALUE && isX86) {
            returnAddrOffset = ghidraRetOffset;
            Map<String, Object> regEntry = new LinkedHashMap<>();
            regEntry.put("offset", ghidraRetOffset);
            regEntry.put("size", ptrSize);
            regEntry.put("name", "return_addr");
            regEntry.put("register", ptrSize == 8 ? "rip" : "eip");
            savedRegisters.add(regEntry);
        }

        List<Map<String, Object>> overflowDistances = new ArrayList<>();
        if (returnAddrOffset != Integer.MIN_VALUE) {
            for (Map<String, Object> var : variables) {
                int varOffset = (int) var.get("offset");
                int varSize = (int) var.get("size");
                String varType = (String) var.get("type");

                boolean isBuffer = varSize > 8 ||
                    varType.contains("[") ||
                    varType.contains("char") ||
                    varType.contains("byte");

                if (isBuffer && varOffset < returnAddrOffset) {
                    int distance = returnAddrOffset - varOffset;
                    Map<String, Object> od = new LinkedHashMap<>();
                    od.put("buffer", var.get("name"));
                    od.put("buffer_offset", varOffset);
                    od.put("return_addr_offset", returnAddrOffset);
                    od.put("distance", distance);
                    overflowDistances.add(od);
                }
            }
        }

        StringBuilder json = new StringBuilder();
        json.append("{");
        json.append("\"function\":\"").append(escapeJson(func.getName())).append("\",");
        json.append("\"frame_size\":").append(frameSize).append(",");

        json.append("\"variables\":[");
        for (int i = 0; i < variables.size(); i++) {
            if (i > 0) json.append(",");
            json.append(mapToJson(variables.get(i)));
        }
        json.append("],");

        json.append("\"saved_registers\":[");
        for (int i = 0; i < savedRegisters.size(); i++) {
            if (i > 0) json.append(",");
            json.append(mapToJson(savedRegisters.get(i)));
        }
        json.append("],");

        json.append("\"overflow_distances\":[");
        for (int i = 0; i < overflowDistances.size(); i++) {
            if (i > 0) json.append(",");
            json.append(mapToJson(overflowDistances.get(i)));
        }
        json.append("]");

        json.append("}");

        println("===STACK_LAYOUT_START===");
        println(json.toString());
        println("===STACK_LAYOUT_END===");
    }

    private Function findFunction(FunctionManager funcManager, String target) {
        FunctionIterator iter = funcManager.getFunctions(true);
        while (iter.hasNext()) {
            Function f = iter.next();
            if (f.getName().equals(target)) return f;
        }
        if (target.startsWith("0x") || target.startsWith("0X")) {
            try {
                var addr = currentProgram.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(target);
                return funcManager.getFunctionAt(addr);
            } catch (Exception e) { /* ignore */ }
        }
        iter = funcManager.getFunctions(true);
        while (iter.hasNext()) {
            Function f = iter.next();
            if (f.getName().contains(target)) return f;
        }
        return null;
    }

    private String mapToJson(Map<String, Object> map) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            if (!first) sb.append(",");
            first = false;
            sb.append("\"").append(escapeJson(entry.getKey())).append("\":");
            Object val = entry.getValue();
            if (val instanceof String) {
                sb.append("\"").append(escapeJson((String) val)).append("\"");
            } else if (val instanceof Boolean) {
                sb.append(val.toString());
            } else {
                sb.append(val.toString());
            }
        }
        sb.append("}");
        return sb.toString();
    }

    private String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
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
        return sb.toString();
    }
}
