// Ghidra headless script: Find functions that reference strings matching a pattern.
//
// Usage with analyzeHeadless:
//   analyzeHeadless <project_dir> <project_name> \
//     -import <binary_path> \
//     -postScript FindStringRefs.java <regex_pattern> \
//     -deleteProject
//
// Outputs JSON between ===STRING_REFS_START=== / ===STRING_REFS_END===
// containing an array of {string_value, string_address, references: [{function, address, instruction}]}
//
// @category FirmwareGuard
// @author FirmwareGuard AI

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

public class FindStringRefs extends GhidraScript {

    private static final int MAX_MATCHED_STRINGS = 500;
    private static final int MAX_STRINGS_SCANNED = 250_000;
    private static final int MAX_REFS_PER_STRING = 50;
    private static final int MAX_TOTAL_REFS = 200;
    private static final int MAX_PATTERN_LENGTH = 500;
    private static final int MAX_REGEX_STEPS_PER_STRING = 100_000;

    private static class RegexBudgetExceeded extends RuntimeException {}

    /** CharSequence wrapper that caps backtracking steps to prevent ReDoS. */
    private static class BoundedCharSequence implements CharSequence {
        private final CharSequence inner;
        private int remaining;

        BoundedCharSequence(CharSequence inner, int maxSteps) {
            this.inner = inner;
            this.remaining = maxSteps;
        }

        @Override
        public int length() {
            return inner.length();
        }

        @Override
        public char charAt(int index) {
            if (--remaining < 0) {
                throw new RegexBudgetExceeded();
            }
            return inner.charAt(index);
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return new BoundedCharSequence(inner.subSequence(start, end), Math.max(remaining, 0));
        }

        @Override
        public String toString() {
            return inner.toString();
        }
    }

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
            println("ERROR: Regex pattern argument required");
            println("Usage: -postScript FindStringRefs.java <regex_pattern>");
            return;
        }

        String patternStr = args[0];
        if (patternStr.length() > MAX_PATTERN_LENGTH) {
            println("ERROR: Regex pattern too long (max " + MAX_PATTERN_LENGTH + " chars)");
            return;
        }

        Pattern pattern;
        try {
            pattern = Pattern.compile(patternStr, Pattern.CASE_INSENSITIVE);
        } catch (PatternSyntaxException e) {
            println("ERROR: Invalid regex pattern: " + e.getMessage());
            return;
        }

        Listing listing = currentProgram.getListing();
        ReferenceManager refManager = currentProgram.getReferenceManager();
        FunctionManager funcManager = currentProgram.getFunctionManager();

        List<Map<String, Object>> results = new ArrayList<>();
        int totalRefs = 0;
        int matchedStrings = 0;
        int scannedStrings = 0;

        DataIterator dataIter = listing.getDefinedData(true);

        while (dataIter.hasNext()
               && matchedStrings < MAX_MATCHED_STRINGS
               && scannedStrings < MAX_STRINGS_SCANNED
               && totalRefs < MAX_TOTAL_REFS) {
            Data data = dataIter.next();
            if (monitor.isCancelled()) break;

            if (!data.hasStringValue()) continue;

            String strValue;
            try {
                Object val = data.getValue();
                if (val == null) continue;
                strValue = val.toString();
            } catch (Exception e) {
                continue;
            }

            scannedStrings++;

            boolean matched;
            try {
                matched = pattern.matcher(
                    new BoundedCharSequence(strValue, MAX_REGEX_STEPS_PER_STRING)
                ).find();
            } catch (RegexBudgetExceeded e) {
                // Skip pathological backtracking on this string
                continue;
            }

            if (!matched) continue;

            matchedStrings++;

            Address strAddr = data.getAddress();
            ReferenceIterator refIter = refManager.getReferencesTo(strAddr);
            if (!refIter.hasNext()) continue;

            List<Map<String, String>> refList = new ArrayList<>();
            int refsForThis = 0;

            while (refIter.hasNext()) {
                Reference ref = refIter.next();
                if (refsForThis >= MAX_REFS_PER_STRING || totalRefs >= MAX_TOTAL_REFS) break;

                Address fromAddr = ref.getFromAddress();
                Function containingFunc = funcManager.getFunctionContaining(fromAddr);
                if (containingFunc == null) continue;

                Instruction insn = listing.getInstructionAt(fromAddr);
                String insnStr = (insn != null) ? insn.toString() : "unknown";

                Map<String, String> refEntry = new LinkedHashMap<>();
                refEntry.put("function", containingFunc.getName());
                refEntry.put("function_address", containingFunc.getEntryPoint().toString());
                refEntry.put("ref_address", fromAddr.toString());
                refEntry.put("instruction", insnStr);

                refList.add(refEntry);
                refsForThis++;
                totalRefs++;
            }

            if (!refList.isEmpty()) {
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("string_value", strValue);
                entry.put("string_address", strAddr.toString());
                entry.put("references", refList);
                results.add(entry);
            }
        }

        println("===STRING_REFS_START===");
        println(toJson(results));
        println("===STRING_REFS_END===");
    }

    private String toJson(List<Map<String, Object>> results) {
        StringBuilder sb = new StringBuilder();
        sb.append("[");

        for (int i = 0; i < results.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("{");

            Map<String, Object> entry = results.get(i);
            sb.append("\"string_value\":").append(jsonString((String) entry.get("string_value"))).append(",");
            sb.append("\"string_address\":").append(jsonString((String) entry.get("string_address"))).append(",");

            @SuppressWarnings("unchecked")
            List<Map<String, String>> refs = (List<Map<String, String>>) entry.get("references");
            sb.append("\"references\":[");

            for (int j = 0; j < refs.size(); j++) {
                if (j > 0) sb.append(",");
                Map<String, String> ref = refs.get(j);
                sb.append("{");
                sb.append("\"function\":").append(jsonString(ref.get("function"))).append(",");
                sb.append("\"function_address\":").append(jsonString(ref.get("function_address"))).append(",");
                sb.append("\"ref_address\":").append(jsonString(ref.get("ref_address"))).append(",");
                sb.append("\"instruction\":").append(jsonString(ref.get("instruction")));
                sb.append("}");
            }

            sb.append("]}");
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
