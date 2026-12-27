// Ghidra headless script: Map global variables in BSS/data sections around a target symbol.
//
// Usage with analyzeHeadless:
//   analyzeHeadless <project_dir> <project_name> \
//     -import <binary_path> \
//     -postScript GlobalLayout.java <symbol_name> \
//     -deleteProject
//
// Outputs JSON between ===GLOBAL_LAYOUT_START=== / ===GLOBAL_LAYOUT_END===
// containing: target symbol info, containing section, and neighboring data items.
//
// @category FirmwareGuard
// @author FirmwareGuard AI

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

public class GlobalLayout extends GhidraScript {

    private static final int MAX_NEIGHBORS = 20;
    private static final long MAX_ESTIMATED_SIZE = 4096L;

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
            println("ERROR: Symbol name argument required");
            println("Usage: -postScript GlobalLayout.java <symbol_name>");
            return;
        }

        String targetName = args[0];

        SymbolTable symTable = currentProgram.getSymbolTable();
        Symbol targetSymbol = null;
        SymbolIterator symIter = symTable.getSymbols(targetName);
        while (symIter.hasNext()) {
            Symbol s = symIter.next();
            if (s.getName().equals(targetName)) {
                targetSymbol = s;
                break;
            }
        }

        if (targetSymbol == null) {
            SymbolIterator allSyms = symTable.getAllSymbols(true);
            while (allSyms.hasNext()) {
                Symbol s = allSyms.next();
                if (s.getName().contains(targetName) &&
                    s.getSymbolType() != SymbolType.FUNCTION) {
                    targetSymbol = s;
                    break;
                }
            }
        }

        if (targetSymbol == null) {
            println("ERROR: Symbol '" + targetName + "' not found");
            println("Available data symbols (first 30):");
            SymbolIterator allSyms = symTable.getAllSymbols(true);
            int count = 0;
            while (allSyms.hasNext() && count < 30) {
                Symbol s = allSyms.next();
                if (s.getSymbolType() == SymbolType.LABEL &&
                    !s.getName().startsWith("FUN_") &&
                    !s.getName().startsWith("LAB_") &&
                    !s.getName().startsWith("switchD_") &&
                    !s.getName().startsWith("caseD_")) {
                    println("  " + s.getName() + " @ " + s.getAddress());
                    count++;
                }
            }
            return;
        }

        Address targetAddr = targetSymbol.getAddress();
        Memory memory = currentProgram.getMemory();
        MemoryBlock block = memory.getBlock(targetAddr);

        if (block == null) {
            println("ERROR: Symbol address " + targetAddr + " not in any memory block");
            return;
        }

        String sectionName = block.getName();
        Address blockStart = block.getStart();
        Address blockEnd = block.getEnd();

        Listing listing = currentProgram.getListing();
        List<DataItem> allItems = new ArrayList<>();
        Set<Address> seenAddresses = new HashSet<>();

        DataIterator dataIter = listing.getDefinedData(
            new AddressSet(blockStart, blockEnd), true);

        while (dataIter.hasNext()) {
            Data data = dataIter.next();
            Address addr = data.getAddress();
            if (seenAddresses.contains(addr)) continue;
            seenAddresses.add(addr);

            String name = getSymbolName(addr);
            String typeName = data.getDataType().getDisplayName();
            int size = data.getLength();

            String initValue = "";
            if (block.isInitialized() && !block.getName().toLowerCase().contains("bss")) {
                try {
                    if (size <= 8 && data.isPointer()) {
                        Object val = data.getValue();
                        if (val != null) {
                            initValue = val.toString();
                        }
                    } else if (size <= 64) {
                        byte[] bytes = new byte[Math.min(size, 32)];
                        memory.getBytes(addr, bytes);
                        initValue = bytesToDisplayString(bytes, typeName);
                    }
                } catch (Exception e) {
                    // ignore unreadable bytes
                }
            }

            allItems.add(new DataItem(
                addr, size, name, typeName, initValue,
                addr.equals(targetAddr), false));
        }

        // Collect unlabeled/undefined BSS labels first (sizes computed after sorting)
        SymbolIterator blockSyms = symTable.getSymbols(
            new AddressSet(blockStart, blockEnd), SymbolType.LABEL, true);
        while (blockSyms.hasNext()) {
            Symbol s = blockSyms.next();
            Address addr = s.getAddress();
            if (seenAddresses.contains(addr)) continue;
            seenAddresses.add(addr);

            allItems.add(new DataItem(
                addr, 0, s.getName(), "undefined",
                "", addr.equals(targetAddr), true));
        }

        // Sort all items by address ascending
        allItems.sort((a, b) -> a.address.compareTo(b.address));

        // Ensure target item is present
        int targetIdx = -1;
        for (int i = 0; i < allItems.size(); i++) {
            if (allItems.get(i).isTarget) {
                targetIdx = i;
                break;
            }
        }
        if (targetIdx == -1) {
            Data targetData = listing.getDefinedDataAt(targetAddr);
            int targetSize = 0;
            String targetType = "undefined";
            boolean needsEst = true;
            if (targetData != null) {
                targetSize = targetData.getLength();
                targetType = targetData.getDataType().getDisplayName();
                needsEst = false;
            }
            allItems.add(new DataItem(
                targetAddr, targetSize, targetName, targetType, "", true, needsEst));
            allItems.sort((a, b) -> a.address.compareTo(b.address));
            for (int i = 0; i < allItems.size(); i++) {
                if (allItems.get(i).isTarget) {
                    targetIdx = i;
                    break;
                }
            }
        }

        // Compute deterministic sizes for undefined BSS items from the next sorted neighbor
        for (int i = 0; i < allItems.size(); i++) {
            DataItem item = allItems.get(i);
            if (!item.needsEstimate) continue;

            long gap;
            if (i + 1 < allItems.size()) {
                gap = allItems.get(i + 1).address.subtract(item.address);
            } else {
                gap = blockEnd.subtract(item.address) + 1;
            }
            if (gap > 0 && gap <= MAX_ESTIMATED_SIZE) {
                item.size = (int) gap;
            } else {
                item.size = 4;
            }
        }

        int halfWindow = MAX_NEIGHBORS / 2;
        int startIdx = Math.max(0, targetIdx - halfWindow);
        int endIdx = Math.min(allItems.size(), startIdx + MAX_NEIGHBORS);
        if (endIdx - startIdx < MAX_NEIGHBORS && startIdx > 0) {
            startIdx = Math.max(0, endIdx - MAX_NEIGHBORS);
        }

        List<DataItem> neighbors = allItems.subList(startIdx, endIdx);

        StringBuilder json = new StringBuilder();
        json.append("{");
        json.append("\"target_symbol\":\"").append(escapeJson(targetName)).append("\",");
        json.append("\"target_address\":\"").append(escapeJson(targetAddr.toString())).append("\",");
        json.append("\"section\":\"").append(escapeJson(sectionName)).append("\",");
        json.append("\"section_range\":[\"").append(escapeJson(blockStart.toString())).append("\",\"")
            .append(escapeJson(blockEnd.toString())).append("\"],");

        json.append("\"neighbors\":[");
        boolean first = true;
        for (DataItem item : neighbors) {
            if (!first) json.append(",");
            first = false;
            json.append("{");
            json.append("\"address\":\"").append(escapeJson(item.address.toString())).append("\",");
            json.append("\"size\":").append(item.size).append(",");
            json.append("\"name\":\"").append(escapeJson(item.name)).append("\",");
            json.append("\"type\":\"").append(escapeJson(item.type)).append("\"");
            if (item.isTarget) {
                json.append(",\"is_target\":true");
            }
            if (!item.initValue.isEmpty()) {
                json.append(",\"init_value\":\"").append(escapeJson(item.initValue)).append("\"");
            }
            json.append("}");
        }
        json.append("]");
        json.append("}");

        println("===GLOBAL_LAYOUT_START===");
        println(json.toString());
        println("===GLOBAL_LAYOUT_END===");
    }

    private String getSymbolName(Address addr) {
        SymbolTable symTable = currentProgram.getSymbolTable();
        Symbol[] symbols = symTable.getSymbols(addr);
        for (Symbol s : symbols) {
            if (s.getSymbolType() == SymbolType.LABEL &&
                !s.getName().startsWith("DAT_") &&
                !s.getName().startsWith("LAB_")) {
                return s.getName();
            }
        }
        for (Symbol s : symbols) {
            if (!s.isDynamic()) {
                return s.getName();
            }
        }
        return "DAT_" + addr.toString();
    }

    private String bytesToDisplayString(byte[] bytes, String typeName) {
        if (typeName.contains("char") || typeName.contains("string")) {
            StringBuilder sb = new StringBuilder();
            for (byte b : bytes) {
                if (b == 0) break;
                if (b >= 32 && b < 127) {
                    sb.append((char) b);
                } else {
                    sb.append("\\x").append(String.format("%02x", b & 0xFF));
                }
            }
            return sb.toString();
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(bytes.length, 16); i++) {
            sb.append(String.format("%02x", bytes[i] & 0xFF));
        }
        if (bytes.length > 16) sb.append("...");
        return "0x" + sb.toString();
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

    private static class DataItem {
        Address address;
        int size;
        String name;
        String type;
        String initValue;
        boolean isTarget;
        boolean needsEstimate;

        DataItem(Address address, int size, String name, String type,
                 String initValue, boolean isTarget, boolean needsEstimate) {
            this.address = address;
            this.size = size;
            this.name = name;
            this.type = type;
            this.initValue = initValue;
            this.isTarget = isTarget;
            this.needsEstimate = needsEstimate;
        }
    }
}
