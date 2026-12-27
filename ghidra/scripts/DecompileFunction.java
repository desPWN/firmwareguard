// Ghidra headless script: Decompile a function and print pseudo-C to stdout.
//
// Usage with analyzeHeadless:
//   analyzeHeadless <project_dir> <project_name> \
//     -import <binary_path> \
//     -postScript DecompileFunction.java <function_name> \
//     -deleteProject
//
// Accepts arguments via FIRMWAREGUARD_SCRIPT_ARGS_FILE (preferred, immune to
// HeadlessAnalyzer CLI flag parsing) or standard -postScript arguments.
//
// @category FirmwareGuard
// @author FirmwareGuard AI

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

public class DecompileFunction extends GhidraScript {

    private static final int DECOMPILE_TIMEOUT = 120; // seconds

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
            println("Usage: -postScript DecompileFunction.java <function_name>");
            return;
        }

        String targetFunction = args[0];

        DecompInterface decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        decompiler.setOptions(options);

        if (!decompiler.openProgram(currentProgram)) {
            println("ERROR: Failed to open program in decompiler");
            return;
        }

        try {
            FunctionManager funcManager = currentProgram.getFunctionManager();

            if (targetFunction.equals("__all__")) {
                decompileAllFunctions(decompiler, funcManager);
            } else {
                decompileNamedFunction(decompiler, funcManager, targetFunction);
            }
        } finally {
            decompiler.dispose();
        }
    }

    private void decompileNamedFunction(DecompInterface decompiler,
                                         FunctionManager funcManager,
                                         String targetFunction) {
        Function func = findFunction(funcManager, targetFunction);

        if (func == null) {
            println("ERROR: Function '" + targetFunction + "' not found");
            println("Available functions (first 50):");
            FunctionIterator iter = funcManager.getFunctions(true);
            int count = 0;
            while (iter.hasNext() && count < 50) {
                Function f = iter.next();
                println("  " + f.getName() + " @ " + f.getEntryPoint());
                count++;
            }
            return;
        }

        DecompileResults results = decompiler.decompileFunction(func, DECOMPILE_TIMEOUT, monitor);

        println("===DECOMPILE_START===");
        println("// Function: " + func.getName());
        println("// Address:  " + func.getEntryPoint());
        println("// Size:     " + func.getBody().getNumAddresses() + " bytes");
        println("");

        if (results.getDecompiledFunction() != null) {
            String decompiledCode = results.getDecompiledFunction().getC();
            println(decompiledCode);
        } else {
            println("// Decompilation failed");
            if (results.getErrorMessage() != null && !results.getErrorMessage().isEmpty()) {
                println("// Error: " + results.getErrorMessage());
            }
        }

        println("===DECOMPILE_END===");
    }

    private void decompileAllFunctions(DecompInterface decompiler,
                                        FunctionManager funcManager) {
        FunctionIterator iter = funcManager.getFunctions(true);
        int count = 0;
        int maxFunctions = 200;

        while (iter.hasNext() && count < maxFunctions) {
            Function func = iter.next();

            if (func.isThunk() || func.getBody().getNumAddresses() < 4) {
                continue;
            }

            DecompileResults results = decompiler.decompileFunction(func, DECOMPILE_TIMEOUT, monitor);

            println("===DECOMPILE_START===");
            println("// Function: " + func.getName());
            println("// Address:  " + func.getEntryPoint());

            if (results.getDecompiledFunction() != null) {
                println(results.getDecompiledFunction().getC());
            } else {
                println("// Decompilation failed");
            }

            println("===DECOMPILE_END===");
            count++;

            if (monitor.isCancelled()) {
                break;
            }
        }
    }

    private Function findFunction(FunctionManager funcManager, String target) {
        FunctionIterator iter = funcManager.getFunctions(true);
        while (iter.hasNext()) {
            Function func = iter.next();
            if (func.getName().equals(target)) {
                return func;
            }
        }

        if (target.startsWith("0x") || target.startsWith("0X")) {
            try {
                Address addr = currentProgram.getAddressFactory()
                    .getDefaultAddressSpace()
                    .getAddress(target);
                return funcManager.getFunctionAt(addr);
            } catch (Exception e) {
                // Not a valid address
            }
        }

        iter = funcManager.getFunctions(true);
        while (iter.hasNext()) {
            Function func = iter.next();
            if (func.getName().contains(target)) {
                return func;
            }
        }

        return null;
    }
}
