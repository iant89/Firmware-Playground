// Exports a Ghidra analysis as one JSON file for Firmware Playground.
//
// Run by analyzeHeadless as a post-script (see app/tools/ghidra.py):
//     -postScript FirmwarePlaygroundExport.java <output.json> <decompile limit> <decompile timeout s> <max xrefs> <max symbols>
//
// Writes: program information, memory blocks (with file offsets), functions with
// basic blocks and control-flow edges, symbols, external functions, defined
// strings, memory references and decompiled C. Addresses are written as hex
// strings without a prefix. The Python side normalizes everything into the
// same shape as the Capstone analyzer's result.
//
// Only stable GhidraScript, Program and Decompiler APIs are used, and the JSON
// writer is local, so the script compiles on Ghidra 10.x to 12.x without extra jars.
//@category FirmwarePlayground

import java.io.BufferedWriter;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class FirmwarePlaygroundExport extends GhidraScript {

    private static final int MAX_CODE_CHARS = 200_000;
    private static final int MAX_STRING_CHARS = 512;
    private static final int MAX_BLOCKS_PER_FUNCTION = 20_000;

    /** Minimal streaming JSON writer: objects, arrays, strings, numbers, booleans and null. */
    private static final class Json {
        private final Writer out;
        private final ArrayDeque<boolean[]> stack = new ArrayDeque<>();
        private boolean afterKey = false;

        Json(Writer out) {
            this.out = out;
        }

        private void separator() throws IOException {
            if (afterKey) {
                afterKey = false;
                return;
            }
            boolean[] top = stack.peek();
            if (top != null) {
                if (top[0]) {
                    out.write(',');
                }
                top[0] = true;
            }
        }

        Json beginObj() throws IOException {
            separator();
            out.write('{');
            stack.push(new boolean[] { false });
            return this;
        }

        Json endObj() throws IOException {
            out.write('}');
            stack.pop();
            return this;
        }

        Json beginArr() throws IOException {
            separator();
            out.write('[');
            stack.push(new boolean[] { false });
            return this;
        }

        Json endArr() throws IOException {
            out.write(']');
            stack.pop();
            return this;
        }

        Json key(String name) throws IOException {
            separator();
            quote(name);
            out.write(':');
            afterKey = true;
            return this;
        }

        Json str(String value) throws IOException {
            separator();
            if (value == null) {
                out.write("null");
            } else {
                quote(value);
            }
            return this;
        }

        Json num(long value) throws IOException {
            separator();
            out.write(Long.toString(value));
            return this;
        }

        Json bool(boolean value) throws IOException {
            separator();
            out.write(value ? "true" : "false");
            return this;
        }

        private void quote(String s) throws IOException {
            out.write('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"': out.write("\\\""); break;
                    case '\\': out.write("\\\\"); break;
                    case '\n': out.write("\\n"); break;
                    case '\r': out.write("\\r"); break;
                    case '\t': out.write("\\t"); break;
                    default:
                        if (c < 0x20 || (c >= 0xD800 && c <= 0xDFFF)) {
                            out.write(String.format("\\u%04x", (int) c));
                        } else {
                            out.write(c);
                        }
                }
            }
            out.write('"');
        }
    }

    private static String hex(Address a) {
        return a == null ? null : Long.toHexString(a.getOffset());
    }

    private Json json;

    private void field(String name, String value) throws IOException { json.key(name).str(value); }
    private void field(String name, long value) throws IOException { json.key(name).num(value); }
    private void field(String name, boolean value) throws IOException { json.key(name).bool(value); }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 5) {
            throw new IllegalArgumentException("usage: <output.json> <decompile limit> <decompile timeout> <max xrefs> <max symbols>");
        }
        String outPath = args[0];
        int decompileLimit = Integer.parseInt(args[1]);
        int decompileTimeout = Integer.parseInt(args[2]);
        long maxXrefs = Long.parseLong(args[3]);
        int maxSymbols = Integer.parseInt(args[4]);
        Program program = currentProgram;

        try (Writer writer = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(outPath), StandardCharsets.UTF_8))) {
            json = new Json(writer);
            json.beginObj();
            writeProgram(program);
            writeMemory(program);
            List<Function> functions = writeFunctions(program);
            writeExternals(program);
            writeSymbols(program, maxSymbols);
            writeStrings(program, maxSymbols);
            writeReferences(program, maxXrefs);
            writeDecompiled(program, functions, decompileLimit, decompileTimeout);
            json.endObj();
        }
    }

    private void writeProgram(Program program) throws IOException {
        json.key("program").beginObj();
        field("name", program.getName());
        field("language", program.getLanguageID().getIdAsString());
        field("compiler", program.getCompilerSpec().getCompilerSpecID().getIdAsString());
        field("processor", program.getLanguage().getProcessor().toString());
        field("big_endian", program.getLanguage().isBigEndian());
        field("pointer_size", program.getDefaultPointerSize());
        field("image_base", hex(program.getImageBase()));
        field("format", program.getExecutableFormat());
        String original = null;
        try {
            Options info = program.getOptions(Program.PROGRAM_INFO);
            Object value = info.getObject("ELF Original Image Base", null);
            if (value != null) {
                original = value.toString();
            }
        } catch (Exception e) {
            original = null;
        }
        field("original_image_base", original);
        field("ghidra_version", getGhidraVersion());
        json.endObj();
    }

    private void writeMemory(Program program) throws IOException {
        json.key("memory").beginArr();
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            if (!block.isInitialized() || block.isOverlay()) {
                continue;
            }
            long fileOffset = -1;
            try {
                List<MemoryBlockSourceInfo> infos = block.getSourceInfos();
                if (infos.size() == 1 && infos.get(0).getFileBytes().isPresent()) {
                    fileOffset = infos.get(0).getFileBytesOffset();
                }
            } catch (Exception e) {
                fileOffset = -1;
            }
            json.beginObj();
            field("name", block.getName());
            field("start", hex(block.getStart()));
            field("size", block.getSize());
            field("execute", block.isExecute());
            field("file_offset", fileOffset);
            json.endObj();
        }
        json.endArr();
    }

    private boolean isThumb(Program program, Address entry) {
        Register tmode = program.getRegister("TMode");
        if (tmode == null) {
            return false;
        }
        RegisterValue value = program.getProgramContext().getRegisterValue(tmode, entry);
        return value != null && value.hasValue() && value.getUnsignedValue().intValue() == 1;
    }

    private List<Function> writeFunctions(Program program) throws Exception {
        List<Function> out = new ArrayList<>();
        BasicBlockModel model = new BasicBlockModel(program);
        json.key("functions").beginArr();
        FunctionIterator it = program.getFunctionManager().getFunctions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Function f = it.next();
            out.add(f);
            Address entry = f.getEntryPoint();
            json.beginObj();
            field("address", hex(entry));
            field("name", f.getName(true));
            field("end", hex(f.getBody().getMaxAddress()));
            field("size", f.getBody().getNumAddresses());
            field("thunk", f.isThunk());
            Function thunked = f.isThunk() ? f.getThunkedFunction(true) : null;
            field("thunk_for", thunked == null ? null : thunked.getName());
            field("external", f.isExternal());
            field("signature", f.getPrototypeString(false, false));
            field("calling_convention", f.getCallingConventionName());
            field("thumb", isThumb(program, entry));
            int calls = 0;
            try {
                calls = f.getCalledFunctions(monitor).size();
            } catch (Exception e) {
                calls = 0;
            }
            field("calls", calls);
            json.key("blocks").beginArr();
            int count = 0;
            CodeBlockIterator blocks = model.getCodeBlocksContaining(f.getBody(), monitor);
            while (blocks.hasNext() && count < MAX_BLOCKS_PER_FUNCTION) {
                CodeBlock block = blocks.next();
                count++;
                json.beginArr();
                json.str(hex(block.getMinAddress()));
                json.str(hex(block.getMaxAddress()));
                json.beginArr();
                CodeBlockReferenceIterator dests = block.getDestinations(monitor);
                while (dests.hasNext()) {
                    CodeBlockReference ref = dests.next();
                    if (ref.getFlowType().isCall()) {
                        continue;
                    }
                    Address dest = ref.getDestinationAddress();
                    if (dest != null && dest.isMemoryAddress()) {
                        json.str(hex(dest));
                    }
                }
                json.endArr();
                json.endArr();
            }
            json.endArr();
            json.endObj();
        }
        json.endArr();
        return out;
    }

    private void writeExternals(Program program) throws IOException {
        json.key("externals").beginArr();
        FunctionIterator it = program.getFunctionManager().getExternalFunctions();
        while (it.hasNext()) {
            Function f = it.next();
            ExternalLocation location = f.getExternalLocation();
            json.beginObj();
            field("name", f.getName());
            field("library", location == null ? null : location.getLibraryName());
            json.endObj();
        }
        json.endArr();
    }

    private void writeSymbols(Program program, int maxSymbols) throws IOException {
        json.key("symbols").beginArr();
        SymbolIterator it = program.getSymbolTable().getAllSymbols(true);
        int count = 0;
        while (it.hasNext() && count < maxSymbols) {
            Symbol s = it.next();
            Address a = s.getAddress();
            if (a == null || !a.isMemoryAddress() || s.isDynamic()) {
                continue;
            }
            count++;
            json.beginObj();
            field("name", s.getName(true));
            field("address", hex(a));
            field("type", s.getSymbolType().toString());
            field("source", s.getSource().toString());
            field("primary", s.isPrimary());
            field("external", s.isExternalEntryPoint());
            field("global", s.isGlobal());
            json.endObj();
        }
        json.endArr();
        field("symbols_truncated", it.hasNext());
    }

    private void writeStrings(Program program, int maxStrings) throws IOException {
        json.key("strings").beginArr();
        DataIterator it = program.getListing().getDefinedData(true);
        int count = 0;
        while (it.hasNext() && count < maxStrings) {
            Data d = it.next();
            if (!StringDataInstance.isString(d)) {
                continue;
            }
            String value = StringDataInstance.getStringDataInstance(d).getStringValue();
            if (value == null) {
                continue;
            }
            count++;
            json.beginArr();
            json.str(hex(d.getAddress()));
            json.str(value.length() > MAX_STRING_CHARS ? value.substring(0, MAX_STRING_CHARS) : value);
            json.endArr();
        }
        json.endArr();
    }

    private void writeReferences(Program program, long maxXrefs) throws IOException {
        ReferenceManager refs = program.getReferenceManager();
        json.key("xrefs").beginArr();
        long count = 0;
        AddressIterator sources = refs.getReferenceSourceIterator(program.getMinAddress(), true);
        outer:
        while (sources.hasNext()) {
            Address from = sources.next();
            if (!from.isMemoryAddress()) {
                continue;
            }
            for (Reference ref : refs.getReferencesFrom(from)) {
                if (count >= maxXrefs) {
                    break outer;
                }
                Address to = ref.getToAddress();
                RefType type = ref.getReferenceType();
                String kind;
                if (type.isCall()) {
                    kind = "c";
                } else if (type.isJump() || type.isFlow()) {
                    kind = "j";
                } else if (type.isData()) {
                    kind = "d";
                } else {
                    continue;
                }
                String target;
                if (ref.isExternalReference()) {
                    Symbol s = program.getSymbolTable().getPrimarySymbol(to);
                    target = s == null ? null : "ext:" + s.getName();
                } else if (to.isMemoryAddress()) {
                    target = hex(to);
                } else {
                    continue;
                }
                if (target == null) {
                    continue;
                }
                count++;
                json.beginArr();
                json.str(hex(from));
                json.str(target);
                json.str(kind);
                json.endArr();
            }
        }
        json.endArr();
        field("xrefs_truncated", count >= maxXrefs);
    }

    private void writeDecompiled(Program program, List<Function> functions, int limit, int timeout) throws IOException {
        json.key("decompiled").beginArr();
        if (limit <= 0) {
            json.endArr();
            return;
        }
        DecompInterface decompiler = new DecompInterface();
        decompiler.setOptions(new DecompileOptions());
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(false);
        if (!decompiler.openProgram(program)) {
            json.endArr();
            field("decompiler_error", decompiler.getLastMessage());
            return;
        }
        int done = 0;
        try {
            for (Function f : functions) {
                if (done >= limit || monitor.isCancelled()) {
                    break;
                }
                if (f.isExternal() || f.isThunk()) {
                    continue;
                }
                done++;
                String code = null;
                String error = null;
                try {
                    DecompileResults result = decompiler.decompileFunction(f, timeout, monitor);
                    if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
                        code = result.getDecompiledFunction().getC();
                    } else {
                        error = result == null ? "no result" : result.getErrorMessage();
                    }
                } catch (Exception e) {
                    error = e.getClass().getSimpleName() + ": " + e.getMessage();
                }
                if (code != null && code.length() > MAX_CODE_CHARS) {
                    code = code.substring(0, MAX_CODE_CHARS) + "\n/* truncated by Firmware Playground */\n";
                }
                json.beginObj();
                field("address", hex(f.getEntryPoint()));
                field("code", code);
                field("error", error);
                json.endObj();
            }
        } finally {
            decompiler.dispose();
        }
        json.endArr();
        field("decompile_limit_reached", done >= limit);
    }
}
