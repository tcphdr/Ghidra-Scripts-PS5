// Extracts Ghidra decompilation, P-code, and call graphs to flat JSONL for ML embedding pipelines.
// @author darkness
// @category Analysis

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.data.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.reloc.*;
import ghidra.program.model.lang.Register;
import java.io.*;
import java.util.*;

public class ExportDecompiledFunctions extends GhidraScript {

    // ---------- JSON & NID helpers ----------

    private static String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"':  sb.append("\\\""); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20 || (c >= 0x7F && c <= 0x9F)) {
                        sb.append("\\u");
                        String hex = Integer.toHexString(c);
                        for (int p = hex.length(); p < 4; p++) sb.append('0');
                        sb.append(hex);
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    private static String decodePs5Nid(String enc) {
        if (enc == null || enc.length() != 11) return "";
        String charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-";
        long r = 0;
        for (int i = 0; i < 11; i++) {
            long v = charset.indexOf(enc.charAt(i));
            if (v < 0) return ""; 
            if (i == 10) {
                r = (r << 4) | (v >> 2);
            } else {
                r = (r << 6) | v;
            }
        }
        return String.format("0x%016X", r);
    }

    // ---------- small record holders ----------

    private static final class ArgRecord {
        int index;
        String storage = "";
        String valueOrReg = "";
        String type = "";
    }

    private static final class CallRecord {
        String callerAddr = "";
        String callerName = "";
        String targetAddr = "";
        String targetName = "";
        boolean isIndirect = false;
        List<ArgRecord> args = new ArrayList<>();
    }

    private static final class StackVar {
        String name = "";
        long offset = 0;
        int size = 0;
        String dataType = "";
    }

    // ---------- metadata exports ----------

    private void exportDataTypes(File outDir, String libName) throws Exception {
        File dtFile = new File(outDir, "_datatypes.h");
        try (PrintWriter pw = new PrintWriter(dtFile)) {
            pw.println("/* library: " + libName + " */");
            pw.println("/* auto-generated data type definitions */");
            pw.println();
            DataTypeManager dtm = currentProgram.getDataTypeManager();
            Iterator<DataType> it = dtm.getAllDataTypes();
            while (it.hasNext()) {
                DataType dt = it.next();
                if (dt instanceof Structure) {
                    Structure s = (Structure) dt;
                    pw.println("/* struct size: 0x" + Integer.toHexString(s.getLength()) + " */");
                    pw.println("typedef struct " + s.getName() + " {");
                    for (DataTypeComponent c : s.getComponents()) {
                        String fieldType = c.getDataType().getName();
                        String fieldName = c.getFieldName() != null ?
                            c.getFieldName() : "field_0x" + Integer.toHexString(c.getOffset());
                        pw.println("    /* 0x" + Integer.toHexString(c.getOffset()) +
                            " */ " + fieldType + " " + fieldName + ";");
                    }
                    pw.println("} " + s.getName() + ";");
                    pw.println();
                } else if (dt instanceof ghidra.program.model.data.Enum) {
                    ghidra.program.model.data.Enum e = (ghidra.program.model.data.Enum) dt;
                    pw.println("typedef enum " + e.getName() + " {");
                    for (String en : e.getNames())
                        pw.println("    " + en + " = 0x" + Long.toHexString(e.getValue(en)) + ",");
                    pw.println("} " + e.getName() + ";");
                    pw.println();
                } else if (dt instanceof TypeDef) {
                    TypeDef td = (TypeDef) dt;
                    pw.println("typedef " + td.getBaseDataType().getName() + " " + td.getName() + ";");
                    pw.println();
                }
            }
        }
    }

    private void exportSymbols(File outDir, String libName) throws Exception {
        File symFile = new File(outDir, "_symbols.jsonl");
        try (PrintWriter pw = new PrintWriter(symFile)) {
            SymbolTable symTable = currentProgram.getSymbolTable();
            SymbolIterator it = symTable.getAllSymbols(true);
            while (it.hasNext()) {
                Symbol sym = it.next();
                pw.println("{\"name\":\"" + escapeJson(sym.getName(true)) +
                    "\",\"addr\":\"0x" + Long.toHexString(sym.getAddress().getOffset()) +
                    "\",\"type\":\"" + sym.getSymbolType().toString() +
                    "\",\"namespace\":\"" + escapeJson(sym.getParentNamespace().getName(true)) +
                    "\",\"exported\":" + sym.isExternalEntryPoint() +
                    ",\"source\":\"" + sym.getSource().toString() + "\"}");
            }
        }
    }

    private void exportImports(File outDir, String libName) throws Exception {
        File impFile = new File(outDir, "_imports.jsonl");
        long imageBase = currentProgram.getImageBase().getOffset();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        SymbolTable symTable = currentProgram.getSymbolTable();
        FunctionManager funcMgr = currentProgram.getFunctionManager();
        
        Map<String, Address> thunkMap = new HashMap<>();
        for (Function f : funcMgr.getFunctions(true)) {
            if (f.isThunk()) {
                Function target = f.getThunkedFunction(true);
                if (target != null && target.isExternal()) {
                    thunkMap.put(target.getName(), f.getEntryPoint());
                }
            }
        }
        
        try (PrintWriter pw = new PrintWriter(impFile)) {
            ExternalManager extMgr = currentProgram.getExternalManager();
            for (String lib : extMgr.getExternalLibraryNames()) {
                Iterator<ExternalLocation> it = extMgr.getExternalLocations(lib);
                while (it.hasNext()) {
                    ExternalLocation loc = it.next();
                    String origName = loc.getOriginalImportedName();
                    
                    String nidEncoded = "";
                    String nidHex = "";
                    
                    if (origName != null) {
                        if (origName.contains("#")) {
                            String[] parts = origName.split("#");
                            if (parts[0].length() == 11) {
                                nidEncoded = parts[0];
                                nidHex = decodePs5Nid(nidEncoded);
                            }
                        } else if (origName.length() == 11) {
                            nidEncoded = origName;
                            nidHex = decodePs5Nid(nidEncoded);
                        }
                    }

                    String name = loc.getLabel();
                    if (name == null && loc.getSymbol() != null) {
                        name = loc.getSymbol().getName();
                    }
                    if (name == null) {
                        name = origName != null ? origName : "unknown_import";
                    }
                    
                    Address localAddrObj = thunkMap.get(name);
                    
                    if (localAddrObj == null && loc.getAddress() != null) {
                        ReferenceIterator refIt = refMgr.getReferencesTo(loc.getAddress());
                        while (refIt.hasNext()) {
                            Reference ref = refIt.next();
                            if (ref.getFromAddress() != null && !ref.getFromAddress().isExternalAddress()) {
                                localAddrObj = ref.getFromAddress();
                                break;
                            }
                        }
                    }
                    
                    if (localAddrObj == null) {
                        SymbolIterator symIt = symTable.getSymbols(name);
                        while (symIt.hasNext()) {
                            Symbol s = symIt.next();
                            if (!s.isExternal() && !s.getAddress().isExternalAddress()) {
                                localAddrObj = s.getAddress();
                                break;
                            }
                        }
                    }
                    
                    String localAddrStr = "";
                    String localOffsetStr = "";
                    if (localAddrObj != null) {
                        localAddrStr = "0x" + Long.toHexString(localAddrObj.getOffset());
                        localOffsetStr = "0x" + Long.toHexString(localAddrObj.getOffset() - imageBase);
                    }

                    pw.println("{\"lib\":\"" + escapeJson(lib) +
                        "\",\"name\":\"" + escapeJson(name) +
                        "\",\"nid_encoded\":\"" + escapeJson(nidEncoded) +
                        "\",\"nid_hex\":\"" + escapeJson(nidHex) +
                        "\",\"addr\":\"" + localAddrStr +
                        "\",\"offset\":\"" + localOffsetStr + "\"}");
                }
            }
        }
    }

    private Map<Long, String> buildExportNidMap() {
        Map<Long, String> exportNids = new HashMap<>();
        try {
            Memory mem = currentProgram.getMemory();
            Long elfBase = discoverElfImageBase();
            if (elfBase == null) return exportNids;
            
            Address baseAddr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(elfBase);
            long e_phoff = mem.getLong(baseAddr.add(0x20));
            int e_phnum = mem.getShort(baseAddr.add(0x38)) & 0xFFFF;
            
            Address phdrTable = baseAddr.add(e_phoff);
            long dynAddr = 0;
            long dynSize = 0;
            
            for (int i = 0; i < e_phnum; i++) {
                Address ph = phdrTable.add((long) i * 0x38);
                int pType = mem.getInt(ph);
                if (pType == 2) { // PT_DYNAMIC
                    long pVaddr = mem.getLong(ph.add(0x10));
                    dynSize = mem.getLong(ph.add(0x28));
                    
                    long imageBaseOffset = currentProgram.getImageBase().getOffset();
                    if (Long.compareUnsigned(pVaddr, 0x100000000L) < 0 && Long.compareUnsigned(imageBaseOffset, 0x100000000L) > 0) {
                        dynAddr = pVaddr + imageBaseOffset;
                    } else {
                        dynAddr = pVaddr;
                    }
                    break;
                }
            }
            
            if (dynAddr == 0) return exportNids;
            
            Address dynStart = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(dynAddr);
            long symtab = 0;
            long strtab = 0;
            long syment = 24;
            long symsz = 0;
            
            for (long offset = 0; offset < dynSize; offset += 16) {
                long d_tag = mem.getLong(dynStart.add(offset));
                long d_val = mem.getLong(dynStart.add(offset + 8));
                if (d_tag == 0) break; // DT_NULL
                
                if (d_tag == 5 || d_tag == 0x61000035L) strtab = d_val;
                if (d_tag == 6 || d_tag == 0x61000039L) symtab = d_val;
                if (d_tag == 0xB || d_tag == 0x6100003BL) syment = d_val;
                if (d_tag == 0x6100003FL) symsz = d_val; // DT_SCE_SYMTABSZ
            }
            
            if (symtab == 0 || strtab == 0) return exportNids;
            
            long imageBaseOffset = currentProgram.getImageBase().getOffset();
            if (Long.compareUnsigned(symtab, 0x100000000L) < 0 && Long.compareUnsigned(imageBaseOffset, 0x100000000L) > 0) {
                symtab += imageBaseOffset;
                strtab += imageBaseOffset;
            }
            
            Address symtabAddr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(symtab);
            Address strtabAddr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(strtab);
            
            if (symsz == 0) symsz = 0x10000; // Guess size if missing
            
            long numSyms = symsz / syment;
            for (int i = 0; i < numSyms; i++) {
                Address symEntry = symtabAddr.add(i * syment);
                if (!mem.contains(symEntry)) break;
                
                int st_name = mem.getInt(symEntry);
                byte st_info = mem.getByte(symEntry.add(4));
                short st_shndx = mem.getShort(symEntry.add(6));
                long st_value = mem.getLong(symEntry.add(8));
                
                if (st_shndx == 0) continue; // SHN_UNDEF
                int st_type = st_info & 0xF;
                if (st_type != 2 && st_type != 1 && st_type != 0) continue; 
                
                Address strAddr = strtabAddr.add(st_name);
                if (!mem.contains(strAddr)) continue;
                
                StringBuilder nameBuilder = new StringBuilder();
                long strOff = 0;
                while (true) {
                    byte b = mem.getByte(strAddr.add(strOff));
                    if (b == 0) break;
                    nameBuilder.append((char)b);
                    strOff++;
                    if (strOff > 256) break;
                }
                
                String mangled = nameBuilder.toString();
                if (mangled.contains("#") && mangled.split("#")[0].length() == 11) {
                    long absoluteAddr = st_value;
                    if (Long.compareUnsigned(absoluteAddr, 0x100000000L) < 0 && Long.compareUnsigned(imageBaseOffset, 0x100000000L) > 0) {
                        absoluteAddr += imageBaseOffset;
                    }
                    exportNids.put(absoluteAddr, mangled);
                }
            }
        } catch (Exception e) {
            println("Warning: Export NID map build failed: " + e.getMessage());
        }
        return exportNids;
    }

    private void exportExports(File outDir, String libName) throws Exception {
        File expFile = new File(outDir, "_exports.jsonl");
        long imageBase = currentProgram.getImageBase().getOffset();
        
        // Build the physical NID map directly from the ELF dynamic tables
        Map<Long, String> exportNidMap = buildExportNidMap();
        
        try (PrintWriter pw = new PrintWriter(expFile)) {
            for (Symbol sym : currentProgram.getSymbolTable().getDefinedSymbols()) {
                if (!sym.isExternalEntryPoint()) continue;
                
                long absAddr = sym.getAddress().getOffset();
                long offset = absAddr - imageBase;
                
                String nidEncoded = "";
                String nidHex = "";
                
                // Lookup physical address in the ELF map
                String mangled = exportNidMap.get(absAddr);
                if (mangled != null && mangled.contains("#")) {
                    String[] parts = mangled.split("#");
                    if (parts[0].length() == 11) {
                        nidEncoded = parts[0];
                        nidHex = decodePs5Nid(nidEncoded);
                    }
                }
                
                pw.println("{\"name\":\"" + escapeJson(sym.getName(true)) +
                    "\",\"nid_encoded\":\"" + escapeJson(nidEncoded) +
                    "\",\"nid_hex\":\"" + escapeJson(nidHex) +
                    "\",\"addr\":\"0x" + Long.toHexString(absAddr) +
                    "\",\"offset\":\"0x" + Long.toHexString(offset) +
                    "\",\"type\":\"" + sym.getSymbolType().toString() + "\"}");
            }
        }
    }

    private void exportNamespaces(File outDir, String libName) throws Exception {
        File nsFile = new File(outDir, "_namespaces.jsonl");
        Map<String, String> seen = new LinkedHashMap<>();
        try (PrintWriter pw = new PrintWriter(nsFile)) {
            SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
            while (it.hasNext()) {
                Symbol sym = it.next();
                Namespace parent = sym.getParentNamespace();
                if (parent == null || parent.isGlobal()) continue;
                String nsName = parent.getName(true);
                if (seen.containsKey(nsName)) continue;
                String addr = "";
                try { addr = "0x" + Long.toHexString(sym.getAddress().getOffset()); } catch (Exception ignored) {}
                String parentType = "";
                try {
                    if (parent.getSymbol() != null)
                        parentType = parent.getSymbol().getSymbolType().toString();
                } catch (Exception ignored) {}
                seen.put(nsName, parentType);
                pw.println("{\"name\":\"" + escapeJson(nsName) +
                    "\",\"addr\":\"" + addr +
                    "\",\"type\":\"" + escapeJson(parentType) + "\"}");
            }
        }
    }

    private void exportLabels(File outDir, String libName) throws Exception {
        File lblFile = new File(outDir, "_labels.jsonl");
        try (PrintWriter pw = new PrintWriter(lblFile)) {
            SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
            while (it.hasNext()) {
                Symbol sym = it.next();
                if (sym.getSymbolType() != SymbolType.LABEL) continue;
                pw.println("{\"name\":\"" + escapeJson(sym.getName(true)) +
                    "\",\"addr\":\"0x" + Long.toHexString(sym.getAddress().getOffset()) +
                    "\",\"source\":\"" + sym.getSource().toString() + "\"}");
            }
        }
    }

    private Long discoverElfImageBase() {
        try {
            Memory memory = currentProgram.getMemory();
            for (MemoryBlock block : memory.getBlocks()) {
                if (block == null || !block.isInitialized() || block.getSize() < 4)
                    continue;
                Address start = block.getStart();
                if (start == null) continue;
                byte[] magic = new byte[4];
                int n;
                try { n = block.getBytes(start, magic); } catch (Exception e) { continue; }
                if (n < 4) continue;
                if (!((magic[0] & 0xFF) == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F'))
                    continue;
                try {
                    if (memory.getByte(start.add(4)) != 2) continue;
                    long ePhoff = memory.getLong(start.add(0x20));
                    int ePhnum = memory.getShort(start.add(0x38)) & 0xFFFF;
                    if (ePhnum <= 0 || ePhnum > 0x1000) continue;
                    Address phdrTable = start.add(ePhoff);
                    Long best = null;
                    for (int i = 0; i < ePhnum; i++) {
                        Address ph = phdrTable.add((long) i * 0x38);
                        int pType = memory.getInt(ph);
                        if (pType != 1) continue; // PT_LOAD
                        long pOffset = memory.getLong(ph.add(0x08));
                        long pVaddr  = memory.getLong(ph.add(0x10));
                        long candidate = pVaddr - pOffset;
                        if (best == null || Long.compareUnsigned(candidate, best.longValue()) < 0)
                            best = Long.valueOf(candidate);
                    }
                    if (best != null) return best;
                } catch (Exception e) {}
            }
        } catch (Exception ignored) {}
        return null;
    }

    private void exportSegments(File outDir) {
        File segFile = new File(outDir, "_segments.jsonl");
        try (PrintWriter pw = new PrintWriter(segFile)) {
            String imageBase;
            Long elfBase = discoverElfImageBase();
            if (elfBase != null) {
                imageBase = "0x" + Long.toHexString(elfBase.longValue());
            } else {
                Address ib = currentProgram.getImageBase();
                imageBase = "0x" + Long.toHexString(ib != null ? ib.getOffset() : 0L);
            }
            pw.println("{\"type\":\"image_base\",\"image_base\":\"" + imageBase + "\"}");
            for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                if (block == null) continue;
                try {
                    pw.println("{\"type\":\"segment\",\"name\":\"" + escapeJson(block.getName()) +
                        "\",\"start\":\"0x" + Long.toHexString(block.getStart().getOffset()) +
                        "\",\"end\":\"0x" + Long.toHexString(block.getEnd().getOffset()) +
                        "\",\"size\":" + block.getSize() +
                        ",\"read\":" + block.isRead() +
                        ",\"write\":" + block.isWrite() +
                        ",\"execute\":" + block.isExecute() +
                        ",\"initialized\":" + block.isInitialized() + "}");
                } catch (Exception e) {
                    println("Segment record skipped: " + e.getMessage());
                }
            }
        } catch (Exception e) {
            println("Segment export failed: " + e.getMessage());
        }
    }

    private void exportThunks(File outDir) {
        File thunkFile = new File(outDir, "_thunks.jsonl");
        try (PrintWriter pw = new PrintWriter(thunkFile)) {
            FunctionIterator funcs = currentProgram.getListing().getFunctions(true);
            while (funcs.hasNext()) {
                Function f = funcs.next();
                if (f == null || !f.isThunk()) continue;
                String targetAddr = "";
                String targetName = "";
                try {
                    Function target = f.getThunkedFunction(true);
                    if (target == null) target = f.getThunkedFunction(false);
                    if (target != null) {
                        if (target.getEntryPoint() != null)
                            targetAddr = "0x" + Long.toHexString(target.getEntryPoint().getOffset());
                        targetName = target.getName(true);
                    }
                } catch (Exception ignored) {}
                if (targetName == null) targetName = "";
                pw.println("{\"thunk_addr\":\"0x" + Long.toHexString(f.getEntryPoint().getOffset()) +
                    "\",\"thunk_name\":\"" + escapeJson(f.getName(true)) +
                    "\",\"target_addr\":\"" + escapeJson(targetAddr) +
                    "\",\"target_name\":\"" + escapeJson(targetName) + "\"}");
            }
        } catch (Exception e) {
            println("Thunk export failed: " + e.getMessage());
        }
    }

    private void exportRelocations(File outDir) {
        File relFile = new File(outDir, "_relocations.jsonl");
        try (PrintWriter pw = new PrintWriter(relFile)) {
            RelocationTable relTable = currentProgram.getRelocationTable();
            Iterator<Relocation> it = relTable.getRelocations();
            while (it.hasNext()) {
                Relocation rel = it.next();
                if (rel == null) continue;
                try {
                    String offset = "";
                    try {
                        if (rel.getAddress() != null) offset = "0x" + Long.toHexString(rel.getAddress().getOffset());
                    } catch (Exception ignored) {}
                    int type = -1;
                    try { type = rel.getType(); } catch (Exception ignored) {}
                    String symName = "";
                    try {
                        if (rel.getSymbolName() != null) symName = rel.getSymbolName();
                    } catch (Exception ignored) {}
                    long[] values = null;
                    try { values = rel.getValues(); } catch (Exception ignored) {}
                    StringBuilder sb = new StringBuilder();
                    sb.append("{\"offset\":\"").append(escapeJson(offset))
                      .append("\",\"type\":").append(type)
                      .append(",\"symbol_name\":\"").append(escapeJson(symName)).append("\"");
                    if (values != null && values.length > 0)
                        sb.append(",\"value\":\"0x").append(Long.toHexString(values[0])).append("\"");
                    else
                        sb.append(",\"value\":\"\"");
                    sb.append(",\"values\":[");
                    if (values != null) {
                        for (int i = 0; i < values.length; i++) {
                            if (i > 0) sb.append(",");
                            sb.append("\"0x").append(Long.toHexString(values[i])).append("\"");
                        }
                    }
                    sb.append("]}");
                    pw.println(sb);
                } catch (Exception e) {
                    println("Relocation record skipped: " + e.getMessage());
                }
            }
        } catch (Exception e) {
            println("Relocation export failed: " + e.getMessage());
        }
    }

    // ---------- decompiler helpers ----------

    private String resolveReturnType(Function f, DecompileResults result) {
        try {
            HighFunction hf = result.getHighFunction();
            if (hf != null && hf.getFunctionPrototype() != null) {
                DataType dt = hf.getFunctionPrototype().getReturnType();
                if (dt != null && !dt.getName().startsWith("undefined"))
                    return dt.getName();
            }
        } catch (Exception ignored) {}
        return f.getReturnType().getName();
    }

    private String resolveHighSig(Function f, DecompileResults result) {
        try {
            HighFunction hf = result.getHighFunction();
            if (hf != null && hf.getFunctionPrototype() != null) {
                FunctionPrototype fp = hf.getFunctionPrototype();
                StringBuilder sb = new StringBuilder();
                sb.append(fp.getReturnType().getName()).append(" ");
                sb.append(f.getName()).append("(");
                for (int i = 0; i < fp.getNumParams(); i++) {
                    if (i > 0) sb.append(", ");
                    HighSymbol p = fp.getParam(i);
                    sb.append(p.getDataType().getName()).append(" ").append(p.getName());
                }
                sb.append(")");
                return sb.toString();
            }
        } catch (Exception ignored) {}
        return f.getSignature().getPrototypeString();
    }

    private List<String> collectStrings(Function f) {
        List<String> refs = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        ghidra.program.model.listing.Listing listing = currentProgram.getListing();
        AddressIterator addrIt = refMgr.getReferenceSourceIterator(f.getBody(), true);
        while (addrIt.hasNext()) {
            Address from = addrIt.next();
            for (Reference ref : refMgr.getReferencesFrom(from)) {
                ghidra.program.model.listing.Data data = listing.getDataAt(ref.getToAddress());
                if (data == null || !data.hasStringValue()) continue;
                String s = data.getValue().toString().trim();
                if (s.length() < 3 || s.length() > 256) continue;
                if (seen.add(s))
                    refs.add(s);
            }
        }
        return refs;
    }

    private int countBlocks(DecompileResults result) {
        try {
            HighFunction hf = result.getHighFunction();
            if (hf == null) return 0;
            int count = 0;
            Iterator<PcodeBlockBasic> it = hf.getBasicBlocks().iterator();
            while (it.hasNext()) { it.next(); count++; }
            return count;
        } catch (Exception ignored) { return 0; }
    }

    private int countUndefinedParams(Function f) {
        int count = 0;
        for (Parameter p : f.getParameters())
            if (p.getDataType().getName().startsWith("undefined")) count++;
        return count;
    }

    // ---------- varnode / pcode helpers ----------

    private String varnodeDisplay(Varnode vn) {
        try {
            if (vn.isConstant()) return "0x" + Long.toHexString(vn.getOffset());
            Address a = vn.getAddress();
            if (a == null) return "";
            String space = a.getAddressSpace().getName();
            if (vn.isRegister() || "register".equals(space)) {
                try {
                    Register reg = currentProgram.getRegister(a);
                    if (reg != null) return reg.getName();
                } catch (Exception ignored) {}
                return "0x" + Long.toHexString(a.getOffset());
            }
            if ("stack".equals(space)) {
                long off = vn.getOffset();
                return off < 0 ? "stack-0x" + Long.toHexString(-off) : "stack+0x" + Long.toHexString(off);
            }
            if (vn.isUnique() || "unique".equals(space))
                return "u" + Long.toHexString(vn.getOffset());
            return "0x" + Long.toHexString(a.getOffset());
        } catch (Exception e) { return ""; }
    }

    private String varnodeJson(Varnode vn) {
        StringBuilder sb = new StringBuilder("{");
        String space = "";
        long offset = 0;
        int size = 0;
        try {
            Address a = vn.getAddress();
            if (a != null && a.getAddressSpace() != null)
                space = a.getAddressSpace().getName();
            offset = vn.getOffset();
            size = vn.getSize();
        } catch (Exception ignored) {}
        sb.append("\"space\":\"").append(escapeJson(space)).append("\"");
        sb.append(",\"size\":").append(size);
        sb.append(",\"offset\":\"0x").append(Long.toHexString(offset)).append("\"");
        sb.append(",\"value_or_reg\":\"").append(escapeJson(varnodeDisplay(vn))).append("\"");
        String highName = "", dtName = "";
        try {
            HighVariable hv = vn.getHigh();
            if (hv != null) {
                if (hv.getName() != null) highName = hv.getName();
                if (hv.getDataType() != null) dtName = hv.getDataType().getName();
            }
        } catch (Exception ignored) {}
        sb.append(",\"high_name\":\"").append(escapeJson(highName)).append("\"");
        sb.append(",\"data_type\":\"").append(escapeJson(dtName)).append("\"");
        sb.append("}");
        return sb.toString();
    }

    private ArgRecord buildArg(int index, Varnode vn) {
        ArgRecord arg = new ArgRecord();
        arg.index = index;
        if (vn == null) return arg;
        String space = "";
        try {
            Address a = vn.getAddress();
            if (a != null && a.getAddressSpace() != null)
                space = a.getAddressSpace().getName();
        } catch (Exception ignored) {}
        arg.storage = "const".equals(space) ? "constant" : space;
        arg.valueOrReg = varnodeDisplay(vn);
        try {
            HighVariable hv = vn.getHigh();
            if (hv != null && hv.getDataType() != null)
                arg.type = hv.getDataType().getName();
        } catch (Exception ignored) {}
        return arg;
    }

    private String argJson(ArgRecord arg) {
        return "{\"index\":" + arg.index +
            ",\"storage\":\"" + escapeJson(arg.storage) +
            "\",\"value_or_reg\":\"" + escapeJson(arg.valueOrReg) +
            "\",\"type\":\"" + escapeJson(arg.type) + "\"}";
    }

    private String callRecordJson(CallRecord rec) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"caller_addr\":\"").append(escapeJson(rec.callerAddr)).append("\"");
        sb.append(",\"caller_name\":\"").append(escapeJson(rec.callerName)).append("\"");
        sb.append(",\"target_addr\":\"").append(escapeJson(rec.targetAddr)).append("\"");
        sb.append(",\"target_name\":\"").append(escapeJson(rec.targetName)).append("\"");
        sb.append(",\"is_indirect\":").append(rec.isIndirect);
        sb.append(",\"args\":[");
        for (int i = 0; i < rec.args.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(argJson(rec.args.get(i)));
        }
        sb.append("]}");
        return sb.toString();
    }

    private void resolveCallTarget(CallRecord rec, Varnode dst) {
        if (dst == null) return;
        try {
            Address target = null;
            if (dst.isAddress()) {
                target = dst.getAddress();
            } else if (dst.isConstant()) {
                try {
                    target = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(dst.getOffset());
                } catch (Exception ignored) {}
            }
            Function tf = null;
            if (target != null) {
                try {
                    tf = currentProgram.getFunctionManager().getFunctionAt(target);
                    if (tf == null) tf = currentProgram.getFunctionManager().getReferencedFunction(target);
                } catch (Exception ignored) {}
            }
            if (tf != null) {
                rec.targetName = tf.getName(true);
                if (tf.getEntryPoint() != null)
                    rec.targetAddr = "0x" + Long.toHexString(tf.getEntryPoint().getOffset());
            }
            if (rec.targetAddr == null || rec.targetAddr.isEmpty()) {
                if (target != null && dst.isAddress())
                    rec.targetAddr = "0x" + Long.toHexString(target.getOffset());
                else if (dst.isConstant())
                    rec.targetAddr = "0x" + Long.toHexString(dst.getOffset());
            }
        } catch (Exception ignored) {}
    }

    private List<CallRecord> extractCallRecords(HighFunction hf, String callerAddr, String callerName) {
        List<CallRecord> records = new ArrayList<>();
        if (hf == null) return records;
        try {
            for (PcodeBlockBasic block : hf.getBasicBlocks()) {
                if (block == null) continue;
                Iterator<PcodeOp> ops = block.getIterator();
                while (ops.hasNext()) {
                    PcodeOp op = ops.next();
                    if (op == null) continue;
                    int opc = op.getOpcode();
                    if (opc != PcodeOp.CALL && opc != PcodeOp.CALLIND) continue;
                    CallRecord rec = new CallRecord();
                    rec.callerAddr = callerAddr;
                    rec.callerName = callerName;
                    rec.isIndirect = (opc == PcodeOp.CALLIND);
                    Varnode dst = op.getNumInputs() > 0 ? op.getInput(0) : null;
                    resolveCallTarget(rec, dst);
                    for (int i = 0; i < op.getNumInputs(); i++)
                        rec.args.add(buildArg(i, op.getInput(i)));
                    records.add(rec);
                }
            }
        } catch (Exception e) {}
        return records;
    }

    private String generatePcodeJsonArray(HighFunction hf) {
        if (hf == null) return "[]";
        StringBuilder sb = new StringBuilder("[");
        try {
            List<PcodeBlockBasic> blocks = new ArrayList<>();
            for (PcodeBlockBasic b : hf.getBasicBlocks()) if (b != null) blocks.add(b);
            Map<PcodeBlockBasic, Integer> blockIndex = new IdentityHashMap<>();
            for (int i = 0; i < blocks.size(); i++) blockIndex.put(blocks.get(i), Integer.valueOf(i));
            
            for (int i = 0; i < blocks.size(); i++) {
                if (i > 0) sb.append(",");
                PcodeBlockBasic b = blocks.get(i);
                sb.append("{\"block_index\":").append(i);
                sb.append(",\"start\":\"");
                try { sb.append("0x").append(Long.toHexString(b.getStart().getOffset())); } catch (Exception ignored) {}
                sb.append("\",\"end\":\"");
                try { sb.append("0x").append(Long.toHexString(b.getStop().getOffset())); } catch (Exception ignored) {}
                sb.append("\",\"successors\":[");
                try {
                    for (int s = 0; s < b.getOutSize(); s++) {
                        if (s > 0) sb.append(",");
                        Integer si = blockIndex.get(b.getOut(s));
                        sb.append(si != null ? si.intValue() : -1);
                    }
                } catch (Exception ignored) {}
                sb.append("],\"ops\":[");
                boolean firstOp = true;
                int seq = 0;
                Iterator<PcodeOp> it = b.getIterator();
                while (it.hasNext()) {
                    PcodeOp op = it.next();
                    if (op == null) continue;
                    if (!firstOp) sb.append(",");
                    firstOp = false;
                    sb.append("{\"seq\":").append(seq++);
                    try { sb.append(",\"seqnum\":\"").append(escapeJson(op.getSeqnum().toString())).append("\""); } catch (Exception ignored) {}
                    sb.append(",\"opcode\":\"").append(escapeJson(op.getMnemonic())).append("\"");
                    Varnode output = op.getOutput();
                    sb.append(",\"output\":").append(output != null ? varnodeJson(output) : "null");
                    sb.append(",\"inputs\":[");
                    for (int k = 0; k < op.getNumInputs(); k++) {
                        if (k > 0) sb.append(",");
                        Varnode in = op.getInput(k);
                        sb.append(in != null ? varnodeJson(in) : "null");
                    }
                    sb.append("]}");
                }
                sb.append("]}");
            }
        } catch (Exception e) {}
        sb.append("]");
        return sb.toString();
    }

    private List<StackVar> collectStackFrame(Function f, HighFunction hf) {
        Map<String, StackVar> byKey = new LinkedHashMap<>();
        try {
            for (Variable v : f.getLocalVariables()) {
                if (v == null) continue;
                VariableStorage st = v.getVariableStorage();
                if (st == null || !st.isStackStorage()) continue;
                StackVar sv = new StackVar();
                sv.name = v.getName() != null ? v.getName() : "";
                sv.offset = st.getStackOffset();
                sv.size = v.getLength();
                DataType dt = v.getDataType();
                sv.dataType = dt != null && dt.getName() != null ? dt.getName() : "";
                byKey.putIfAbsent(sv.name + "@" + sv.offset, sv);
            }
        } catch (Exception ignored) {}
        if (hf != null) {
            try {
                LocalSymbolMap lsm = hf.getLocalSymbolMap();
                if (lsm != null) {
                    Iterator<HighSymbol> syms = lsm.getSymbols();
                    while (syms.hasNext()) {
                        HighSymbol sym = syms.next();
                        if (sym == null || sym.isParameter()) continue;
                        VariableStorage st = sym.getStorage();
                        if (st == null || !st.isStackStorage()) continue;
                        StackVar sv = new StackVar();
                        sv.name = sym.getName() != null ? sym.getName() : "";
                        if (sv.name.isEmpty()) continue;
                        sv.offset = st.getStackOffset();
                        sv.size = sym.getSize();
                        DataType dt = sym.getDataType();
                        sv.dataType = dt != null && dt.getName() != null ? dt.getName() : "";
                        byKey.putIfAbsent(sv.name + "@" + sv.offset, sv);
                    }
                }
            } catch (Exception ignored) {}
        }
        return new ArrayList<>(byKey.values());
    }

    private String stackVarJson(StackVar sv) {
        String off = sv.offset < 0 ? "-0x" + Long.toHexString(-sv.offset) : "0x" + Long.toHexString(sv.offset);
        return "{\"name\":\"" + escapeJson(sv.name) +
            "\",\"storage\":\"stack\",\"stack_offset\":\"" + off +
            "\",\"size\":" + sv.size +
            ",\"data_type\":\"" + escapeJson(sv.dataType) + "\"}";
    }

    // ---------- main ----------

    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        opts.setMaxPayloadMBytes(64);
        opts.grabFromProgram(currentProgram);
        decomp.setOptions(opts);
        decomp.openProgram(currentProgram);

        String libName = currentProgram.getName();
        String dirName = libName.replaceAll("\\.[^.]+$", "").replaceAll("[^a-zA-Z0-9._-]", "_");
        String rootPath = getScriptArgs().length > 0 ? getScriptArgs()[0] : askString("Output", "Root output directory:");
        File outDir = new File(rootPath + File.separator + dirName);
        outDir.mkdirs();

        exportDataTypes(outDir, libName);
        exportSymbols(outDir, libName);
        exportImports(outDir, libName);
        exportExports(outDir, libName);
        exportNamespaces(outDir, libName);
        exportLabels(outDir, libName);
        exportSegments(outDir);
        exportThunks(outDir);
        exportRelocations(outDir);

        Set<String> exportAddrs = new HashSet<>();
        for (Symbol sym : currentProgram.getSymbolTable().getDefinedSymbols())
            if (sym.isExternalEntryPoint())
                exportAddrs.add("0x" + Long.toHexString(sym.getAddress().getOffset()));

        File funcsFile = new File(outDir, "_functions.jsonl");
        File callsFile = new File(outDir, "_calls.jsonl");
        
        try (PrintWriter funcWriter = new PrintWriter(funcsFile);
             PrintWriter callWriter = new PrintWriter(callsFile)) {
             
            FunctionIterator funcs = currentProgram.getListing().getFunctions(true);
            int success = 0, fail = 0;
            
            while (funcs.hasNext()) {
                if (monitor.isCancelled()) {
                    println("Extraction cancelled by user.");
                    break;
                }
                
                Function f = funcs.next();
                if (f.isThunk()) continue; // thunks live in _thunks.jsonl only

                String addr = "0x" + Long.toHexString(f.getEntryPoint().getOffset());
                String name = f.getName();
                String ns = f.getParentNamespace().getName(true);
                String fqn = ns.equals("Global") ? name : ns + "::" + name;
                boolean isExport = exportAddrs.contains(addr);

                DecompileResults result = null;
                try {
                    result = decomp.decompileFunction(f, 60, monitor);
                } catch (Exception e) {
                    println("Failed: " + name + " @ " + addr + " (" + e.getMessage() + ")");
                }
                
                if (result == null || !result.decompileCompleted()) {
                    println("Failed: " + name + " @ " + addr);
                    fail++;
                    continue; // Skip writing broken functions
                }

                HighFunction hf = null;
                try { hf = result.getHighFunction(); } catch (Exception ignored) {}

                int blocks = countBlocks(result);
                int undefParams = countUndefinedParams(f);
                int totalParams = f.getParameterCount();
                String retType = resolveReturnType(f, result);
                String sig = resolveHighSig(f, result);
                String decomp_c = "";
                
                try {
                    if (result.getDecompiledFunction() != null)
                        decomp_c = result.getDecompiledFunction().getC();
                } catch (Exception ignored) {}
                
                List<String> strs = collectStrings(f);
                List<StackVar> stackFrame = collectStackFrame(f, hf);
                
                List<CallRecord> outCalls = extractCallRecords(hf, addr, name);
                for (CallRecord rec : outCalls) {
                    callWriter.println(callRecordJson(rec));
                }
                callWriter.flush();

                StringBuilder idx = new StringBuilder();
                idx.append("{");
                idx.append("\"lib\":\"").append(escapeJson(libName)).append("\"");
                idx.append(",\"name\":\"").append(escapeJson(name)).append("\"");
                idx.append(",\"fqn\":\"").append(escapeJson(fqn)).append("\"");
                idx.append(",\"namespace\":\"").append(escapeJson(ns)).append("\"");
                idx.append(",\"addr\":\"").append(addr).append("\"");
                idx.append(",\"exported\":").append(isExport);
                idx.append(",\"ret\":\"").append(escapeJson(retType)).append("\"");
                idx.append(",\"sig\":\"").append(escapeJson(sig)).append("\"");
                idx.append(",\"blocks\":").append(blocks);
                idx.append(",\"undef_params\":").append(undefParams);
                idx.append(",\"total_params\":").append(totalParams);
                idx.append(",\"confidence\":\"").append(undefParams == totalParams && totalParams > 0 ? "low" : "ok").append("\"");
                idx.append(",\"c_code\":\"").append(escapeJson(decomp_c)).append("\"");
                
                idx.append(",\"strings\":[");
                for (int i = 0; i < strs.size(); i++) {
                    if (i > 0) idx.append(",");
                    idx.append("\"").append(escapeJson(strs.get(i))).append("\"");
                }
                idx.append("]");
                
                idx.append(",\"stack_frame\":[");
                for (int i = 0; i < stackFrame.size(); i++) {
                    if (i > 0) idx.append(",");
                    idx.append(stackVarJson(stackFrame.get(i)));
                }
                idx.append("]");
                
                idx.append(",\"pcode\":").append(generatePcodeJsonArray(hf));
                idx.append("}");
                
                funcWriter.println(idx);
                funcWriter.flush();
                success++;
            }
            println("Done: " + success + " functions exported, " + fail + " failed.");
        }
        decomp.dispose();
    }
}