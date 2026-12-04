// Automatically rebases a raw 64-bit ELF dump and splits memory blocks based on PT_LOAD segments.
// @author darkness
// @category Analysis

import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.MemoryAccessException;
import java.util.ArrayList;
import java.util.HashMap;

public class PS5DumpAutoAnalyzer extends GhidraScript {
    private static final int PHDR_MIN_SIZE = 56; // sizeof(Elf64_Phdr)

    class PtLoad {
        long p_offset;
        long p_vaddr;
        long p_filesz;
        long p_memsz;
        int p_flags;

        PtLoad(long offset, long vaddr, long filesz, long memsz, int flags) {
            this.p_offset = offset;
            this.p_vaddr = vaddr;
            this.p_filesz = filesz;
            this.p_memsz = memsz;
            this.p_flags = flags;
        }

        // Load bias implied by this segment: vaddr - offset (mod 2^64).
        long baseDelta() {
            return p_vaddr - p_offset;
        }
    }

    // Scan the full contents of each initialized block, not just block starts,
    // so a header that isn't aligned to a block boundary is still found.
    // A header sitting exactly at a block start is preferred: in a memory dump
    // full of loaded modules, embedded module ELFs can appear mid-block, and
    // the reconstructed primary header normally starts a block.
    private Address findElfHeader(Memory mem) {
        final int CHUNK_SIZE = 0x10000;
        byte[] buf = new byte[CHUNK_SIZE + 3]; // 3-byte carry for chunk-boundary matches
        Address firstEmbedded = null;

        for (MemoryBlock block : mem.getBlocks()) {
            if (block == null || !block.isInitialized() || block.getSize() < 4) {
                continue;
            }
            Address cursor = block.getStart();
            long remaining = block.getSize();
            int carry = 0;

            while (remaining > 0) {
                int want = (int) Math.min(CHUNK_SIZE, remaining);
                int got;
                try {
                    got = mem.getBytes(cursor, buf, carry, want);
                } catch (MemoryAccessException e) {
                    break; // unreadable region inside this block; move on
                }
                if (got <= 0) {
                    break;
                }
                int limit = carry + got - 3; // last start index (exclusive) for a 4-byte match
                for (int i = 0; i < limit; i++) {
                    if (buf[i] == 0x7f && buf[i + 1] == 'E' && buf[i + 2] == 'L' && buf[i + 3] == 'F') {
                        // buffer position i maps to cursor + (i - carry); the
                        // carry bytes belong to the previous chunk
                        Address hit = (i >= carry) ? cursor.add(i - carry) : cursor.subtract(carry - i);
                        if (hit.equals(block.getStart())) {
                            return hit;
                        }
                        if (firstEmbedded == null) {
                            firstEmbedded = hit;
                        }
                    }
                }
                if (got < want) {
                    break; // partial read: block ended early
                }
                // keep the trailing 3 bytes so a magic straddling the chunk edge is caught
                System.arraycopy(buf, carry + got - 3, buf, 0, 3);
                carry = 3;
                cursor = cursor.add(got);
                remaining -= got;
            }
        }
        return firstEmbedded;
    }

    // Format a bias/base readably. Small negative values arise from prepended
    // headers (e.g. -0x4000); high-canonical kernel bases are also negative as
    // signed longs but are real addresses, so show both forms when the
    // magnitude is small and the plain unsigned hex otherwise.
    private static String fmtBias(long v) {
        String hex = "0x" + Long.toHexString(v).toUpperCase();
        if (v < 0 && v != Long.MIN_VALUE && -v <= 0x1000000L) {
            return hex + " (-0x" + Long.toHexString(-v).toUpperCase() + ")";
        }
        return hex;
    }

    @Override
    public void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        Address startAddr = findElfHeader(mem);

        if (startAddr == null) {
            printerr("Error: No ELF header found in any initialized memory block.");
            return;
        }
        println("Discovered ELF header at " + startAddr.toString());

        byte elfClass = mem.getByte(startAddr.add(4));
        if (elfClass != 2) {
            printerr("Error: Discovered ELF header at " + startAddr.toString() +
                " is not a 64-bit ELF (EI_CLASS=" + (elfClass & 0xFF) + ").");
            return;
        }

        long e_phoff = mem.getLong(startAddr.add(0x20));
        short e_phentsize = mem.getShort(startAddr.add(0x36));
        short e_phnum = mem.getShort(startAddr.add(0x38));

        if (e_phentsize < PHDR_MIN_SIZE) {
            printerr("Error: e_phentsize is " + (e_phentsize & 0xFFFF) +
                ", smaller than an Elf64_Phdr (" + PHDR_MIN_SIZE + "). Corrupt header?");
            return;
        }

        ArrayList<PtLoad> segments = new ArrayList<>();
        Address phdrTable = startAddr.add(e_phoff);

        if (!mem.contains(phdrTable)) {
            phdrTable = null;
            for (MemoryBlock b : mem.getBlocks()) {
                String bName = b.getName().toLowerCase();
                if (bName.contains("programheader") || bName.contains("phdr")) {
                    phdrTable = b.getStart();
                    break;
                }
            }
        }

        if (phdrTable == null) {
            printerr("Error: Could not locate program header table.");
            return;
        }

        for (int i = 0; i < e_phnum; i++) {
            Address currentHeader = phdrTable.add((long) i * (e_phentsize & 0xFFFF));

            if (!mem.contains(currentHeader)) {
                println("Note: ELF header claimed " + e_phnum + " program headers, but memory ended before index " + i + ". (This is expected for reconstructed kernel dumps).");
                break;
            }
            try {
                int p_type = mem.getInt(currentHeader);

                if (p_type == 1) { // PT_LOAD
                    if (!mem.contains(currentHeader.add(0x28 + 7))) {
                        println("Note: Header " + i + " is truncated. Stopping parse.");
                        break;
                    }

                    int p_flags = mem.getInt(currentHeader.add(0x04));
                    long p_offset = mem.getLong(currentHeader.add(0x08));
                    long p_vaddr = mem.getLong(currentHeader.add(0x10));
                    long p_filesz = mem.getLong(currentHeader.add(0x20));
                    long p_memsz = mem.getLong(currentHeader.add(0x28));
                    segments.add(new PtLoad(p_offset, p_vaddr, p_filesz, p_memsz, p_flags));
                }
            } catch (MemoryAccessException e) {
                println("Memory read failed at header index " + i + ": " + e.getMessage());
                break;
            }
        }

        if (segments.isEmpty()) {
            printerr("Error: No PT_LOAD segments found.");
            return;
        }

        // Sort by unsigned vaddr: kernel VAs in the high canonical range are
        // negative as signed longs and must sort above userland addresses.
        segments.sort((a, b) -> Long.compareUnsigned(a.p_vaddr, b.p_vaddr));
        AddressSpace defaultSpace = currentProgram.getAddressFactory().getDefaultAddressSpace();

        // Base decision, keyed on WHERE the ELF header was found:
        //
        // 1) Header in real memory (default space): a live dump whose content
        //    includes the file's own header page. File offset 0 observably
        //    resides at the header's address, and for a flat dump every
        //    segment agrees: base = p_vaddr - p_offset = header address.
        //    e.g. kernel base 0xFFFFFFFF80200000 with .text at base+0x10000.
        //    The phdrs are content and survive rebasing, so on conflict they
        //    win — this also undoes a bad shift from an earlier run.
        //
        // 2) Header quarantined outside memory (Ghidra "_elfHeader" overlay):
        //    no PT_LOAD covers file offset 0; the prepended headers are not
        //    part of the image and p_vaddr - p_offset is fictitious (it
        //    underflowed to -0x4000 on a real .sprx). Base = min(p_vaddr):
        //    0 for PIE .sprx/eboot, 0x400000 for legacy ET_SCE_EXEC.
        PtLoad first = segments.get(0);
        long firstDelta = first.baseDelta();

        // A single rebase shift only relocates every segment correctly if all
        // segments imply the same bias. Flat dumps do; general ELFs don't.
        boolean flatMapping = true;
        for (PtLoad s : segments) {
            if (s.baseDelta() != firstDelta) {
                flatMapping = false;
                println(String.format(
                    "Warning: segment at p_vaddr=0x%X implies bias %s, but lowest segment implies %s.",
                    s.p_vaddr, fmtBias(s.baseDelta()), fmtBias(firstDelta)));
            }
        }

        boolean headerInMemory = startAddr.getAddressSpace().equals(defaultSpace);
        long intendedBase;

        if (headerInMemory && flatMapping) {
            intendedBase = firstDelta;
            println(String.format(
                "ELF header is part of the dumped memory and phdr bias is constant. Load base = %s.",
                fmtBias(firstDelta)));
            if (firstDelta != startAddr.getOffset()) {
                println(String.format(
                    "Note: phdrs imply base %s but the ELF header currently sits at 0x%X " +
                    "(loader default or an earlier script run). Rebasing to the phdr-implied base.",
                    fmtBias(firstDelta), startAddr.getOffset()));
            }
        } else {
            intendedBase = first.p_vaddr;
            if (!flatMapping) {
                println("Note: p_vaddr - p_offset is not constant across segments " +
                    "(independently aligned ELF, not a flat dump).");
            }
            if (first.p_offset != 0) {
                println(String.format(
                    "Note: lowest PT_LOAD starts at file offset 0x%X, not 0. Bytes before it " +
                    "(reconstructed headers) are not part of the memory image; base taken as " +
                    "min(p_vaddr) = 0x%X. Cross-check with readelf -lW.",
                    first.p_offset, intendedBase));
            }
        }

        long currentActualBase = currentProgram.getImageBase().getOffset();
        if (currentActualBase != intendedBase) {
            println("Image is currently based at 0x" + Long.toHexString(currentActualBase).toUpperCase() +
                ", but should be at 0x" + Long.toHexString(intendedBase).toUpperCase());
            println("Rebasing image to prevent analyzer overflows...");
            try {
                currentProgram.setImageBase(defaultSpace.getAddress(intendedBase), true);
                mem = currentProgram.getMemory(); // Refresh memory object after shift
            } catch (Exception e) {
                printerr("Failed to rebase: " + e.getMessage());
                printerr("Continuing at current base; segments will be mapped at their p_vaddr individually.");
            }
        } else {
            println("Image base is safely set at 0x" + Long.toHexString(currentActualBase).toUpperCase());
        }

        println("------------------------------------------------");
        println("Splitting and applying segment permissions...");
        println("------------------------------------------------");

        HashMap<String, Integer> nameCounts = new HashMap<>();

        for (PtLoad seg : segments) {
            long vaddr = seg.p_vaddr;

            Address segStart = defaultSpace.getAddress(vaddr);
            MemoryBlock block = mem.getBlock(segStart);

            if (block == null) {
                // No bytes were loaded for this range. Do NOT fabricate zeros:
                // that is only correct for bss. For file-backed data
                // (p_filesz > 0) it makes the decompiler emit plausible-looking
                // garbage instead of erroring. An uninitialized block fails loud.
                try {
                    block = mem.createUninitializedBlock(
                        ".segment",
                        segStart,
                        seg.p_memsz,
                        false
                    );
                    if (seg.p_filesz > 0) {
                        println(String.format(
                            "Note: segment at 0x%X has %d file-backed bytes not present in the image; " +
                            "created an UNINITIALIZED block (map the real file bytes if you need them).",
                            vaddr, seg.p_filesz));
                    }
                } catch (Exception e) {
                    printerr("Warning: Could not create block at 0x" + Long.toHexString(vaddr) + ": " + e.getMessage());
                    continue;
                }
            }

            if (block.getStart().compareTo(segStart) < 0) {
                try {
                    mem.split(block, segStart);
                    block = mem.getBlock(segStart);
                } catch (Exception e) {
                    printerr("Warning: Could not split block at " + segStart);
                    continue;
                }
            }

            // Also split at the segment END so the block does not absorb
            // trailing bytes (or the following gap) into this segment's
            // permissions and name.
            try {
                Address segEnd = segStart.add(seg.p_memsz);
                MemoryBlock tail = mem.getBlock(segEnd);
                if (tail != null && tail.getStart().compareTo(segEnd) < 0) {
                    mem.split(tail, segEnd);
                }
            } catch (Exception e) {
                printerr("Warning: Could not split block at end of segment 0x" +
                    Long.toHexString(vaddr) + ": " + e.getMessage());
            }

            boolean isExec = (seg.p_flags & 1) != 0;
            boolean isWrite = (seg.p_flags & 2) != 0;
            boolean isRead = (seg.p_flags & 4) != 0;

            String name = ".segment";
            if (isExec && isRead && !isWrite) name = ".text";
            else if (isExec && !isRead && !isWrite) name = ".text";
            else if (isWrite && isRead && !isExec) name = ".data";
            else if (isRead && !isWrite && !isExec) name = ".rodata";
            else if (isExec && isWrite) name = ".rwx_data";

            // Multiple segments can share the same permissions class (e.g.
            // several RX segments); append an index so names stay unique.
            int count = nameCounts.merge(name, 1, Integer::sum);
            if (count > 1) {
                name = name + "." + count;
            }

            try {
                block.setName(name);
            } catch (Exception e) {
                printerr("Warning: Could not rename block at " + segStart + " to " + name + ": " + e.getMessage());
            }
            block.setPermissions(isRead, isWrite, isExec);
            println(String.format("Mapped %-10s at 0x%X (R:%b W:%b X:%b)", name, vaddr, isRead, isWrite, isExec));
        }

        println("================================================");
        println("Done! You can now run Auto-Analyze (Press 'A').");
        println("================================================");
    }
}