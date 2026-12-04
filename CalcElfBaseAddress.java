// Calculates the base address of a raw 64-bit ELF dump based on PT_LOAD segments.
// @author darkness
// @category Analysis
// @keybinding 
// @menupath 
// @toolbar 

import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.address.Address;

public class CalcElfBaseAddress extends GhidraScript {

    @Override
    public void run() throws Exception {
        Memory mem = currentProgram.getMemory();
        Address startAddr = currentProgram.getMinAddress();

        // 1. Verify ELF Magic Bytes (\x7fELF)
        byte[] magic = new byte[4];
        mem.getBytes(startAddr, magic);
        if (magic[0] != 0x7f || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F') {
            printerr("Error: No ELF header found at " + startAddr.toString());
            return;
        }

        // 2. Verify it is a 64-bit ELF (Class byte at offset 0x04)
        byte elfClass = mem.getByte(startAddr.add(4));
        if (elfClass != 2) {
            printerr("Error: This script is designed for 64-bit ELFs.");
            return;
        }

        // 3. Extract Program Header offset (e_phoff) and count (e_phnum)
        long e_phoff = mem.getLong(startAddr.add(0x20));
        short e_phnum = mem.getShort(startAddr.add(0x38));
        
        println("Found ELF64 Header!");
        println("Program Header Table Offset: 0x" + Long.toHexString(e_phoff));
        println("Number of Program Headers: " + e_phnum);
        println("------------------------------------------------");

        // 4. Iterate through Program Headers to find PT_LOAD
        Address phdrTable = startAddr.add(e_phoff);
        
        for (int i = 0; i < e_phnum; i++) {
            // A 64-bit Program Header is exactly 56 (0x38) bytes long
            Address currentHeader = phdrTable.add(i * 56);
            
            // p_type is a 32-bit integer at the very start of the header
            int p_type = mem.getInt(currentHeader);

            if (p_type == 1) { // 1 == PT_LOAD
                long p_offset = mem.getLong(currentHeader.add(0x08));
                long p_vaddr = mem.getLong(currentHeader.add(0x10));
                long baseAddress = p_vaddr - p_offset;

                println("Found PT_LOAD Segment at index [" + i + "]");
                println("  p_vaddr:      0x" + Long.toHexString(p_vaddr).toUpperCase());
                println("  p_offset:     0x" + Long.toHexString(p_offset).toUpperCase());
                println("================================================");
                println("  BASE ADDRESS: 0x" + Long.toHexString(baseAddress).toUpperCase());
                println("================================================");
                
                // We only need the first PT_LOAD to calculate the base
                break;
            }
        }
    }
}
