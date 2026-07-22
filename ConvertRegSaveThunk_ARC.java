//Converts ARC600 Thunk Auto-Generated functions into void thunk_rNN(void) (e.g. thunk_r19) functions
//@author 
//@category _NEW_
//@keybinding 
//@menupath 
//@toolbar 
//@runtime Java

import ghidra.app.script.GhidraScript;
import ghidra.program.model.sourcemap.*;
import ghidra.program.model.lang.protorules.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.data.ISF.*;
import ghidra.program.model.gclass.*;
import ghidra.program.model.util.*;
import ghidra.program.model.reloc.*;
import ghidra.program.model.data.*;
import ghidra.program.model.block.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.scalar.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.util.ArrayList;
import java.util.List;

public class ConvertRegSaveThunk_ARC extends GhidraScript {

    public void run() throws Exception {
	AddressSetView sel = currentSelection;
	if (sel == null) {
    		println("Nothing selected - highlight the thunk function(s) first.");
	} else {
    		List<Function> funcs = new ArrayList<>();
    		currentProgram.getFunctionManager().getFunctions(sel, true).forEach(funcs::add);
    		int converted = 0;
    		for (Function func : funcs) {
        		Instruction instr = getInstructionAt(func.getEntryPoint());
        		if (instr == null) continue;
        		String mnem = instr.getMnemonicString();
        		if (!mnem.equals("st.a") && !mnem.equals("_st.a")) {
            			println("SKIP  " + func.getName() + " @ " + func.getEntryPoint());
            			continue;
        		}
        		String op0 = instr.getDefaultOperandRepresentation(0);
        		if (!op0.startsWith("r")) continue;
        		int regNum;
        		try {
            			regNum = Integer.parseInt(op0.substring(1));
        		} catch (NumberFormatException e) {
            			continue;
        		}
        		String newName = "thunk_r" + regNum;
        		String oldName = func.getName();
        		try {
            			func.setName(newName, SourceType.USER_DEFINED);
        		} catch (Exception e) {
            			newName = newName + "_" + func.getEntryPoint();
            			func.setName(newName, SourceType.USER_DEFINED);
        		}
        		func.setReturnType(VoidDataType.dataType, SourceType.USER_DEFINED);
        		List<Variable> emptyParams = new ArrayList<>();
        		func.replaceParameters(emptyParams, Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,true, SourceType.USER_DEFINED);
        		converted++;
        		println("OK    " + oldName + " @ " + func.getEntryPoint() + " -> " + newName);
   		}
    		println("Converted " + converted + " function(s).");
	}
    }
}


