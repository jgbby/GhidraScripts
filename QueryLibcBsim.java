import java.net.URL;
import java.util.*;
import ghidra.app.script.GhidraScript;
import ghidra.features.bsim.query.*;
import ghidra.features.bsim.query.description.*;
import ghidra.features.bsim.query.protocol.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;

public class QueryLibcBsim extends GhidraScript {
    private static final int MATCHES_PER_FUNC = 5;
    private static final double SIMILARITY_BOUND = 0.3;
    private static final double CONFIDENCE_BOUND = 0.0;

    @Override
    public void run() throws Exception {
        String DATABASE_URL = "file:/C:/Users/JAMIEG~1/CHALLE~1/blink182/bsim/libc_arc600_bsim.mv.db";
        URL url = BSimClientFactory.deriveBSimURL(DATABASE_URL);
        try (FunctionDatabase database = BSimClientFactory.buildClient(url, false)) {
            if (!database.initialize()) {
                println("DB init failed: " + database.getLastError().message);
                return;
            }
            GenSignatures gensig = new GenSignatures(false);
            try {
                gensig.setVectorFactory(database.getLSHVectorFactory());
                gensig.openProgram(currentProgram, null, null, null, null, null);

                FunctionManager fman = currentProgram.getFunctionManager();
                List<Function> targets = new ArrayList<>();
                for (Function f : fman.getFunctions(true)) {
                    if (f.getName().startsWith("FUN_ram_")) {
                        targets.add(f);
                    }
                }
                println("TARGET_COUNT " + targets.size());

                gensig.scanFunctions(targets.iterator(), targets.size(), monitor);

                DescriptionManager manager = gensig.getDescriptionManager();

                QueryNearest query = new QueryNearest();
                query.manage = manager;
                query.max = MATCHES_PER_FUNC;
                query.thresh = SIMILARITY_BOUND;
                query.signifthresh = CONFIDENCE_BOUND;

                ResponseNearest response = query.execute(database);
                if (response == null) {
                    println("Query failed: " + database.getLastError().message);
                    return;
                }

                Iterator<SimilarityResult> iter = response.result.iterator();
                int count = 0;
                while (iter.hasNext()) {
                    SimilarityResult sim = iter.next();
                    FunctionDescription base = sim.getBase();
                    Iterator<SimilarityNote> subiter = sim.iterator();
                    while (subiter.hasNext()) {
                        SimilarityNote note = subiter.next();
                        FunctionDescription fdesc = note.getFunctionDescription();
                        ExecutableRecord exerec = fdesc.getExecutableRecord();
                        println("MATCH base=" + base.getFunctionName() +
                            " baseaddr=0x" + Long.toHexString(base.getAddress()) +
                            " matched=" + fdesc.getFunctionName() +
                            " exe=" + exerec.getNameExec() +
                            " sim=" + String.format("%.3f", note.getSimilarity()) +
                            " sig=" + String.format("%.2f", note.getSignificance()));
                    }
                    count++;
                }
                println("FUNCS_WITH_RESULTS " + count);
            }
            finally {
                gensig.dispose();
            }
        }
    }
}
