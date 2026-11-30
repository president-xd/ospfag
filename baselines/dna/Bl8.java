package org.ants.exp;

import org.ants.main.DNA;
import org.ants.parser.relation.Interface;
import org.ants.parser.relation.Relation;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

/*
  BL8 driver: the single link failure experiment of DNA's own EvalLinkFailure (NSDI 2022, Fig 13),
  with each failure restored in its own transaction, and every FIB change and time written out.

    java -Djava.library.path=LIB -cp BL8:dna-0.1.0.jar org.ants.exp.Bl8 SNAPSHOT OUT

  OUT/fib_base.txt      the FIB after init (DNA's FIB changes of the first transaction)
  OUT/policy_base.txt   DNA's reachability policies after init
  OUT/topo.txt          DNA's links ("node intf node intf", both directions)
  OUT/fail_I.txt        link I, then the FIB changes of failing it, then of restoring it
  OUT/times.csv         per link: DNA's two stages (FIB, then properties) for failure and restore
  OUT/init.txt          time of DNA.init (Batfish parse, first FIB, first check)
*/
public class Bl8 {
    static void write(Path p, Collection<String> lines) throws IOException {
        Files.write(p, lines);
    }

    public static void main(String[] args) throws IOException {
        String snap = args[0];
        Path out = Paths.get(args[1]);
        Files.createDirectories(out);
        long t0 = System.nanoTime();
        ExpHelper helper = new ExpHelper(snap, 1);
        long initNs = System.nanoTime() - t0;
        write(out.resolve("init.txt"), Collections.singletonList(String.format("init_ms %.3f", initNs / 1e6)));
        write(out.resolve("fib_base.txt"), DNA.generator.getFib());
        write(out.resolve("policy_base.txt"), DNA.verifier.getPolicies());
        List<String> topo = new ArrayList<>(DNA.parser.getTopology());
        Collections.sort(topo);
        write(out.resolve("topo.txt"), topo);

        // the links, as in EvalLinkFailure
        Map<String, Relation> intfRelMap = new HashMap<>();
        for (Relation r : helper.baseRelations.get(Interface.class.getSimpleName())) {
            Interface intf = (Interface) r;
            intfRelMap.put(String.format("%s:%s", intf.node.node, intf.intf), intf);
        }
        Set<String> seen = new HashSet<>();
        List<List<String>> links = new ArrayList<>();
        for (String link : topo) {
            String[] it = link.split(" ");
            String a = it[0] + ":" + it[1], b = it[2] + ":" + it[3];
            if (seen.contains(a + "+" + b)) continue;
            links.add(Arrays.asList(a, b));
            seen.add(a + "+" + b);
            seen.add(b + "+" + a);
        }

        PrintWriter times = new PrintWriter(Files.newBufferedWriter(out.resolve("times.csv")));
        times.println("i,end1,end2,fail_fib_ms,fail_check_ms,restore_fib_ms,restore_check_ms,fail_fib_changes,restore_fib_changes,fail_check_changes");
        for (int i = 0; i < links.size(); i++) {
            List<String> link = links.get(i);
            Relation r1 = intfRelMap.get(link.get(0)), r2 = intfRelMap.get(link.get(1));
            if (r1 == null || r2 == null) continue;
            List<Relation> rel = Arrays.asList(r1, r2);
            Map<String, List<Relation>> del = new HashMap<>();
            del.put("delete", rel);
            ExpRecord f = helper.runTransaction("fail_" + i, del);
            Map<String, List<Relation>> ins = new HashMap<>();
            ins.put("insert", rel);
            ExpRecord g = helper.runTransaction("restore_" + i, ins);
            List<String> lines = new ArrayList<>();
            lines.add("link " + link.get(0) + " " + link.get(1));
            lines.add("fail");
            lines.addAll(f.dpgOutput);
            lines.add("restore");
            lines.addAll(g.dpgOutput);
            write(out.resolve("fail_" + i + ".txt"), lines);
            times.println(String.format("%d,%s,%s,%.3f,%.3f,%.3f,%.3f,%d,%d,%d", i, link.get(0), link.get(1),
                    f.timeCost.get(0) / 1e6, f.timeCost.get(1) / 1e6, g.timeCost.get(0) / 1e6, g.timeCost.get(1) / 1e6,
                    f.dpgOutput.size(), g.dpgOutput.size(), f.dpvOutput.size()));
            times.flush();
        }
        times.close();
        System.out.println("done " + links.size() + " links");
        System.exit(0);
    }
}
