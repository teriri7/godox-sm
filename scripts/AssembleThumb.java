import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.script.GhidraScript;

public class AssembleThumb extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        var listing = currentProgram.getListing();
        var ctx = currentProgram.getProgramContext();
        var tmode = ctx.getRegister("TMode");
        var lines = Files.readAllLines(Path.of(args[0]));
        for (String line : lines) {
            String[] fields = line.split("\t", 3);
            long address = Long.parseLong(fields[0], 16);
            int width = Integer.parseInt(fields[1]);
            var start = toAddr(address);
            var end = toAddr(address + width - 1);
            var cur = ctx.getValue(tmode, start, false);
            if (!BigInteger.ONE.equals(cur)) {
                listing.clearCodeUnits(start, end, false);
                ctx.setValue(tmode, start, end, BigInteger.ONE);
            }
        }
        var asm = Assemblers.getAssembler(currentProgram);
        var out = new ArrayList<String>();
        boolean errors = false;
        for (String line : lines) {
            String[] fields = line.split("\t", 3);
            long address = Long.parseLong(fields[0], 16);
            int width = Integer.parseInt(fields[1]);
            try {
                byte[] bytes = asm.assembleLine(toAddr(address), fields[2]);
                if (bytes.length != width) {
                    throw new IllegalArgumentException("expected " + width + " bytes, got " + bytes.length);
                }
                out.add(fields[0] + "\t" + HexFormat.of().formatHex(bytes));
            } catch (Exception failure) {
                printerr(line + " :: " + failure.getMessage().split("\\R")[0]);
                errors = true;
            }
        }
        if (errors) throw new IllegalArgumentException("Invalid Thumb assembly");
        Files.write(Path.of(args[1]), out);
    }
}
