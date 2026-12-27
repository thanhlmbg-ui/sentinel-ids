package poc;

import cic.cs.unb.ca.jnetpcap.*;

import java.io.*;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/**
 * CLI: Extract in.pcap out.csv stats.json [flowTimeoutUs] [activityTimeoutUs] [udpHeader=stale_tcp|true] [maxFlows] [normalizePadding=true|false]
 * Dùng nguyên FlowGenerator/BasicFlow/FlowFeature của CICFlowMeter a26aae2. Thêm 2 cột metadata epoch µs vì Timestamp
 * gốc là giờ 12 tiếng không có AM/PM. Mã thoát: 0 ok, 2 sai tham số, 3 file không hợp lệ, 4 vượt giới hạn, 5 lỗi khác.
 */
public final class Extract {
    private static long flows, packetsInFlows, maxFlows;
    private static Writer out;

    private static void write(BasicFlow f) {
        try {
            if (++flows > maxFlows) throw new IllegalStateException("flow limit exceeded: " + maxFlows);
            packetsInFlows += f.packetCount();
            out.write(f.dumpFlowBasedFeaturesEx() + "," + f.getFlowStartTime() + "," + f.getLastSeen() + "\n");
        } catch (IOException e) { throw new UncheckedIOException(e); }
    }

    public static void main(String[] a) {
        if (a.length < 3) { System.err.println("usage: in.pcap out.csv stats.json [flowTimeoutUs] [activityUs] [stale_tcp|true] [maxFlows]"); System.exit(2); }
        try { run(a); }
        catch (PcapSource.FormatException e) { System.err.println("INVALID_INPUT: " + e.getMessage()); System.exit(3); }
        catch (IllegalStateException | OutOfMemoryError e) { System.err.println("LIMIT: " + e.getMessage()); System.exit(4); }
        catch (Throwable e) { System.err.println("ERROR: " + e); System.exit(5); }
    }

    private static void run(String[] a) throws Exception {
        long flowTimeout = a.length > 3 ? Long.parseLong(a[3]) : 120000000L, activity = a.length > 4 ? Long.parseLong(a[4]) : 5000000L;
        String udp = a.length > 5 ? a[5] : "stale_tcp";
        maxFlows = a.length > 6 ? Long.parseLong(a[6]) : 5000000L;
        Path csv = Paths.get(a[1]), part = Paths.get(a[1] + ".part");
        long t0 = System.nanoTime(), valid = 0, singles = 0;
        FlowGenerator gen = new FlowGenerator(true, flowTimeout, activity);
        gen.addFlowListener(Extract::write);
        try (PcapSource src = new PcapSource(new File(a[0]), udp.equals("stale_tcp"), a.length > 7 && a[7].equals("true"))) {
            out = Files.newBufferedWriter(part, StandardCharsets.UTF_8);
            out.write(FlowFeature.getHeader() + ",Flow Start Epoch us,Flow Last Seen Epoch us\n");
            while (src.advance()) if (src.packet() != null) { valid++; gen.addPacket(src.packet()); }
            // Flow còn mở ở cuối file: như dumpLabeledFlowBasedFeatures gốc, chỉ ghi flow có > 1 gói
            Field cur = FlowGenerator.class.getDeclaredField("currentFlows"); cur.setAccessible(true);
            for (Object o : ((Map<?, ?>) cur.get(gen)).values()) {
                BasicFlow f = (BasicFlow) o;
                if (f.packetCount() > 1) write(f); else singles++;
            }
            out.close();
            Files.move(part, csv, StandardCopyOption.REPLACE_EXISTING);

            StringBuilder s = new StringBuilder("{\n");
            for (Map.Entry<String, Long> e : src.stats.entrySet()) s.append(" \"").append(e.getKey()).append("\": ").append(e.getValue()).append(",\n");
            s.append(" \"ipv4_other_by_protocol\": {");
            String sep = "";
            for (Map.Entry<String, Long> e : src.otherIpProtocols.entrySet()) { s.append(sep).append('"').append(e.getKey()).append("\": ").append(e.getValue()); sep = ", "; }
            s.append("},\n \"packets_used\": ").append(valid).append(",\n \"packets_in_flows\": ").append(packetsInFlows)
             .append(",\n \"packets_not_in_flows\": ").append(valid - packetsInFlows)
             .append(",\n \"single_packet_flows_open_at_end\": ").append(singles)
             .append(",\n \"flows_written\": ").append(flows)
             .append(",\n \"first_packet_epoch_us\": ").append(src.firstUs).append(",\n \"last_packet_epoch_us\": ").append(src.lastUs)
             .append(",\n \"flow_timeout_us\": ").append(flowTimeout).append(",\n \"activity_timeout_us\": ").append(activity)
             .append(",\n \"udp_header_mode\": \"").append(udp).append("\",\n \"flag_column_order\": \"").append(flagOrder())
             .append("\",\n \"java_version\": \"").append(System.getProperty("java.version"))
             .append("\",\n \"elapsed_ms\": ").append((System.nanoTime() - t0) / 1000000).append("\n}\n");
            Files.write(Paths.get(a[2]), s.toString().getBytes(StandardCharsets.UTF_8));
        } finally {
            if (out != null) try { out.close(); } catch (IOException ignored) {}
            Files.deleteIfExists(part);
        }
    }

    /** Thứ tự thật của 8 cột cờ (HashMap.keySet trong bản gốc), đo trên JVM đang chạy để adapter kiểm tra. */
    private static String flagOrder() {
        Map<String, Integer> m = new HashMap<>();
        for (String k : "FIN SYN RST PSH ACK URG CWR ECE".split(" ")) m.put(k, 0);
        return String.join(",", m.keySet());
    }
}
