package poc;

import cic.cs.unb.ca.jnetpcap.BasicPacketInfo;
import cic.cs.unb.ca.jnetpcap.IdGenerator;

import java.io.*;
import java.util.Map;
import java.util.TreeMap;

/**
 * Đọc PCAP cổ điển (Ethernet, IPv4) bằng Java thuần, thay cho PacketReader + jNetPcap native.
 *
 * Tái tạo hành vi của bản đã sinh CIC-IDS2017 (jNetPcap 1.3.0):
 *  - payload = số byte bắt được sau header L4, GỒM CẢ padding Ethernet (1.3.0 không loại padding);
 *  - UDP: headerBytes = độ dài header TCP gần nhất (dataset có 20/32/40 thay vì 8); xem --udp-header;
 *  - gói IPv4 không phải TCP/UDP: cổng 0, protocol 0, payload 0, header 0;
 *  - ICMP type 3/12: đọc tiếp IPv4 lồng bên trong; fragment thứ 2 trở đi không có header L4;
 *  - chỉ Ethernet, có thể kèm VLAN 802.1Q; IPv6 bị bỏ qua nhưng được đếm.
 */
final class PcapSource implements Closeable {
    static final class FormatException extends IOException { FormatException(String m) { super(m); } }

    private final DataInputStream in;
    private final boolean little, nano;
    private final boolean staleUdpHeader;
    private final IdGenerator ids = new IdGenerator();
    /** true: khung nguyên vẹn < 60 byte được tính như đã padding đủ 60 byte trên dây (dataset luôn có padding). */
    private final boolean normalizePadding;
    private int lastTcpHeader = -1;
    /** Chưa gặp TCP nào: dùng 20, giá trị phổ biến nhất của cổng 53 trong dataset. */
    private static final int DEFAULT_TCP_HEADER = 20;

    final Map<String, Long> stats = new TreeMap<>();
    final Map<String, Long> otherIpProtocols = new TreeMap<>();
    long firstUs = -1, lastUs = -1;
    private byte[] b = new byte[0];

    PcapSource(File f, boolean staleUdpHeader, boolean normalizePadding) throws IOException {
        this.staleUdpHeader = staleUdpHeader;
        this.normalizePadding = normalizePadding;
        in = new DataInputStream(new BufferedInputStream(new FileInputStream(f), 1 << 20));
        for (String k : new String[]{"packets_total", "ipv4_tcp", "ipv4_udp", "ipv4_other", "ipv6_skipped", "arp_skipped",
                "other_l2_skipped", "malformed_skipped", "truncated_packets", "ip_fragments", "vlan_packets",
                "frames_under_60_bytes", "timestamp_backwards", "truncated_tail", "udp_header_defaulted", "frames_padding_normalized"}) stats.put(k, 0L);
        int m;
        try { m = in.readInt(); } catch (EOFException e) { throw new FormatException("empty or truncated file"); }
        if (m == 0xa1b2c3d4) { little = false; nano = false; }
        else if (m == 0xd4c3b2a1) { little = true; nano = false; }
        else if (m == 0xa1b23c4d) { little = false; nano = true; }
        else if (m == 0x4d3cb2a1) { little = true; nano = true; }
        else throw new FormatException("not a classic pcap file");
        byte[] h = new byte[20];
        try { in.readFully(h); } catch (EOFException e) { throw new FormatException("truncated pcap header"); }
        int link = (int) (u32(h, 16) & 0x0fffffff);
        if (link != 1) throw new FormatException("unsupported link type " + link);
    }

    private long u32(byte[] a, int o) {
        return little ? (a[o] & 255L) | (a[o + 1] & 255L) << 8 | (a[o + 2] & 255L) << 16 | (a[o + 3] & 255L) << 24
                : (a[o] & 255L) << 24 | (a[o + 1] & 255L) << 16 | (a[o + 2] & 255L) << 8 | (a[o + 3] & 255L);
    }
    private int be16(int o) { return (b[o] & 255) << 8 | (b[o + 1] & 255); }
    private void inc(String k) { stats.merge(k, 1L, Long::sum); }

    /** true nếu còn gói; packet() có thể trả null khi gói không được hỗ trợ. */
    boolean advance() throws IOException {
        byte[] h = new byte[16];
        int first = in.read();
        if (first < 0) return false;
        h[0] = (byte) first;
        try { in.readFully(h, 1, 15); } catch (EOFException e) { inc("truncated_tail"); return false; }
        long sec = u32(h, 0), frac = u32(h, 4), cap = u32(h, 8), wire = u32(h, 12);
        if (cap > 262144L * 4) throw new FormatException("corrupt record: captured length " + cap);
        byte[] data = new byte[(int) cap];
        try { in.readFully(data); } catch (EOFException e) { inc("truncated_tail"); return false; }
        b = data;
        long ts = sec * 1000000L + (nano ? frac / 1000 : frac);
        inc("packets_total");
        if (cap < wire) inc("truncated_packets");
        if (wire < 60) inc("frames_under_60_bytes");
        if (lastUs >= 0 && ts < lastUs) inc("timestamp_backwards");
        if (firstUs < 0) firstUs = ts;
        lastUs = ts;
        end = data.length;
        if (normalizePadding && cap == wire && cap < 60) { end = 60; inc("frames_padding_normalized"); }
        current = decode(ts);
        return true;
    }

    private BasicPacketInfo current;
    private int end;   // độ dài khung dùng để tính payload
    BasicPacketInfo packet() { return current; }

    private BasicPacketInfo decode(long ts) {
        int n = b.length, o = 14;
        if (n < 14) { inc("malformed_skipped"); return null; }
        int type = be16(12);
        if (type == 0x8100 && n >= 18) { inc("vlan_packets"); type = be16(16); o = 18; }
        if (type == 0x86dd) { inc("ipv6_skipped"); return null; }
        if (type == 0x0806) { inc("arp_skipped"); return null; }
        if (type != 0x0800) { inc("other_l2_skipped"); return null; }
        if (n - o < 20 || (b[o] >> 4 & 15) != 4 || (b[o] & 15) < 5) { inc("malformed_skipped"); return null; }

        BasicPacketInfo p = new BasicPacketInfo(ids);
        p.setSrc(java.util.Arrays.copyOfRange(b, o + 12, o + 16));
        p.setDst(java.util.Arrays.copyOfRange(b, o + 16, o + 20));
        p.setTimeStamp(ts);
        int outerProto = b[o + 9] & 255;
        if ((be16(o + 6) & 0x3fff) != 0) inc("ip_fragments");

        // Đi theo IPv4 (có thể lồng: IP-in-IP hoặc ICMP lỗi) tới header L4
        while (true) {
            int proto = b[o + 9] & 255;
            if ((be16(o + 6) & 0x1fff) != 0) break;              // fragment sau: không có header L4
            int l4 = o + (b[o] & 15) * 4;
            if (proto == 6 && n - l4 >= 20) { tcp(p, l4, n); return p; }
            if (proto == 17 && n - l4 >= 8) { udp(p, l4, n); return p; }
            int next = -1;
            if (proto == 4) next = l4;
            else if (proto == 1 && n - l4 >= 8 && (b[l4] == 3 || b[l4] == 12)) next = l4 + 8;
            if (next < 0 || n - next < 20 || (b[next] >> 4 & 15) != 4 || (b[next] & 15) < 5) break;
            o = next;
        }
        inc("ipv4_other");
        otherIpProtocols.merge(String.valueOf(outerProto), 1L, Long::sum);
        return p;
    }

    private void tcp(BasicPacketInfo p, int o, int n) {
        int len = (b[o + 12] >> 4 & 15) * 4, f = b[o + 13];
        p.setSrcPort(be16(o)); p.setDstPort(be16(o + 2)); p.setProtocol(6);
        p.setTCPWindow(be16(o + 14));
        p.setFlagFIN((f & 1) != 0); p.setFlagSYN((f & 2) != 0); p.setFlagRST((f & 4) != 0); p.setFlagPSH((f & 8) != 0);
        p.setFlagACK((f & 16) != 0); p.setFlagURG((f & 32) != 0); p.setFlagECE((f & 64) != 0); p.setFlagCWR((f & 128) != 0);
        p.setHeaderBytes(len);
        p.setPayloadBytes(Math.max(0, end - o - len));
        lastTcpHeader = len;
        inc("ipv4_tcp");
    }

    private void udp(BasicPacketInfo p, int o, int n) {
        p.setSrcPort(be16(o)); p.setDstPort(be16(o + 2)); p.setProtocol(17);
        p.setPayloadBytes(Math.max(0, end - o - 8));
        if (!staleUdpHeader) p.setHeaderBytes(8);
        else if (lastTcpHeader >= 0) p.setHeaderBytes(lastTcpHeader);
        else { p.setHeaderBytes(DEFAULT_TCP_HEADER); inc("udp_header_defaulted"); }
        inc("ipv4_udp");
    }

    @Override public void close() throws IOException { in.close(); }
}
