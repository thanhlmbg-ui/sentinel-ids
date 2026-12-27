package org.jnetpcap.packet.format;
/** Shim thay jNetPcap native: chỉ định dạng địa chỉ IPv4. */
public class FormatUtils {
    public static String ip(byte[] a) {
        return (a[0] & 255) + "." + (a[1] & 255) + "." + (a[2] & 255) + "." + (a[3] & 255);
    }
}
