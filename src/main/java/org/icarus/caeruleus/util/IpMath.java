package org.icarus.caeruleus.util;

/**
 * 放满了各种奇妙小工具 <p>
 * 如果有 lib 帮我做这些的话踢我一脚我去 refac
 */
public final class IpMath {

    /**
     * 不能比这个大哟❤
     */
    public static final long MAX_V4 = 0xFFFF_FFFFL;

    /**
     * 解析 IPv4 为无符号 32 位 long
     */
    public static long parseV4(String ip) {
        long result = 0;
        long part = 0;
        int dots = 0;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            if (c == '.') {
                if (dots == 3) {
                    return -1;
                }
                result = (result << 8) | part;
                part = 0;
                dots++;
            } else if (c >= '0' && c <= '9') {
                part = part * 10 + (c - '0');
                if (part > 255) {
                    return -1;
                }
            } else {
                return -1;
            }
        }
        if (dots != 3 || ip.charAt(ip.length() - 1) == '.') {
            return -1;
        }
        return (result << 8) | part;
    }

    /**
     * 从 4 字节数组转为无符号 32 位 long
     */
    public static long toV4(byte[] raw) {
        return ((raw[0] & 0xFFL) << 24) | ((raw[1] & 0xFFL) << 16)
                | ((raw[2] & 0xFFL) << 8) | (raw[3] & 0xFFL);
    }

    /**
     * 我们低贱的 IPv6 得拆成两半才能表示。
     */
    public record Ipv6(long high, long low) implements Comparable<Ipv6> {
        @Override
        public int compareTo(Ipv6 other) {
            return compareV6(high, low, other.high, other.low);
        }
    }

    /**
     * 从 16 字节数组转为 {@link Ipv6} <p>
     * 大一点自然有大一点的处理方式，这你就不知道了吧❤
     */
    public static Ipv6 toV6(byte[] raw) {
        long hi = 0;
        long lo = 0;
        for (int i = 0; i < 8; i++) {
            hi = (hi << 8) | (raw[i] & 0xFFL);
        }
        for (int i = 8; i < 16; i++) {
            lo = (lo << 8) | (raw[i] & 0xFFL);
        }
        return new Ipv6(hi, lo);
    }

    /**
     * 比较两个 IPv6
     */
    public static int compareV6(long thisHigh, long thisLow, long otherHigh, long otherLow) {
        int c = Long.compare(thisHigh, otherHigh);
        return c != 0 ? c : Long.compare(thisLow, otherLow);
    }

    /**
     * IPv4 前缀长度对应的主机位掩码
     */
    public static long hostMaskV4(int prefix) {
        return prefix == 0 ? MAX_V4 : ((1L << (32 - prefix)) - 1);
    }
}
