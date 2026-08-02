package org.icarus.caeruleus.asn;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/**
 * 基于 BGP 路由表快照构建只读 IP -> ASN 索引
 * <p>
 * 支持两种加载方式：直接解析 JSONL 原文件，或读取本类序列化的二进制缓存
 * 查询采用按起始地址排序 + 二分定位 + 向前回扫实现最长前缀匹配，
 * 命中时通常 O(1)，未命中时最多回扫 {@link #BACKSCAN_LIMIT} 步
 */
public final class PrefixTable {

    private static final String MAGIC = "CAERASN02";
    private static final int BACKSCAN_LIMIT = 64;

    /** Hits 字段缺失时的默认值取极大值 */
    private static final int DEFAULT_HITS = Integer.MAX_VALUE;

    /** start/end 为无符号 32 位地址的 long */
    private record V4Entry(long start, long end, int asn, int hits) {
    }

    /** 地址拆为高低两个 64 位 */
    private record V6Entry(long startHi, long startLo, long endHi, long endLo, int asn, int hits) {
    }

    private record Result(long hi, long lo) {
    }

    private final V4Entry[] v4;
    private final V6Entry[] v6;
    private final long generatedAt;

    private PrefixTable(V4Entry[] v4, V6Entry[] v6, long generatedAt) {
        this.v4 = v4;
        this.v6 = v6;
        this.generatedAt = generatedAt;
    }

    /**
     * 解析 bgp.tools {@code table.jsonl} 文件
     * 无法识别的行会被跳过
     */
    public static PrefixTable fromJsonl(Path file) throws IOException {
        List<V4Entry> v4List = new ArrayList<>();
        List<V6Entry> v6List = new ArrayList<>();
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                try {
                    parseLine(line, v4List, v6List);
                } catch (Exception ignored) {
                    // 跳过损坏或格式变化的行
                }
            }
        }
        V4Entry[] v4 = v4List.toArray(new V4Entry[0]);
        V6Entry[] v6 = v6List.toArray(new V6Entry[0]);
        Arrays.sort(v4, Comparator.comparingLong(V4Entry::start));
        Arrays.sort(v6, PrefixTable::compareV6);
        return new PrefixTable(v4, v6, Files.getLastModifiedTime(file).toMillis());
    }

    private static void parseLine(String line, List<V4Entry> v4List, List<V6Entry> v6List) throws IOException {
        JSONObject obj = JSON.parseObject(line);
        // 统一用大小写不敏感读取
        String cidr = getIgnoreCase(obj, "CIDR");
        if (cidr == null) {
            return;
        }
        int asn = parseIntOrDefault(getIgnoreCase(obj, "ASN"), -1);
        if (asn < 0) {
            return;
        }
        // Hits 缺失时用安全默认值
        int hits = parseIntOrDefault(getIgnoreCase(obj, "Hits"), DEFAULT_HITS);
        int slash = cidr.indexOf('/');
        if (slash < 0) {
            return;
        }
        String addr = cidr.substring(0, slash);
        int prefix;
        try {
            prefix = Integer.parseInt(cidr.substring(slash + 1));
        } catch (NumberFormatException e) {
            return;
        }
        if (addr.indexOf(':') >= 0) {
            if (prefix < 0 || prefix > 128) {
                return;
            }
            byte[] raw = InetAddress.getByName(addr).getAddress();
            Result result = getResult(raw);
            int shift = 128 - prefix;
            if (shift >= 64) {
                int hiHost = shift - 64;
                long hiMask = hiHost == 64 ? -1L : ((1L << hiHost) - 1);
                long startHi = result.hi() & ~hiMask;
                v6List.add(new V6Entry(startHi, 0L, startHi | hiMask, -1L, asn, hits));
            } else {
                long loMask = shift == 0 ? 0L : ((1L << shift) - 1);
                long startLo = result.lo() & ~loMask;
                v6List.add(new V6Entry(result.hi(), startLo, result.hi(), startLo | loMask, asn, hits));
            }
        } else {
            if (prefix < 0 || prefix > 32) {
                return;
            }
            long ip = parseV4(addr);
            if (ip < 0) {
                return;
            }
            long mask = prefix == 0 ? 0xFFFF_FFFFL : ((1L << (32 - prefix)) - 1);
            long start = ip & ~mask;
            v4List.add(new V4Entry(start, start | mask, asn, hits));
        }
    }

    /** 大小写不敏感地读取 JSON 字段值，未找到返回 null */
    private static String getIgnoreCase(JSONObject obj, String key) {
        String direct = obj.getString(key);
        if (direct != null) {
            return direct;
        }
        for (String k : obj.keySet()) {
            if (k.equalsIgnoreCase(key)) {
                return obj.getString(k);
            }
        }
        return null;
    }

    /** 解析整数，为空或非法时返回默认值 */
    private static int parseIntOrDefault(String value, int def) {
        if (value == null) {
            return def;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    /** 解析点分十进制 IPv4 为无符号 32 位 long，失败返回 -1 */
    private static long parseV4(String ip) {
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
        if (dots != 3) {
            return -1;
        }
        return (result << 8) | part;
    }

    /** 从二进制缓存加载（由 {@link #writeCache} 写出） */
    public static PrefixTable loadCache(Path file) throws IOException {
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(file)))) {
            if (!MAGIC.equals(in.readUTF())) {
                throw new IOException("Not a Caeruleus ASN cache file");
            }
            long generatedAt = in.readLong();
            V4Entry[] v4 = new V4Entry[in.readInt()];
            for (int i = 0; i < v4.length; i++) {
                v4[i] = new V4Entry(in.readLong(), in.readLong(), in.readInt(), in.readInt());
            }
            V6Entry[] v6 = new V6Entry[in.readInt()];
            for (int i = 0; i < v6.length; i++) {
                v6[i] = new V6Entry(in.readLong(), in.readLong(), in.readLong(), in.readLong(),
                        in.readInt(), in.readInt());
            }
            return new PrefixTable(v4, v6, generatedAt);
        }
    }

    /** 序列化为二进制缓存 */
    public void writeCache(Path file) throws IOException {
        Files.createDirectories(file.toAbsolutePath().getParent());
        try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(file)))) {
            out.writeUTF(MAGIC);
            out.writeLong(generatedAt);
            out.writeInt(v4.length);
            for (V4Entry e : v4) {
                out.writeLong(e.start);
                out.writeLong(e.end);
                out.writeInt(e.asn);
                out.writeInt(e.hits);
            }
            out.writeInt(v6.length);
            for (V6Entry e : v6) {
                out.writeLong(e.startHi);
                out.writeLong(e.startLo);
                out.writeLong(e.endHi);
                out.writeLong(e.endLo);
                out.writeInt(e.asn);
                out.writeInt(e.hits);
            }
        }
    }

    /** 查询 IP 对应的 ASN，未命中返回 null */
    public @Nullable AsnInfo lookup(InetAddress ip) {
        byte[] raw = ip.getAddress();
        if (raw.length == 4) {
            long v = ((raw[0] & 0xFFL) << 24) | ((raw[1] & 0xFFL) << 16)
                    | ((raw[2] & 0xFFL) << 8) | (raw[3] & 0xFFL);
            return lookupV4(v);
        }
        Result result = getResult(raw);
        return lookupV6(result.hi, result.lo);
    }

    private @Nullable AsnInfo lookupV4(long ip) {
        int best = lowerBoundV4(ip);
        if (best < 0) {
            return null;
        }
        for (int i = best; i >= 0 && best - i < BACKSCAN_LIMIT; i--) {
            V4Entry e = v4[i];
            if (ip <= e.end) {
                return new AsnInfo(e.asn, e.hits);
            }
        }
        return null;
    }

    private @Nullable AsnInfo lookupV6(long hi, long lo) {
        int best = lowerBoundV6(hi, lo);
        if (best < 0) {
            return null;
        }
        for (int i = best; i >= 0 && best - i < BACKSCAN_LIMIT; i--) {
            V6Entry e = v6[i];
            if (cmpV6(hi, lo, e.endHi, e.endLo) <= 0) {
                return new AsnInfo(e.asn, e.hits);
            }
        }
        return null;
    }

    /** 二分查找最后一个 start <= ip 的索引，不存在返回 -1 */
    private int lowerBoundV4(long ip) {
        int lo = 0;
        int hi = v4.length - 1;
        int best = -1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            if (v4[mid].start <= ip) {
                best = mid;
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
        return best;
    }

    private int lowerBoundV6(long hi, long lo) {
        int loIdx = 0;
        int hiIdx = v6.length - 1;
        int best = -1;
        while (loIdx <= hiIdx) {
            int mid = (loIdx + hiIdx) >>> 1;
            if (cmpV6(v6[mid].startHi, v6[mid].startLo, hi, lo) <= 0) {
                best = mid;
                loIdx = mid + 1;
            } else {
                hiIdx = mid - 1;
            }
        }
        return best;
    }

    private static @NotNull Result getResult(byte[] raw) {
        long hi = 0;
        long lo = 0;
        for (int i = 0; i < 8; i++) {
            hi = (hi << 8) | (raw[i] & 0xFFL);
        }
        for (int i = 8; i < 16; i++) {
            lo = (lo << 8) | (raw[i] & 0xFFL);
        }
        return new Result(hi, lo);
    }

    private static int compareV6(V6Entry a, V6Entry b) {
        return cmpV6(a.startHi, a.startLo, b.startHi, b.startLo);
    }

    private static int cmpV6(long aHi, long aLo, long bHi, long bLo) {
        int c = Long.compare(aHi, bHi);
        return c != 0 ? c : Long.compare(aLo, bLo);
    }

    /** 前缀总数 */
    public int size() {
        return v4.length + v6.length;
    }

    /** 数据源生成时间 */
    public long generatedAt() {
        return generatedAt;
    }

}
