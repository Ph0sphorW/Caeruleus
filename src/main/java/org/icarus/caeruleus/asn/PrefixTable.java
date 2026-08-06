package org.icarus.caeruleus.asn;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.icarus.caeruleus.util.IpMath;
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

public final class PrefixTable {

    /**
     * 哦先生你说的一点都对，但是我们的bin格式改过一次，所以不要在意这个02是什么意思。
     */
    private static final String MAGIC = "CAERASN02";
    private static final int BACKSCAN_LIMIT = 64;

    /**
     * Hits 字段缺失时的默认值取极大值
     */
    private static final int DEFAULT_HITS = Integer.MAX_VALUE;

    /**
     * start/end 为 unsigned long，只使用 32 bit
     */
    private record V4Entry(long start, long end, int asn, int hits) {
    }

    /**
     * 地址拆为高低两个 64 位
     */
    private record V6Entry(long startHi, long startLo, long endHi, long endLo, int asn, int hits) {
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
     * 解析 table.jsonl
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
        // 统一不敏感读取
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
        // 坐好了孩子们我们要开始检测IP类型了
        if (addr.indexOf(':') >= 0) {
            if (prefix < 0 || prefix > 128) {
                return;
            }
            IpMath.Ipv6 ip = IpMath.toV6(InetAddress.getByName(addr).getAddress());
            int shift = 128 - prefix;
            if (shift >= 64) {
                int hiHost = shift - 64;
                long hiMask = hiHost == 64 ? -1L : ((1L << hiHost) - 1);
                long startHi = ip.high() & ~hiMask;
                v6List.add(new V6Entry(startHi, 0L, startHi | hiMask, -1L, asn, hits));
            } else {
                long loMask = shift == 0 ? 0L : ((1L << shift) - 1);
                long startLo = ip.low() & ~loMask;
                v6List.add(new V6Entry(ip.high(), startLo, ip.high(), startLo | loMask, asn, hits));
            }
        } else {
            if (prefix < 0 || prefix > 32) {
                return;
            }
            long ip = IpMath.parseV4(addr);
            if (ip < 0) {
                return;
            }
            long mask = IpMath.hostMaskV4(prefix);
            long start = ip & ~mask;
            v4List.add(new V4Entry(start, start | mask, asn, hits));
        }
    }

    /**
     * 大小写不敏感地读取 JSON 字段值，未找到返回 null
     */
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

    /**
     * 解析整数，为空或非法时返回默认值
     */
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

    /**
     * 从二进制缓存加载
     */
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

    /**
     * 序列化为二进制缓存
     */
    public void writeCache(Path file) throws IOException {
        Files.createDirectories(file.toAbsolutePath().getParent());
        try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(file)))) {
            // Bin? Write! Bin? Write! Bin? Write! Bin? Write! Bin? Write! Bin? Write!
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

    /**
     * 查询 IP 对应的 ASN，未命中返回 null
     */
    public @Nullable AsnInfo lookup(InetAddress ip) {
        byte[] raw = ip.getAddress();
        if (raw.length == 4) {
            return lookupV4(IpMath.toV4(raw));
        }
        IpMath.Ipv6 v6 = IpMath.toV6(raw);
        return lookupV6(v6.high(), v6.low());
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
            if (IpMath.compareV6(hi, lo, e.endHi, e.endLo) <= 0) {
                return new AsnInfo(e.asn, e.hits);
            }
        }
        return null;
    }

    /**
     * 二分查找最后一个 start <= ip 的索引，不存在返回 -1
     */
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
            if (IpMath.compareV6(v6[mid].startHi, v6[mid].startLo, hi, lo) <= 0) {
                best = mid;
                loIdx = mid + 1;
            } else {
                hiIdx = mid - 1;
            }
        }
        return best;
    }

    private static int compareV6(V6Entry a, V6Entry b) {
        return IpMath.compareV6(a.startHi, a.startLo, b.startHi, b.startLo);
    }

    /**
     * 前缀总数
     */
    public int size() {
        return v4.length + v6.length;
    }

    /**
     * 数据源生成时间
     */
    public long generatedAt() {
        return generatedAt;
    }

}
