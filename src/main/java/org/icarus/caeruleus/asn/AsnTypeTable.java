package org.icarus.caeruleus.asn;

import com.opencsv.CSVReader;
import com.opencsv.CSVReaderBuilder;
import com.opencsv.exceptions.CsvValidationException;
import it.unimi.dsi.fastutil.ints.Int2ObjectOpenHashMap;
import org.jetbrains.annotations.Nullable;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * 谢谢 STE 老师的神必仓库 <p>
 * ASN -> 类型成分登记表
 */
public final class AsnTypeTable {

    /**
     * 依旧高雅魔头
     */
    private static final String MAGIC = "CAERASNT1";

    /**
     * 喜欢我们 FastUtil 吗 <p>
     * 我操我不喜欢。我吓哭了还要relocate
     */
    private final Int2ObjectOpenHashMap<AsnCategory> categories;

    private AsnTypeTable(Int2ObjectOpenHashMap<AsnCategory> categories) {
        this.categories = categories;
    }

    /**
     * 创建一个空的户籍表。在你连csv都懒得下的时候我只能空表了
     */
    public static AsnTypeTable empty() {
        return new AsnTypeTable(new Int2ObjectOpenHashMap<>());
    }

    /**
     * 让我看看你的 csv 格式正不正常啊
     */
    public static AsnTypeTable fromCsv(Path file) throws IOException {
        Int2ObjectOpenHashMap<AsnCategory> map = new Int2ObjectOpenHashMap<>();
        try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8);
             CSVReader csv = new CSVReaderBuilder(reader).withSkipLines(1).build()) {
            String[] line;
            while ((line = csv.readNext()) != null) {
                if (line.length < 2) {
                    continue; // 空行，畸形行
                }
                int asn;
                try {
                    asn = Integer.parseInt(line[0].trim());
                } catch (NumberFormatException e) {
                    continue; // 表头，一般只会出现一次
                }
                AsnCategory category = AsnCategory.fromString(line[1]);
                if (category != null) {
                    map.put(asn, category);
                }
            }
        } catch (CsvValidationException e) {
            throw new IOException("CSV validation failed: " + file, e);
        }
        return new AsnTypeTable(map);
    }

    /**
     * 依旧 Faker 他的 Bin
     *
     * @param file .bin 文件
     * @return 高雅 ASN 类型表
     * @throws IOException 说明你这个铸币的 .bin 损坏了
     */
    public static AsnTypeTable loadCache(Path file) throws IOException {
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(file)))) {
            if (!MAGIC.equals(in.readUTF())) {
                throw new IOException("Not a Caeruleus ASN type cache file");
            }
            int n = in.readInt();
            Int2ObjectOpenHashMap<AsnCategory> map = new Int2ObjectOpenHashMap<>(n);
            for (int i = 0; i < n; i++) {
                map.put(in.readInt(), AsnCategory.values()[in.readByte()]);
            }
            return new AsnTypeTable(map);
        }
    }

    /**
     * 我操 Bin
     *
     * @param file 要设进哪个文件里呢❤
     * @throws IOException 不行...进不去的❤
     */
    public void writeCache(Path file) throws IOException {
        Files.createDirectories(file.toAbsolutePath().getParent());
        int[] keys = categories.keySet().toIntArray();
        Arrays.sort(keys);
        try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(file)))) {
            // 看我超级 MAGIC
            out.writeUTF(MAGIC);
            out.writeInt(keys.length);
            for (int asn : keys) {
                out.writeInt(asn);
                out.writeByte((byte) categories.get(asn).ordinal());
            }
        }
    }

    /**
     * 查询 ASN 的成分
     */
    public @Nullable AsnCategory categoryOf(int asn) {
        return categories.get(asn);
    }

    /**
     * 复制一份完整的新表
     */
    public AsnTypeTable copy() {
        return new AsnTypeTable(new Int2ObjectOpenHashMap<>(categories));
    }

    /**
     * 记录/覆写一个 ASN 的户籍
     */
    public @Nullable AsnCategory put(int asn, AsnCategory category) {
        return categories.put(asn, category);
    }

    /**
     * ASN -> 类型开合记录数量
     */
    public int size() {
        return categories.size();
    }
}
