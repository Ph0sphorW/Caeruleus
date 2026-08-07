package org.icarus.caeruleus.asn;

import org.jetbrains.annotations.Nullable;

/**
 * 谢谢你STE老师
 */
public enum AsnCategory {
    /**
     * 一级供应商（话说真的会有这个连上来吗）
     */
    T1,
    /**
     * 政府部门
     */
    GOV,
    /**
     * 大型数据网络（重要基础互联网设施）
     */
    LARGE,
    /**
     * 公司运营
     */
    COMPANY,
    /**
     * 住宅宽带
     */
    DSL,
    /**
     * 扫了码的应用服务提供商
     */
    VPSH,
    /**
     * CDN 加速
     */
    CDN,
    /**
     * 个人
     */
    PERSO,
    /**
     * 教育机构
     */
    UNI;

    /**
     * 大小写不敏感鉴定你成分
     */
    public static @Nullable AsnCategory fromString(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        for (AsnCategory c : values()) {
            if (c.name().equalsIgnoreCase(trimmed)) {
                return c;
            }
        }
        return null;
    }
}
