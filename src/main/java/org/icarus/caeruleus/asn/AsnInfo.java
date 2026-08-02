package org.icarus.caeruleus.asn;

/**
 * 一次 IP -> ASN 查询的结果
 *
 * @param asn  AS 编号
 * @param hits 该前缀在 BGP 观测点的可见度，越低越可疑
 */
public record AsnInfo(int asn, int hits) {
}
