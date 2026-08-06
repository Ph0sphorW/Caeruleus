package org.icarus.caeruleus.asn;

/**
 * IP -> ASN 查询的结果
 * 二元组，{@code hits} 越低越可疑
 */
public record AsnInfo(int asn, int hits) {
}
