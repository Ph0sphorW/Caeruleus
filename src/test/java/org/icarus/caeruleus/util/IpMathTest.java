package org.icarus.caeruleus.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IpMathTest {

    @Test
    void parseV4Valid() {
        assertEquals(0x01020304L, IpMath.parseV4("1.2.3.4"));
        assertEquals(0xFFFFFFFFL, IpMath.parseV4("255.255.255.255"));
        assertEquals(0L, IpMath.parseV4("0.0.0.0"));
        assertEquals(0x0A000001L, IpMath.parseV4("10.0.0.1"));
    }

    @Test
    void parseV4Invalid() {
        assertEquals(-1, IpMath.parseV4("256.1.1.1"));
        assertEquals(-1, IpMath.parseV4("1.2.3"));
        assertEquals(-1, IpMath.parseV4("1.2.3.4.5"));
        assertEquals(-1, IpMath.parseV4("a.b.c.d"));
        assertEquals(-1, IpMath.parseV4(""));
        assertEquals(-1, IpMath.parseV4("1.2.3."));
    }

    @Test
    void toV4Matches() {
        assertEquals(0x01020304L, IpMath.toV4(new byte[]{1, 2, 3, 4}));
        assertEquals(0L, IpMath.toV4(new byte[]{0, 0, 0, 0}));
    }

    @Test
    void v6ConversionsAndCompare() {
        IpMath.Ipv6 zero = IpMath.toV6(new byte[16]);
        assertEquals(0, zero.high());
        assertEquals(0, zero.low());

        byte[] raw = new byte[16];
        raw[15] = 1; // ::1
        IpMath.Ipv6 loopback = IpMath.toV6(raw);
        assertEquals(0, loopback.high());
        assertEquals(1, loopback.low());

        assertTrue(zero.compareTo(loopback) < 0);
        assertTrue(IpMath.compareV6(1, 0, 0, Long.MAX_VALUE) > 0);
        assertEquals(0, IpMath.compareV6(0, 0, 0, 0));
    }

    @Test
    void hostMaskV4() {
        assertEquals(0xFFFFFFFFL, IpMath.hostMaskV4(0));
        assertEquals(0x00FFFFFFL, IpMath.hostMaskV4(8));
        assertEquals(0x000000FFL, IpMath.hostMaskV4(24));
        assertEquals(0L, IpMath.hostMaskV4(32));
    }
}
