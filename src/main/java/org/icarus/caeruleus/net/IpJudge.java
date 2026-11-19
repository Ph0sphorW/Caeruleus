package org.icarus.caeruleus.net;

import org.jetbrains.annotations.Nullable;

import java.net.InetAddress;

@FunctionalInterface
public interface IpJudge {

    /**
     * 判定一个刚连上来的 IP 什么成分
     */
    @Nullable
    String judge(InetAddress address);
}
