package org.icarus.caeruleus;

import java.util.List;
import java.util.Locale;

/**
 * 不可变的用户名过滤器：只要用户名包含任一屏蔽关键字（忽略大小写）即判定为可疑连接
 */
public record NameFilter(List<String> keywords) {

    /**
     * 使用默认屏蔽关键字构造过滤器
     */
    public static NameFilter defaults() {
        return new NameFilter(List.of("probe", "scan"));
    }

    /**
     * 判断给定的用户名是否命中屏蔽规则
     */
    public boolean isBlocked(String username) {
        String lower = username.toLowerCase(Locale.ROOT);
        return keywords.stream().anyMatch(lower::contains);
    }
}
