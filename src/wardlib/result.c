#include "text.h"

const char *ward_reason_message(ward_reason_t reason, int language)
{
    static const char *const messages[][2] = {
        [WARD_NONE] = {"No violation detected", "未发现违规项"},
        [WARD_TOO_LONG] = {"Exceeds maximum length", "超过长度上限"},
        [WARD_CHANNEL_LIMIT] = {"Outside channel limits", "超出通道限制"},
        [WARD_TOO_SHORT] = {"Below minimum length", "未达到最小长度"},
        [WARD_NEED_DIGIT] = {"Too few digits", "数字不足"},
        [WARD_NEED_UPPER] = {"Too few uppercase letters", "大写字母不足"},
        [WARD_NEED_LOWER] = {"Too few lowercase letters", "小写字母不足"},
        [WARD_NEED_OTHER] = {"Too few other characters", "其他字符不足"},
        [WARD_MIN_CLASS] = {"Too few character classes", "字符类别不足"},
        [WARD_REPEAT] = {"Repeated character limit exceeded", "相同字符连续重复过多"},
        [WARD_CLASS_REPEAT] = {"Character class run too long", "同类字符连续出现过多"},
        [WARD_SEQUENCE] = {"Sequence too long", "连续序列过长"},
        [WARD_PALINDROME] = {"Palindrome detected", "检测到回文"},
        [WARD_BAD_WORD] = {"Contains a prohibited term", "包含禁用词"},
        [WARD_USER] = {"Contains account name", "包含用户名"},
        [WARD_GECOS] = {"Contains profile information", "包含用户资料片段"},
        [WARD_SAME] = {"Unchanged value", "与旧值相同"},
        [WARD_CASE_ONLY] = {"Only case differs", "仅改变大小写"},
        [WARD_ROTATED] = {"Cyclic shift", "仅循环移位"},
        [WARD_TOO_SIMILAR] = {"Insufficient differences", "新旧差异不足"},
        [WARD_DICTIONARY] = {"Dictionary rule matched", "命中词库规则"}};
    if ((unsigned)reason >= sizeof(messages) / sizeof(messages[0]))
        return language == 1 ? "原因未知" : "Unknown reason";
    return messages[reason][language == 1];
}
