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
        [WARD_PALINDROME] = {"Palindrome detected", "检测到回文"}};
    if ((unsigned)reason >= sizeof(messages) / sizeof(messages[0]))
        return language == 1 ? "原因未知" : "Unknown reason";
    return messages[reason][language == 1];
}
