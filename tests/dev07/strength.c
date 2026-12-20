#include "strength.h"
#include "ward_test.h"
#include <string.h>
#define TEXT(s) ((ward_text_t){s, sizeof(s) - 1})

static int zeroed(const char *buf, size_t length)
{
    for (size_t i = 0; i < length; i++)
        if (buf[i])
            return 0;
    return 1;
}

static int boundaries(void)
{
    ward_ctx_t *ctx;
    ward_policy_t p;
    ward_report_t report;
    WARD_CHECK(!ward_policy_init_default(&p, 1, sizeof(p)));
    p.dictcheck = 0;
    p.gecoscheck = 1;
    p.minlen = 1;
    p.minclass = 0;
    p.maxclassrepeat = 4;
    WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx));
    ward_input_t in = {
        .value = TEXT("ab7Q"), .flags = 1, .user = TEXT("Beta"), .gecos = TEXT("Delta")};
    ward_generation_t r = {.length = 4, .alphabet = TEXT("B7Zx"), .context = in};
    r.context.value = (ward_text_t){0};
    ward_score_t score;
    char out[160];
    size_t n;
    WARD_CHECK(ward_score(ctx, &in, NULL) == WARD_INVALID);
    WARD_CHECK(ward_score(ctx, NULL, &score) == WARD_INVALID);
    WARD_CHECK(ward_score(NULL, &in, &score) == WARD_INVALID);
    WARD_CHECK(ward_score(ctx, &in, &score) == WARD_UNAVAILABLE);
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_UNAVAILABLE);
    WARD_CHECK(!ward_ctx_finalize_load(ctx, NULL, NULL, &report));
    WARD_CHECK(ward_generate(NULL, &r, out, sizeof(out), &n) == WARD_INVALID);
    WARD_CHECK(ward_generate(ctx, NULL, out, sizeof(out), &n) == WARD_INVALID);
    WARD_CHECK(ward_generate(ctx, &r, NULL, sizeof(out), &n) == WARD_INVALID);
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), NULL) == WARD_INVALID);
    r.context.value = TEXT("");
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_INVALID);
    r.context.value = (ward_text_t){NULL, 1};
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_INVALID);
    r.context.value = (ward_text_t){0};
    r.context.user = (ward_text_t){0};
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_CONTEXT_REQUIRED);
    r.context.user = in.user;
    r.alphabet = (ward_text_t){0};
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_INVALID);
    r.alphabet = TEXT("ab");
    r.length = 1;
    r.context.badwords = &(ward_text_t){"a", 1};
    r.context.badword_count = 1;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_POLICY_INFEASIBLE && !n &&
               zeroed(out, sizeof(out)));
    r.context.badword_count = 0;
    r.context.badwords = NULL;
    r.length = 4;
    r.alphabet = TEXT("x\n");
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_INVALID);
    r.alphabet = TEXT("x\x7f");
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_INVALID);
    r.alphabet = TEXT("abc");
    r.length = 5;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_POLICY_INFEASIBLE);
    r.alphabet.length = 96;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_INVALID);
    r.alphabet = TEXT("\xff");
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_INVALID && !n &&
               zeroed(out, sizeof(out)));
    r.alphabet = TEXT("abQ1");
    r.length = 129;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_POLICY_INFEASIBLE);
    r.length = 0;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_POLICY_INFEASIBLE);
    r.length = 2;
    r.context.flags = 0;
    r.context.old = in.value;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_POLICY_INFEASIBLE);
    const struct {
        ward_text_t text;
        ward_reason_t reason;
    } reasons[] = {{TEXT("aQ7Qa"), WARD_PALINDROME},
                   {TEXT("Qertyx"), WARD_CLASS_REPEAT},
                   {TEXT("QwErT"), WARD_SEQUENCE},
                   {TEXT("Beta!"), WARD_USER},
                   {TEXT("DELta"), WARD_GECOS}};
    for (size_t i = 0; i < sizeof(reasons) / sizeof(reasons[0]); i++) {
        in.value = reasons[i].text;
        WARD_CHECK(!ward_score(ctx, &in, &score) &&
                   score.check.finding.reason == reasons[i].reason && score.score <= 30);
    }
    in.value = TEXT("aQ7bs");
    WARD_CHECK(!ward_score(ctx, &in, &score) && score.score == 43 && score.check.passed);
    in.value = TEXT("aQ7b!");
    WARD_CHECK(!ward_score(ctx, &in, &score) && score.score == 50 && score.check.passed);
    in.value = TEXT("aQ7Qa");
    WARD_CHECK(!ward_score(ctx, &in, &score) && score.score == 19);
    in.value = TEXT("Beta!");
    WARD_CHECK(!ward_score(ctx, &in, &score) && score.score == 3);
    in.user = TEXT("q");
    in.value = TEXT("q");
    WARD_CHECK(!ward_score(ctx, &in, &score) && !score.score && !score.check.passed);
    in.user = TEXT("Beta");
    in.value = TEXT("Zz1#");
    in.badwords = &in.value;
    in.badword_count = 1;
    WARD_CHECK(!ward_score(ctx, &in, &score) && score.check.finding.reason == WARD_BAD_WORD);
    in.badwords = NULL;
    in.badword_count = 0;
    in.flags = 0;
    const ward_text_t old[] = {TEXT("Zz1#"), TEXT("zZ1#"), TEXT("1#Zz"), TEXT("Zz3#")};
    const ward_reason_t kinds[] = {WARD_SAME, WARD_CASE_ONLY, WARD_ROTATED, WARD_TOO_SIMILAR};
    for (size_t i = 0; i < 4; i++) {
        in.old = old[i];
        WARD_CHECK(!ward_score(ctx, &in, &score) && score.check.finding.reason == kinds[i] &&
                   score.score <= 30);
    }
    WARD_CHECK(!ward_ctx_destroy(&ctx));
    p.dcredit = -5;
    p.maxrepeat = 2;
    p.maxclassrepeat = 0;
    WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx) &&
               !ward_ctx_finalize_load(ctx, NULL, NULL, &report));
    r.length = 4;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_POLICY_INFEASIBLE);
    r.length = 5;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_POLICY_INFEASIBLE);
    r.length = 6;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &n) == WARD_POLICY_INFEASIBLE);
    WARD_CHECK(!ward_ctx_destroy(&ctx));
    return 0;
}

int main(void)
{
    ward_ctx_t *ctx;
    ward_policy_t p;
    ward_report_t report;
    WARD_CHECK(!ward_policy_init_default(&p, 1, sizeof(p)));
    p.usercheck = 0;
    p.dictcheck = 0;
    WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx));
    WARD_CHECK(!ward_ctx_finalize_load(ctx, NULL, NULL, &report));
    ward_score_t score;
    WARD_CHECK(!boundaries());
    ward_input_t input = {.value = TEXT("aB3xGr7pax"), .flags = 1};
    WARD_CHECK(!ward_score(ctx, &input, &score));
    WARD_CHECK(score.check.passed && score.score == 64 && score.estimated_bits == 59 &&
               score.model == 1);
    input.value = TEXT("aB3xGr7paxB");
    WARD_CHECK(!ward_score(ctx, &input, &score) && score.score == 67 && score.estimated_bits == 65);
    input.value = TEXT("aB3xGr7paxB!kaQrT*L2");
    WARD_CHECK(!ward_score(ctx, &input, &score) && score.score == 100);
    input.value = TEXT("aB3xGr7paxB!kaQrT*L2zzzz");
    WARD_CHECK(!ward_score(ctx, &input, &score) && !score.check.passed && score.score == 30);
    input.value = TEXT("中中中");
    WARD_CHECK(!ward_score(ctx, &input, &score) && score.estimated_bits == 15 &&
               !score.check.passed);
    input.value = TEXT("");
    WARD_CHECK(!ward_score(ctx, &input, &score) && !score.score && !score.estimated_bits);
    input.value = TEXT("\xff");
    WARD_CHECK(ward_score(ctx, &input, &score) == WARD_INVALID_UTF8 && !score.score &&
               !score.model);
    char out[128];
    size_t len = 0;
    ward_generation_t r = {
        .context = {.flags = 1}, .length = 16, .alphabet = TEXT("aBdEgHmZnP129345!#%")};
    for (unsigned i = 0; i < 64; i++) {
        WARD_CHECK(!ward_generate(ctx, &r, out, sizeof(out), &len) && len == 16 && !out[len]);
        for (size_t j = 0; j < len; j++)
            WARD_CHECK(out[j] && strchr(r.alphabet.data, out[j]));
        input.value = (ward_text_t){out, len};
        WARD_CHECK(!ward_score(ctx, &input, &score) && score.check.passed);
        WARD_CHECK(!ward_memzero(out, sizeof(out)));
    }
    r.alphabet = TEXT("a");
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &len) == WARD_POLICY_INFEASIBLE);
    r.alphabet = TEXT("abc");
    memset(out, 1, sizeof(out));
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &len) == WARD_POLICY_INFEASIBLE && !len &&
               zeroed(out, sizeof(out)));
    r.alphabet = TEXT("aaA1");
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &len) == WARD_INVALID);
    r.alphabet = TEXT("aB9");
    r.context.channel.byte_limit = 15;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &len) == WARD_POLICY_INFEASIBLE);
    WARD_CHECK(ward_generate(ctx, &r, out, 16, &len) == WARD_TOO_LARGE);
    r.context.channel.byte_limit = 0;
    r.length = 7;
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &len) == WARD_POLICY_INFEASIBLE);
    WARD_CHECK(!ward_ctx_destroy(&ctx));
    p.dcredit = -2;
    p.ocredit = 1;
    WARD_CHECK(!ward_ctx_create(&p, 50000, &ctx) &&
               !ward_ctx_finalize_load(ctx, NULL, NULL, &report));
    r.alphabet = TEXT("aB?");
    WARD_CHECK(ward_generate(ctx, &r, out, sizeof(out), &len) == WARD_POLICY_INFEASIBLE);
    r.alphabet = TEXT("B3y?2");
    WARD_CHECK(!ward_generate(ctx, &r, out, sizeof(out), &len) && len == 7);
    WARD_CHECK(!ward_memzero(out, sizeof(out)) && !ward_ctx_destroy(&ctx));
    return 0;
}
