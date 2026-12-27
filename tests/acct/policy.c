#include "policy.h"
#include "ward_test.h"

#include <string.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define DOMAIN ((ac_domain){1, 2, 3})

static int dates(void)
{
    ac_age age;
    ac_life life;
    WARD_CHECK(ac_age_read(S("a::::::::"), S("a"), NULL) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_age_read(S("a::::::::"), S(""), &age) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_age_read(S("a::::::::"), (ac_span){"a", SIZE_MAX}, &age) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_age_read(S("ab::::::::"), S("a"), &age) == AC_POLICY_STALE);
    ac_record row;
    WARD_CHECK(ac_parse(AC_SHADOW, S(""), 1, &row).error == AC_EMPTY && !row.fields[0].data);
    WARD_CHECK(ac_age_read((ac_span){0}, S("a"), &age) == AC_POLICY_RECORD);
    WARD_CHECK(ac_age_read(S(""), S("a"), &age) == AC_POLICY_RECORD);
    WARD_CHECK(ac_age_read((ac_span){"x", SIZE_MAX}, S("a"), &age) == AC_POLICY_RECORD);
    WARD_CHECK(ac_age_read(S("a::::::::\r"), S("a"), &age) == AC_POLICY_RECORD);
    WARD_CHECK(ac_age_read(S("a::::::::\n"), S("a"), &age) == AC_POLICY_RECORD);
    WARD_CHECK(ac_age_read(S("a::::::::\nb::::::::"), S("a"), &age) == AC_POLICY_RECORD);
    WARD_CHECK(ac_lifecycle(NULL, 0, 0, 0, &life) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_lifecycle(NULL, 0, 0, 0, NULL) == AC_POLICY_ARGUMENT);
    WARD_CHECK(!ac_age_read(S("a:x:7::::::"), S("a"), &age) && !age.marked);
    WARD_CHECK(!ac_lifecycle(&age, INT64_MAX, 0, 0, &life) && !life.reasons);
    WARD_CHECK(ac_lifecycle(&age, 7, 2, 0, &life) == AC_POLICY_ARGUMENT);
    age.marked = 2;
    WARD_CHECK(ac_lifecycle(&age, 7, 0, 0, &life) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_age_read(S("a::1:9223372036854775807:::::"), S("a"), &age) == AC_POLICY_OVERFLOW);
    int64_t *fields[] = {&age.last,    &age.minimum,  &age.maximum,
                         &age.warning, &age.inactive, &age.expire};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        age = (ac_age){0};
        *fields[i] = -2;
        WARD_CHECK(ac_lifecycle(&age, 7, 0, 0, &life) == AC_POLICY_DATE);
    }
    WARD_CHECK(ac_age_read(S("a::::::::"), S("a"), &age) == AC_POLICY_OK);
    WARD_CHECK(age.last == AC_DAY_NONE && age.minimum == AC_DAY_NONE &&
               age.maximum == AC_DAY_NONE && age.warning == AC_DAY_NONE &&
               age.inactive == AC_DAY_NONE && age.expire == AC_DAY_NONE);
    WARD_CHECK(!ac_lifecycle(&age, INT64_MAX, 0, 0, &life) && life.state == AC_LIFE_NORMAL &&
               !life.reasons);
    WARD_CHECK(ac_age_read(S("b::::::::"), S("a"), &age) == AC_POLICY_STALE);
    WARD_CHECK(ac_age_read(S("a::-1::::::"), S("a"), &age) == AC_POLICY_RECORD);
    WARD_CHECK(ac_age_read(S("a::9223372036854775808::::::"), S("a"), &age) == AC_POLICY_RECORD);
    WARD_CHECK(ac_age_read(S("a::1:9:8::::"), S("a"), &age) == AC_POLICY_RANGE);
    WARD_CHECK(ac_age_read(S("a::1::9223372036854775807::::"), S("a"), &age) == AC_POLICY_OVERFLOW);
    WARD_CHECK(ac_age_read(S("a::1::9223372036854775806::1::"), S("a"), &age) ==
               AC_POLICY_OVERFLOW);
    WARD_CHECK(!ac_age_read(S("a::1::9223372036854775806::0::"), S("a"), &age));
    WARD_CHECK(!ac_lifecycle(&age, INT64_MAX, 0, 0, &life) && life.state == AC_LIFE_NORMAL);
    WARD_CHECK(!ac_age_read(S("a::100:2:10:3:2:115:"), S("a"), &age));
    static const struct {
        int64_t today;
        ac_life_state state;
        unsigned reasons;
    } cases[] = {
        {100, AC_LIFE_NORMAL, AC_REASON_MINIMUM},
        {101, AC_LIFE_NORMAL, AC_REASON_MINIMUM},
        {102, AC_LIFE_NORMAL, 0},
        {106, AC_LIFE_NORMAL, 0},
        {107, AC_LIFE_WARNING, AC_REASON_WARNING},
        {108, AC_LIFE_WARNING, AC_REASON_WARNING},
        {110, AC_LIFE_WARNING, AC_REASON_WARNING},
        {111, AC_LIFE_CHANGE, AC_REASON_MAXIMUM},
        {112, AC_LIFE_CHANGE, AC_REASON_MAXIMUM},
        {113, AC_LIFE_EXPIRED, AC_REASON_MAXIMUM | AC_REASON_INACTIVE},
        {114, AC_LIFE_EXPIRED, AC_REASON_MAXIMUM | AC_REASON_INACTIVE},
        {115, AC_LIFE_INVALID, AC_REASON_MAXIMUM | AC_REASON_INACTIVE | AC_REASON_ACCOUNT_END},
        {116, AC_LIFE_INVALID, AC_REASON_MAXIMUM | AC_REASON_INACTIVE | AC_REASON_ACCOUNT_END}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        WARD_CHECK(!ac_lifecycle(&age, cases[i].today, 0, 0, &life));
        WARD_CHECK(life.state == cases[i].state && life.reasons == cases[i].reasons);
    }
    WARD_CHECK(ac_lifecycle(&age, 99, 0, 0, &life) == AC_POLICY_FUTURE &&
               life.state == AC_LIFE_UNKNOWN && !life.reasons);
    WARD_CHECK(ac_lifecycle(&age, -1, 0, 0, &life) == AC_POLICY_DATE);
    WARD_CHECK(ac_lifecycle(&age, 101, 0, 2, &life) == AC_POLICY_ARGUMENT);
    age.warning = -2;
    WARD_CHECK(ac_lifecycle(&age, 101, 0, 0, &life) == AC_POLICY_DATE);
    /* 1972-02-28, leap day, March 1 and March 2 as UTC days. */
    WARD_CHECK(!ac_age_read(S("a::788:0:2:1:::"), S("a"), &age));
    WARD_CHECK(!ac_lifecycle(&age, 788, 0, 0, &life) && life.state == AC_LIFE_NORMAL);
    WARD_CHECK(!ac_lifecycle(&age, 789, 0, 0, &life) && life.state == AC_LIFE_WARNING);
    WARD_CHECK(!ac_lifecycle(&age, 790, 0, 0, &life) && life.state == AC_LIFE_WARNING);
    WARD_CHECK(!ac_lifecycle(&age, 791, 0, 0, &life) && life.state == AC_LIFE_CHANGE);
    WARD_CHECK(!ac_lifecycle(&age, INT64_MAX, 0, 0, &life) && life.state == AC_LIFE_CHANGE);
    WARD_CHECK(!ac_age_read(S("a::8:0:0:0:0::"), S("a"), &age));
    WARD_CHECK(!ac_lifecycle(&age, 8, 0, 0, &life) && life.state == AC_LIFE_WARNING);
    WARD_CHECK(!ac_lifecycle(&age, 9, 0, 0, &life) && life.state == AC_LIFE_EXPIRED);
    WARD_CHECK(!ac_age_read(S("a:!:0:5:8:1:0:0:"), S("a"), &age));
    WARD_CHECK(!ac_lifecycle(&age, 1, 1, 1, &life) && life.state == AC_LIFE_INVALID);
    WARD_CHECK(life.reasons == (AC_REASON_ZERO_END | AC_REASON_ACCOUNT_END | AC_REASON_FIRST |
                                AC_REASON_MARKER | AC_REASON_ADMIN | AC_REASON_FAILURE));
    WARD_CHECK(life.account_reasons ==
               (AC_REASON_ZERO_END | AC_REASON_ACCOUNT_END | AC_REASON_ADMIN));
    age.expire = AC_DAY_NONE;
    WARD_CHECK(!ac_lifecycle(&age, 1, 1, 1, &life) && life.state == AC_LIFE_LOCKED);
    WARD_CHECK(!ac_lifecycle(&age, 1, 0, 0, &life) && life.state == AC_LIFE_LOCKED);
    age.marked = 0;
    WARD_CHECK(!ac_lifecycle(&age, 1, 0, 0, &life) && life.state == AC_LIFE_CHANGE &&
               life.reasons == AC_REASON_FIRST);
    WARD_CHECK(!ac_age_read(S("a:*:::::::"), S("a"), &age) && !age.marked && age.password_disabled);
    WARD_CHECK(!ac_lifecycle(&age, 8, 0, 0, &life) && life.state == AC_LIFE_LOCKED &&
               life.reasons == AC_REASON_PASSWORD_DISABLED && !life.account_reasons);
    WARD_CHECK(!ac_age_read(S("a:!!*:::::::"), S("a"), &age));
    WARD_CHECK(!ac_lifecycle(&age, 8, 0, 1, &life) && !life.account_reasons);
    WARD_CHECK(life.reasons ==
               (AC_REASON_PASSWORD_DISABLED | AC_REASON_MARKER | AC_REASON_FAILURE));
    WARD_CHECK(!ac_age_read(S("a:!:::::::"), S("a"), &age));
    WARD_CHECK(!ac_lifecycle(&age, 8, 0, 0, &life) && life.state == AC_LIFE_LOCKED &&
               life.reasons == AC_REASON_MARKER && !life.account_reasons);
    WARD_CHECK(!ac_lifecycle(&age, 8, 1, 0, &life) && life.account_reasons == AC_REASON_ADMIN);
    return 0;
}

static void services(ac_service_policy pair[2])
{
    for (size_t i = 0; i < 2; ++i) {
        pair[i] = (ac_service_policy){.domain = DOMAIN, .config = 1, .service = i + 1};
        for (size_t k = 0; k < AC_RULES; ++k)
            pair[i].rules[k] = (ac_rule_value){1, k + 1 + i * AC_RULES};
    }
}

static int conflicts(void)
{
    ac_service_policy pair[2], selected;
    ac_policy_conflict conflict;
    services(pair);
    WARD_CHECK(ac_policy_resolve(pair, 1, 1, NULL, NULL) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_policy_resolve(NULL, 1, 1, &selected, NULL) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_policy_resolve(pair, 1, 0, &selected, NULL) == AC_POLICY_ARGUMENT);
    uint64_t *required[] = {&pair[1].domain.root, &pair[1].domain.ns,
                            &pair[1].domain.id,   &pair[1].config,
                            &pair[1].service,     &pair[1].rules[AC_LOCK_THRESHOLD].value};
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
        *required[i] = 0;
        WARD_CHECK(ac_policy_resolve(pair, 2, 1, &selected, NULL) == AC_POLICY_CONFIG);
        services(pair);
    }
    pair[1].config++;
    WARD_CHECK(ac_policy_resolve(pair, 2, 1, &selected, NULL) == AC_POLICY_STALE);
    services(pair);
    pair[1].rules[AC_LOCK_THRESHOLD].value = UINT64_MAX;
    WARD_CHECK(ac_policy_resolve(pair, 2, 1, &selected, NULL) == AC_POLICY_CONFIG);
    services(pair);
    WARD_CHECK(!ac_policy_resolve(pair, 2, 2, &selected, &conflict));
    WARD_CHECK(selected.service == 2 && !conflict.first_service);
    for (size_t k = 0; k < AC_RULES; ++k) {
        WARD_CHECK(selected.rules[k].source == pair[1].rules[k].source);
        int flag = k == AC_LOCK_PERSIST || k == AC_LOCK_ROOT_EXEMPT || k == AC_LOCK_ROOT_OVERRIDE;
        pair[1].rules[k].value = flag ? 0 : 2;
        WARD_CHECK(ac_policy_resolve(pair, 2, 1, &selected, &conflict) == AC_POLICY_CONFLICT);
        WARD_CHECK(!selected.service && (size_t)conflict.rule == k && conflict.first_service == 1 &&
                   conflict.second_service == 2 && conflict.first.value == 1 &&
                   conflict.second.value == pair[1].rules[k].value &&
                   conflict.first.source == pair[0].rules[k].source &&
                   conflict.second.source == pair[1].rules[k].source);
        pair[1].rules[k].value = 1;
        WARD_CHECK(!ac_policy_resolve(pair, 2, 2, &selected, &conflict));
    }
    WARD_CHECK(ac_policy_resolve(pair, 0, 1, &selected, NULL) == AC_POLICY_CONFIG);
    WARD_CHECK(ac_policy_resolve(pair, AC_ROWS + 1, 1, &selected, NULL) == AC_POLICY_LIMIT);
    WARD_CHECK(ac_policy_resolve(pair, 2, 3, &selected, NULL) == AC_POLICY_CONFIG);
    pair[1].domain.ns++;
    WARD_CHECK(ac_policy_resolve(pair, 2, 1, &selected, NULL) == AC_POLICY_STALE);
    services(pair);
    pair[1].service = 1;
    WARD_CHECK(ac_policy_resolve(pair, 2, 1, &selected, NULL) == AC_POLICY_CONFIG);
    services(pair);
    pair[1].rules[AC_LOCK_DURATION].source = 0;
    WARD_CHECK(ac_policy_resolve(pair, 2, 1, &selected, NULL) == AC_POLICY_CONFIG);
    services(pair);
    pair[1].rules[AC_LOCK_ROOT_EXEMPT].value = 2;
    WARD_CHECK(ac_policy_resolve(pair, 2, 1, &selected, NULL) == AC_POLICY_CONFIG);
    return 0;
}

static ac_channel_map local(void)
{
    return (ac_channel_map){
        .maxlen = 4096, .measure = AC_CODEPOINTS, .required = 1, .slots = {{512, AC_UTF8}}};
}

static int inputs(void)
{
    ac_channel_map map = local();
    ac_input_cap cap;
    WARD_CHECK(ac_policy_input(NULL, S("x"), &cap) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_policy_input(&map, S("x"), NULL) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_policy_input(&map, (ac_span){NULL, 7}, &cap) == AC_POLICY_ARGUMENT);
    map.maxlen = 0;
    WARD_CHECK(ac_policy_input(&map, S("x"), &cap) == AC_POLICY_CONFIG);
    map.maxlen = 4097;
    WARD_CHECK(ac_policy_input(&map, S("x"), &cap) == AC_POLICY_CONFIG);
    map = local();
    map.measure = AC_MEASURE_UNKNOWN;
    WARD_CHECK(ac_policy_input(&map, S("x"), &cap) == AC_POLICY_CONFIG);
    map = local();
    map.slots[0].charset = AC_CHARSET_UNKNOWN;
    WARD_CHECK(ac_policy_input(&map, S("x"), &cap) == AC_POLICY_CONFIG);
    map.slots[0].charset = AC_CHARSET_END;
    WARD_CHECK(ac_policy_input(&map, S("x"), &cap) == AC_POLICY_CONFIG);
    map = local();
    char data[4097];
    memset(data, 'x', sizeof(data));
    memcpy(data, "\xc3\xa9", 2);
    map.slots[0].bytes = 900;
    WARD_CHECK(!ac_policy_input(&map, (ac_span){data, 511}, &cap));
    WARD_CHECK(cap.bytes == 512 && cap.charset == AC_UTF8);
    WARD_CHECK(!ac_policy_input(&map, (ac_span){data, 512}, &cap));
    WARD_CHECK(ac_policy_input(&map, (ac_span){data, 513}, &cap) == AC_POLICY_LIMIT && !cap.bytes);
    map.maxlen = 511;
    WARD_CHECK(!ac_policy_input(&map, (ac_span){data, 512}, &cap));
    map.measure = AC_BYTES;
    WARD_CHECK(ac_policy_input(&map, (ac_span){data, 512}, &cap) == AC_POLICY_LIMIT);
    WARD_CHECK(ac_policy_input(&map, S("x\0y"), &cap) == AC_POLICY_ENCODING);
    WARD_CHECK(ac_policy_input(&map, S("\xe0\x80\x80"), &cap) == AC_POLICY_ENCODING);
    WARD_CHECK(ac_policy_input(&map, S("\xf0\x9f"), &cap) == AC_POLICY_ENCODING);
    WARD_CHECK(ac_policy_input(&map, S(""), &cap) == AC_POLICY_ARGUMENT);
    map = local();
    map.required |= 1u << 2;
    WARD_CHECK(ac_policy_input(&map, S("x"), &cap) == AC_POLICY_CONFIG);
    map.slots[2] = (ac_channel){20, AC_ASCII};
    WARD_CHECK(ac_policy_input(&map, S("\xc3\xa9"), &cap) == AC_POLICY_CHARSET);
    WARD_CHECK(!ac_policy_input(&map, S("\t"), &cap) && cap.bytes == 20);
    map.slots[3] = (ac_channel){22, AC_PRINTABLE};
    map.required |= 1u << 3;
    WARD_CHECK(ac_policy_input(&map, S("\t"), &cap) == AC_POLICY_CHARSET);
    WARD_CHECK(ac_policy_input(&map, S("\x7f"), &cap) == AC_POLICY_CHARSET);
    WARD_CHECK(!ac_policy_input(&map, S(" ~"), &cap) && cap.bytes == 20 &&
               cap.charset == AC_PRINTABLE);
    WARD_CHECK(!ac_policy_input(&map, (ac_span){data + 2, 20}, &cap));
    WARD_CHECK(ac_policy_input(&map, (ac_span){data + 2, 21}, &cap) == AC_POLICY_LIMIT);
    map.required = 1u << 2;
    map.slots[2] = (ac_channel){5000, AC_UTF8};
    WARD_CHECK(!ac_policy_input(&map, (ac_span){data, 4096}, &cap) && cap.bytes == 4096);
    WARD_CHECK(ac_policy_input(&map, (ac_span){data, 4097}, &cap) == AC_POLICY_LIMIT);
    map.required = 0;
    WARD_CHECK(ac_policy_input(&map, S("x"), &cap) == AC_POLICY_CONFIG);
    map.required = 1u << AC_CHANNELS;
    WARD_CHECK(ac_policy_input(&map, S("x"), &cap) == AC_POLICY_CONFIG);
    map.required = 1u << AC_IPMI;
    map.slots[AC_IPMI] = (ac_channel){20, AC_PRINTABLE};
    WARD_CHECK(ac_policy_input(&map, S("x"), &cap) == AC_POLICY_CONFIG);
    return 0;
}

static ac_id_map book, before;
static ac_scratch scratch;

static int plans(void)
{
    ac_span files[AC_TABLES] = {S("root:x:0:0:::\na:x:7:0:::"),
                                S("root:!:::::::\na::10:3:10:2:1:30:"),
                                S("root:x:0:a"),
                                {0}};
    WARD_CHECK(ac_id_seed(&book, DOMAIN, files, 0, 0, &scratch) == AC_ID_OK);
    ac_policy_grant grant = {.actor = 7,
                             .session = 4,
                             .service = 1,
                             .operation = 9,
                             .boot = 1,
                             .issued = 8,
                             .expires = 20,
                             .change = AC_SELF};
    WARD_CHECK(ac_id_read(&book, S("a"), &grant.target) == AC_ID_OK);
    ac_service_policy pair[2];
    services(pair);
    ac_channel_map map = local();
    map.owner = grant.target.target.owner;
    map.config = book.version.config;
    ac_policy_view v = {.ids = &book,
                        .name = S("a"),
                        .shadow = S("a::10:3:10:2:1:30:"),
                        .services = pair,
                        .service_count = 2,
                        .channels = &map,
                        .grant = &grant,
                        .actor = 7,
                        .session = 4,
                        .service = 1,
                        .operation = 9,
                        .change = AC_SELF,
                        .boot = 1,
                        .now = 10,
                        .today = 13,
                        .writable = 1};
    ac_policy_plan plan, other;
    memcpy(&before, &book, sizeof(book));
    WARD_CHECK(!ac_policy_prepare(&v, S("sample"), &plan));
    WARD_CHECK(!ac_policy_recheck(&plan, &v));
    WARD_CHECK(ac_policy_prepare(&v, S("sample"), NULL) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_policy_prepare(&v, S("\0"), &other) == AC_POLICY_ENCODING && !other.grant.actor);
    WARD_CHECK(ac_policy_recheck(NULL, &v) == AC_POLICY_ARGUMENT);
    WARD_CHECK(ac_policy_recheck(&plan, NULL) == AC_POLICY_ARGUMENT);
#define REJECT_VIEW(field, replacement, expected)                                                  \
    do {                                                                                           \
        ac_policy_view changed = v;                                                                \
        changed.field = (replacement);                                                             \
        WARD_CHECK(ac_policy_recheck(&plan, &changed) == (expected));                              \
    } while (0)
    REJECT_VIEW(ids, NULL, AC_POLICY_ARGUMENT);
    REJECT_VIEW(grant, NULL, AC_POLICY_ARGUMENT);
    REJECT_VIEW(channels, NULL, AC_POLICY_ARGUMENT);
    REJECT_VIEW(writable, 2, AC_POLICY_ARGUMENT);
    REJECT_VIEW(failure_locked, 2, AC_POLICY_ARGUMENT);
    REJECT_VIEW(actor, 1, AC_POLICY_DENIED);
    REJECT_VIEW(operation, 1, AC_POLICY_DENIED);
    REJECT_VIEW(service, 2, AC_POLICY_DENIED);
    REJECT_VIEW(change, AC_RESET, AC_POLICY_DENIED);
    REJECT_VIEW(now, 7, AC_POLICY_DENIED);
    REJECT_VIEW(today, 22, AC_POLICY_DENIED);
    REJECT_VIEW(today, -1, AC_POLICY_DATE);
    REJECT_VIEW(shadow, S("b::::::::"), AC_POLICY_STALE);
    REJECT_VIEW(shadow, S(""), AC_POLICY_RECORD);
    REJECT_VIEW(shadow, S("a::::::::\nb::::::::"), AC_POLICY_RECORD);
#undef REJECT_VIEW
    ac_policy_view malformed = v;
    malformed.shadow = S("");
    WARD_CHECK(ac_policy_prepare(&malformed, S("x"), &other) == AC_POLICY_RECORD);
    malformed.shadow = S("a::::::::\nb::::::::");
    WARD_CHECK(ac_policy_prepare(&malformed, S("x"), &other) == AC_POLICY_RECORD);
    uint64_t *keys[] = {&grant.actor, &grant.session, &grant.service, &grant.operation,
                        &grant.boot};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        uint64_t saved = *keys[i];
        *keys[i] = 0;
        WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_DENIED);
        *keys[i] = saved;
    }
    grant.change = v.change = AC_ACTION_NONE;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_DENIED);
    grant.change = v.change = AC_ACTION_END;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_DENIED);
    grant.service = v.service = 0;
    grant.change = v.change = AC_INITIAL;
    WARD_CHECK(ac_policy_prepare(&v, S("x"), &other) == AC_POLICY_DENIED);
    grant.service = v.service = 1;
    WARD_CHECK(!ac_policy_prepare(&v, S("x"), &other) && !ac_policy_recheck(&other, &v));
    grant.change = v.change = AC_BATCH;
    WARD_CHECK(ac_policy_recheck(&other, &v) == AC_POLICY_STALE);
    WARD_CHECK(!ac_policy_prepare(&v, S("x"), &other) && !ac_policy_recheck(&other, &v));
    WARD_CHECK(ac_policy_prepare(&v, S("x\0x"), &other) == AC_POLICY_ENCODING);
    grant.change = v.change = AC_SELF;
    map.config++;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    map = plan.channels;
    map.required = 0;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_CONFIG);
    map = plan.channels;
    map.slots[0].charset = AC_ASCII;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    map = plan.channels;
    pair[0].rules[AC_HISTORY_COUNT].source++;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    services(pair);
    v.today = 18;
    WARD_CHECK(!ac_policy_recheck(&plan, &v));
    WARD_CHECK(!ac_policy_prepare(&v, S("x"), &other));
    v.today = 17;
    WARD_CHECK(ac_policy_recheck(&other, &v) == AC_POLICY_STALE);
    v.today = 21;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_DENIED);
    v.today = 30;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_DENIED);
    v.today = 12;
    WARD_CHECK(ac_policy_prepare(&v, S("sample"), &other) == AC_POLICY_TOO_SOON);
    WARD_CHECK(!other.grant.operation && !other.policy.service);
    grant.change = v.change = AC_RESET;
    WARD_CHECK(!ac_policy_prepare(&v, S("sample"), &other));
    grant.change = v.change = AC_FORCED;
    WARD_CHECK(ac_policy_prepare(&v, S("sample"), &other) == AC_POLICY_DENIED);
    v.today = 21;
    WARD_CHECK(!ac_policy_prepare(&v, S("sample"), &other));
    v.today = 22;
    WARD_CHECK(ac_policy_recheck(&other, &v) == AC_POLICY_DENIED);
    v.today = 13;
    ac_span original = v.shadow;
    v.shadow = S("a::0:5:10:2:1:30:");
    WARD_CHECK(!ac_policy_prepare(&v, S("sample"), &other));
    grant.change = v.change = AC_SELF;
    v.shadow = original;
    v.now = 20;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_DENIED);
    v.now = 9;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    v.now = 10;
    v.writable = 0;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_READ_ONLY);
    v.writable = 1;
    v.failure_locked = 1;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_DENIED);
    v.failure_locked = 0;
    v.session++;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_DENIED);
    grant.session++;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    v.session = grant.session = 4;
    v.boot++;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_DENIED);
    v.boot--;
    v.shadow = S("a::10:3:10:3:1:30:");
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    v.shadow = S("a:!:10:3:10:2:1:30:");
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_DENIED);
    v.shadow = original;
    map.owner.account++;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    map.owner.account--;
    map.slots[0].bytes = 100;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    map = plan.channels;
    pair[1].rules[AC_HISTORY_COUNT].value = 2;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_CONFLICT);
    pair[0].rules[AC_HISTORY_COUNT].value = 2;
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    services(pair);
    WARD_CHECK(!ac_policy_recheck(&plan, &v));
    WARD_CHECK(!memcmp(&book, &before, sizeof(book)));
    static const ac_id_op edits[] = {AC_CREDENTIAL, AC_RUNTIME, AC_DISABLE, AC_MARK, AC_REMOVE};
    for (size_t i = 0; i < sizeof(edits) / sizeof(edits[0]); ++i) {
        book = before;
        WARD_CHECK(!ac_id_apply(&book, &grant.target, (ac_id_edit){.op = edits[i]}));
        WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    }
    WARD_CHECK(!ac_id_add(&book, book.version, S("a"), 7));
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    book = before;
    WARD_CHECK(!ac_id_reconfigure(&book, book.version));
    WARD_CHECK(ac_policy_recheck(&plan, &v) == AC_POLICY_STALE);
    return 0;
}

int main(void)
{
    WARD_CHECK(!dates() && !conflicts() && !inputs() && !plans());
    return 0;
}
