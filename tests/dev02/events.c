#include "fixture.h"

typedef struct {
    int calls;
    int fail;
} capture_t;

static int deliver(void *context, const ward_event_t *event)
{
    capture_t *state = context;
    if (event->module != WARD_MODULE_WARDLIB || event->code != WARD_EVENT_LOAD ||
        event->status != WARD_NOENT || event->count != 3) {
        return -1;
    }
    if (++state->calls == 1) {
        ward_sink_t nested = {deliver, context};
        if (ward_audit(&nested, event, 1) != WARD_OK) {
            return -1;
        }
    }
    return state->fail;
}

int main(void)
{
    capture_t state = {0};
    ward_sink_t sink = {deliver, &state};
    ward_event_t event = {WARD_EVENT_LOAD, WARD_MODULE_WARDLIB, WARD_NOENT, 3};
    WARD_CHECK(ward_audit(NULL, &event, 0) == WARD_OK);
    WARD_CHECK(ward_audit(NULL, &event, 1) == WARD_SINK);
    WARD_CHECK(ward_audit(&(ward_sink_t){0}, &event, 1) == WARD_SINK);
    WARD_CHECK(ward_audit(&sink, NULL, 1) == WARD_INVALID);
    WARD_CHECK(ward_audit(&sink, &event, 2) == WARD_INVALID);
    WARD_CHECK(ward_audit(&sink, &event, 1) == WARD_OK && state.calls == 2);
    state.fail = 1;
    WARD_CHECK(ward_audit(&sink, &event, 0) == WARD_SINK && state.calls == 3);
    event.status = (ward_err_t)-1;
    WARD_CHECK(ward_audit(&sink, &event, 1) == WARD_INVALID);
    event.status = WARD_OK;
    event.module = (ward_module_t)999;
    WARD_CHECK(ward_audit(&sink, &event, 1) == WARD_INVALID);
    event.module = WARD_MODULE_PACK;
    event.code = (ward_event_code_t)-1;
    WARD_CHECK(ward_audit(&sink, &event, 1) == WARD_INVALID && state.calls == 3);
    unsigned char buf[515] = {0};
    WARD_CHECK(ward_rand_bytes(NULL, 0) == WARD_OK);
    WARD_CHECK(ward_rand_bytes(NULL, 1) == WARD_INVALID);
    WARD_CHECK(ward_rand_bytes(buf + 1, sizeof(buf) - 2) == WARD_OK);
    WARD_CHECK(buf[0] == 0 && buf[sizeof(buf) - 1] == 0);
    WARD_CHECK(ward_memzero(buf, sizeof(buf)) == WARD_OK);
    return 0;
}
