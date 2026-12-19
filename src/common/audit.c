#include "ward_io.h"

ward_err_t ward_audit(const ward_sink_t *sink, const ward_event_t *event, int required)
{
    if (event == NULL || (required != 0 && required != 1) ||
        (unsigned)event->code > WARD_EVENT_GENERATE ||
        (unsigned)event->module > WARD_MODULE_COMPAT || (unsigned)event->status > WARD_INTERNAL) {
        return WARD_INVALID;
    }
    if (sink == NULL) {
        return required ? WARD_SINK : WARD_OK;
    }
    if (sink->deliver == NULL) {
        return WARD_SINK;
    }
    /* Send only declared fields, with no strings or application objects. */
    ward_event_t copy = {event->code, event->module, event->status, event->count};
    return sink->deliver(sink->context, &copy) == 0 ? WARD_OK : WARD_SINK;
}
