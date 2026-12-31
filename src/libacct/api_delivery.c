#include "api_state.h"
#include "api_disk.h"

/* A successful callback promises a durable local result, including an
 * already recorded duplicate. Do not hold a store lock across that call.
 * The immutable acknowledgment key is never exposed to callback mutation. */
acct_rc ac_api_deliver_one(acct_domain *d, const acct_actor *actor)
{
    acct_actor pinned;
    acct_rc rc = ac_api_authorize(d, actor, ACCT_DELIVER, &pinned);
    if (rc)
        return rc;
    if (!d->cfg.deliver || pinned.recipient != d->cfg.delivery_recipient)
        return ACCT_DENIED;
    acct_event event = {0};
    rc = ac_api_store_notify_next(d->store, &pinned, &event);
    if (rc)
        return rc;
    acct_actor current;
    rc = ac_api_authorize(d, &pinned, ACCT_DELIVER, &current);
    if (rc)
        return rc;
    const acct_event_id id = event.id;
    d->sampling = 1;
    rc = d->cfg.deliver(d->cfg.context, d->store->key.id, &event);
    d->sampling = 0;
    /* A sink failure must not look like an empty queue. Even if the sink
     * committed and then lost its response, the next attempt reuses id. */
    if (rc != ACCT_OK)
        return ACCT_IO;
    return acct_notify_ack(d, &current, &id);
}
