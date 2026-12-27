#include <ward/acct.h>
#include <ward/acct.h>

/* Compile-only contract test. The baseline comes from framework.md. */
typedef char operation_width[sizeof(acct_id) == 16 ? 1 : -1];
typedef char day_width[sizeof(int64_t) == 8 ? 1 : -1];
typedef char generation_width[sizeof(uint64_t) == 8 ? 1 : -1];
typedef char invalid_by_default[ACCT_UNDECIDED == 0 ? 1 : -1];
typedef char successful_call[ACCT_OK == 0 ? 1 : -1];

int main(void)
{
    acct_rc (*check_acct_open)(const acct_config *, acct_domain **) = acct_open;
    (void)check_acct_open;
    acct_rc (*check_acct_issue_op)(acct_domain *, const acct_actor *, const acct_scope *,
                                   acct_id *) = acct_issue_op;
    (void)check_acct_issue_op;
    acct_rc (*check_acct_cancel_op)(acct_domain *, const acct_actor *, const acct_id *,
                                    acct_result *) = acct_cancel_op;
    (void)check_acct_cancel_op;
    acct_rc (*check_acct_merge_failure)(acct_domain *, const acct_actor *, const acct_failure *,
                                        acct_result *) = acct_merge_failure;
    (void)check_acct_merge_failure;
    acct_rc (*check_acct_snapshot)(acct_domain *, const acct_actor *, const acct_query *,
                                   acct_view **) = acct_snapshot;
    (void)check_acct_snapshot;
    acct_rc (*check_acct_status)(const acct_view *, acct_summary *) = acct_status;
    (void)check_acct_status;
    acct_rc (*check_acct_check_secret)(const acct_view *, acct_secret_span, acct_verdict *) =
        acct_check_secret;
    (void)check_acct_check_secret;
    acct_rc (*check_acct_prepare)(acct_domain *, const acct_actor *, const acct_view *,
                                  const acct_intent *, acct_plan **) = acct_prepare;
    (void)check_acct_prepare;
    acct_rc (*check_acct_apply)(acct_domain *, const acct_actor *, acct_plan **, acct_result *) =
        acct_apply;
    (void)check_acct_apply;
    acct_rc (*check_acct_lookup)(acct_domain *, const acct_actor *, const acct_id *,
                                 acct_result *) = acct_lookup;
    (void)check_acct_lookup;
    acct_rc (*check_acct_verify)(const acct_view *, acct_issues *) = acct_verify;
    (void)check_acct_verify;
    acct_rc (*check_acct_preflight)(acct_domain *, const acct_actor *, const acct_view *,
                                    acct_inventory *) = acct_preflight;
    (void)check_acct_preflight;
    acct_rc (*check_acct_recover)(acct_domain *, const acct_actor *, acct_result *) = acct_recover;
    (void)check_acct_recover;
    acct_rc (*check_acct_verify_storage)(acct_domain *, const acct_actor *, acct_issues *) =
        acct_verify_storage;
    (void)check_acct_verify_storage;
    acct_rc (*check_acct_notify_next)(acct_domain *, const acct_actor *, acct_event *) =
        acct_notify_next;
    (void)check_acct_notify_next;
    acct_rc (*check_acct_notify_ack)(acct_domain *, const acct_actor *, const acct_event_id *) =
        acct_notify_ack;
    (void)check_acct_notify_ack;
    void (*check_acct_plan_drop)(acct_plan **) = acct_plan_drop;
    (void)check_acct_plan_drop;
    void (*check_acct_view_drop)(acct_view **) = acct_view_drop;
    (void)check_acct_view_drop;
    void (*check_acct_close)(acct_domain **) = acct_close;
    (void)check_acct_close;
    return 0;
}
