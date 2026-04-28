/* Copyright (c) 2013-2021, The Tor Project, Inc. */
/* See LICENSE for licensing information */

#define CONFIG_PRIVATE
#define METRICS_STORE_ENTRY_PRIVATE

#include "orconfig.h"
#include "core/or/or.h"
#include "app/config/config.h"
#include "lib/err/torerr.h"
#include "lib/log/log.h"
#include "lib/log/log_sys.h"
#include "lib/log/util_bug.h"
#include "lib/metrics/metrics_store.h"
#include "lib/subsys/subsys.h"
#include "test/test.h"

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

static void
dummy_cb_fn(int severity, log_domain_mask_t domain, const char *msg)
{
  (void)severity; (void)domain; (void)msg;
}

static void
test_get_sigsafe_err_fds(void *arg)
{
  const int *fds;
  int n;
  log_severity_list_t include_bug, no_bug, no_bug2;
  (void) arg;
  init_logging(1);

  n = tor_log_get_sigsafe_err_fds(&fds);
  tt_int_op(n, OP_EQ, 1);
  tt_int_op(fds[0], OP_EQ, STDERR_FILENO);

  set_log_severity_config(LOG_WARN, LOG_ERR, &include_bug);
  set_log_severity_config(LOG_WARN, LOG_ERR, &no_bug);
  no_bug.masks[SEVERITY_MASK_IDX(LOG_ERR)] &= ~(LD_BUG|LD_GENERAL);
  set_log_severity_config(LOG_INFO, LOG_NOTICE, &no_bug2);

  /* Add some logs; make sure the output is as expected. */
  mark_logs_temp();
  add_stream_log(&include_bug, "dummy-1", 3);
  add_stream_log(&no_bug, "dummy-2", 4);
  add_stream_log(&no_bug2, "dummy-3", 5);
  add_callback_log(&include_bug, dummy_cb_fn);
  close_temp_logs();
  tor_log_update_sigsafe_err_fds();

  n = tor_log_get_sigsafe_err_fds(&fds);
  tt_int_op(n, OP_EQ, 2);
  tt_int_op(fds[0], OP_EQ, STDERR_FILENO);
  tt_int_op(fds[1], OP_EQ, 3);

  /* Allow STDOUT to replace STDERR. */
  add_stream_log(&include_bug, "dummy-4", STDOUT_FILENO);
  tor_log_update_sigsafe_err_fds();
  n = tor_log_get_sigsafe_err_fds(&fds);
  tt_int_op(n, OP_EQ, 2);
  tt_int_op(fds[0], OP_EQ, 3);
  tt_int_op(fds[1], OP_EQ, STDOUT_FILENO);

  /* But don't allow it to replace explicit STDERR. */
  add_stream_log(&include_bug, "dummy-5", STDERR_FILENO);
  tor_log_update_sigsafe_err_fds();
  n = tor_log_get_sigsafe_err_fds(&fds);
  tt_int_op(n, OP_EQ, 3);
  tt_int_op(fds[0], OP_EQ, STDERR_FILENO);
  tt_int_op(fds[1], OP_EQ, STDOUT_FILENO);
  tt_int_op(fds[2], OP_EQ, 3);

  /* Don't overflow the array. */
  {
    int i;
    for (i=5; i<20; ++i) {
      add_stream_log(&include_bug, "x-dummy", i);
    }
  }
  tor_log_update_sigsafe_err_fds();
  n = tor_log_get_sigsafe_err_fds(&fds);
  tt_int_op(n, OP_EQ, 8);

 done:
  ;
}

static void
test_sigsafe_err(void *arg)
{
  const char *fn=get_fname("sigsafe_err_log");
  char *content=NULL;
  log_severity_list_t include_bug;
  smartlist_t *lines = smartlist_new();
  (void)arg;

  set_log_severity_config(LOG_WARN, LOG_ERR, &include_bug);

  init_logging(1);
  mark_logs_temp();
  open_and_add_file_log(&include_bug, fn, 0);
  tor_log_update_sigsafe_err_fds();
  close_temp_logs();

  close(STDERR_FILENO);
  log_err(LD_BUG, "Say, this isn't too cool.");
  tor_log_err_sigsafe("Minimal.\n", NULL);

  set_log_time_granularity(100*1000);
  tor_log_err_sigsafe("Testing any ",
                      "attempt to manually log ",
                      "from a signal.\n",
                      NULL);
  mark_logs_temp();
  close_temp_logs();
  close(STDERR_FILENO);
  content = read_file_to_str(fn, 0, NULL);

  tt_ptr_op(content, OP_NE, NULL);
  smartlist_split_string(lines, content, "\n", 0, 0);
  tt_int_op(smartlist_len(lines), OP_GE, 5);

  if (strstr(smartlist_get(lines, 0), "opening new log file")) {
    void *item = smartlist_get(lines, 0);
    smartlist_del_keeporder(lines, 0);
    tor_free(item);
  }

  tt_assert(strstr(smartlist_get(lines, 0), "Say, this isn't too cool"));
  tt_str_op(smartlist_get(lines, 1), OP_EQ, "");
  tt_assert(!strcmpstart(smartlist_get(lines, 2), "=============="));
  tt_assert(!strcmpstart(smartlist_get(lines, 3), "Minimal."));
  tt_str_op(smartlist_get(lines, 4), OP_EQ, "");
  tt_assert(!strcmpstart(smartlist_get(lines, 5), "=============="));
  tt_str_op(smartlist_get(lines, 6), OP_EQ,
            "Testing any attempt to manually log from a signal.");

 done:
  tor_free(content);
  SMARTLIST_FOREACH(lines, char *, x, tor_free(x));
  smartlist_free(lines);
}

static void
test_ratelim(void *arg)
{
  (void) arg;
  ratelim_t ten_min = RATELIM_INIT(10*60);

  const time_t start = 1466091600;
  time_t now = start;
  /* Initially, we're ready. */

  char *msg = NULL;

  msg = rate_limit_log(&ten_min, now);
  tt_ptr_op(msg, OP_NE, NULL);
  tt_str_op(msg, OP_EQ, ""); /* nothing was suppressed. */

  tt_int_op(ten_min.last_allowed, OP_EQ, now);
  tor_free(msg);

  int i;
  time_t first_suppressed_at = now + 60;
  for (i = 0; i < 9; ++i) {
    now += 60; /* one minute has passed. */
    msg = rate_limit_log(&ten_min, now);
    tt_ptr_op(msg, OP_EQ, NULL);
    tt_int_op(ten_min.last_allowed, OP_EQ, start);
    tt_int_op(ten_min.n_calls_since_last_time, OP_EQ, i + 1);
  }
  tt_i64_op(ten_min.started_limiting, OP_EQ, first_suppressed_at);

  now += 240; /* Okay, we can be done. */
  msg = rate_limit_log(&ten_min, now);
  tt_ptr_op(msg, OP_NE, NULL);
  tt_str_op(msg, OP_EQ,
            " [9 similar message(s) suppressed in last 720 seconds]");
  tt_i64_op(now, OP_EQ, first_suppressed_at + 720);

 done:
  tor_free(msg);
}

static void
test_bug_tracking(void *arg)
{
  (void)arg;
  smartlist_t *counts = NULL;
  size_t total_before = tor_bug_get_count();

  /* Manually increment bug counts for fake functions */
  tor_bug_increment_count_("foo");
  tor_bug_increment_count_("foo");
  tor_bug_increment_count_("bar");

  /* Check global total */
  size_t total_after = tor_bug_get_count();
  tt_int_op(total_after, OP_EQ, total_before + 3);

  /* Check per-function counts */
  counts = tor_bug_get_counts_list();
  tt_assert(counts);
  tt_int_op(smartlist_len(counts), OP_GE, 2);

  int found_foo = 0;
  int found_bar = 0;

  SMARTLIST_FOREACH_BEGIN(counts, bug_count_t *, b) {
    if (!strcmp(b->func, "foo")) {
      tt_u64_op(b->count, OP_EQ, 2);
      found_foo = 1;

    } else if (!strcmp(b->func, "bar")) {
      tt_u64_op(b->count, OP_EQ, 1);
      found_bar = 1;
    }
  } SMARTLIST_FOREACH_END(b);

  tt_assert(found_foo);
  tt_assert(found_bar);

  /* Verify cleanup logic */
  tor_bug_free_counter();
  tt_ptr_op(tor_bug_get_counts_list(), OP_EQ, NULL);

 done:
  ;
}

static void
test_bug_metrics(void *arg)
{
  (void)arg;
  const smartlist_t *stores = NULL;
  metrics_store_t *store = NULL;
  smartlist_t *entries = NULL;

  /* Ensure a clean state */
  tor_bug_free_counter();

  /* Initialize counters and add some bugs */
  tor_bug_init_counter();
  tor_bug_increment_count_("foo");
  tor_bug_increment_count_("foo");
  tor_bug_increment_count_("bar");

  tt_assert(sys_logging.get_metrics);
  stores = sys_logging.get_metrics();
  tt_assert(stores);
  tt_int_op(smartlist_len(stores), OP_EQ, 1);
  store = smartlist_get(stores, 0);

  /* Find the bug metric entries */
  entries = metrics_store_get_all(store, "tor_bug_reached_count");
  tt_assert(entries);
  tt_int_op(smartlist_len(entries), OP_EQ, 3);

  int found_global = 0;
  int found_foo = 0;
  int found_bar = 0;

  SMARTLIST_FOREACH_BEGIN(entries, metrics_store_entry_t *, entry) {
    if (smartlist_len(entry->labels) == 0) {
      /* Global total */
      tt_int_op(metrics_store_entry_get_value(entry), OP_EQ, 3);
      found_global = 1;
    } else if (metrics_store_entry_has_label(entry, "function=\"foo\"")) {
      tt_int_op(metrics_store_entry_get_value(entry), OP_EQ, 2);
      found_foo = 1;
    } else if (metrics_store_entry_has_label(entry, "function=\"bar\"")) {
      tt_int_op(metrics_store_entry_get_value(entry), OP_EQ, 1);
      found_bar = 1;
    }
  } SMARTLIST_FOREACH_END(entry);

  tt_assert(found_global);
  tt_assert(found_foo);
  tt_assert(found_bar);

 done:
  ;
}

struct testcase_t logging_tests[] = {
  { "sigsafe_err_fds", test_get_sigsafe_err_fds, TT_FORK, NULL, NULL },
  { "sigsafe_err", test_sigsafe_err, TT_FORK, NULL, NULL },
  { "ratelim", test_ratelim, 0, NULL, NULL },
  { "bug_tracking", test_bug_tracking, TT_FORK, NULL, NULL },
  { "bug_metrics", test_bug_metrics, TT_FORK, NULL, NULL },
  END_OF_TESTCASES
};
