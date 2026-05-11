/* Copyright (c) 2018-2021, The Tor Project, Inc. */
/* See LICENSE for licensing information */

/**
 * \file log_sys.c
 * \brief Setup and tear down the logging module.
 **/

#include "orconfig.h"
#include "lib/subsys/subsys.h"
#include "lib/log/escape.h"
#include "lib/log/log.h"
#include "lib/log/log_sys.h"
#include "lib/log/util_bug.h"
#include "lib/metrics/metrics_store.h"

#ifdef TOR_WITH_MIMALLOC
#include <mimalloc.h>
#endif

#ifdef TOR_WITH_MIMALLOC
static void
tor_mimalloc_out_fn(const char *msg, void *arg)
{
  log_domain_mask_t d = (LD_MM);

  if (!!arg) d = *((log_domain_mask_t *) arg);

  tor_log(LOG_NOTICE, d, "%s", msg);
}

static void
mimalloc_log_initialize(void)
{
  mi_register_output(&tor_mimalloc_out_fn, NULL);
}

static void
mimalloc_log_shutdown(void)
{
  mi_register_output(NULL, NULL);
}
#endif /* TOR_WITH_MIMALLOC */

static metrics_store_t *the_store;

static int
subsys_logging_initialize(void)
{
  init_logging(0);
#ifdef TOR_WITH_MIMALLOC
  mimalloc_log_initialize();
#endif
  the_store = metrics_store_new();
  return 0;
}

static void
subsys_logging_shutdown(void)
{
#ifdef TOR_WITH_MIMALLOC
  mimalloc_log_shutdown();
#endif
  logs_free_all();
  escaped(NULL);
}

static const smartlist_t *
logging_metrics_get_stores(void)
{
  static smartlist_t *stores_list = NULL;

  metrics_store_reset(the_store);

  metrics_store_entry_t *sentry = metrics_store_add(
      the_store,
      METRICS_TYPE_COUNTER,
      METRICS_NAME(bug_reached_count),
      "Total number of BUG() and similar assertion reached",
      0, NULL);
  metrics_store_entry_update(sentry, tor_bug_get_count());

  if (!stores_list) {
    stores_list = smartlist_new();
    smartlist_add(stores_list, the_store);
  }

  return stores_list;
}

const subsys_fns_t sys_logging = {
  .name = "log",
  SUBSYS_DECLARE_LOCATION(),
  .supported = true,
  /* Logging depends on threads, approx time, raw logging, and security.
   * Most other lib modules depend on logging. */
  .level = -90,
  .initialize = subsys_logging_initialize,
  .shutdown = subsys_logging_shutdown,
  .get_metrics = logging_metrics_get_stores,
};
