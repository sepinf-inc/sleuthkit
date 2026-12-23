/*
 * The Sleuth Kit
 *
 * Brian Carrier [carrier <at> sleuthkit [dot] org]
 * Copyright (c) 2019-2020 Brian Carrier.  All Rights reserved
 * Copyright (c) 2018-2019 BlackBag Technologies.  All Rights reserved
 *
 * This software is distributed under the Common Public License 1.0
 */
#include "../libtsk.h"

#include "pool_compat.hpp"
#include "tsk_pool.hpp"

#include <exception>

// Forward Declarations
extern "C" TSK_FS_ATTR_RUN *tsk_fs_attr_run_alloc();

ssize_t tsk_pool_read(TSK_POOL_INFO *a_pool, TSK_OFF_T a_off, char *a_buf,
                      size_t a_len) {
  const auto pool = static_cast<TSKPool *>(a_pool->impl);
  return pool->read(a_off, a_buf, a_len);
}

static void set_unallocated_error(const TSK_POOL_INFO *a_pool,
                                  const char *a_error) {
  tsk_error_reset();
  tsk_error_set_errno(TSK_ERR_POOL_GENPOOL);
  tsk_error_set_errstr("tsk_pool_unallocated_runs: %s", a_error);
  tsk_error_set_errstr2("pool at offset %" PRIdOFF, a_pool->img_offset);
}

// Returns NULL if there are no unallocated blocks. If the pool is damaged, the
// error is set and the runs are the ones that can still be read. So the error
// must be checked also if there are runs.
TSK_FS_ATTR_RUN *tsk_pool_unallocated_runs(const TSK_POOL_INFO *a_pool) try {
  const auto pool = static_cast<TSKPool *>(a_pool->impl);
  TSKPool::metadata_errors errors{};
  std::vector<TSKPool::range> ranges{};
  try {
    ranges = pool->unallocated_ranges(&errors);
  } catch (const std::exception &e) {
    // Nothing can be read, and one of the errors before may be the cause
    errors.add(e.what());
  }

  // A read that only worked at the second attempt leaves its error behind
  tsk_error_reset();

  TSK_FS_ATTR_RUN *data_run_head = nullptr;
  TSK_FS_ATTR_RUN *data_run_last = nullptr;

  TSK_DADDR_T offset = 0;

  // Create the runs
  for (const auto &range : ranges) {
    auto data_run = tsk_fs_attr_run_alloc();
    if (data_run == nullptr) {
      tsk_fs_attr_run_free(data_run_head);
      return nullptr;
    }

    data_run->addr = range.start_block;
    data_run->offset = offset;
    data_run->len = range.num_blocks;
    data_run->flags = TSK_FS_ATTR_RUN_FLAG_NONE;
    data_run->next = nullptr;

    offset += range.num_blocks;

    if (data_run_head == nullptr) {
      data_run_head = data_run;
    } else {
      data_run_last->next = data_run;
    }

    data_run_last = data_run;
  }

  if (errors.count > 0) {
    set_unallocated_error(a_pool, errors.message().c_str());
  }

  return data_run_head;
} catch (const std::exception &e) {
  set_unallocated_error(a_pool, e.what());
  return nullptr;
}
