/*
 * Copyright (c) 2022-2025 NVIDIA CORPORATION AND AFFILIATES.  All rights
 * reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *     * Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 *     * Neither the name of the NVIDIA CORPORATION nor the names of its
 * contributors may be used to endorse or promote products derived from this
 * software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL NVIDIA CORPORATION BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TOR
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include "doca_bitfield.h"
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <doca_argp.h>
#include <doca_flow.h>
#include <doca_log.h>

#include <flow_common.h>
#include <flow_switch_common.h>

DOCA_LOG_REGISTER(FLOW_DROP);

#define PIPE_ENTRY_LIST                                                        \
  X(SYNs)                                                                      \
  X(SYN_ACKS)                                                                  \
  X(ACK)                                                                       \
  X(ACK_PUSH)                                                                  \
  X(ACK_RESET)                                                                 \
  X(RESET)                                                                     \
  X(ACK_FIN)                                                                   \
  X(UNSPECIFIED)

// 2. Generate the enum automatically
#define X(name) name,
typedef enum { PIPE_ENTRY_LIST PIPE_ENTRY_COUNT } pipe_entry_index;
#undef X

// 3. Generate the string array automatically
#define X(name) #name,
const char *pipe_entry_names[] = {PIPE_ENTRY_LIST};
#undef X
//#define NUM_ENTRIES 14
#define NUM_PIPES 2

static bool csv = 0;
static int time_measurement = 0;

doca_error_t set_time(void *param, void *config) {
  (void)config;
  time_measurement = *(int *)param;
  return DOCA_SUCCESS;
}

doca_error_t set_csv(void *param, void *config) {
  (void)config;
  csv = *(bool *)param;
  return DOCA_SUCCESS;
}

static doca_error_t create_root_pipe(struct doca_flow_port *port,
                                     struct doca_flow_pipe *next_pipe,
                                     struct doca_flow_pipe *next_miss_pipe,
                                     struct doca_flow_pipe **pipe) {
  struct doca_flow_match match;
  struct doca_flow_actions actions, *actions_arr[NB_ACTIONS_ARR];
  struct doca_flow_monitor monitor;
  struct doca_flow_fwd fwd;
  struct doca_flow_fwd fwd_miss;
  struct doca_flow_pipe_cfg *pipe_cfg;
  doca_error_t result;
  const char *label = "Matches IPv4 TCP packets with changeable source and "
                      "destination IP addresses and ports";

  memset(&match, 0, sizeof(match));
  memset(&actions, 0, sizeof(actions));
  memset(&monitor, 0, sizeof(monitor));
  memset(&fwd, 0, sizeof(fwd));
  memset(&fwd_miss, 0, sizeof(fwd_miss));
  /*
   * DOCA_FLOW_L3_TYPE_IP4 is a selector of underlying struct, pipe won't match
   * on L3 header type being IP4. This part is done on previous pipe, a
   * classifier.
   */
  match.outer.l3_type = DOCA_FLOW_L3_TYPE_IP4;
  match.outer.ip4.dst_ip = 0xffffffff;

  actions_arr[0] = &actions;

  // monitor.counter_type = DOCA_FLOW_RESOURCE_TYPE_NON_SHARED;

  result = doca_flow_pipe_cfg_create(&pipe_cfg, port);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to create doca_flow_pipe_cfg: %s",
                 doca_error_get_descr(result));
    return result;
  }

  result =
      set_flow_pipe_cfg(pipe_cfg, "ROOT Pipe", DOCA_FLOW_PIPE_BASIC, true);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }

  result =
      doca_flow_pipe_cfg_set_domain(pipe_cfg, DOCA_FLOW_PIPE_DOMAIN_DEFAULT);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg domain: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }

  result = doca_flow_pipe_cfg_set_label(pipe_cfg, label);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg label: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }
  result = doca_flow_pipe_cfg_set_match(pipe_cfg, &match, NULL);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg match: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }
  // result = doca_flow_pipe_cfg_set_actions(pipe_cfg, actions_arr, NULL, NULL,
  //                                         NB_ACTIONS_ARR);
  // if (result != DOCA_SUCCESS) {
  //   DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg actions: %s",
  //                doca_error_get_descr(result));
  //   goto destroy_pipe_cfg;
  // }
  // result = doca_flow_pipe_cfg_set_monitor(pipe_cfg, &monitor);
  // if (result != DOCA_SUCCESS) {
  //   DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg monitor: %s",
  //                doca_error_get_descr(result));
  //   goto destroy_pipe_cfg;
  // }
  fwd.type = DOCA_FLOW_FWD_PIPE;
  fwd.next_pipe = next_pipe;

  fwd_miss.type = DOCA_FLOW_FWD_PIPE;
  fwd_miss.next_pipe = next_miss_pipe;
  // fwd.type = DOCA_FLOW_FWD_DROP;
  // fwd_miss.type = DOCA_FLOW_FWD_DROP;

  result = doca_flow_pipe_create(pipe_cfg, &fwd, &fwd_miss, pipe);
destroy_pipe_cfg:
  doca_flow_pipe_cfg_destroy(pipe_cfg);
  return result;
}

/*
 * Create DOCA Flow pipe with match and fwd drop action. miss fwd to port
 * forwarding pipe
 *
 * @port [in]: port of the pipe
 * @port_fwd_pipe [in]: pipe to forward the traffic that didn't hit the pipe
 * rules
 * @pipe [out]: created pipe pointer
 * @return: DOCA_SUCCESS on success and DOCA_ERROR otherwise.
 */
static doca_error_t create_monitor_pipe(struct doca_flow_port *port,
                                        struct doca_flow_pipe *next_pipe,
                                        struct doca_flow_pipe **pipe) {
  struct doca_flow_match match;
  struct doca_flow_actions actions, *actions_arr[NB_ACTIONS_ARR];
  struct doca_flow_monitor monitor;
  struct doca_flow_fwd fwd;
  struct doca_flow_fwd fwd_miss;
  struct doca_flow_pipe_cfg *pipe_cfg;
  doca_error_t result;
  const char *label = "Matches IPv4 TCP packets with changeable source and "
                      "destination IP addresses and ports";

  memset(&match, 0, sizeof(match));
  memset(&actions, 0, sizeof(actions));
  memset(&monitor, 0, sizeof(monitor));
  memset(&fwd, 0, sizeof(fwd));
  memset(&fwd_miss, 0, sizeof(fwd_miss));
  /*
   * DOCA_FLOW_L3_TYPE_IP4 is a selector of underlying struct, pipe won't match
   * on L3 header type being IP4. This part is done on previous pipe, a
   * classifier.
   */
  match.outer.l3_type = DOCA_FLOW_L3_TYPE_IP4;
  match.outer.ip4.total_len = 0xffff;

  /*
   * DOCA_FLOW_L4_TYPE_EXT_TCP is a selector of underlying struct, pipe won't
   * match on L4 header type being TCP. This part is done on previous pipe, a
   * classifier.
   */
  match.outer.l4_type_ext = DOCA_FLOW_L4_TYPE_EXT_TCP;
  match.outer.tcp.flags = 0xff;

  monitor.counter_type = DOCA_FLOW_RESOURCE_TYPE_NON_SHARED;

  actions_arr[0] = &actions;

  result = doca_flow_pipe_cfg_create(&pipe_cfg, port);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to create doca_flow_pipe_cfg: %s",
                 doca_error_get_descr(result));
    return result;
  }

  result =
      set_flow_pipe_cfg(pipe_cfg, "MONITOR_PIPE", DOCA_FLOW_PIPE_BASIC, false);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }

  result =
      doca_flow_pipe_cfg_set_domain(pipe_cfg, DOCA_FLOW_PIPE_DOMAIN_DEFAULT);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg domain: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }

  result = doca_flow_pipe_cfg_set_label(pipe_cfg, label);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg label: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }
  result = doca_flow_pipe_cfg_set_match(pipe_cfg, &match, NULL);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg match: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }
  result = doca_flow_pipe_cfg_set_actions(pipe_cfg, actions_arr, NULL, NULL,
                                          NB_ACTIONS_ARR);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg actions: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }
  result = doca_flow_pipe_cfg_set_monitor(pipe_cfg, &monitor);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg monitor: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }
  fwd.type = DOCA_FLOW_FWD_PORT;
  fwd.port_id = 1;
  fwd_miss.type = DOCA_FLOW_FWD_PIPE;
  fwd_miss.next_pipe = next_pipe;

  result = doca_flow_pipe_create(pipe_cfg, &fwd, &fwd_miss, pipe);
destroy_pipe_cfg:
  doca_flow_pipe_cfg_destroy(pipe_cfg);
  return result;
}

/*
 * Create DOCA Flow pipe with match and fwd drop action. miss fwd to port
 * forwarding pipe
 *
 * @port [in]: port of the pipe
 * @port_fwd_pipe [in]: pipe to forward the traffic that didn't hit the pipe
 * rules
 * @pipe [out]: created pipe pointer
 * @return: DOCA_SUCCESS on success and DOCA_ERROR otherwise.
 */
static doca_error_t create_fallback_pipe(struct doca_flow_port *port,
                                         int fwd_port,
                                         enum doca_flow_pipe_domain domain,
                                         struct doca_flow_pipe **pipe) {
  struct doca_flow_match match;
  // struct doca_flow_actions actions, *actions_arr[NB_ACTIONS_ARR];
  struct doca_flow_monitor monitor;
  struct doca_flow_fwd fwd;
  struct doca_flow_fwd fwd_miss;
  struct doca_flow_pipe_cfg *pipe_cfg;
  doca_error_t result;
  const char *label = "Fallback PIPE";

  memset(&match, 0, sizeof(match));
  // memset(&actions, 0, sizeof(actions));
  memset(&monitor, 0, sizeof(monitor));
  memset(&fwd, 0, sizeof(fwd));
  memset(&fwd_miss, 0, sizeof(fwd_miss));

  // actions_arr[0] = &actions;

  monitor.counter_type = DOCA_FLOW_RESOURCE_TYPE_NON_SHARED;

  result = doca_flow_pipe_cfg_create(&pipe_cfg, port);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to create doca_flow_pipe_cfg: %s",
                 doca_error_get_descr(result));
    return result;
  }

  result =
      set_flow_pipe_cfg(pipe_cfg, "FALLBACK PIPE", DOCA_FLOW_PIPE_BASIC, false);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }

  result =
      doca_flow_pipe_cfg_set_domain(pipe_cfg, domain);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg domain: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }

  result = doca_flow_pipe_cfg_set_label(pipe_cfg, label);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg label: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }
  result = doca_flow_pipe_cfg_set_monitor(pipe_cfg, &monitor);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg monitor: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }

  fwd.type = DOCA_FLOW_FWD_PORT;
  fwd.port_id = fwd_port;
  fwd_miss.type = DOCA_FLOW_FWD_DROP;

  result = doca_flow_pipe_create(pipe_cfg, &fwd, &fwd_miss, pipe);
destroy_pipe_cfg:
  doca_flow_pipe_cfg_destroy(pipe_cfg);
  return result;
}

static doca_error_t create_monitor_egress_pipe(struct doca_flow_port *port,
                                               struct doca_flow_pipe *next_pipe,
                                               struct doca_flow_pipe **pipe) {
  struct doca_flow_match match;
  struct doca_flow_actions actions, *actions_arr[NB_ACTIONS_ARR];
  struct doca_flow_monitor monitor;
  struct doca_flow_fwd fwd;
  struct doca_flow_fwd fwd_miss;
  struct doca_flow_pipe_cfg *pipe_cfg;
  doca_error_t result;
  const char *label = "Matches IPv4 TCP packets with changeable source and "
                      "destination IP addresses and ports";

  memset(&match, 0, sizeof(match));
  memset(&actions, 0, sizeof(actions));
  memset(&monitor, 0, sizeof(monitor));
  memset(&fwd, 0, sizeof(fwd));
  memset(&fwd_miss, 0, sizeof(fwd_miss));
  /*
   * DOCA_FLOW_L3_TYPE_IP4 is a selector of underlying struct, pipe won't match
   * on L3 header type being IP4. This part is done on previous pipe, a
   * classifier.
   */
  // match.outer.l3_type = DOCA_FLOW_L3_TYPE_IP4;
  // match.outer.ip4.src_ip = 0xffffffff;
  // match.outer.ip4.dst_ip = 0xffffffff;
  // match.outer.ip4.total_len = 0xffff;
  match.outer.l3_type = DOCA_FLOW_L3_TYPE_IP4;
  match.outer.ip4.total_len = 0xffff;
  /*
   * DOCA_FLOW_L4_TYPE_EXT_TCP is a selector of underlying struct, pipe won't
   * match on L4 header type being TCP. This part is done on previous pipe, a
   * classifier.
   */
  match.outer.l4_type_ext = DOCA_FLOW_L4_TYPE_EXT_TCP;
  // match.outer.tcp.l4_port.src_port = 0xffff;
  // match.outer.tcp.l4_port.dst_port = 0xffff;
  // match.outer.tcp.ack_num = 0xffffffff;
  match.outer.tcp.flags = 0xff;

  monitor.counter_type = DOCA_FLOW_RESOURCE_TYPE_NON_SHARED;

  actions_arr[0] = &actions;

  result = doca_flow_pipe_cfg_create(&pipe_cfg, port);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to create doca_flow_pipe_cfg: %s",
                 doca_error_get_descr(result));
    return result;
  }

  result =
      set_flow_pipe_cfg(pipe_cfg, "MONITOR_PIPE", DOCA_FLOW_PIPE_BASIC, false);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }

  result =
      doca_flow_pipe_cfg_set_domain(pipe_cfg, DOCA_FLOW_PIPE_DOMAIN_EGRESS);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg domain: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }

  result = doca_flow_pipe_cfg_set_label(pipe_cfg, label);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg label: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }
  result = doca_flow_pipe_cfg_set_match(pipe_cfg, &match, NULL);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg match: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }
  result = doca_flow_pipe_cfg_set_actions(pipe_cfg, actions_arr, NULL, NULL,
                                          NB_ACTIONS_ARR);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg actions: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }
  result = doca_flow_pipe_cfg_set_monitor(pipe_cfg, &monitor);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to set doca_flow_pipe_cfg monitor: %s",
                 doca_error_get_descr(result));
    goto destroy_pipe_cfg;
  }

  fwd.type = DOCA_FLOW_FWD_PORT;
  fwd.port_id = 0;

  fwd_miss.type = DOCA_FLOW_FWD_PIPE;
  fwd_miss.next_pipe = next_pipe;
  // fwd.type = DOCA_FLOW_FWD_DROP;

  // fwd_miss.type = DOCA_FLOW_FWD_PORT;
  // fwd_miss.port_id = 0;

  result = doca_flow_pipe_create(pipe_cfg, &fwd, &fwd_miss, pipe);
destroy_pipe_cfg:
  doca_flow_pipe_cfg_destroy(pipe_cfg);
  return result;
}

static doca_error_t add_root_pipe_entry(struct doca_flow_pipe *pipe,
                                        struct entries_status *status,
                                        struct doca_flow_pipe_entry **entry) {
  struct doca_flow_match match;
  struct doca_flow_actions actions;
  struct doca_flow_monitor monitor;
  doca_error_t result;

  memset(&match, 0, sizeof(match));
  memset(&actions, 0, sizeof(actions));
  memset(&monitor, 0, sizeof(monitor));

  match.outer.ip4.dst_ip = BE_IPV4_ADDR(10, 4, 0, 2);

  // monitor.counter_type = DOCA_FLOW_RESOURCE_TYPE_NON_SHARED;

  // result = doca_flow_pipe_add_entry(0, pipe, &match, 0, NULL, NULL, NULL, 0,
  //                                   status, entry);
  // result = doca_flow_pipe_add_entry(0, pipe, &match, 0, &actions, &monitor,
  //                                   NULL, 0, status, entry);
  result = doca_flow_pipe_add_entry(0, pipe, &match, 0, &actions, NULL, NULL, 0, status, entry);
  if (result != DOCA_SUCCESS)
    return result;

  return DOCA_SUCCESS;
}

/*
 * Add DOCA Flow pipe entry to the drop pipe with example 5 tuple to match
 *
 * @pipe [in]: pipe of the entry
 * @status [in]: user context for adding entry
 * @entry [out]: created entry pointer
 * @return: DOCA_SUCCESS on success and DOCA_ERROR otherwise.
 */
static doca_error_t
add_fallback_pipe_entry(struct doca_flow_pipe *pipe,
                       struct entries_status *status, 
                       struct doca_flow_pipe_entry **entry) {
  struct doca_flow_match match;
  struct doca_flow_actions actions;
  struct doca_flow_monitor monitor;
  doca_error_t result;

  memset(&match, 0, sizeof(match));
  memset(&actions, 0, sizeof(actions));
  memset(&monitor, 0, sizeof(monitor));

  monitor.counter_type = DOCA_FLOW_RESOURCE_TYPE_NON_SHARED;

  result = doca_flow_pipe_add_entry(0, pipe, NULL, 0, NULL, &monitor,
                                    NULL, 0, status, entry);
  if (result != DOCA_SUCCESS)
    return result;

  return DOCA_SUCCESS;
}
/*
 * Add DOCA Flow pipe entry to the drop pipe with example 5 tuple to match
 *
 * @pipe [in]: pipe of the entry
 * @status [in]: user context for adding entry
 * @entry [out]: created entry pointer
 * @return: DOCA_SUCCESS on success and DOCA_ERROR otherwise.
 */
static doca_error_t
add_monitor_pipe_entry(struct doca_flow_pipe *pipe,
                       struct entries_status *status, pipe_entry_index index,
                       int ip_filter, struct doca_flow_pipe_entry **entry) {
  struct doca_flow_match match;
  struct doca_flow_actions actions;
  struct doca_flow_monitor monitor;
  doca_error_t result;

  memset(&match, 0, sizeof(match));
  memset(&actions, 0, sizeof(actions));
  memset(&monitor, 0, sizeof(monitor));

  monitor.counter_type = DOCA_FLOW_RESOURCE_TYPE_NON_SHARED;

  switch (index) {
  case SYNs:

    // match.outer.ip4.dst_ip = BE_IPV4_ADDR(10, 4, 0, 2);
    // match.outer.tcp.l4_port.dst_port = DOCA_HTOBE16(80);
    match.outer.tcp.flags = 0x02;
    match.outer.ip4.total_len = DOCA_HTOBE16(40);
    break;
  case SYN_ACKS:
    // match.outer.ip4.src_ip = BE_IPV4_ADDR(10, 4, 0, 2);
    // match.outer.tcp.l4_port.src_port = DOCA_HTOBE16(80);
    match.outer.tcp.flags = 0x12;
    match.outer.ip4.total_len = DOCA_HTOBE16(44);
    break;
  case ACK:
    // match.outer.ip4.dst_ip = BE_IPV4_ADDR(10, 4, 0, 2);
    // match.outer.tcp.l4_port.dst_port = DOCA_HTOBE16(80);
    if (ip_filter)
      match.outer.ip4.total_len = DOCA_HTOBE16(74);
    else
      match.outer.ip4.total_len = DOCA_HTOBE16(40);
    match.outer.tcp.flags = 0x10;
    break;
  case ACK_PUSH:
    // match.outer.ip4.src_ip = BE_IPV4_ADDR(10, 4, 0, 2);
    // match.outer.tcp.l4_port.src_port = DOCA_HTOBE16(80);
    match.outer.tcp.flags = 0x18;
    match.outer.ip4.total_len = DOCA_HTOBE16(278);
    // match.outer.ip4.total_len = DOCA_HTOBE16(366);
    break;
  case ACK_RESET:
    match.outer.tcp.flags = 0x14;
    break;
  case RESET:
    match.outer.tcp.flags = 0x04;
    match.outer.ip4.total_len = DOCA_HTOBE16(40);
    break;
  case ACK_FIN:
  default:
    // match.outer.ip4.src_ip = BE_IPV4_ADDR(10, 4, 0, 2);
    // match.outer.tcp.l4_port.src_port = DOCA_HTOBE16(80);
    match.outer.tcp.flags = 0x11;
    // match.outer.ip4.total_len = DOCA_HTOBE16(576);
    break;
  }
  /* example 5-tuple to drop explicitly */

  result = doca_flow_pipe_add_entry(0, pipe, &match, 0, &actions, &monitor,
                                    NULL, 0, status, entry);
  if (result != DOCA_SUCCESS)
    return result;

  return DOCA_SUCCESS;
}

/*
 * Run flow_drop sample
 *
 * @nb_queues [in]: number of queues the sample will use
 * @return: DOCA_SUCCESS on success and DOCA_ERROR otherwise.
 */

/* Context structure for statistics printing */
struct drop_stats_context {
  int nb_ports;
  struct doca_flow_pipe_entry *(*entry)[PIPE_ENTRY_COUNT];
};

static int add_single_stat_to_string(struct doca_flow_pipe_entry *entry,
                                     int port_id, int match, char *str,
                                     int free_size) {
  doca_error_t result;
  struct doca_flow_resource_query query_stats;
  result = doca_flow_resource_query_entry(entry, &query_stats);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to query entry: %s", doca_error_get_descr(result));
    return -1;
  }
  return snprintf(str, free_size, "%ld;%ld;", query_stats.counter.total_bytes,
                  query_stats.counter.total_pkts);
}

static void print_single_stat(struct doca_flow_pipe_entry *entry, int port_id,
                              int match) {

  doca_error_t result;
  struct doca_flow_resource_query query_stats;
  result = doca_flow_resource_query_entry(entry, &query_stats);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to query entry: %s", doca_error_get_descr(result));
    return;
  }
  if (csv) {

    DOCA_LOG_INFO("%d;%s;%ld;%ld", port_id, pipe_entry_names[match],
                  query_stats.counter.total_bytes,
                  query_stats.counter.total_pkts);
  } else {
    DOCA_LOG_INFO("Port %d:", port_id);
    DOCA_LOG_INFO("%s pipe:", pipe_entry_names[match]);
    DOCA_LOG_INFO("\tTotal bytes: %ld", query_stats.counter.total_bytes);
    DOCA_LOG_INFO("\tTotal packets: %ld", query_stats.counter.total_pkts);
    DOCA_LOG_INFO("--------------");
  }
  return;
}

static void print_csv_header(
    int nb_ports,
    struct doca_flow_pipe_entry *entry[][PIPE_ENTRY_COUNT]) {

  int port_id;
  char str[1024] = {};
  int pos = 0;
  int ret = 0;
  for (port_id = 0; port_id < nb_ports; port_id++) {
    for (int match = 0; match < PIPE_ENTRY_COUNT; match++) {
      ret =
          snprintf(str + pos, 1024 - pos, "%d-%s-bytes;%d-%s-packets;", port_id,
                   pipe_entry_names[match], port_id, pipe_entry_names[match]);
      if (ret < 1) {
        DOCA_LOG_INFO("COULDN'T PRINT CSV HEADER");
        return;
      }
      pos += ret;
    }
  }
  DOCA_LOG_INFO("%s", str);
}

/*
 * Print drop pipe statistics
 *
 * @nb_ports [in]: number of ports
 * @entry [in]: array of flow entries
 */
static void print_drop_stats(
    int nb_ports,
    struct doca_flow_pipe_entry *entry[][PIPE_ENTRY_COUNT]) {
  int port_id;
  char str[1024] = {};
  int pos = 0;
  int ret = 0;

  if (!csv)
    DOCA_LOG_INFO("===================================================");
  for (port_id = 0; port_id < nb_ports; port_id++) {

    for (int match = 0; match < PIPE_ENTRY_COUNT; match++) {
      if (csv) {
        ret = add_single_stat_to_string(entry[port_id][match], port_id, match,
                                        str + pos, 1024 - pos);
        if (ret < 1) {
          DOCA_LOG_INFO("COULDN'T PRINT PIPE STATS");
          return;
        }
        pos += ret;
      } else {
        print_single_stat(entry[port_id][match], port_id, match);
      }
    }
  }
  if (!csv) {
    DOCA_LOG_INFO("===================================================");
  } else {
    DOCA_LOG_INFO("%s", str);
  }
}

/*
 * Wrapper function for statistics printing compatible with
 * flow_wait_for_packets
 *
 * @context [in]: drop_stats_context structure
 */
static void print_drop_stats_wrapper(void *context) {
  struct drop_stats_context *ctx = (struct drop_stats_context *)context;
  print_drop_stats(ctx->nb_ports, ctx->entry);
}

struct doca_dev *open_doca_dev_by_pci(const char *ifname) {
  struct doca_devinfo **list;
  uint32_t nb;
  doca_error_t result;
  doca_error_t err;
  char str[512] = {};

  err = doca_devinfo_create_list(&list, &nb);
  if (err != DOCA_SUCCESS) {
    printf("devinfo_create_list failed\n");
    return NULL;
  }

  struct doca_dev *dev = NULL;

  for (uint32_t i = 0; i < nb; i++) {
    char pci[DOCA_DEVINFO_PCI_ADDR_SIZE] = {0};
    uint8_t ipv4[4];

    if (doca_devinfo_get_pci_addr_str(list[i], pci) != DOCA_SUCCESS)
      continue;

    result = doca_devinfo_get_iface_name(list[i], str, 512);
    if (result != DOCA_SUCCESS) {
      DOCA_LOG_ERR("Failed to get rep list: %s", doca_error_get_descr(result));
    }
    DOCA_LOG_INFO("INTERFACE %s", str);
    DOCA_LOG_INFO("PCI ADDR %s", pci);

    if (strcmp(str, ifname) == 0) {
      doca_devinfo_get_ipv4_addr(list[i], ipv4, DOCA_DEVINFO_IPV4_ADDR_SIZE);
      DOCA_LOG_INFO("IPv4: %u.%u.%u.%u", ipv4[0], ipv4[1], ipv4[2], ipv4[3]);
      err = doca_dev_open(list[i], &dev);
      if (err != DOCA_SUCCESS) {
        DOCA_LOG_ERR("Failed open dev: %s", doca_error_get_descr(result));
      }
      break;
    }
  }

  doca_devinfo_destroy_list(list);
  return dev;
}

doca_error_t flow_drop(int nb_queues, int nb_ports,
                       struct flow_switch_ctx *ctx) {
  struct flow_resources resource = {0};
  uint32_t nr_shared_resources[SHARED_RESOURCE_NUM_VALUES] = {0};
  struct doca_flow_port *ports[nb_ports];
  uint32_t actions_mem_size[nb_ports];
  struct doca_flow_pipe *monitor_pipe;
  struct doca_flow_pipe *egress_pipe;
  struct doca_flow_pipe *egress_pipe_fallback;
  struct doca_flow_pipe *ingress_pipe_fallback;
  struct doca_flow_pipe *root_pipe;
  char str[512] = {};
  /*
   * Total numbe of entries - 3.
   * - 1 entry for classifier pipe
   * - 1 entry for drop pipe
   * - 1 entry for port forwarding pipe
   */
  const int nb_entries = PIPE_ENTRY_COUNT*NUM_PIPES+1;
  struct doca_flow_pipe_entry *entry[NUM_PIPES][PIPE_ENTRY_COUNT];
  struct doca_flow_pipe_entry *root_pipe_entry;
  struct entries_status status;
  doca_error_t result;

  resource.mode = DOCA_FLOW_RESOURCE_MODE_PORT;
  resource.nr_counters = nb_entries;
  result =
      init_doca_flow(nb_queues, "switch,hws", &resource, nr_shared_resources);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to init DOCA Flow: %s", doca_error_get_descr(result));
    return result;
  }

  ARRAY_INIT(actions_mem_size, ACTIONS_MEM_SIZE(nb_entries));
  result = init_doca_flow_switch_ports(ctx->devs_ctx.devs_manager,
                                       ctx->devs_ctx.nb_devs, ports, nb_ports,
                                       actions_mem_size, &resource);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to init DOCA ports: %s", doca_error_get_descr(result));
    doca_flow_destroy();
    return result;
  }

  result = doca_devinfo_get_iface_name(
      doca_dev_as_devinfo(ctx->devs_ctx.devs_manager[0].doca_dev), str, 512);

  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to get rep list: %s", doca_error_get_descr(result));
  }
  DOCA_LOG_INFO("interface %s reps: %d", str,
                ctx->devs_ctx.devs_manager[0].nb_reps);

  memset(&status, 0, sizeof(status));

  struct doca_flow_port *p0 = doca_flow_port_switch_get(NULL);
  result = create_fallback_pipe(p0, 0, DOCA_FLOW_PIPE_DOMAIN_EGRESS ,&egress_pipe_fallback);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to add port forwarding pipe: %s",
                 doca_error_get_descr(result));
    stop_doca_flow_ports(nb_ports, ports);
    doca_flow_destroy();
    return result;
  }

  result = add_fallback_pipe_entry(egress_pipe_fallback,&status,&entry[1][PIPE_ENTRY_COUNT-1]);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to add port forwarding pipe: %s",
                 doca_error_get_descr(result));
    stop_doca_flow_ports(nb_ports, ports);
    doca_flow_destroy();
    return result;
  }

  result = create_fallback_pipe(p0, 1, DOCA_FLOW_PIPE_DOMAIN_DEFAULT ,&ingress_pipe_fallback);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to add port forwarding pipe: %s",
                 doca_error_get_descr(result));
    stop_doca_flow_ports(nb_ports, ports);
    doca_flow_destroy();
    return result;
  }

  result = add_fallback_pipe_entry(ingress_pipe_fallback,&status,&entry[0][PIPE_ENTRY_COUNT-1]);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to add port forwarding pipe: %s",
                 doca_error_get_descr(result));
    stop_doca_flow_ports(nb_ports, ports);
    doca_flow_destroy();
    return result;
  }

  result = create_monitor_egress_pipe(p0, egress_pipe_fallback, &egress_pipe);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to add port forwarding pipe: %s",
                 doca_error_get_descr(result));
    stop_doca_flow_ports(nb_ports, ports);
    doca_flow_destroy();
    return result;
  }

  result = create_monitor_pipe(p0, ingress_pipe_fallback, &monitor_pipe);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to add port forwarding pipe: %s",
                 doca_error_get_descr(result));
    stop_doca_flow_ports(nb_ports, ports);
    doca_flow_destroy();
    return result;
  }

  result = create_root_pipe(p0, monitor_pipe, egress_pipe, &root_pipe);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to add port forwarding pipe: %s",
                 doca_error_get_descr(result));
    stop_doca_flow_ports(nb_ports, ports);
    doca_flow_destroy();
    return result;
  }

  DOCA_LOG_INFO("added root pipe");

  result = add_root_pipe_entry(root_pipe, &status, &root_pipe_entry);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to add root pipe entry: %s",
                 doca_error_get_descr(result));
    stop_doca_flow_ports(nb_ports, ports);
    doca_flow_destroy();
    return result;
  }
  DOCA_LOG_INFO("added root entry");

  for (int i = 0; i < PIPE_ENTRY_COUNT-1; i++) {
    result = add_monitor_pipe_entry(monitor_pipe, &status, i, 1, &entry[0][i]);
    if (result != DOCA_SUCCESS) {
      DOCA_LOG_ERR("Failed to add port forwarding entry: %s",
                   doca_error_get_descr(result));
      stop_doca_flow_ports(nb_ports, ports);
      doca_flow_destroy();
      return result;
    }
    DOCA_LOG_INFO("added monitor entry");

    result = add_monitor_pipe_entry(egress_pipe, &status, i, 0, &entry[1][i]);
    if (result != DOCA_SUCCESS) {
      DOCA_LOG_ERR("Failed to add port forwarding entry: %s",
                   doca_error_get_descr(result));
      stop_doca_flow_ports(nb_ports, ports);
      doca_flow_destroy();
      return result;
    }
    DOCA_LOG_INFO("added monitor entry");
  }

  result = doca_flow_entries_process(doca_flow_port_switch_get(NULL), 0,
                                     DEFAULT_TIMEOUT_US, nb_entries);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed to process entries: %s", doca_error_get_descr(result));
    stop_doca_flow_ports(nb_ports, ports);
    doca_flow_destroy();
    return result;
  }

  if (status.nb_processed != nb_entries || status.failure) {
    DOCA_LOG_ERR("Failed to process entries: %d expected %d", status.nb_processed, nb_entries);
    stop_doca_flow_ports(nb_ports, ports);
    doca_flow_destroy();
    return DOCA_ERROR_BAD_STATE;
  }
  // }

  /* Setup statistics context and wait for packets */
  struct drop_stats_context stats_ctx = {.nb_ports = NUM_PIPES, .entry = entry};

  if (time_measurement == 0) {
    DOCA_LOG_INFO("No time to wait set, waiting for 20 seconds by default");
    time_measurement = 20;
  }
  if (csv) {
    DOCA_LOG_INFO("STARTCSV");
    print_csv_header(NUM_PIPES, entry);
  }

  flow_wait_for_packets(time_measurement, print_drop_stats_wrapper, &stats_ctx);

  if (csv)
    DOCA_LOG_INFO("ENDCSV");

  result = stop_doca_flow_ports(nb_ports, ports);
  if (result != DOCA_SUCCESS) {
    DOCA_LOG_ERR("Failed stop: %s", doca_error_get_descr(result));
  }
  doca_flow_destroy();
  return result;
}
