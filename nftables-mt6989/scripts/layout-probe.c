/* SPDX-License-Identifier: GPL-2.0 */
/* Compile with the module's exact Kbuild configuration; never load this probe. */
#include <linux/module.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_extend.h>
#include <linux/netfilter.h>
#include <linux/cgroup.h>
#include <net/sock.h>
#include <net/netfilter/nf_conntrack_bridge.h>
#include "br_private.h"
#include <linux/netfilter/x_tables.h>
#include <net/netfilter/nf_conntrack_count.h>
#include <net/ip_tunnels.h>
#include <net/xfrm.h>
#include <net/netfilter/nf_queue.h>
struct module probe_module;
struct net probe_net;
struct netns_nf probe_netns_nf;
struct netns_ct probe_netns_ct;
struct nf_conn probe_nf_conn;
struct nf_conntrack_net probe_nf_conntrack_net;
struct nf_ct_ext probe_nf_ct_ext;
struct nf_hook_state probe_nf_hook_state;
struct nf_hook_ops probe_nf_hook_ops;
struct nf_tcp_net probe_nf_tcp_net;
struct nf_udp_net probe_nf_udp_net;
struct nf_ip_net probe_nf_ip_net;
struct net_bridge_port probe_net_bridge_port;
struct br_input_skb_cb probe_br_input_skb_cb;
struct nf_ct_bridge_info probe_nf_ct_bridge_info;
struct cgroup probe_cgroup;
struct sock probe_sock;
struct sk_buff probe_sk_buff;
struct xt_match probe_xt_match;
struct xt_target probe_xt_target;
struct xt_action_param probe_xt_action_param;
struct nf_conncount_list probe_nf_conncount_list;
struct ip_tunnel_info probe_ip_tunnel_info;
struct xfrm_state probe_xfrm_state;
struct nf_queue_entry probe_nf_queue_entry;
