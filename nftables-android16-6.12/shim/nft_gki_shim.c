// SPDX-License-Identifier: GPL-2.0-only
/*
 * Dynamic kallsyms export shim for GKI 6.12 kernels built with
 * CONFIG_TRIM_UNUSED_KSYMS=y.
 *
 * Resolves the 84 trimmed host symbols present in vmlinux kallsyms (83 functions
 * + audit_enabled data pointer) at init via kprobe-located kallsyms_lookup_name
 * and re-exports them to the out-of-tree nf_tables / nf_flow_table module set.
 * Every outgoing indirect call is typed from the kernel's own headers so Clang
 * KCFI checks match vmlinux's [fn-4] typeids bit-for-bit.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/stdarg.h>
#include <linux/audit.h>
#include <linux/crc32.h>
#include <linux/skbuff.h>
#include <linux/bitmap.h>
#include <linux/cgroup.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv6.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/jiffies.h>
#include <linux/security.h>
#include <linux/siphash.h>
#include <net/ip.h>
#include <net/ip_fib.h>
#include <net/flow_offload.h>
#include <net/route.h>
#include <net/checksum.h>
#include <net/ip6_route.h>
#include <net/addrconf.h>
#include <net/netlink.h>
#include <net/gso.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_extend.h>
#include <net/netfilter/nf_conntrack_helper.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include <net/netfilter/nf_conntrack_ecache.h>
#include <net/netfilter/nf_conntrack_expect.h>
#include <net/netfilter/ipv4/nf_defrag_ipv4.h>
#include <net/netfilter/ipv6/nf_defrag_ipv6.h>
#include <net/netfilter/nf_log.h>
#include <net/netfilter/nf_nat.h>
#include <net/netfilter/nf_nat_masquerade.h>
#include <net/netfilter/nf_nat_redirect.h>
#include <net/netfilter/ipv4/nf_reject.h>
#include <net/netfilter/ipv6/nf_reject.h>
#include <net/netfilter/nf_socket.h>
#include <net/netfilter/nf_tproxy.h>
#include <linux/ipv6.h>
#include <linux/netfilter/x_tables.h>
#include <net/netfilter/nf_conntrack_count.h>
#include <net/netfilter/ipv4/nf_dup_ipv4.h>
#include <net/netfilter/ipv6/nf_dup_ipv6.h>

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);

u32 *nft_gki_audit_enabled_ptr __read_mostly;
EXPORT_SYMBOL_GPL(nft_gki_audit_enabled_ptr);

static void (*p_audit_log_format)(struct audit_buffer *, const char *, ...) __read_mostly;
/* 82 non-variadic + 1 variadic (nf_log_packet) resolved function pointers */
static void (*p___audit_log_nfcfg)(const char *, u8, unsigned int, enum audit_nfcfgop, gfp_t) __read_mostly;
static u32 (*p___crc32c_le_shift)(u32, size_t) __read_mostly;
static int (*p___fib_lookup)(struct net *, struct flowi4 *, struct fib_result *, unsigned int) __read_mostly;
static int (*p___ip_options_compile)(struct net *, struct ip_options *, struct sk_buff *, __be32 *) __read_mostly;
static void *(*p___nf_ct_ext_find)(const struct nf_ct_ext *, u8) __read_mostly;
static int (*p___nf_ip6_route)(struct net *, struct dst_entry **, struct flowi *, bool) __read_mostly;
static __wsum (*p___skb_checksum)(const struct sk_buff *, int, int, __wsum, const struct skb_checksum_ops *) __read_mostly;
static void (*p_audit_log_end)(struct audit_buffer *) __read_mostly;
static struct audit_buffer *(*p_audit_log_start)(struct audit_context *, gfp_t, int) __read_mostly;
static void (*p_bitmap_cut)(unsigned long *, const unsigned long *, unsigned int, unsigned int, unsigned int) __read_mostly;
static struct cgroup *(*p_cgroup_get_from_path)(const char *) __read_mostly;
static int (*p_dev_fill_forward_path)(const struct net_device *, const u8 *, struct net_device_path_stack *) __read_mostly;
static bool (*p_fib_info_nh_uses_dev)(struct fib_info *, const struct net_device *) __read_mostly;
static int (*p_fib_table_lookup)(struct fib_table *, const struct flowi4 *, struct fib_result *, int) __read_mostly;
static void (*p_flow_block_cb_free)(struct flow_block_cb *) __read_mostly;
static bool (*p_flow_indr_dev_exists)(void) __read_mostly;
static int (*p_flow_indr_dev_setup_offload)(struct net_device *, struct Qdisc *, enum tc_setup_type, void *, struct flow_block_offload *, void (*)(struct flow_block_cb *)) __read_mostly;
static unsigned int (*p_inet_addr_type_dev_table)(struct net *, const struct net_device *, __be32) __read_mostly;
static unsigned int (*p_inet_dev_addr_type)(struct net *, const struct net_device *, __be32) __read_mostly;
static void (*p_inet_proto_csum_replace16)(__sum16 *, struct sk_buff *, const __be32 *, const __be32 *, bool) __read_mostly;
static struct dst_entry *(*p_ip6_route_lookup)(struct net *, struct flowi6 *, const struct sk_buff *, int) __read_mostly;
static int (*p_ipv6_chk_addr)(struct net *, const struct in6_addr *, const struct net_device *, int) __read_mostly;
static void (*p_nf_conntrack_helper_put)(struct nf_conntrack_helper *) __read_mostly;
static struct nf_conntrack_helper *(*p_nf_conntrack_helper_try_module_get)(const char *, u16, u8) __read_mostly;
static void (*p_nf_ct_acct_add)(struct nf_conn *, u32, unsigned int, unsigned int) __read_mostly;
static bool (*p_nf_ct_ecache_ext_add)(struct nf_conn *, u16, u16, gfp_t) __read_mostly;
static struct nf_conntrack_expect *(*p_nf_ct_expect_alloc)(struct nf_conn *) __read_mostly;
static void (*p_nf_ct_expect_init)(struct nf_conntrack_expect *, unsigned int, u_int8_t, const union nf_inet_addr *, const union nf_inet_addr *, u_int8_t, const __be16 *, const __be16 *) __read_mostly;
static int (*p_nf_ct_expect_related_report)(struct nf_conntrack_expect *, u32, int, unsigned int) __read_mostly;
static void *(*p_nf_ct_ext_add)(struct nf_conn *, enum nf_ct_ext_id, gfp_t) __read_mostly;
static u32 (*p_nf_ct_get_id)(const struct nf_conn *) __read_mostly;
static struct nf_conn_help *(*p_nf_ct_helper_ext_add)(struct nf_conn *, gfp_t) __read_mostly;
static int (*p_nf_ct_netns_get)(struct net *, u8) __read_mostly;
static void (*p_nf_ct_netns_put)(struct net *, u8) __read_mostly;
static void (*p_nf_defrag_ipv4_disable)(struct net *) __read_mostly;
static int (*p_nf_defrag_ipv4_enable)(struct net *) __read_mostly;
static void (*p_nf_defrag_ipv6_disable)(struct net *) __read_mostly;
static int (*p_nf_defrag_ipv6_enable)(struct net *) __read_mostly;
static void (*p_nf_log_packet)(struct net *, u_int8_t, unsigned int, const struct sk_buff *, const struct net_device *, const struct net_device *, const struct nf_loginfo *, const char *, ...) __read_mostly;
static int (*p_nf_logger_find_get)(int, enum nf_log_type) __read_mostly;
static void (*p_nf_logger_put)(int, enum nf_log_type) __read_mostly;
static int (*p_nf_nat_ipv4_register_fn)(struct net *, const struct nf_hook_ops *) __read_mostly;
static void (*p_nf_nat_ipv4_unregister_fn)(struct net *, const struct nf_hook_ops *) __read_mostly;
static int (*p_nf_nat_ipv6_register_fn)(struct net *, const struct nf_hook_ops *) __read_mostly;
static void (*p_nf_nat_ipv6_unregister_fn)(struct net *, const struct nf_hook_ops *) __read_mostly;
static int (*p_nf_nat_masquerade_inet_register_notifiers)(void) __read_mostly;
static void (*p_nf_nat_masquerade_inet_unregister_notifiers)(void) __read_mostly;
static unsigned int (*p_nf_nat_masquerade_ipv4)(struct sk_buff *, unsigned int, const struct nf_nat_range2 *, const struct net_device *) __read_mostly;
static unsigned int (*p_nf_nat_masquerade_ipv6)(struct sk_buff *, const struct nf_nat_range2 *, const struct net_device *) __read_mostly;
static unsigned int (*p_nf_nat_redirect_ipv4)(struct sk_buff *, const struct nf_nat_range2 *, unsigned int) __read_mostly;
static unsigned int (*p_nf_nat_redirect_ipv6)(struct sk_buff *, const struct nf_nat_range2 *, unsigned int) __read_mostly;
static unsigned int (*p_nf_nat_setup_info)(struct nf_conn *, const struct nf_nat_range2 *, enum nf_nat_manip_type) __read_mostly;
static int (*p_nf_route)(struct net *, struct dst_entry **, struct flowi *, bool, unsigned short) __read_mostly;
static void (*p_nf_send_reset)(struct net *, struct sock *, struct sk_buff *, int) __read_mostly;
static void (*p_nf_send_reset6)(struct net *, struct sock *, struct sk_buff *, int) __read_mostly;
static void (*p_nf_send_unreach)(struct sk_buff *, int, int) __read_mostly;
static void (*p_nf_send_unreach6)(struct net *, struct sk_buff *, unsigned char, unsigned int) __read_mostly;
static struct sock *(*p_nf_sk_lookup_slow_v4)(struct net *, const struct sk_buff *, const struct net_device *) __read_mostly;
static struct sock *(*p_nf_sk_lookup_slow_v6)(struct net *, const struct sk_buff *, const struct net_device *) __read_mostly;
static struct sock *(*p_nf_tproxy_get_sock_v4)(struct net *, struct sk_buff *, const u8, const __be32, const __be32, const __be16, const __be16, const struct net_device *, const enum nf_tproxy_lookup_t) __read_mostly;
static struct sock *(*p_nf_tproxy_get_sock_v6)(struct net *, struct sk_buff *, int, const u8, const struct in6_addr *, const struct in6_addr *, const __be16, const __be16, const struct net_device *, const enum nf_tproxy_lookup_t) __read_mostly;
static struct sock *(*p_nf_tproxy_handle_time_wait4)(struct net *, struct sk_buff *, __be32, __be16, struct sock *) __read_mostly;
static struct sock *(*p_nf_tproxy_handle_time_wait6)(struct sk_buff *, int, int, struct net *, const struct in6_addr *, const __be16, struct sock *) __read_mostly;
static __be32 (*p_nf_tproxy_laddr4)(struct sk_buff *, __be32, __be32) __read_mostly;
static const struct in6_addr *(*p_nf_tproxy_laddr6)(struct sk_buff *, const struct in6_addr *, const struct in6_addr *) __read_mostly;
static int (*p_nfnetlink_has_listeners)(struct net *, unsigned int) __read_mostly;
static int (*p_nfnetlink_send)(struct sk_buff *, struct net *, u32, unsigned int, int, gfp_t) __read_mostly;
static int (*p_nfnetlink_set_err)(struct net *, u32, u32, int) __read_mostly;
static int (*p_nfnetlink_subsys_register)(const struct nfnetlink_subsystem *) __read_mostly;
static int (*p_nfnetlink_subsys_unregister)(const struct nfnetlink_subsystem *) __read_mostly;
static int (*p_nfnetlink_unicast)(struct sk_buff *, struct net *, u32) __read_mostly;
static void (*p_nfnl_lock)(__u8) __read_mostly;
static void (*p_nfnl_unlock)(__u8) __read_mostly;
static int (*p_nla_strcmp)(const struct nlattr *, const char *) __read_mostly;
static char *(*p_nla_strdup)(const struct nlattr *, gfp_t) __read_mostly;
static u64 (*p_nsecs_to_jiffies64)(u64) __read_mostly;
static int (*p_security_secctx_to_secid)(const char *, u32, u32 *) __read_mostly;
static void (*p_security_secmark_refcount_dec)(void) __read_mostly;
static void (*p_security_secmark_refcount_inc)(void) __read_mostly;
static int (*p_security_secmark_relabel_packet)(u32) __read_mostly;
static u64 (*p_siphash_3u32)(const u32, const u32, const u32, const siphash_key_t *) __read_mostly;
static bool (*p_skb_gso_validate_network_len)(const struct sk_buff *, unsigned int) __read_mostly;
static u32 (*p___skb_get_hash_symmetric_net)(const struct net *, const struct sk_buff *) __read_mostly;
static bool (*p_ipv6_mod_enabled)(void) __read_mostly;
static int (*p_nf_conncount_add_skb)(struct net *, const struct sk_buff *, u16, struct nf_conncount_list *) __read_mostly;
static void (*p_nf_conncount_cache_free)(struct nf_conncount_list *) __read_mostly;
static bool (*p_nf_conncount_gc_list)(struct net *, struct nf_conncount_list *) __read_mostly;
static void (*p_nf_conncount_list_init)(struct nf_conncount_list *) __read_mostly;
static void (*p_nf_dup_ipv4)(struct net *, struct sk_buff *, unsigned int, const struct in_addr *, int) __read_mostly;
static void (*p_nf_dup_ipv6)(struct net *, struct sk_buff *, unsigned int, const struct in6_addr *, int) __read_mostly;
static struct sk_buff *(*p_nf_reject_skb_v4_tcp_reset)(struct net *, struct sk_buff *, const struct net_device *, int) __read_mostly;
static struct sk_buff *(*p_nf_reject_skb_v4_unreach)(struct net *, struct sk_buff *, const struct net_device *, int, u8) __read_mostly;
static struct sk_buff *(*p_nf_reject_skb_v6_tcp_reset)(struct net *, struct sk_buff *, const struct net_device *, int) __read_mostly;
static struct sk_buff *(*p_nf_reject_skb_v6_unreach)(struct net *, struct sk_buff *, const struct net_device *, int, u8) __read_mostly;
static int (*p_xt_check_match)(struct xt_mtchk_param *, unsigned int, u16, bool) __read_mostly;
static int (*p_xt_check_target)(struct xt_tgchk_param *, unsigned int, u16, bool) __read_mostly;
static int (*p_xt_find_revision)(u8, const char *, u8, int, int *) __read_mostly;
static struct xt_match *(*p_xt_request_find_match)(u8, const char *, u8) __read_mostly;
static struct xt_target *(*p_xt_request_find_target)(u8, const char *, u8) __read_mostly;

/* Exported wrappers matching kernel header declarations */

void __audit_log_nfcfg(const char *name, u8 af, unsigned int nentries, enum audit_nfcfgop op, gfp_t gfp)
{
	p___audit_log_nfcfg(name, af, nentries, op, gfp);
}
EXPORT_SYMBOL_GPL(__audit_log_nfcfg);

u32 __attribute_const__ __crc32c_le_shift(u32 crc, size_t len)
{
	return p___crc32c_le_shift(crc, len);
}
EXPORT_SYMBOL_GPL(__crc32c_le_shift);

int __fib_lookup(struct net *net, struct flowi4 *flp, struct fib_result *res, unsigned int flags)
{
	return p___fib_lookup(net, flp, res, flags);
}
EXPORT_SYMBOL_GPL(__fib_lookup);

int __ip_options_compile(struct net *net, struct ip_options *opt, struct sk_buff *skb, __be32 *info)
{
	return p___ip_options_compile(net, opt, skb, info);
}
EXPORT_SYMBOL_GPL(__ip_options_compile);

void *__nf_ct_ext_find(const struct nf_ct_ext *ext, u8 id)
{
	return p___nf_ct_ext_find(ext, id);
}
EXPORT_SYMBOL_GPL(__nf_ct_ext_find);

int __nf_ip6_route(struct net *net, struct dst_entry **dst, struct flowi *fl, bool strict)
{
	return p___nf_ip6_route(net, dst, fl, strict);
}
EXPORT_SYMBOL_GPL(__nf_ip6_route);

__wsum __skb_checksum(const struct sk_buff *skb, int offset, int len, __wsum csum, const struct skb_checksum_ops *ops)
{
	return p___skb_checksum(skb, offset, len, csum, ops);
}
EXPORT_SYMBOL_GPL(__skb_checksum);

void audit_log_end(struct audit_buffer *ab)
{
	p_audit_log_end(ab);
}
EXPORT_SYMBOL_GPL(audit_log_end);

void audit_log_format(struct audit_buffer *ab, const char *fmt, ...)
{
	char buf[512];
	va_list args;

	va_start(args, fmt);
	vsnprintf(buf, sizeof(buf), fmt, args);
	va_end(args);
	p_audit_log_format(ab, "%s", buf);
}
EXPORT_SYMBOL_GPL(audit_log_format);

struct audit_buffer *audit_log_start(struct audit_context *ctx, gfp_t gfp_mask, int type)
{
	return p_audit_log_start(ctx, gfp_mask, type);
}
EXPORT_SYMBOL_GPL(audit_log_start);

void bitmap_cut(unsigned long *dst, const unsigned long *src, unsigned int first, unsigned int cut, unsigned int nbits)
{
	p_bitmap_cut(dst, src, first, cut, nbits);
}
EXPORT_SYMBOL_GPL(bitmap_cut);

struct cgroup *cgroup_get_from_path(const char *path)
{
	return p_cgroup_get_from_path(path);
}
EXPORT_SYMBOL_GPL(cgroup_get_from_path);

int dev_fill_forward_path(const struct net_device *dev, const u8 *daddr, struct net_device_path_stack *stack)
{
	return p_dev_fill_forward_path(dev, daddr, stack);
}
EXPORT_SYMBOL_GPL(dev_fill_forward_path);

bool fib_info_nh_uses_dev(struct fib_info *fi, const struct net_device *dev)
{
	return p_fib_info_nh_uses_dev(fi, dev);
}
EXPORT_SYMBOL_GPL(fib_info_nh_uses_dev);

int fib_table_lookup(struct fib_table *tb, const struct flowi4 *flp, struct fib_result *res, int fib_flags)
{
	return p_fib_table_lookup(tb, flp, res, fib_flags);
}
EXPORT_SYMBOL_GPL(fib_table_lookup);

void flow_block_cb_free(struct flow_block_cb *block_cb)
{
	p_flow_block_cb_free(block_cb);
}
EXPORT_SYMBOL_GPL(flow_block_cb_free);

bool flow_indr_dev_exists(void)
{
	return p_flow_indr_dev_exists();
}
EXPORT_SYMBOL_GPL(flow_indr_dev_exists);

int flow_indr_dev_setup_offload(struct net_device *dev, struct Qdisc *sch, enum tc_setup_type type, void *data, struct flow_block_offload *bo, void (*cleanup)(struct flow_block_cb *block_cb))
{
	return p_flow_indr_dev_setup_offload(dev, sch, type, data, bo, cleanup);
}
EXPORT_SYMBOL_GPL(flow_indr_dev_setup_offload);

unsigned int inet_addr_type_dev_table(struct net *net, const struct net_device *dev, __be32 addr)
{
	return p_inet_addr_type_dev_table(net, dev, addr);
}
EXPORT_SYMBOL_GPL(inet_addr_type_dev_table);

unsigned int inet_dev_addr_type(struct net *net, const struct net_device *dev, __be32 addr)
{
	return p_inet_dev_addr_type(net, dev, addr);
}
EXPORT_SYMBOL_GPL(inet_dev_addr_type);

void inet_proto_csum_replace16(__sum16 *sum, struct sk_buff *skb, const __be32 *from, const __be32 *to, bool pseudohdr)
{
	p_inet_proto_csum_replace16(sum, skb, from, to, pseudohdr);
}
EXPORT_SYMBOL_GPL(inet_proto_csum_replace16);

struct dst_entry *ip6_route_lookup(struct net *net, struct flowi6 *fl6, const struct sk_buff *skb, int flags)
{
	return p_ip6_route_lookup(net, fl6, skb, flags);
}
EXPORT_SYMBOL_GPL(ip6_route_lookup);

int ipv6_chk_addr(struct net *net, const struct in6_addr *addr, const struct net_device *dev, int strict)
{
	return p_ipv6_chk_addr(net, addr, dev, strict);
}
EXPORT_SYMBOL_GPL(ipv6_chk_addr);

void nf_conntrack_helper_put(struct nf_conntrack_helper *helper)
{
	p_nf_conntrack_helper_put(helper);
}
EXPORT_SYMBOL_GPL(nf_conntrack_helper_put);

struct nf_conntrack_helper *nf_conntrack_helper_try_module_get(const char *name, u16 l3num, u8 protonum)
{
	return p_nf_conntrack_helper_try_module_get(name, l3num, protonum);
}
EXPORT_SYMBOL_GPL(nf_conntrack_helper_try_module_get);

void nf_ct_acct_add(struct nf_conn *ct, u32 dir, unsigned int packets, unsigned int bytes)
{
	p_nf_ct_acct_add(ct, dir, packets, bytes);
}
EXPORT_SYMBOL_GPL(nf_ct_acct_add);

bool nf_ct_ecache_ext_add(struct nf_conn *ct, u16 ctmask, u16 expmask, gfp_t gfp)
{
	return p_nf_ct_ecache_ext_add(ct, ctmask, expmask, gfp);
}
EXPORT_SYMBOL_GPL(nf_ct_ecache_ext_add);

struct nf_conntrack_expect *nf_ct_expect_alloc(struct nf_conn *me)
{
	return p_nf_ct_expect_alloc(me);
}
EXPORT_SYMBOL_GPL(nf_ct_expect_alloc);

void nf_ct_expect_init(struct nf_conntrack_expect *exp, unsigned int class, u_int8_t family, const union nf_inet_addr *saddr, const union nf_inet_addr *daddr, u_int8_t proto, const __be16 *src, const __be16 *dst)
{
	p_nf_ct_expect_init(exp, class, family, saddr, daddr, proto, src, dst);
}
EXPORT_SYMBOL_GPL(nf_ct_expect_init);

int nf_ct_expect_related_report(struct nf_conntrack_expect *expect, u32 portid, int report, unsigned int flags)
{
	return p_nf_ct_expect_related_report(expect, portid, report, flags);
}
EXPORT_SYMBOL_GPL(nf_ct_expect_related_report);

void *nf_ct_ext_add(struct nf_conn *ct, enum nf_ct_ext_id id, gfp_t gfp)
{
	return p_nf_ct_ext_add(ct, id, gfp);
}
EXPORT_SYMBOL_GPL(nf_ct_ext_add);

u32 nf_ct_get_id(const struct nf_conn *ct)
{
	return p_nf_ct_get_id(ct);
}
EXPORT_SYMBOL_GPL(nf_ct_get_id);

struct nf_conn_help *nf_ct_helper_ext_add(struct nf_conn *ct, gfp_t gfp)
{
	return p_nf_ct_helper_ext_add(ct, gfp);
}
EXPORT_SYMBOL_GPL(nf_ct_helper_ext_add);

int nf_ct_netns_get(struct net *net, u8 nfproto)
{
	return p_nf_ct_netns_get(net, nfproto);
}
EXPORT_SYMBOL_GPL(nf_ct_netns_get);

void nf_ct_netns_put(struct net *net, u8 nfproto)
{
	p_nf_ct_netns_put(net, nfproto);
}
EXPORT_SYMBOL_GPL(nf_ct_netns_put);

void nf_defrag_ipv4_disable(struct net *net)
{
	p_nf_defrag_ipv4_disable(net);
}
EXPORT_SYMBOL_GPL(nf_defrag_ipv4_disable);

int nf_defrag_ipv4_enable(struct net *net)
{
	return p_nf_defrag_ipv4_enable(net);
}
EXPORT_SYMBOL_GPL(nf_defrag_ipv4_enable);

void nf_defrag_ipv6_disable(struct net *net)
{
	p_nf_defrag_ipv6_disable(net);
}
EXPORT_SYMBOL_GPL(nf_defrag_ipv6_disable);

int nf_defrag_ipv6_enable(struct net *net)
{
	return p_nf_defrag_ipv6_enable(net);
}
EXPORT_SYMBOL_GPL(nf_defrag_ipv6_enable);

void nf_log_packet(struct net *net, u_int8_t pf, unsigned int hooknum, const struct sk_buff *skb, const struct net_device *in, const struct net_device *out, const struct nf_loginfo *loginfo, const char *fmt, ...)
{
	char prefix[NF_LOG_PREFIXLEN];
	va_list args;

	va_start(args, fmt);
	vsnprintf(prefix, sizeof(prefix), fmt, args);
	va_end(args);
	p_nf_log_packet(net, pf, hooknum, skb, in, out, loginfo, "%s", prefix);
}
EXPORT_SYMBOL_GPL(nf_log_packet);

int nf_logger_find_get(int pf, enum nf_log_type type)
{
	return p_nf_logger_find_get(pf, type);
}
EXPORT_SYMBOL_GPL(nf_logger_find_get);

void nf_logger_put(int pf, enum nf_log_type type)
{
	p_nf_logger_put(pf, type);
}
EXPORT_SYMBOL_GPL(nf_logger_put);

int nf_nat_ipv4_register_fn(struct net *net, const struct nf_hook_ops *ops)
{
	return p_nf_nat_ipv4_register_fn(net, ops);
}
EXPORT_SYMBOL_GPL(nf_nat_ipv4_register_fn);

void nf_nat_ipv4_unregister_fn(struct net *net, const struct nf_hook_ops *ops)
{
	p_nf_nat_ipv4_unregister_fn(net, ops);
}
EXPORT_SYMBOL_GPL(nf_nat_ipv4_unregister_fn);

int nf_nat_ipv6_register_fn(struct net *net, const struct nf_hook_ops *ops)
{
	return p_nf_nat_ipv6_register_fn(net, ops);
}
EXPORT_SYMBOL_GPL(nf_nat_ipv6_register_fn);

void nf_nat_ipv6_unregister_fn(struct net *net, const struct nf_hook_ops *ops)
{
	p_nf_nat_ipv6_unregister_fn(net, ops);
}
EXPORT_SYMBOL_GPL(nf_nat_ipv6_unregister_fn);

int nf_nat_masquerade_inet_register_notifiers(void)
{
	return p_nf_nat_masquerade_inet_register_notifiers();
}
EXPORT_SYMBOL_GPL(nf_nat_masquerade_inet_register_notifiers);

void nf_nat_masquerade_inet_unregister_notifiers(void)
{
	p_nf_nat_masquerade_inet_unregister_notifiers();
}
EXPORT_SYMBOL_GPL(nf_nat_masquerade_inet_unregister_notifiers);

unsigned int nf_nat_masquerade_ipv4(struct sk_buff *skb, unsigned int hooknum, const struct nf_nat_range2 *range, const struct net_device *out)
{
	return p_nf_nat_masquerade_ipv4(skb, hooknum, range, out);
}
EXPORT_SYMBOL_GPL(nf_nat_masquerade_ipv4);

unsigned int nf_nat_masquerade_ipv6(struct sk_buff *skb, const struct nf_nat_range2 *range, const struct net_device *out)
{
	return p_nf_nat_masquerade_ipv6(skb, range, out);
}
EXPORT_SYMBOL_GPL(nf_nat_masquerade_ipv6);

unsigned int nf_nat_redirect_ipv4(struct sk_buff *skb, const struct nf_nat_range2 *range, unsigned int hooknum)
{
	return p_nf_nat_redirect_ipv4(skb, range, hooknum);
}
EXPORT_SYMBOL_GPL(nf_nat_redirect_ipv4);

unsigned int nf_nat_redirect_ipv6(struct sk_buff *skb, const struct nf_nat_range2 *range, unsigned int hooknum)
{
	return p_nf_nat_redirect_ipv6(skb, range, hooknum);
}
EXPORT_SYMBOL_GPL(nf_nat_redirect_ipv6);

unsigned int nf_nat_setup_info(struct nf_conn *ct, const struct nf_nat_range2 *range, enum nf_nat_manip_type maniptype)
{
	return p_nf_nat_setup_info(ct, range, maniptype);
}
EXPORT_SYMBOL_GPL(nf_nat_setup_info);

int nf_route(struct net *net, struct dst_entry **dst, struct flowi *fl, bool strict, unsigned short family)
{
	return p_nf_route(net, dst, fl, strict, family);
}
EXPORT_SYMBOL_GPL(nf_route);

void nf_send_reset(struct net *net, struct sock *sk, struct sk_buff *oldskb, int hook)
{
	p_nf_send_reset(net, sk, oldskb, hook);
}
EXPORT_SYMBOL_GPL(nf_send_reset);

void nf_send_reset6(struct net *net, struct sock *sk, struct sk_buff *oldskb, int hook)
{
	p_nf_send_reset6(net, sk, oldskb, hook);
}
EXPORT_SYMBOL_GPL(nf_send_reset6);

void nf_send_unreach(struct sk_buff *skb_in, int code, int hook)
{
	p_nf_send_unreach(skb_in, code, hook);
}
EXPORT_SYMBOL_GPL(nf_send_unreach);

void nf_send_unreach6(struct net *net, struct sk_buff *skb_in, unsigned char code, unsigned int hooknum)
{
	p_nf_send_unreach6(net, skb_in, code, hooknum);
}
EXPORT_SYMBOL_GPL(nf_send_unreach6);

struct sock *nf_sk_lookup_slow_v4(struct net *net, const struct sk_buff *skb, const struct net_device *indev)
{
	return p_nf_sk_lookup_slow_v4(net, skb, indev);
}
EXPORT_SYMBOL_GPL(nf_sk_lookup_slow_v4);

struct sock *nf_sk_lookup_slow_v6(struct net *net, const struct sk_buff *skb, const struct net_device *indev)
{
	return p_nf_sk_lookup_slow_v6(net, skb, indev);
}
EXPORT_SYMBOL_GPL(nf_sk_lookup_slow_v6);

struct sock *nf_tproxy_get_sock_v4(struct net *net, struct sk_buff *skb, const u8 protocol, const __be32 saddr, const __be32 daddr, const __be16 sport, const __be16 dport, const struct net_device *in, const enum nf_tproxy_lookup_t lookup_type)
{
	return p_nf_tproxy_get_sock_v4(net, skb, protocol, saddr, daddr, sport, dport, in, lookup_type);
}
EXPORT_SYMBOL_GPL(nf_tproxy_get_sock_v4);

struct sock *nf_tproxy_get_sock_v6(struct net *net, struct sk_buff *skb, int thoff, const u8 protocol, const struct in6_addr *saddr, const struct in6_addr *daddr, const __be16 sport, const __be16 dport, const struct net_device *in, const enum nf_tproxy_lookup_t lookup_type)
{
	return p_nf_tproxy_get_sock_v6(net, skb, thoff, protocol, saddr, daddr, sport, dport, in, lookup_type);
}
EXPORT_SYMBOL_GPL(nf_tproxy_get_sock_v6);

struct sock *nf_tproxy_handle_time_wait4(struct net *net, struct sk_buff *skb, __be32 laddr, __be16 lport, struct sock *sk)
{
	return p_nf_tproxy_handle_time_wait4(net, skb, laddr, lport, sk);
}
EXPORT_SYMBOL_GPL(nf_tproxy_handle_time_wait4);

struct sock *nf_tproxy_handle_time_wait6(struct sk_buff *skb, int tproto, int thoff, struct net *net, const struct in6_addr *laddr, const __be16 lport, struct sock *sk)
{
	return p_nf_tproxy_handle_time_wait6(skb, tproto, thoff, net, laddr, lport, sk);
}
EXPORT_SYMBOL_GPL(nf_tproxy_handle_time_wait6);

__be32 nf_tproxy_laddr4(struct sk_buff *skb, __be32 user_laddr, __be32 daddr)
{
	return p_nf_tproxy_laddr4(skb, user_laddr, daddr);
}
EXPORT_SYMBOL_GPL(nf_tproxy_laddr4);

const struct in6_addr *nf_tproxy_laddr6(struct sk_buff *skb, const struct in6_addr *user_laddr, const struct in6_addr *daddr)
{
	return p_nf_tproxy_laddr6(skb, user_laddr, daddr);
}
EXPORT_SYMBOL_GPL(nf_tproxy_laddr6);

int nfnetlink_has_listeners(struct net *net, unsigned int group)
{
	return p_nfnetlink_has_listeners(net, group);
}
EXPORT_SYMBOL_GPL(nfnetlink_has_listeners);

int nfnetlink_send(struct sk_buff *skb, struct net *net, u32 portid, unsigned int group, int echo, gfp_t flags)
{
	return p_nfnetlink_send(skb, net, portid, group, echo, flags);
}
EXPORT_SYMBOL_GPL(nfnetlink_send);

int nfnetlink_set_err(struct net *net, u32 portid, u32 group, int error)
{
	return p_nfnetlink_set_err(net, portid, group, error);
}
EXPORT_SYMBOL_GPL(nfnetlink_set_err);

int nfnetlink_subsys_register(const struct nfnetlink_subsystem *n)
{
	return p_nfnetlink_subsys_register(n);
}
EXPORT_SYMBOL_GPL(nfnetlink_subsys_register);

int nfnetlink_subsys_unregister(const struct nfnetlink_subsystem *n)
{
	return p_nfnetlink_subsys_unregister(n);
}
EXPORT_SYMBOL_GPL(nfnetlink_subsys_unregister);

int nfnetlink_unicast(struct sk_buff *skb, struct net *net, u32 portid)
{
	return p_nfnetlink_unicast(skb, net, portid);
}
EXPORT_SYMBOL_GPL(nfnetlink_unicast);

void nfnl_lock(__u8 subsys_id)
{
	p_nfnl_lock(subsys_id);
}
EXPORT_SYMBOL_GPL(nfnl_lock);

void nfnl_unlock(__u8 subsys_id)
{
	p_nfnl_unlock(subsys_id);
}
EXPORT_SYMBOL_GPL(nfnl_unlock);

int nla_strcmp(const struct nlattr *nla, const char *str)
{
	return p_nla_strcmp(nla, str);
}
EXPORT_SYMBOL_GPL(nla_strcmp);

char *nla_strdup(const struct nlattr *nla, gfp_t flags)
{
	return p_nla_strdup(nla, flags);
}
EXPORT_SYMBOL_GPL(nla_strdup);

u64 nsecs_to_jiffies64(u64 n)
{
	return p_nsecs_to_jiffies64(n);
}
EXPORT_SYMBOL_GPL(nsecs_to_jiffies64);

int security_secctx_to_secid(const char *secdata, u32 seclen, u32 *secid)
{
	return p_security_secctx_to_secid(secdata, seclen, secid);
}
EXPORT_SYMBOL_GPL(security_secctx_to_secid);

void security_secmark_refcount_dec(void)
{
	p_security_secmark_refcount_dec();
}
EXPORT_SYMBOL_GPL(security_secmark_refcount_dec);

void security_secmark_refcount_inc(void)
{
	p_security_secmark_refcount_inc();
}
EXPORT_SYMBOL_GPL(security_secmark_refcount_inc);

int security_secmark_relabel_packet(u32 secid)
{
	return p_security_secmark_relabel_packet(secid);
}
EXPORT_SYMBOL_GPL(security_secmark_relabel_packet);

u64 siphash_3u32(const u32 a, const u32 b, const u32 c, const siphash_key_t *key)
{
	return p_siphash_3u32(a, b, c, key);
}
EXPORT_SYMBOL_GPL(siphash_3u32);

bool skb_gso_validate_network_len(const struct sk_buff *skb, unsigned int mtu)
{
	return p_skb_gso_validate_network_len(skb, mtu);
}
EXPORT_SYMBOL_GPL(skb_gso_validate_network_len);

u32 __skb_get_hash_symmetric_net(const struct net *net, const struct sk_buff *skb)
{
	return p___skb_get_hash_symmetric_net(net, skb);
}
EXPORT_SYMBOL_GPL(__skb_get_hash_symmetric_net);

bool ipv6_mod_enabled(void)
{
	return p_ipv6_mod_enabled();
}
EXPORT_SYMBOL_GPL(ipv6_mod_enabled);

int nf_conncount_add_skb(struct net *net, const struct sk_buff *skb, u16 l3num, struct nf_conncount_list *list)
{
	return p_nf_conncount_add_skb(net, skb, l3num, list);
}
EXPORT_SYMBOL_GPL(nf_conncount_add_skb);

void nf_conncount_cache_free(struct nf_conncount_list *list)
{
	p_nf_conncount_cache_free(list);
}
EXPORT_SYMBOL_GPL(nf_conncount_cache_free);

bool nf_conncount_gc_list(struct net *net, struct nf_conncount_list *list)
{
	return p_nf_conncount_gc_list(net, list);
}
EXPORT_SYMBOL_GPL(nf_conncount_gc_list);

void nf_conncount_list_init(struct nf_conncount_list *list)
{
	p_nf_conncount_list_init(list);
}
EXPORT_SYMBOL_GPL(nf_conncount_list_init);

void nf_dup_ipv4(struct net *net, struct sk_buff *skb, unsigned int hooknum, const struct in_addr *gw, int oif)
{
	p_nf_dup_ipv4(net, skb, hooknum, gw, oif);
}
EXPORT_SYMBOL_GPL(nf_dup_ipv4);

void nf_dup_ipv6(struct net *net, struct sk_buff *skb, unsigned int hooknum, const struct in6_addr *gw, int oif)
{
	p_nf_dup_ipv6(net, skb, hooknum, gw, oif);
}
EXPORT_SYMBOL_GPL(nf_dup_ipv6);

struct sk_buff *nf_reject_skb_v4_tcp_reset(struct net *net, struct sk_buff *oldskb, const struct net_device *dev, int hook)
{
	return p_nf_reject_skb_v4_tcp_reset(net, oldskb, dev, hook);
}
EXPORT_SYMBOL_GPL(nf_reject_skb_v4_tcp_reset);

struct sk_buff *nf_reject_skb_v4_unreach(struct net *net, struct sk_buff *oldskb, const struct net_device *dev, int hook, u8 code)
{
	return p_nf_reject_skb_v4_unreach(net, oldskb, dev, hook, code);
}
EXPORT_SYMBOL_GPL(nf_reject_skb_v4_unreach);

struct sk_buff *nf_reject_skb_v6_tcp_reset(struct net *net, struct sk_buff *oldskb, const struct net_device *dev, int hook)
{
	return p_nf_reject_skb_v6_tcp_reset(net, oldskb, dev, hook);
}
EXPORT_SYMBOL_GPL(nf_reject_skb_v6_tcp_reset);

struct sk_buff *nf_reject_skb_v6_unreach(struct net *net, struct sk_buff *oldskb, const struct net_device *dev, int hook, u8 code)
{
	return p_nf_reject_skb_v6_unreach(net, oldskb, dev, hook, code);
}
EXPORT_SYMBOL_GPL(nf_reject_skb_v6_unreach);

int xt_check_match(struct xt_mtchk_param *par, unsigned int size, u16 proto, bool inv_proto)
{
	return p_xt_check_match(par, size, proto, inv_proto);
}
EXPORT_SYMBOL_GPL(xt_check_match);

int xt_check_target(struct xt_tgchk_param *par, unsigned int size, u16 proto, bool inv_proto)
{
	return p_xt_check_target(par, size, proto, inv_proto);
}
EXPORT_SYMBOL_GPL(xt_check_target);

int xt_find_revision(u8 af, const char *name, u8 revision, int target, int *err)
{
	return p_xt_find_revision(af, name, revision, target, err);
}
EXPORT_SYMBOL_GPL(xt_find_revision);

struct xt_match *xt_request_find_match(u8 af, const char *name, u8 revision)
{
	return p_xt_request_find_match(af, name, revision);
}
EXPORT_SYMBOL_GPL(xt_request_find_match);

struct xt_target *xt_request_find_target(u8 af, const char *name, u8 revision)
{
	return p_xt_request_find_target(af, name, revision);
}
EXPORT_SYMBOL_GPL(xt_request_find_target);

struct shim_entry {
	const char *name;
	void **slot;
};

#define SHIM_FN(sym) { #sym, (void **)&p_##sym }

static const struct shim_entry shim_table[] = {
	{ "audit_enabled", (void **)&nft_gki_audit_enabled_ptr },
	SHIM_FN(audit_log_format),
	SHIM_FN(__audit_log_nfcfg),
	SHIM_FN(__crc32c_le_shift),
	SHIM_FN(__fib_lookup),
	SHIM_FN(__ip_options_compile),
	SHIM_FN(__nf_ct_ext_find),
	SHIM_FN(__nf_ip6_route),
	SHIM_FN(__skb_checksum),
	SHIM_FN(audit_log_end),
	SHIM_FN(audit_log_start),
	SHIM_FN(bitmap_cut),
	SHIM_FN(cgroup_get_from_path),
	SHIM_FN(dev_fill_forward_path),
	SHIM_FN(fib_info_nh_uses_dev),
	SHIM_FN(fib_table_lookup),
	SHIM_FN(flow_block_cb_free),
	SHIM_FN(flow_indr_dev_exists),
	SHIM_FN(flow_indr_dev_setup_offload),
	SHIM_FN(inet_addr_type_dev_table),
	SHIM_FN(inet_dev_addr_type),
	SHIM_FN(inet_proto_csum_replace16),
	SHIM_FN(ip6_route_lookup),
	SHIM_FN(ipv6_chk_addr),
	SHIM_FN(nf_conntrack_helper_put),
	SHIM_FN(nf_conntrack_helper_try_module_get),
	SHIM_FN(nf_ct_acct_add),
	SHIM_FN(nf_ct_ecache_ext_add),
	SHIM_FN(nf_ct_expect_alloc),
	SHIM_FN(nf_ct_expect_init),
	SHIM_FN(nf_ct_expect_related_report),
	SHIM_FN(nf_ct_ext_add),
	SHIM_FN(nf_ct_get_id),
	SHIM_FN(nf_ct_helper_ext_add),
	SHIM_FN(nf_ct_netns_get),
	SHIM_FN(nf_ct_netns_put),
	SHIM_FN(nf_defrag_ipv4_disable),
	SHIM_FN(nf_defrag_ipv4_enable),
	SHIM_FN(nf_defrag_ipv6_disable),
	SHIM_FN(nf_defrag_ipv6_enable),
	SHIM_FN(nf_log_packet),
	SHIM_FN(nf_logger_find_get),
	SHIM_FN(nf_logger_put),
	SHIM_FN(nf_nat_ipv4_register_fn),
	SHIM_FN(nf_nat_ipv4_unregister_fn),
	SHIM_FN(nf_nat_ipv6_register_fn),
	SHIM_FN(nf_nat_ipv6_unregister_fn),
	SHIM_FN(nf_nat_masquerade_inet_register_notifiers),
	SHIM_FN(nf_nat_masquerade_inet_unregister_notifiers),
	SHIM_FN(nf_nat_masquerade_ipv4),
	SHIM_FN(nf_nat_masquerade_ipv6),
	SHIM_FN(nf_nat_redirect_ipv4),
	SHIM_FN(nf_nat_redirect_ipv6),
	SHIM_FN(nf_nat_setup_info),
	SHIM_FN(nf_route),
	SHIM_FN(nf_send_reset),
	SHIM_FN(nf_send_reset6),
	SHIM_FN(nf_send_unreach),
	SHIM_FN(nf_send_unreach6),
	SHIM_FN(nf_sk_lookup_slow_v4),
	SHIM_FN(nf_sk_lookup_slow_v6),
	SHIM_FN(nf_tproxy_get_sock_v4),
	SHIM_FN(nf_tproxy_get_sock_v6),
	SHIM_FN(nf_tproxy_handle_time_wait4),
	SHIM_FN(nf_tproxy_handle_time_wait6),
	SHIM_FN(nf_tproxy_laddr4),
	SHIM_FN(nf_tproxy_laddr6),
	SHIM_FN(nfnetlink_has_listeners),
	SHIM_FN(nfnetlink_send),
	SHIM_FN(nfnetlink_set_err),
	SHIM_FN(nfnetlink_subsys_register),
	SHIM_FN(nfnetlink_subsys_unregister),
	SHIM_FN(nfnetlink_unicast),
	SHIM_FN(nfnl_lock),
	SHIM_FN(nfnl_unlock),
	SHIM_FN(nla_strcmp),
	SHIM_FN(nla_strdup),
	SHIM_FN(nsecs_to_jiffies64),
	SHIM_FN(security_secctx_to_secid),
	SHIM_FN(security_secmark_refcount_dec),
	SHIM_FN(security_secmark_refcount_inc),
	SHIM_FN(security_secmark_relabel_packet),
	SHIM_FN(siphash_3u32),
	SHIM_FN(skb_gso_validate_network_len),
	SHIM_FN(__skb_get_hash_symmetric_net),
	SHIM_FN(ipv6_mod_enabled),
	SHIM_FN(nf_conncount_add_skb),
	SHIM_FN(nf_conncount_cache_free),
	SHIM_FN(nf_conncount_gc_list),
	SHIM_FN(nf_conncount_list_init),
	SHIM_FN(nf_dup_ipv4),
	SHIM_FN(nf_dup_ipv6),
	SHIM_FN(nf_reject_skb_v4_tcp_reset),
	SHIM_FN(nf_reject_skb_v4_unreach),
	SHIM_FN(nf_reject_skb_v6_tcp_reset),
	SHIM_FN(nf_reject_skb_v6_unreach),
	SHIM_FN(xt_check_match),
	SHIM_FN(xt_check_target),
	SHIM_FN(xt_find_revision),
	SHIM_FN(xt_request_find_match),
	SHIM_FN(xt_request_find_target),
};

static int __init nft_gki_shim_init(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	kallsyms_lookup_name_t lookup;
	size_t i;
	int ret;

	ret = register_kprobe(&kp);
	if (ret < 0) {
		pr_err("nft_gki_shim: register_kprobe(kallsyms_lookup_name) failed: %d\n", ret);
		return ret;
	}
	lookup = (kallsyms_lookup_name_t)kp.addr;
	unregister_kprobe(&kp);
	if (!lookup) {
		pr_err("nft_gki_shim: kallsyms_lookup_name address is NULL\n");
		return -ENOENT;
	}

	for (i = 0; i < ARRAY_SIZE(shim_table); i++) {
		unsigned long addr = lookup(shim_table[i].name);

		if (!addr) {
			pr_err("nft_gki_shim: missing kernel symbol %s\n",
			       shim_table[i].name);
			return -ENOENT;
		}
		*shim_table[i].slot = (void *)addr;
	}

	pr_info("nft_gki_shim: resolved %zu trimmed GKI symbols\n",
		ARRAY_SIZE(shim_table));
	return 0;
}

static void __exit nft_gki_shim_exit(void)
{
}

module_init(nft_gki_shim_init);
module_exit(nft_gki_shim_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("GKI 6.12 trimmed-ksymtab shim for out-of-tree nftables");
