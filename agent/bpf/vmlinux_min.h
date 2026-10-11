/* Minimal CO-RE type declarations for Linux v6.8. Actual target BTF is a live gate.
 * Field layouts here are intentionally not target offsets; preserve_access_index
 * emits relocations. This does not establish attach or behavior compatibility. */
#ifndef HOSTSEC_VMLINUX_MIN
#define HOSTSEC_VMLINUX_MIN
typedef unsigned char __u8; typedef unsigned short __u16; typedef unsigned int __u32;
typedef unsigned long long __u64; typedef signed long long __s64;
typedef int __s32; typedef __u16 __be16; typedef __u32 __be32; typedef __u32 __wsum;
typedef unsigned long size_t; typedef long ssize_t; typedef long long loff_t;
typedef struct {int counter;} atomic_t;
typedef struct {__u32 val;} kuid_t;
enum bpf_map_type { BPF_MAP_TYPE_HASH=1,BPF_MAP_TYPE_ARRAY=2,BPF_MAP_TYPE_PERCPU_ARRAY=6,BPF_MAP_TYPE_LRU_HASH=9,BPF_MAP_TYPE_RINGBUF=27 };
#define BPF_ANY 0
#define BPF_NOEXIST 1
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to=record)
struct super_block { __u32 s_dev; };
struct inode { unsigned long i_ino; struct super_block *i_sb; __u32 i_generation; };
struct dentry {struct inode *d_inode;};
struct vfsmount { struct dentry *mnt_root; };
struct mount { struct vfsmount mnt; int mnt_id; };
struct path {struct vfsmount *mnt;struct dentry *dentry;};
struct file {struct path f_path;struct inode *f_inode;unsigned int f_flags;};
struct mm_struct {struct file *exe_file;};
struct cred {kuid_t uid;kuid_t euid;};
struct ns_common {unsigned int inum;};
struct net {struct ns_common ns;};
struct mnt_namespace {struct ns_common ns;};
struct nsproxy {struct mnt_namespace *mnt_ns;struct net *net_ns;};
struct signal_struct {atomic_t live;};
struct task_struct {int pid;int tgid;__u64 start_time;struct task_struct *group_leader;struct task_struct *real_parent;struct mm_struct *mm;const struct cred *cred;unsigned int self_exec_id;struct signal_struct *signal;int exit_code;struct nsproxy *nsproxy;};
typedef struct {struct net *net;} possible_net_t;
struct sock_common {__be32 skc_daddr;__be16 skc_dport;__u16 skc_family;possible_net_t skc_net;};
struct sock {struct sock_common __sk_common;unsigned char sk_protocol;};
struct linux_binprm {struct file *file;};
struct sockaddr {__u16 sa_family;};
#pragma clang attribute pop
struct bpf_raw_tracepoint_args {__u64 args[0];};
struct trace_event_raw_sys_enter {__u64 common;long id;unsigned long args[6];};
struct trace_event_raw_sys_exit {__u64 common;long id;long ret;};
#endif
