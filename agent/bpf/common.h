#ifndef HOSTSEC_COMMON_H
#define HOSTSEC_COMMON_H
#include "vmlinux_min.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "collector_filter.h"
#define HOSTSEC_BPF
#include "record.h"
static __always_inline void cleanup_task_requests(__u32 tid);
struct {__uint(type,BPF_MAP_TYPE_RINGBUF);__uint(max_entries,8*1024*1024);} events SEC(".maps");
struct {__uint(type,BPF_MAP_TYPE_PERCPU_ARRAY);__uint(max_entries,9);__type(key,__u32);__type(value,__u64);} counters SEC(".maps");
struct {__uint(type,BPF_MAP_TYPE_ARRAY);__uint(max_entries,1);__type(key,__u32);__type(value,__u32);} focus_uid SEC(".maps");
struct {__uint(type,BPF_MAP_TYPE_ARRAY);__uint(max_entries,1);__type(key,__u32);__type(value,__u32);} excluded_tgid SEC(".maps");
struct {__uint(type,BPF_MAP_TYPE_PERCPU_ARRAY);__uint(max_entries,1);__type(key,__u32);__type(value,__u64);} diagnostic_time SEC(".maps");
struct object_key {__u64 mount,inode;__u32 major,minor;};
struct observed_path {char value[256];};
struct {__uint(type,BPF_MAP_TYPE_LRU_HASH);__uint(max_entries,4096);__type(key,struct object_key);__type(value,struct observed_path);} observed_paths SEC(".maps");
static __always_inline void count(__u32 index){__u64 *v=bpf_map_lookup_elem(&counters,&index);if(v)(*v)++;}
/* Volatile bounded stores prevent LLVM from lowering large clears to a libc call.
 * Kernel verifier acceptance is separately gated on the real target kernel. */
static __always_inline void clear_record(struct hs_record *r){
#pragma clang loop unroll(disable)
for(__u32 i=0;i<sizeof(*r);i++)((volatile __u8*)r)[i]=0;
}
static __always_inline struct hs_record *reserve(__u32 kind){struct hs_record *r=bpf_ringbuf_reserve(&events,sizeof(*r),0);if(!r){count(1);return 0;}clear_record(r);r->version=1;r->record_len=sizeof(*r);r->kind=kind;r->mono_ns=bpf_ktime_get_ns();return r;}
static __always_inline void task_identity(struct hs_record *r,struct task_struct *task){struct task_struct *leader=BPF_CORE_READ(task,group_leader);struct task_struct *parent=BPF_CORE_READ(task,real_parent);struct task_struct *pl=BPF_CORE_READ(parent,group_leader);r->tgid=BPF_CORE_READ(task,tgid);r->tid=BPF_CORE_READ(task,pid);r->leader_start_ns=BPF_CORE_READ(leader,start_time);r->parent_tgid=BPF_CORE_READ(pl,tgid);r->parent_start_ns=BPF_CORE_READ(pl,start_time);r->kernel_exec_id=BPF_CORE_READ(leader,self_exec_id);r->uid=BPF_CORE_READ(task,cred,uid.val);r->euid=BPF_CORE_READ(task,cred,euid.val);bpf_get_current_comm(r->comm,sizeof(r->comm));}
static __always_inline void current_identity(struct hs_record *r){task_identity(r,(void*)bpf_get_current_task_btf());}
static __always_inline void file_identity(struct hs_record *r,struct file *file){if(!file){r->flags|=HS_OBJECT_UNKNOWN;return;}struct inode *inode=BPF_CORE_READ(file,f_inode);__u32 dev=BPF_CORE_READ(inode,i_sb,s_dev);r->dev_major=dev>>20;r->dev_minor=dev&((1<<20)-1);r->inode=BPF_CORE_READ(inode,i_ino);struct vfsmount *mnt=BPF_CORE_READ(file,f_path.mnt);unsigned long off=__builtin_preserve_field_info(((struct mount*)0)->mnt,0);struct mount *mount=(void*)((char*)mnt-off);r->mount_id=BPF_CORE_READ(mount,mnt_id);}
static __always_inline __u32 collector_tgid(){__u32 key=0;__u32 *value=bpf_map_lookup_elem(&excluded_tgid,&key);return value?*value:0;}
static __always_inline int excluded_collector(){if(hs_collector_excluded(bpf_get_current_pid_tgid()>>32,collector_tgid())){count(8);return 1;}return 0;}
static __always_inline int focused(){__u32 key=0;__u32 *uid=bpf_map_lookup_elem(&focus_uid,&key);if(excluded_collector())return 0;return uid&&hs_capture_allowed(bpf_get_current_pid_tgid()>>32,collector_tgid(),(__u32)bpf_get_current_uid_gid(),*uid,0);}
static __always_inline void submit(struct hs_record *r){count(0);bpf_ringbuf_submit(r,0);}
#endif
