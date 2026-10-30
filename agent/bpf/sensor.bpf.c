#include "process.bpf.c"
#include "file.bpf.c"
#include "network.bpf.c"
static __always_inline void cleanup_task_requests(__u32 tid){bpf_map_delete_elem(&exec_requests,&tid);bpf_map_delete_elem(&open_requests,&tid);bpf_map_delete_elem(&connect_requests,&tid);}
char LICENSE[] SEC("license")="Dual BSD/GPL";
