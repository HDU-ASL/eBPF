#ifndef HOSTSEC_RECORD_H
#define HOSTSEC_RECORD_H
#ifdef HOSTSEC_BPF
typedef __u16 hs_u16;
typedef __u32 hs_u32;
typedef __u64 hs_u64;
typedef __s64 hs_s64;
#else
#include <stdint.h>
typedef uint16_t hs_u16;
typedef uint32_t hs_u32;
typedef uint64_t hs_u64;
typedef int64_t hs_s64;
#endif
#define HS_RECORD_VERSION 1
#define HS_ARGV_SIZE 4096
#define HS_PATH_SIZE 256
#define HS_TRUNCATED 1
#define HS_PATH_UNKNOWN 2
#define HS_IDENTITY_UNCERTAIN 4
#define HS_OWNER_UNKNOWN 8
#define HS_OBJECT_UNKNOWN 16
#define HS_EXEC_GAP 32
enum hs_kind { HS_FORK=1, HS_EXEC, HS_EXEC_FAILED, HS_THREAD_EXIT, HS_EXIT,
 HS_OPEN, HS_READ, HS_WRITE, HS_CONNECT, HS_STATE, HS_HEALTH };
/* Packed little-endian ABI v1; C and Go independently decode the binary golden. */
struct __attribute__((packed)) hs_record {
 hs_u16 version, record_len;
 hs_u32 kind;
 hs_u64 mono_ns;
 hs_u32 tgid, tid;
 hs_u64 leader_start_ns;
 hs_u32 parent_tgid, uid, euid, flags, kernel_exec_id, old_pid;
 hs_u64 parent_start_ns;
 hs_u32 dev_major, dev_minor;
 hs_u64 inode, mount_id, socket_key, socket_generation;
 hs_s64 ret;
 hs_u64 aux0, aux1;
 hs_u16 port, argc;
 char comm[16], path[HS_PATH_SIZE], argv[HS_ARGV_SIZE];
};
#endif
