#include <stdio.h>
#include <stddef.h>
#include "../../agent/bpf/record.h"
int main(int argc, char **argv) {
 struct hs_record r={0};
 r.version=1; r.record_len=sizeof(r); r.kind=HS_READ;
 r.mono_ns=UINT64_C(9007199254740993); r.inode=UINT64_C(9007199254740997);
 r.tgid=3201; r.tid=3202; r.leader_start_ns=123456789;
 r.flags=HS_TRUNCATED; r.ret=64; r.path[0]='/'; r.path[1]='x';
 if(argc!=2) return 2;
 FILE *f=fopen(argv[1],"wb"); if(!f) return 3;
 fwrite(&r,sizeof(r),1,f); fclose(f);
 printf("{\"record_size\":%zu,\"mono_offset\":%zu,\"path_offset\":%zu,\"argv_offset\":%zu}\n",sizeof(r),offsetof(struct hs_record,mono_ns),offsetof(struct hs_record,path),offsetof(struct hs_record,argv));
 return 0;
}
