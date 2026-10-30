#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef __always_inline
#define __always_inline inline
#endif
#define BPF_ANY 0
struct object_key { uint64_t mount,inode;uint32_t major,minor; };
struct observed_path { char value[256]; };
static int observed_paths,present,updates,deletes,fail_update,update_errors;
static struct observed_path cached;
static int bpf_map_update_elem(void *map,const void *key,const void *value,int flags){
    (void)map;(void)key;(void)flags;updates++;
    if(fail_update)return -12;
    memcpy(&cached,value,sizeof(cached));present=1;return 0;
}
static int bpf_map_delete_elem(void *map,const void *key){(void)map;(void)key;deletes++;present=0;return 0;}
static void count(int index){if(index==3)update_errors++;}
#include "../path_cache.h"
#define REQUIRE(value,message) do{if(!(value)){fputs(message "\n",stderr);return 1;}}while(0)
static void reset(void){present=1;updates=deletes=fail_update=update_errors=0;strcpy(cached.value,"/old/path");}
int main(void){
    struct object_key key={1,42,8,1};struct observed_path fresh={"/fresh/path"};
    reset();remember_observed_path(&key,&fresh,-36);
    REQUIRE(!present&&deletes==1&&updates==0,"failed d_path retained a stale executable path");
    reset();remember_observed_path(&key,&fresh,0);
    REQUIRE(!present,"empty path resolution retained a stale path");
    reset();remember_observed_path(&key,&fresh,12);
    REQUIRE(present&&updates==1&&deletes==0&&!strcmp(cached.value,fresh.value),"fresh path was not cached");
    reset();fail_update=1;remember_observed_path(&key,&fresh,12);
    REQUIRE(!present&&update_errors==1,"failed cache update revived the previous path");
    puts("path_cache_fixture=pass; kernel_verifier=not_run");return 0;
}
