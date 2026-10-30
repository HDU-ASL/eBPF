#ifndef HOSTSEC_PATH_CACHE_H
#define HOSTSEC_PATH_CACHE_H
/* Only the path freshly resolved for this object may become an exec path. */
static __always_inline void remember_observed_path(struct object_key *key,struct observed_path *path,long result){
    if(result<=0){bpf_map_delete_elem(&observed_paths,key);return;}
    if(bpf_map_update_elem(&observed_paths,key,path,BPF_ANY)<0){count(3);bpf_map_delete_elem(&observed_paths,key);}
}
#endif
