#ifndef HOSTSEC_COLLECTOR_FILTER_H
#define HOSTSEC_COLLECTOR_FILTER_H
/* The collector's TGID is reserved while the owning process is alive. This
 * excludes sensor feedback, not an identity join or a rule allow-list. */
static inline int hs_collector_excluded(unsigned int tgid, unsigned int collector_tgid) {
    return collector_tgid != 0 && tgid == collector_tgid;
}
static inline int hs_capture_allowed(unsigned int tgid, unsigned int collector_tgid,
                                     unsigned int uid, unsigned int focus_uid, int watched) {
    if (hs_collector_excluded(tgid, collector_tgid)) return 0;
    return focus_uid == 0xffffffffU || uid == focus_uid || watched;
}
#endif
