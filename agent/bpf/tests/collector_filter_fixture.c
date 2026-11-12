#include <limits.h>
#include <stdio.h>

/* Include the actual production policy: this fixture must not maintain a
 * second copy of the collector/UID/watched-object filtering expression. */
#include "../collector_filter.h"

struct filter_case {
    unsigned int tgid, collector_tgid, uid, focus_uid;
    int watched, expected;
    const char *description;
};

int main(void) {
    const struct filter_case cases[] = {
        {41000, 41000, 0, UINT_MAX, 0, 0, "collector excluded from all-UID process capture"},
        {41000, 41000, 0, 0, 0, 0, "collector excluded despite matching root UID"},
        {41000, 41000, 1000, 1000, 0, 0, "collector excluded despite matching non-root UID"},
        {41000, 41000, 0, UINT_MAX, 1, 0, "watched object cannot override all-UID self exclusion"},
        {41000, 41000, 0, 0, 1, 0, "watched object cannot override matching-UID self exclusion"},
        {41000, 41000, 1000, 0, 1, 0, "watched object cannot override self exclusion after UID change"},
        {41000, 41000, 1000, 0, 0, 0, "collector remains excluded outside selected UID"},
        {41001, 41000, 0, UINT_MAX, 0, 1, "another root process is captured with all UIDs"},
        {41001, 41000, 0, 0, 0, 1, "another process sharing collector root UID is captured"},
        {41001, 41000, 1000, 1000, 0, 1, "another process sharing selected non-root UID is captured"},
        {41001, 41000, 1000, 0, 0, 0, "unselected UID is filtered when object is not watched"},
        {41001, 41000, 0, 1000, 0, 0, "root UID does not bypass a different selected UID"},
        {41001, 41000, 1000, 0, 1, 1, "watched object retains capture for another unselected UID"},
        {41001, 41000, 0, 1000, 1, 1, "watched object retains capture for another root process"},
        {41001, 41000, 1000, UINT_MAX, 0, 1, "all-UID scope retains another non-root process"},
        {41000, 0, 0, 0, 0, 1, "unset collector is not interpreted as every process"},
        {0, 0, 0, UINT_MAX, 0, 1, "zero is the unset collector sentinel"},
        {UINT_MAX, UINT_MAX, 0, UINT_MAX, 1, 0, "full-width collector TGID remains excluded"},
        {UINT_MAX, 41000, 0, 0, 0, 1, "full-width non-collector TGID is not truncated into collector"},
        {41000, 41001, 0, 0, 1, 1, "only the configured live collector TGID is reserved"},
    };
    const unsigned int count = (unsigned int)(sizeof(cases) / sizeof(cases[0]));
    if (!hs_collector_excluded(41000, 41000) ||
        hs_collector_excluded(41001, 41000) ||
        hs_collector_excluded(41000, 0) ||
        hs_collector_excluded(0, 0)) {
        fputs("collector TGID identity policy violated\n", stderr);
        return 1;
    }
    for (unsigned int i = 0; i < count; i++) {
        const struct filter_case *c = &cases[i];
        int actual = hs_capture_allowed(c->tgid, c->collector_tgid, c->uid,
                                        c->focus_uid, c->watched);
        if (!!actual != c->expected) {
            fprintf(stderr, "collector_filter case %u: %s (actual=%d expected=%d)\n",
                    i, c->description, actual, c->expected);
            return 1;
        }
    }
    printf("collector_filter_fixture=pass; cases=%u; kernel_verifier=not_run\n", count);
    return 0;
}
