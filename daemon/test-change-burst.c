#include "change-burst.h"

int
main (void)
{
    ChangeBurst a = {0}, b = {0};
    for (int i = 0; i < BURST_LIMIT - 1; ++i) {
        g_assert_false (change_burst_record (&a, i));
        g_assert_false (change_burst_record (&b, i));
    }
    g_assert_true (change_burst_record (&a, BURST_WINDOW));
    g_assert_false (change_burst_record (&b, BURST_WINDOW + 1));
    g_assert_true (change_burst_record (&b, BURST_WINDOW + 1));
    for (int i = 0; i < BURST_LIMIT * 2; ++i)
        g_assert_false (change_burst_record (&a, BURST_WINDOW + i));
    gint64 resume = BURST_WINDOW + BURST_COOLDOWN;
    for (int i = 0; i < BURST_LIMIT - 1; ++i)
        g_assert_false (change_burst_record (&a, resume));
    g_assert_true (change_burst_record (&a, resume));
    return 0;
}
