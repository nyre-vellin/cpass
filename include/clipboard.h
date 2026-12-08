#ifndef CLIPBOARD_H
#define CLIPBOARD_H

#include <stdbool.h>

#define CLIPBOARD_CLEAR_SEC 30

bool clipboard_available(void);
bool clipboard_copy_secret(const char *secret);
void clipboard_reap_cleaner(bool kill_existing);

#endif /* CLIPBOARD_H */
