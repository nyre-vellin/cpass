#ifndef TOTP_H
#define TOTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool totp_validate_spec(const char *totp_spec);
bool totp_normalize_spec(const char *totp_spec, char *out_spec, size_t out_cap);
bool totp_generate(const char *totp_spec,
                   int64_t unix_time,
                   char *out_code,
                   size_t out_cap,
                   uint32_t *out_remaining_sec);

#endif /* TOTP_H */
