#ifndef PASS2KEY_INPUT_H
#define PASS2KEY_INPUT_H

#include <stddef.h>

typedef enum {
    PASS2KEY_PASSPHRASE_OK = 0,
    PASS2KEY_PASSPHRASE_EMPTY,
    PASS2KEY_PASSPHRASE_INVALID_BYTE,
    PASS2KEY_PASSPHRASE_TOO_FEW_WORDS,
    PASS2KEY_PASSPHRASE_NOMEM
} PassphraseStatus;

int normalize_email(const char *input, char **output);
PassphraseStatus normalize_passphrase(const unsigned char *input,
                                      size_t input_len, char **output,
                                      size_t *word_count);
int read_passphrase(const char *prompt_text, unsigned char **output,
                    size_t *output_len);

#endif
