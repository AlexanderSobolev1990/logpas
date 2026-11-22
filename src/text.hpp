#pragma once
#include "secure_memory.hpp"

struct Utf8Point {
    unsigned value;
    size_t size;
    bool valid;
};
// Invalid sequences consume one byte, allowing safe diagnostic rendering.
Utf8Point decode_utf8(SecretView text, size_t offset);
bool terminal_format_control(unsigned code);
void append_terminal_line(SecretBytes& output, SecretView text);
void append_json_string(SecretBytes& output, SecretView text);
