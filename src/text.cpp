#include "text.hpp"

namespace {
void hex_escape(SecretBytes& output, unsigned code, bool byte) {
    static const char hex[] = "0123456789abcdef";
    const char escaped[] = {'\\', byte ? 'x' : 'u', hex[(code >> 12) & 15],
                            hex[(code >> 8) & 15], hex[(code >> 4) & 15], hex[code & 15]};
    if (byte) { output.append(escaped, 2); output.append(escaped + 4, 2); }
    else output.append(escaped, sizeof(escaped));
}
}
Utf8Point decode_utf8(SecretView text, size_t offset) {
    if (offset >= text.size()) return {0, 0, false};
    const auto lead = static_cast<unsigned char>(text.data()[offset]);
    const size_t length = lead < 128 ? 1 : lead >= 0xc2 && lead <= 0xdf ? 2 :
        lead >= 0xe0 && lead <= 0xef ? 3 : lead >= 0xf0 && lead <= 0xf4 ? 4 : 0;
    unsigned code = length == 1 ? lead : length == 2 ? lead & 31 : length == 3 ? lead & 15 : lead & 7;
    bool valid = length && length <= text.size() - offset;
    for (size_t j = 1; valid && j < length; ++j) {
        const auto next = static_cast<unsigned char>(text.data()[offset + j]);
        valid = (next & 0xc0) == 0x80;
        code = (code << 6) | (next & 63);
    }
    valid = valid && !(length == 3 && code < 0x800) && !(length == 4 && code < 0x10000) &&
        !(code >= 0xd800 && code <= 0xdfff) && code <= 0x10ffff;
    return {valid ? code : lead, valid ? length : 1, valid};
}
bool terminal_format_control(unsigned code) {
    return (code >= 0x80 && code <= 0x9f) || code == 0x61c || code == 0x200e || code == 0x200f ||
        (code >= 0x2028 && code <= 0x202e) || (code >= 0x2066 && code <= 0x206f);
}
void append_terminal_line(SecretBytes& output, SecretView text) {
    for (size_t offset = 0; offset < text.size();) {
        const auto point = decode_utf8(text, offset);
        if (!point.valid) hex_escape(output, point.value, true);
        else if (point.value == '\\') output.append("\\\\", 2);
        else if (point.value == '\n') output.append("\\n", 2);
        else if (point.value == '\r') output.append("\\r", 2);
        else if (point.value == '\t') output.append("\\t", 2);
        else if (point.value < 32 || point.value == 127) hex_escape(output, point.value, true);
        else if (terminal_format_control(point.value)) hex_escape(output, point.value, false);
        else output.append(text.data() + offset, point.size);
        offset += point.size;
    }
    output.push_back('\n');
}
void append_json_string(SecretBytes& output, SecretView text) {
    output.push_back('"');
    size_t begin = 0;
    for (size_t offset = 0; offset < text.size();) {
        // Copy an unchanged run once. Per-byte vector insertions made a valid
        // 32 MiB import exceed the IPC deadline under instrumentation.
        const auto byte = static_cast<unsigned char>(text.data()[offset]);
        if (byte >= 32 && byte < 127 && byte != '"' && byte != '\\') { ++offset; continue; }
        const auto point = decode_utf8(text, offset);
        if (!point.valid) throw std::runtime_error("cannot serialize invalid UTF-8");
        if (point.value >= 128 && !terminal_format_control(point.value)) { offset += point.size; continue; }
        if (offset > begin) output.append(text.data() + begin, offset - begin);
        if (point.value == '"') output.append("\\\"", 2);
        else if (point.value == '\\') output.append("\\\\", 2);
        else if (point.value == '\n') output.append("\\n", 2);
        else if (point.value == '\r') output.append("\\r", 2);
        else if (point.value == '\t') output.append("\\t", 2);
        else if (point.value == '\b') output.append("\\b", 2);
        else if (point.value == '\f') output.append("\\f", 2);
        else if (point.value < 32 || point.value == 127 || terminal_format_control(point.value))
            hex_escape(output, point.value, false);
        offset += point.size;
        begin = offset;
    }
    if (text.size() > begin) output.append(text.data() + begin, text.size() - begin);
    output.push_back('"');
}
