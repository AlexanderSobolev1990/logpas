#include "display.hpp"
#include "text.hpp"
#include <algorithm>
#include <locale.h>
#include <wchar.h>

namespace {
struct UnicodeLocale {
    locale_t value = newlocale(LC_CTYPE_MASK, "C.UTF-8", nullptr);
    UnicodeLocale() { if (!value) value = newlocale(LC_CTYPE_MASK, "en_US.UTF-8", nullptr); }
    ~UnicodeLocale() { if (value) freelocale(value); }
};
class LocaleScope {
public:
    LocaleScope() {
        static UnicodeLocale unicode;
        if (unicode.value) previous_ = uselocale(unicode.value);
    }
    ~LocaleScope() { if (previous_) uselocale(previous_); }
private:
    locale_t previous_ = nullptr;
};
int cells(unsigned code) {
    if (code < 128) return 1;
    const int result = wcwidth(static_cast<wchar_t>(code));
    if (result >= 0) return result;
    // A fallback for installations without an installed UTF-8 locale.
    if ((code >= 0x300 && code <= 0x36f) || (code >= 0x1ab0 && code <= 0x1aff) ||
        (code >= 0x1dc0 && code <= 0x1dff) || (code >= 0x20d0 && code <= 0x20ff) ||
        (code >= 0xfe00 && code <= 0xfe0f) || (code >= 0xe0100 && code <= 0xe01ef) || code == 0x200d) return 0;
    if ((code >= 0x1100 && code <= 0x115f) || (code >= 0x2e80 && code <= 0xa4cf) ||
        (code >= 0xac00 && code <= 0xd7a3) || (code >= 0xf900 && code <= 0xfaff) ||
        (code >= 0xfe10 && code <= 0xfe6f) || (code >= 0xff00 && code <= 0xff60) ||
        (code >= 0xffe0 && code <= 0xffe6) || (code >= 0x1f300 && code <= 0x1faff) ||
        (code >= 0x20000 && code <= 0x3fffd)) return 2;
    return 1;
}
}

DisplayText::DisplayText(const std::string& value) {
    LocaleScope locale;
    const char hex[] = "0123456789abcdef";
    bool joined = false, regional = false;
    unsigned base = 0;
    for (size_t i = 0; i < value.size();) {
        const auto lead = static_cast<unsigned char>(value[i]);
        const auto point = decode_utf8(value, i);
        const auto length = point.size;
        const auto code = point.value;
        const size_t begin = text_.size();
        size_t width;
        if (!point.valid || code < 32 || code == 127) {
            const char escaped[] = {'\\', 'x', hex[lead >> 4], hex[lead & 15]};
            text_.append(escaped, sizeof(escaped)); width = 4; joined = regional = false;
        } else if (terminal_format_control(code)) {
            const char escaped[] = {'\\', 'u', hex[(code >> 12) & 15], hex[(code >> 8) & 15], hex[(code >> 4) & 15], hex[code & 15]};
            text_.append(escaped, sizeof(escaped)); width = 6; joined = regional = false;
        } else if (code == '\\') {
            text_.append("\\\\", 2); width = 2; joined = regional = false;
        } else {
            text_.append(value.data() + i, length);
            width = static_cast<size_t>(cells(code));
            const bool modifier = code >= 0x1f3fb && code <= 0x1f3ff;
            const bool flag = code >= 0x1f1e6 && code <= 0x1f1ff;
            if (!spans_.empty() && (width == 0 || modifier || joined || (flag && regional))) {
                auto& previous = spans_.back();
                size_t combined = previous.width;
                if (joined) combined = std::max(combined, width);
                if (flag && regional) combined = 2;
                if ((code == 0xfe0f && base >= 0x2300 && base <= 0x2bff) || code == 0x20e3) combined = std::max<size_t>(2, combined);
                width_ += combined - previous.width;
                previous.width = combined; previous.size += length;
                joined = code == 0x200d;
                regional = false;
                i += length;
                continue;
            }
            joined = code == 0x200d; regional = flag;
        }
        spans_.push_back({begin, text_.size() - begin, width});
        width_ += width; base = code; i += length;
    }
}
void append_spaces(SecretBytes& output, size_t count) {
    static const std::string spaces(256, ' ');
    while (count) {
        const size_t chunk = std::min(count, spaces.size());
        output.append(spaces.data(), chunk); count -= chunk;
    }
}
void DisplayText::append(SecretBytes& output, size_t columns, bool padding) const {
    size_t used = 0;
    if (width_ <= columns) { output.append(text_.data(), text_.size()); used = width_; }
    else if (columns) {
        for (const auto& span : spans_) {
            if (span.width > columns - 1 - used) break;
            output.append(text_.data() + span.begin, span.size); used += span.width;
        }
        output.append("…", 3); ++used;
    }
    if (padding) append_spaces(output, columns - used);
}
