#pragma once
#include "secure_memory.hpp"
#include <cstddef>
#include <vector>

// Escaped UTF-8 text measured in terminal cells, rather than encoded bytes.
class DisplayText {
public:
    explicit DisplayText(const std::string& value);
    ~DisplayText() { secure_clear(text_); }
    size_t width() const { return width_; }
    void append(SecretBytes& output, size_t columns, bool padding = false) const;
private:
    struct Span { size_t begin, size, width; };
    // Only site/login metadata reaches this renderer. Keep the complete table
    // response in SecretBytes, without mlocking a new mapping per field/row.
    std::string text_;
    std::vector<Span> spans_;
    size_t width_ = 0;
};

void append_spaces(SecretBytes& output, size_t count);
