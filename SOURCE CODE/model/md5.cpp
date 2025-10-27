#include <vector>
#include <string>
#include <sstream>
#include <iomanip>
#include <iostream>

class MD5 {
public:
    MD5() = default;
    MD5(const std::vector<unsigned char>& input);
    std::string hexdigest() const;

private:
    bool finalized = false;
    unsigned char digest[16] = {0};
    void finalize(const std::vector<unsigned char>& input);
};

// Constructor for MD5 using a vector
MD5::MD5(const std::vector<unsigned char>& input) {
    finalize(input);
}

// Finalize computation (placeholder for actual MD5 logic)
void MD5::finalize(const std::vector<unsigned char>& input) {
    // Your MD5 computation implementation should go here.
    // For now, we're simulating it with dummy values.
    for (std::vector<unsigned char>::size_type i = 0; i < 16 && i < input.size(); ++i) {
        digest[i] = input[i] ^ 0x5a; // Example operation
    }
    finalized = true;
}

// Generate hexadecimal string from digest
std::string MD5::hexdigest() const {
    if (!finalized)
        return "";

    std::ostringstream oss;
    for (int i = 0; i < 16; ++i)
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(digest[i]);

    return oss.str();
}

// Overloaded operator for outputting an MD5 object
std::ostream& operator<<(std::ostream& out, const MD5& md5) {
    return out << md5.hexdigest();
}

// Helper function to compute MD5 from a vector
std::string md5(const std::vector<unsigned char>& data) {
    MD5 md5(data);
    return md5.hexdigest();
}
