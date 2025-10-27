#ifndef BZF_MD5_H
#define BZF_MD5_H
 
#include <cstring>
#include <iostream>
#include <vector>
#include <string>
#include <ostream>

// MD5 class definition
class MD5 {
public:
    MD5(); // Default constructor
    MD5(const std::vector<unsigned char>& input); // Constructor with vector input
    std::string hexdigest() const; // Get the hexadecimal digest

private:
    bool finalized = false; // Whether the MD5 computation is finalized
    unsigned char digest[16] = {0}; // Digest buffer
    void finalize(const std::vector<unsigned char>& input); // Finalize the computation
};

// Overload the stream insertion operator for MD5
std::ostream& operator<<(std::ostream& out, const MD5& md5);

// Helper function to compute MD5 from a vector
std::string md5(const std::vector<unsigned char>& data);

#endif // MD5_H

