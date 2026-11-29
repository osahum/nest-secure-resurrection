// Offline test adapter. The production adapter supplies identity from the CASE session.
#include "GuardEnrollment.h"
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

int main(int argc, char **argv)
{
    if (argc != 6)
        return 3;
    std::string token;
    std::getline(std::cin, token);
    return GuardEnrollment::Bind(argv[1], std::strtoull(argv[2], NULL, 16),
                                 std::strtoull(argv[3], NULL, 16), std::strtoull(argv[4], NULL, 16),
                                 argv[5], std::strlen(argv[5]),
                                 reinterpret_cast<const uint8_t *>(token.data()), token.size());
}
